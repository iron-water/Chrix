// SPDX-License-Identifier: GPL-2.0-or-later
package main

import (
	"context"
	"sync"
	"time"
)

// isolatedIngress is shared by all P1 listeners owned by one container's run.
// Admission is counted before any guest-facing dial or datagram, including on
// dial failure. A helper reconnect that cannot prove prior inactivity must
// construct it with priorTraffic=true, never as a fresh capture candidate.
// Operations don't reserve sockets or change policy; the P1 owner calls these.
type isolatedIngress struct {
	mu                       sync.Mutex
	active, admitted, closed bool
	generation               uint64
	thaw                     chan struct{}
	timer                    *time.Timer
}

func newIsolatedIngress(priorTraffic bool) *isolatedIngress {
	return &isolatedIngress{admitted: priorTraffic}
}

// commit is called only after validating the whole already-bound batch.
func (f *isolatedIngress) commit() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.active || f.closed {
		return false
	}
	f.active = true
	return true
}

// admit waits for a short capture fence to end, or refuses on close/cancel.
// The caller retains the existing P1 flow budget and closes denied flows.
func (f *isolatedIngress) admit(ctx context.Context) bool {
	for {
		f.mu.Lock()
		if !f.active || f.closed || ctx.Err() != nil {
			f.mu.Unlock()
			return false
		}
		if f.thaw == nil {
			f.admitted = true
			f.mu.Unlock()
			return true
		}
		resumed := f.thaw
		f.mu.Unlock()
		select {
		case <-resumed:
		case <-ctx.Done():
			return false
		}
	}
}

// freeze competes atomically with the first accepted flow. The returned
// generation has a hard timeout independent of daemon cancellation/cleanup.
func (f *isolatedIngress) freeze(budget time.Duration) (uint64, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.active || f.closed || f.admitted || f.thaw != nil || budget <= 0 || budget > 3*time.Second {
		return 0, false
	}
	f.generation++
	generation := f.generation
	f.thaw = make(chan struct{})
	f.timer = time.AfterFunc(budget, func() { f.resume(generation) })
	return generation, true
}

// validCapture must still be true immediately before accepting an artifact;
// an expired fence cannot be called a pre-ingress capture even if no flow arrived.
func (f *isolatedIngress) validCapture(generation uint64) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.active && !f.closed && !f.admitted && f.thaw != nil && generation == f.generation
}

func (f *isolatedIngress) resume(generation uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if generation == f.generation {
		f.thawLocked()
	}
}

func (f *isolatedIngress) thawLocked() {
	if f.thaw == nil {
		return
	}
	f.timer.Stop()
	close(f.thaw)
	f.thaw, f.timer = nil, nil
}

func (f *isolatedIngress) close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	f.thawLocked()
}
