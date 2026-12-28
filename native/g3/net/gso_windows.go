// SPDX-License-Identifier: GPL-2.0-or-later
//go:build windows

package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"sync/atomic"
	"time"
	"unsafe"
)

// The ring layout and SHM_READY remain v1. A parent requesting fast offload
// writes the offer before launch and reads the ack after SHM_READY. An old
// parent leaves offer clear and an old helper leaves ack clear.
const (
	shmGSOOffer   = 24
	shmGSOAck     = 28
	shmGSOVersion = 2
	shmGSOStats   = 320
	groDelay      = 100 * time.Microsecond
)

// Eight aligned, little-endian u64 counters at SHM offsets 320..383. Bytes
// cover the aggregate Ethernet frame only, excluding both transport headers.
type gsoStats struct {
	txSuper, txBytes, txSegments, txPartial atomic.Uint64
	rxSuper, rxBytes, rxSegments, txInvalid atomic.Uint64
}

type shmGSO struct {
	stats *gsoStats
	// readMu protects the current guest packet and its segment cursor.
	wire    [maxWire]byte
	packet  [4 + maxEthernet]byte
	tx      txSegments
	pending []byte
	// writeMu serializes tap writes, synthesized replies and timed flushes.
	rx       groBatch
	timer    *time.Timer
	armed    bool
	writeErr error
}

func (c *shmRingConn) negotiateGSO() bool {
	if atomic.LoadUint32((*uint32)(unsafe.Pointer(c.base+shmGSOOffer))) != shmGSOVersion {
		return false
	}
	c.gso = &shmGSO{stats: (*gsoStats)(unsafe.Pointer(c.base + shmGSOStats))}
	atomic.StoreUint32((*uint32)(unsafe.Pointer(c.base+shmGSOAck)), shmGSOVersion)
	return true
}

func (c *shmRingConn) readRingFull(p []byte) error {
	for len(p) != 0 {
		n, err := c.readRing(p)
		if err != nil {
			return err
		}
		p = p[n:]
	}
	return nil
}

func (c *shmRingConn) readGSO(p []byte) (int, error) {
	g := c.gso
	if c.isClosed() {
		return 0, io.EOF
	}
	for len(g.pending) == 0 {
		if g.tx.frame == nil {
			if err := c.readRingFull(g.wire[:4]); err != nil {
				return 0, err
			}
			n := binary.BigEndian.Uint32(g.wire[:])
			if n > maxWire {
				g.stats.txInvalid.Add(1)
				return 0, fmt.Errorf("bad SHM v2 frame length %d", n)
			}
			if err := c.readRingFull(g.wire[:n]); err != nil {
				return 0, err
			}
			if !g.tx.prepare(g.wire[:n]) {
				g.stats.txInvalid.Add(1)
				continue // discard this bounded record, preserving synchronization
			}
			if g.tx.mss != 0 {
				g.stats.txSuper.Add(1)
				g.stats.txBytes.Add(uint64(len(g.tx.frame)))
			} else if g.wire[0] == needsCsum {
				g.stats.txPartial.Add(1)
			}
		}
		g.pending = g.tx.next(g.packet[:])
		if g.tx.mss != 0 {
			g.stats.txSegments.Add(1)
		}
	}
	n := copy(p, g.pending)
	g.pending = g.pending[n:]
	return n, nil
}

func (c *shmRingConn) emitGSO(record []byte) error {
	if err := c.writeCompleteFrame(record); err != nil {
		return err
	}
	g := c.gso
	if count := g.rx.at(0).count; count > 1 {
		g.stats.rxSuper.Add(1)
		g.stats.rxBytes.Add(uint64(len(record) - groPrefix))
		g.stats.rxSegments.Add(uint64(count))
	}
	return nil
}

func (c *shmRingConn) writeQEMU(record []byte) error {
	g := c.gso
	if g == nil {
		return c.writeCompleteFrame(record)
	}
	if g.writeErr != nil {
		return g.writeErr
	}
	if err := g.rx.push(record[4:], c.emitGSO); err != nil {
		return err
	}
	// tap writes one frame per call. Bound the hold from the first eligible
	// packet; later writes never extend it. Reuse the timer across bursts.
	if g.rx.used != 0 && !g.armed {
		g.armed = true
		if g.timer == nil {
			g.timer = time.AfterFunc(groDelay, c.flushGSO)
		} else {
			g.timer.Reset(groDelay)
		}
	}
	return nil
}

func (c *shmRingConn) flushGSO() {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.isClosed() {
		return
	}
	g := c.gso
	g.armed = false
	g.writeErr = g.rx.flush(c.emitGSO)
}
