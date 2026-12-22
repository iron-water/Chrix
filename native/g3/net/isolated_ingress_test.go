// SPDX-License-Identifier: GPL-2.0-or-later
package main

import (
	"context"
	"testing"
	"time"
)

func TestIsolatedIngressFreezeAndRetirement(t *testing.T) {
	f := newIsolatedIngress(false)
	if f.admit(context.Background()) || !f.commit() {
		t.Fatal("reservation did not gate ingress")
	}
	gen, ok := f.freeze(time.Second)
	if !ok || !f.validCapture(gen) {
		t.Fatal("first quiescent capture denied")
	}
	blocked, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if f.admit(blocked) {
		t.Fatal("flow entered while capture was fenced")
	}
	f.resume(gen + 1)
	if !f.validCapture(gen) {
		t.Fatal("wrong generation thawed the fence")
	}
	f.resume(gen)
	if f.validCapture(gen) || !f.admit(context.Background()) {
		t.Fatal("fence did not release")
	}
	if _, ok = f.freeze(time.Second); ok {
		t.Fatal("template allowed after real ingress")
	}
	f.close()
	if f.admit(context.Background()) || f.commit() {
		t.Fatal("retired route reused")
	}
	other := newIsolatedIngress(true)
	if !other.commit() {
		t.Fatal("reconciled route could not commit")
	}
	if _, ok = other.freeze(time.Second); ok {
		t.Fatal("unknown ingress imported as a clean orphan")
	}
}

func TestIsolatedIngressTimeout(t *testing.T) {
	f := newIsolatedIngress(false)
	if !f.commit() {
		t.Fatal("could not commit")
	}
	gen, ok := f.freeze(10 * time.Millisecond)
	if !ok {
		t.Fatal("could not freeze")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if !f.admit(ctx) || f.validCapture(gen) {
		t.Fatal("fence did not expire independently of daemon")
	}
}
