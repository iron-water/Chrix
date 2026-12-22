// SPDX-License-Identifier: GPL-2.0-or-later
package main

import (
	"strings"
	"testing"
)

func TestIsolatedSwitchScopeAndGeneration(t *testing.T) {
	s := new(IsolatedSwitch)
	netA, netB, gen := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 32)
	m1, m2, m3 := strings.Repeat("1", 32), strings.Repeat("2", 32), strings.Repeat("3", 32)
	a, b := [6]byte{2, 0, 0, 0, 0, 1}, [6]byte{2, 0, 0, 0, 0, 2}
	left, err := s.Attach(netA, "project:a", m1, gen, [][6]byte{a})
	if err != nil {
		t.Fatal(err)
	}
	right, err := s.Attach(netA, "project:a", m2, gen, [][6]byte{b})
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.Attach(netB, "project:b", m3, gen, [][6]byte{b})
	if err != nil {
		t.Fatal(err)
	}
	defer right.Close()
	defer other.Close()
	if _, err := s.Attach(netA, "project:b", m3, gen, [][6]byte{b}); err == nil {
		t.Fatal("cross-scope join")
	}
	if _, err := s.Attach(netA, "project:a", m1, strings.Repeat("d", 32), [][6]byte{a}); err == nil {
		t.Fatal("generation alias")
	}
	frame := make([]byte, 60)
	copy(frame[:6], b[:])
	copy(frame[6:12], a[:])
	frame[12], frame[14] = 8, 0x45
	if err := left.Send(frame); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-right.Receive():
		if got[5] != 2 {
			t.Fatal("wrong frame")
		}
	default:
		t.Fatal("same scope did not receive")
	}
	select {
	case <-other.Receive():
		t.Fatal("cross scope delivery")
	default:
	}
	if err := right.Send(frame); err == nil {
		t.Fatal("source spoof in scope")
	}
	frame[12], frame[13] = 0x81, 0
	if err := left.Send(frame); err == nil {
		t.Fatal("tagged frame admitted")
	}
	left.Close()
	if err := left.Send(frame); err == nil {
		t.Fatal("retired run still active")
	}
	replacement, err := s.Attach(netA, "project:a", m1, strings.Repeat("d", 32), [][6]byte{a})
	if err != nil {
		t.Fatal(err)
	}
	replacement.Close()
}
