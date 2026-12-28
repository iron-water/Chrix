// SPDX-License-Identifier: GPL-2.0-or-later
package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

var testTS = []byte{1, 1, 8, 10, 0, 1, 2, 3, 4, 5, 6, 7}

// Use the independent, scalar egress checksums for the test oracle.
func testTCPChecksums(f []byte) {
	ip, tcp := f[14:34], f[34:]
	be := binary.BigEndian
	be.PutUint16(ip[10:], 0)
	be.PutUint16(ip[10:], ipChecksum(ip))
	be.PutUint16(tcp[16:], 0)
	be.PutUint16(tcp[16:], tcpChecksum(ip[12:16], ip[16:20], tcp))
}

func testTCPFrame(opts []byte, n int, seq uint32, id uint16, flags byte) []byte {
	be := binary.BigEndian
	f := make([]byte, 54+len(opts)+n)
	copy(f, []byte{0x5a, 0x94, 0xef, 0xe4, 0x0c, 0xdd, 2, 0, 0, 0, 3, 1, 8, 0})
	ip, tcp := f[14:34], f[34:]
	ip[0], ip[6], ip[8], ip[9] = 0x45, 0x40, 64, 6
	be.PutUint16(ip[2:], uint16(len(f)-14))
	be.PutUint16(ip[4:], id)
	copy(ip[12:], []byte{192, 168, 127, 2, 192, 168, 127, 254})
	be.PutUint16(tcp, 12345)
	be.PutUint16(tcp[2:], 8888)
	be.PutUint32(tcp[4:], seq)
	be.PutUint32(tcp[8:], 0x12345678)
	tcp[12], tcp[13] = byte((20+len(opts))<<2), flags
	be.PutUint16(tcp[14:], 65535)
	copy(tcp[20:], opts)
	for i := range n {
		tcp[20+len(opts)+i] = byte(seq + uint32(i))
	}
	testTCPChecksums(f)
	return f
}

func testWire(f []byte, mss int) []byte {
	le, be := binary.LittleEndian, binary.BigEndian
	v := make([]byte, 12+len(f))
	copy(v[12:], f)
	if mss > 0 {
		v[0], v[1] = 1, 1
		le.PutUint16(v[2:], uint16(34+int(f[46]>>4)*4))
		le.PutUint16(v[4:], uint16(mss))
		le.PutUint16(v[6:], 34)
		le.PutUint16(v[8:], 16)
		var pseudo [12]byte
		copy(pseudo[:], f[26:34])
		pseudo[9] = 6
		be.PutUint16(pseudo[10:], uint16(len(f)-34))
		be.PutUint16(v[12+50:], ^ipChecksum(pseudo[:]))
	}
	return v
}

func TestGSOMaximumRoundTrip(t *testing.T) {
	const seq = uint32(0xfffffabc)
	const id = uint16(65530)
	frame := testTCPFrame(testTS, 65535-12-66, seq, id, 0x18)
	wire := testWire(frame, 1448)
	var tx txSegments
	if !tx.prepare(wire) {
		t.Fatal("rejected 65535-byte record")
	}
	var batch groBatch
	var buf [4 + 1518]byte
	var count, offset, emitted int
	emit := func(record []byte) error {
		emitted++
		if binary.BigEndian.Uint32(record) != 65535 || !bytes.Equal(record[4:], wire) {
			t.Fatalf("bad GRO record: %d bytes, %d segments", len(record), batch.at(0).count)
		}
		return nil
	}
	for tx.frame != nil {
		qemu := tx.next(buf[:])
		f := qemu[4:]
		n := min(1448, len(frame)-66-offset)
		flags := byte(0x10)
		if tx.frame == nil {
			flags = 0x18
		}
		want := testTCPFrame(testTS, n, seq+uint32(offset), id+uint16(count), flags)
		if int(binary.BigEndian.Uint32(qemu)) != len(want) || !bytes.Equal(f, want) {
			t.Fatalf("bad TSO segment %d at %d", count, offset)
		}
		if err := batch.push(f, emit); err != nil {
			t.Fatal(err)
		}
		count++
		offset += n
	}
	if count != 46 || offset != len(frame)-66 || emitted != 1 || batch.used != 0 {
		t.Fatalf("sent %d segments, %d bytes, %d aggregates", count, offset, emitted)
	}
}

func TestGSOTxControlFlagsAndBounds(t *testing.T) {
	f := testTCPFrame(nil, 3001, 0, 0, 0x99) // CWR, ACK, PSH, FIN
	v := testWire(f, 1460)
	var tx txSegments
	if !tx.prepare(v) {
		t.Fatal("valid TSO refused")
	}
	var buf [4 + 1518]byte
	for i, flags := range []byte{0x90, 0x10, 0x19} {
		seg := tx.next(buf[:])[4:]
		if seg[47] != flags || tcpChecksum(seg[26:30], seg[30:34], seg[34:]) != 0 {
			t.Fatalf("bad control flags or checksum in segment %d", i)
		}
	}
	for _, x := range []struct {
		at    int
		value byte
	}{
		{0, 0}, {0, 2}, {1, 4}, {2, 52}, {6, 33}, {8, 15}, {10, 1},
		{12 + 12, 0x86}, {12 + 14, 0x46}, {12 + 17, 0}, {12 + 20, 0x20}, {12 + 23, 17},
		{12 + 46, 0x40}, {12 + 47, 0x02}, {12 + 47, 0x04}, {12 + 47, 0x20},
	} {
		bad := bytes.Clone(v)
		bad[x.at] = x.value
		if tx.prepare(bad) || tx.frame != nil {
			t.Fatalf("accepted corrupt field at %d = %x", x.at, x.value)
		}
	}
	for _, mss := range []uint16{0, 1, 1461, 65535} {
		binary.LittleEndian.PutUint16(v[4:], mss)
		if tx.prepare(v) {
			t.Fatalf("accepted invalid MSS %d", mss)
		}
	}
	for _, bad := range [][]byte{nil, v[:25], testWire(f, 0), make([]byte, 65536)} {
		if tx.prepare(bad) {
			t.Fatalf("accepted invalid length %d", len(bad))
		}
	}
}

func TestGSOPartialChecksum(t *testing.T) {
	for _, tc := range []struct {
		name              string
		ipLen, proto, off int
	}{
		{"UDPv4", 20, 17, 6}, {"UDPv6", 40, 17, 6}, {"TCPv4", 20, 6, 16},
		{"TCPv6", 40, 6, 16}, {"ICMPv6", 40, 58, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			be, le := binary.BigEndian, binary.LittleEndian
			f := make([]byte, 14+tc.ipLen+33)
			ip, data := f[14:14+tc.ipLen], f[14+tc.ipLen:]
			var pseudo []byte
			if tc.ipLen == 20 {
				be.PutUint16(f[12:], 0x0800)
				ip[0], ip[8], ip[9] = 0x45, 64, byte(tc.proto)
				be.PutUint16(ip[2:], uint16(len(ip)+len(data)))
				copy(ip[12:], []byte{192, 168, 127, 2, 192, 168, 127, 1})
				be.PutUint16(ip[10:], ipChecksum(ip))
				pseudo = append(bytes.Clone(ip[12:]), 0, byte(tc.proto), 0, byte(len(data)))
			} else {
				be.PutUint16(f[12:], 0x86dd)
				ip[0], ip[6], ip[7], ip[23], ip[39] = 0x60, byte(tc.proto), 64, 1, 2
				be.PutUint16(ip[4:], uint16(len(data)))
				pseudo = append(bytes.Clone(ip[8:]), 0, 0, 0, byte(len(data)), 0, 0, 0, byte(tc.proto))
			}
			data[0], data[1], data[3], data[5], data[12], data[32] = 1, 2, 53, 33, 0x50, 0x81
			be.PutUint16(data[tc.off:], ^ipChecksum(pseudo))
			v := testWire(f, 0)
			v[0] = 1
			le.PutUint16(v[6:], uint16(14+tc.ipLen))
			le.PutUint16(v[8:], uint16(tc.off))
			var tx txSegments
			if !tx.prepare(v) || ipChecksum(append(pseudo, v[12+14+tc.ipLen:]...)) != 0 {
				t.Fatal("partial checksum was not completed with the caller's seed")
			}
			if !bytes.Equal(f[:14+tc.ipLen], v[12:12+14+tc.ipLen]) {
				t.Fatal("completion changed the network header")
			}
		})
	}
	var tx txSegments
	v := make([]byte, 12+14+8)
	v[0], v[6], v[8], v[len(v)-1], v[len(v)-2] = 1, 14, 6, 255, 255
	if !tx.prepare(v) || binary.BigEndian.Uint16(v[len(v)-2:]) != 65535 {
		t.Fatal("zero UDP checksum must be encoded as 0xffff")
	}
	for _, at := range []int{0, 1, 2, 4, 6, 8, 10} {
		bad := bytes.Clone(v)
		bad[at] = 255
		if tx.prepare(bad) {
			t.Fatalf("accepted invalid partial checksum header at %d", at)
		}
	}
}

func TestGRORejectsUnsafePairs(t *testing.T) {
	first := testTCPFrame(testTS, 100, 500, 0, 0x10)
	for _, tt := range []struct {
		name   string
		change func([]byte)
	}{
		{"mac", func(f []byte) { f[1]++ }},
		{"multicast", func(f []byte) { f[0] |= 1 }},
		{"tos", func(f []byte) { f[15]++ }},
		{"id gap", func(f []byte) { f[19] = 5 }},
		{"fragment", func(f []byte) { f[20] = 0x20 }},
		{"ttl", func(f []byte) { f[22]-- }},
		{"protocol", func(f []byte) { f[23] = 17 }},
		{"ip", func(f []byte) { f[26]++ }},
		{"port", func(f []byte) { f[36]++ }},
		{"seq", func(f []byte) { f[41]++ }},
		{"ack", func(f []byte) { f[45]++ }},
		{"window", func(f []byte) { f[48]-- }},
		{"reserved", func(f []byte) { f[46] |= 1 }},
		{"fin", func(f []byte) { f[47] |= 1 }},
		{"syn", func(f []byte) { f[47] |= 2 }},
		{"rst", func(f []byte) { f[47] |= 4 }},
		{"urg", func(f []byte) { f[47] |= 0x20 }},
		{"ece", func(f []byte) { f[47] |= 0x40 }},
		{"cwr", func(f []byte) { f[47] |= 0x80 }},
		{"urg pointer", func(f []byte) { f[52]++ }},
		{"timestamp", func(f []byte) { f[60]++ }},
		{"timestamp echo", func(f []byte) { f[65]++ }},
		{"option length", func(f []byte) { f[57]++ }},
		{"IP checksum", nil}, {"TCP checksum", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			second := testTCPFrame(testTS, 100, 600, 0, 0x10)
			if tt.change != nil {
				tt.change(second)
				testTCPChecksums(second)
			} else if tt.name == "IP checksum" {
				second[24]++
			} else {
				second[len(second)-1]++
			}
			assertSingles(t, first, second)
		})
	}
	// Even byte-identical unknown, malformed, SACK or SYN-only options are
	// unsafe to collapse. A pure ACK, larger MSS or intervening non-TCP frame
	// must likewise prevent a merge.
	for _, opts := range [][]byte{{1, 1, 5, 10, 0, 0, 0, 1, 0, 0, 0, 5}, {2, 4, 5, 180}, {1, 1, 8, 10}, {76, 4, 3, 4}} {
		assertSingles(t, testTCPFrame(opts, 100, 500, 0, 0x10), testTCPFrame(opts, 100, 600, 0, 0x10))
	}
	assertSingles(t, first, testTCPFrame(testTS, 0, 600, 0, 0x10))
	assertSingles(t, first, testTCPFrame(testTS, 101, 600, 0, 0x10))
	arp := make([]byte, 42)
	arp[12], arp[13] = 8, 6
	assertSingles(t, first, arp, testTCPFrame(testTS, 100, 600, 0, 0x10))
	assertSingles(t, testTCPFrame(nil, 100, 0, 0, 0x18), testTCPFrame(nil, 100, 100, 0, 0x10))
}

func assertSingles(t *testing.T, frames ...[]byte) {
	t.Helper()
	var batch groBatch
	var delivered int
	emit := func(record []byte) error {
		if delivered >= len(frames) || !bytes.Equal(record[4:], testWire(frames[delivered], 0)) {
			t.Fatalf("merged, reordered or repaired packet %d", delivered)
		}
		delivered++
		return nil
	}
	for _, frame := range frames {
		if err := batch.push(frame, emit); err != nil {
			t.Fatal(err)
		}
	}
	if err := batch.flush(emit); err != nil || delivered != len(frames) {
		t.Fatalf("flush: %v, delivered %d", err, delivered)
	}
}

func TestGROCapacityAndPlainReply(t *testing.T) {
	var b groBatch
	var packets [][]byte
	emit := func(record []byte) error {
		packets = append(packets, bytes.Clone(record[4:]))
		return nil
	}
	for i := range 45 {
		if err := b.push(testTCPFrame(nil, 1460, uint32(i*1460), 0, 0x10), emit); err != nil {
			t.Fatal(err)
		}
	}
	arp := make([]byte, 42)
	arp[12], arp[13] = 8, 6
	if err := b.push(arp, emit); err != nil {
		t.Fatal(err)
	}
	if len(packets) != 3 || !bytes.Equal(packets[0], testWire(testTCPFrame(nil, 44*1460, 0, 0, 0x10), 1460)) ||
		!bytes.Equal(packets[1], testWire(testTCPFrame(nil, 1460, 44*1460, 0, 0x10), 0)) ||
		!bytes.Equal(packets[2], testWire(arp, 0)) {
		t.Fatal("capacity boundary truncated, reordered or leaked offload metadata into a single frame")
	}
}

func TestGROInterleavedFlows(t *testing.T) {
	const mss = 1448
	segment := func(flow, offset, size int, flags byte) []byte {
		frame := testTCPFrame(testTS, size, uint32(offset), 0, flags)
		frame[35] += byte(flow)
		testTCPChecksums(frame)
		return frame
	}
	var q groBatch
	var packets [][]byte
	emit := func(record []byte) error {
		packets = append(packets, bytes.Clone(record[4:]))
		return nil
	}
	push := func(frame []byte) {
		t.Helper()
		if err := q.push(frame, emit); err != nil {
			t.Fatal(err)
		}
	}
	check := func(expected ...[]byte) {
		t.Helper()
		if len(packets) != len(expected) {
			t.Fatalf("published %d packets, want %d", len(packets), len(expected))
		}
		for i := range packets {
			if !bytes.Equal(packets[i], expected[i]) {
				t.Fatalf("wrong aggregate or order at index %d", i)
			}
		}
		packets = packets[:0]
	}
	for seq := range 22 {
		for flow := range 4 {
			push(segment(flow, seq*mss, mss, 0x10))
		}
	}
	check() // interleaving alone no longer splits data runs
	for flow := range 4 {
		push(segment(flow, 22*mss, 137, 0x18))
		check(testWire(segment(flow, 0, 22*mss+137, 0x18), mss))
	}
	for flow := range 5 {
		push(segment(flow, 0, mss, 0x10))
	}
	check(testWire(segment(0, 0, mss, 0x10), 0)) // capacity evicts only the oldest
	push(segment(2, mss+1, mss, 0x10))           // gap: flush up to and including that flow
	check(testWire(segment(1, 0, mss, 0x10), 0), testWire(segment(2, 0, mss, 0x10), 0))
	push(segment(4, mss, mss, 0x10))
	ack := segment(4, 2*mss, 0, 0x10)
	push(ack) // a pure ACK is a global boundary, not just a per-flow one
	check(testWire(segment(3, 0, mss, 0x10), 0), testWire(segment(4, 0, 2*mss, 0x10), mss),
		testWire(segment(2, mss+1, mss, 0x10), 0), testWire(ack, 0))

	// Fill all four slots. Even a FIN carrying the next contiguous data must
	// drain every older run, then be delivered unchanged before push returns.
	arp := make([]byte, 42)
	arp[12], arp[13] = 8, 6
	corrupt := segment(1, 2*mss, mss, 0x10)
	corrupt[len(corrupt)-1]++
	for _, barrier := range [][]byte{arp, corrupt, segment(1, 2*mss, 0, 0x10),
		segment(1, 2*mss, 0, 0x11), segment(1, 2*mss, 127, 0x19),
		segment(1, 2*mss, 0, 0x14), segment(1, 2*mss, 0, 0x02)} {
		var expected [][]byte
		for flow := range 4 {
			push(segment(flow, 0, mss, 0x10))
			expected = append(expected, testWire(segment(flow, 0, 2*mss, 0x10), mss))
		}
		for flow := range 4 {
			push(segment(flow, mss, mss, 0x10))
		}
		check()
		push(barrier)
		check(append(expected, testWire(barrier, 0))...)
		if q.used != 0 {
			t.Fatal("barrier left a data run pending")
		}
	}
}
