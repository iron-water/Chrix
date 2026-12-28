// SPDX-License-Identifier: GPL-2.0-or-later
//go:build windows

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Create a private, short-lived parent view using the actual Windows ring ABI.
func testRing(t testing.TB) (*shmRingConn, []byte) {
	t.Helper()
	tag := fmt.Sprintf("test-%d-%d", os.Getpid(), time.Now().UnixNano())
	name := func(prefix string) *uint16 {
		s, err := windows.UTF16PtrFromString(`Local\chrix-net-` + prefix + "-" + tag)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	h, err := windows.CreateFileMapping(windows.InvalidHandle, nil, windows.PAGE_READWRITE, 0, shmTotalSize, name("shm"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.CloseHandle(h) })
	base, err := windows.MapViewOfFile(h, windows.FILE_MAP_READ|windows.FILE_MAP_WRITE, 0, 0, shmTotalSize)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.UnmapViewOfFile(base) })
	for _, prefix := range []string{"tx", "rx", "rxready"} {
		ev, err := windows.CreateEvent(nil, 0, 0, name(prefix))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { windows.CloseHandle(ev) })
	}
	view := unsafe.Slice((*byte)(unsafe.Pointer(base)), shmTotalSize)
	le := binary.LittleEndian
	le.PutUint32(view, 0x43484e54)
	le.PutUint32(view[4:], 1)
	le.PutUint32(view[8:], 2*1024*1024)
	c, err := openShmRing(tag)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c, view
}

func testRecord(payload []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(payload))), payload...)
}

func TestGSOSharedRingCompatibility(t *testing.T) {
	c, view := testRing(t)
	if c.negotiateGSO() || binary.LittleEndian.Uint32(view[28:]) != 0 {
		t.Fatal("v1 must stay v1 without offer")
	}
	packet := testRecord(testTCPFrame(nil, 31, 0, 0, 0x10))
	if _, err := c.Write(packet); err != nil || !bytes.Equal(c.rxBuf[:len(packet)], packet) {
		t.Fatalf("v1 changed: %v", err)
	}
	copy(c.txBuf, packet)
	atomic.StoreUint32(c.txWrite, uint32(len(packet)))
	got := make([]byte, len(packet))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, packet) {
		t.Fatalf("v1 read changed: %v", err)
	}
}

func TestGSOSharedRingCountersAndFilter(t *testing.T) {
	c, view := testRing(t)
	le := binary.LittleEndian
	le.PutUint32(view[24:], 2)
	if !c.negotiateGSO() || le.Uint32(view[28:]) != 2 || le.Uint32(view[4:]) != 1 {
		t.Fatal("v2 negotiation did not preserve v1 layout")
	}
	// Invalid metadata drops one record. The next superframe is blocked by
	// strict egress; the two allowed ones must still be perfectly framed.
	bad := testWire(testTCPFrame(nil, 10, 0, 0, 0x10), 0)
	bad[0] = 255
	blocked := testTCPFrame(nil, 2000, 0, 0, 0x18)
	blocked[33] = 99
	testTCPChecksums(blocked)
	allowed := testTCPFrame(nil, 65535-12-54, 0, 0, 0x18)
	partial := testTCPFrame(nil, 5, 2, 5, 0x18)
	small := testWire(partial, 1000)
	clear(small[1:6])
	input := bytes.Join([][]byte{testRecord(bad), testRecord(testWire(blocked, 1460)), testRecord(testWire(allowed, 1460)), testRecord(small)}, nil)
	// Put the first length across the circular boundary, including u32 wrap.
	start := ^uint32(1)
	copy(c.txBuf[shmRingSize-2:], input[:2])
	copy(c.txBuf, input[2:])
	atomic.StoreUint32(c.txRead, start)
	atomic.StoreUint32(c.txWrite, start+uint32(len(input)))
	filter := newEgressFilterConn(c, 8888, nil)
	var expected, reply []byte
	for n := 0; n < len(allowed)-54; n += 1460 {
		size := min(1460, len(allowed)-54-n)
		flag := byte(0x10)
		if n+size == len(allowed)-54 {
			flag = 0x18
		}
		expected = append(expected, testRecord(testTCPFrame(nil, size, uint32(n), uint16(n/1460), flag))...)
		// gVisor uses zero IDs with DF on the return path.
		reply = append(reply, testRecord(testTCPFrame(nil, size, uint32(n), 0, flag))...)
	}
	expected = append(expected, testRecord(partial)...)
	got := make([]byte, len(expected))
	timeout := time.AfterFunc(time.Second, func() { c.Close() })
	defer timeout.Stop()
	if _, err := io.ReadFull(filter, got); err != nil || !bytes.Equal(got, expected) {
		t.Fatalf("filtered v2 stream: %v", err)
	}
	// Separate, short writes exercise reassembly across the QEMU length and
	// payload. The last short segment flushes the aggregate synchronously.
	atomic.StoreUint32(c.rxWrite, start)
	atomic.StoreUint32(c.rxRead, start)
	for _, src := range [][]byte{reply[:2], reply[2:17], reply[17:]} {
		if _, err := c.Write(src); err != nil {
			t.Fatal(err)
		}
	}
	want := testRecord(testWire(allowed, 1460))
	if atomic.LoadUint32(c.rxWrite)-start != uint32(len(want)) || !bytes.Equal(c.rxBuf[shmRingSize-2:], want[:2]) || !bytes.Equal(c.rxBuf[:len(want)-2], want[2:]) {
		t.Fatal("bad aggregate on wrapped RX ring")
	}
	for i, want := range []uint64{2, uint64(len(allowed) + len(blocked)), 45 + 2, 1, 1, 65535 - 12, 45, 1} {
		if got := le.Uint64(view[320+i*8:]); got != want {
			t.Fatalf("counter @%d: got %d, want %d", 320+i*8, got, want)
		}
	}
}

func TestGSOSharedRingIdleFlush(t *testing.T) {
	c, view := testRing(t)
	binary.LittleEndian.PutUint32(view[24:], 2)
	if !c.negotiateGSO() {
		t.Fatal("no v2")
	}
	frame := testTCPFrame(nil, 1460, 1000, 0, 0x10)
	for range 2 {
		if _, err := c.Write(testRecord(frame)); err != nil {
			t.Fatal(err)
		}
		status, err := windows.WaitForSingleObject(c.rxReadyEvent, 1000)
		if err != nil || status != windows.WAIT_OBJECT_0 {
			t.Fatalf("no RX wake on isolated packet: %v/%v", status, err)
		}
		r, w := atomic.LoadUint32(c.rxRead), atomic.LoadUint32(c.rxWrite)
		if !bytes.Equal(c.rxBuf[r:w], testRecord(testWire(frame, 0))) {
			t.Fatal("bad single-packet idle flush")
		}
		atomic.StoreUint32(c.rxRead, w)
	}
}

// Replay four 32 KiB writes at different degrees of interleaving. tap calls
// Write once per Ethernet frame. Record both CPU cost and guest packet count.
func BenchmarkGROSharedRing(b *testing.B) {
	const flows, size, mss = 4, 32 * 1024, 1448
	for _, burst := range []int{1, 4, 24} {
		b.Run(fmt.Sprintf("burst%d", burst), func(b *testing.B) {
			c, view := testRing(b)
			binary.LittleEndian.PutUint32(view[24:], 2)
			if !c.negotiateGSO() {
				b.Fatal("no v2")
			}
			var records [][]byte
			for base := 0; base < size; base += burst * mss {
				for flow := range flows {
					for seq := base; seq < min(size, base+burst*mss); seq += mss {
						flags := byte(0x10)
						if seq+mss >= size {
							flags = 0x18
						}
						frame := testTCPFrame(testTS, min(mss, size-seq), uint32(seq), 0, flags)
						frame[35] += byte(flow)
						testTCPChecksums(frame)
						records = append(records, testRecord(frame))
					}
				}
			}
			b.ReportAllocs()
			b.SetBytes(flows * size)
			for b.Loop() {
				for _, r := range records {
					if _, err := c.Write(r); err != nil {
						b.Fatal(err)
					}
				}
				atomic.StoreUint32(c.rxRead, atomic.LoadUint32(c.rxWrite))
			}
			s := c.gso.stats
			b.ReportMetric(float64(len(records))-float64(s.rxSegments.Load()-s.rxSuper.Load())/float64(b.N), "packets/op")
		})
	}
}
