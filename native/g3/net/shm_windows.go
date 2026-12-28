// SPDX-License-Identifier: GPL-2.0-or-later
//go:build windows

package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	shmMagic      = 0x43484E54 // "CHNT"
	shmVersion    = 1
	shmHeaderSize = 4096
	shmRingSize   = 2 * 1024 * 1024 // 2 MiB per direction (power of 2)
	shmRingMask   = shmRingSize - 1
	shmTotalSize  = shmHeaderSize + 2*shmRingSize
	shmFlagClosed = 1
)

var (
	kernel32DLL      = windows.NewLazySystemDLL("kernel32.dll")
	procOpenFileMapW = kernel32DLL.NewProc("OpenFileMappingW")
)

type shmRingConn struct {
	hMap         windows.Handle
	base         uintptr
	txEvent      windows.Handle // signaled by Broker when TX data added (if txWaiting!=0) or CLOSED
	rxEvent      windows.Handle // signaled by Broker when RX space freed or CLOSED
	rxReadyEvent windows.Handle // signaled by helper when RX frames added (if ring was empty or rxWaiting!=0)

	flags     *uint32
	txWaiting *uint32
	rxWaiting *uint32
	txWrite   *uint32
	txRead    *uint32
	rxWrite   *uint32
	rxRead    *uint32
	txBuf     []byte
	rxBuf     []byte
	gso       *shmGSO
	readMu    sync.Mutex
	writeMu   sync.Mutex
	writeAcc  []byte
	closed    atomic.Bool
}

func openShmRing(tag string) (*shmRingConn, error) {
	mapName, err := windows.UTF16PtrFromString("Local\\chrix-net-shm-" + tag)
	if err != nil {
		return nil, err
	}
	const fileMapAllAccess = 0xF001F
	r1, _, e1 := procOpenFileMapW.Call(uintptr(fileMapAllAccess), 0, uintptr(unsafe.Pointer(mapName)))
	if r1 == 0 {
		return nil, fmt.Errorf("OpenFileMappingW failed: %w", e1)
	}
	hMap := windows.Handle(r1)

	addr, err := windows.MapViewOfFile(hMap, windows.FILE_MAP_READ|windows.FILE_MAP_WRITE, 0, 0, shmTotalSize)
	if err != nil {
		windows.CloseHandle(hMap)
		return nil, fmt.Errorf("MapViewOfFile failed: %w", err)
	}

	txEvName, err := windows.UTF16PtrFromString("Local\\chrix-net-tx-" + tag)
	if err != nil {
		windows.UnmapViewOfFile(addr)
		windows.CloseHandle(hMap)
		return nil, err
	}
	txEv, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE|windows.SYNCHRONIZE, false, txEvName)
	if err != nil {
		windows.UnmapViewOfFile(addr)
		windows.CloseHandle(hMap)
		return nil, fmt.Errorf("OpenEvent tx failed: %w", err)
	}

	rxEvName, err := windows.UTF16PtrFromString("Local\\chrix-net-rx-" + tag)
	if err != nil {
		windows.CloseHandle(txEv)
		windows.UnmapViewOfFile(addr)
		windows.CloseHandle(hMap)
		return nil, err
	}
	rxEv, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE|windows.SYNCHRONIZE, false, rxEvName)
	if err != nil {
		windows.CloseHandle(txEv)
		windows.UnmapViewOfFile(addr)
		windows.CloseHandle(hMap)
		return nil, fmt.Errorf("OpenEvent rx failed: %w", err)
	}

	var rxReadyEv windows.Handle
	if rxReadyEvName, err2 := windows.UTF16PtrFromString("Local\\chrix-net-rxready-" + tag); err2 == nil {
		if h, err3 := windows.OpenEvent(windows.EVENT_MODIFY_STATE|windows.SYNCHRONIZE, false, rxReadyEvName); err3 == nil {
			rxReadyEv = h
		}
	}

	magic := atomic.LoadUint32((*uint32)(unsafe.Pointer(addr + 0)))
	ver := atomic.LoadUint32((*uint32)(unsafe.Pointer(addr + 4)))
	capBytes := atomic.LoadUint32((*uint32)(unsafe.Pointer(addr + 8)))
	if magic != shmMagic || ver != shmVersion || capBytes != shmRingSize {
		if rxReadyEv != 0 {
			windows.CloseHandle(rxReadyEv)
		}
		windows.CloseHandle(rxEv)
		windows.CloseHandle(txEv)
		windows.UnmapViewOfFile(addr)
		windows.CloseHandle(hMap)
		return nil, fmt.Errorf("invalid SHM header magic=0x%x ver=%d cap=%d", magic, ver, capBytes)
	}

	return &shmRingConn{
		hMap:         hMap,
		base:         addr,
		txEvent:      txEv,
		rxEvent:      rxEv,
		rxReadyEvent: rxReadyEv,
		flags:        (*uint32)(unsafe.Pointer(addr + 12)),
		txWaiting:    (*uint32)(unsafe.Pointer(addr + 16)),
		rxWaiting:    (*uint32)(unsafe.Pointer(addr + 20)),
		txWrite:      (*uint32)(unsafe.Pointer(addr + 64)),
		txRead:       (*uint32)(unsafe.Pointer(addr + 128)),
		rxWrite:      (*uint32)(unsafe.Pointer(addr + 192)),
		rxRead:       (*uint32)(unsafe.Pointer(addr + 256)),
		txBuf:        unsafe.Slice((*byte)(unsafe.Pointer(addr+shmHeaderSize)), shmRingSize),
		rxBuf:        unsafe.Slice((*byte)(unsafe.Pointer(addr+shmHeaderSize+shmRingSize)), shmRingSize),
		writeAcc:     make([]byte, 0, 4096),
	}, nil
}

func (c *shmRingConn) isClosed() bool {
	return c.closed.Load() || (atomic.LoadUint32(c.flags)&shmFlagClosed) != 0
}

func (c *shmRingConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.gso == nil {
		return c.readRing(p)
	}
	return c.readGSO(p)
}

func (c *shmRingConn) readRing(p []byte) (int, error) {
	for {
		if c.isClosed() {
			return 0, io.EOF
		}
		w := atomic.LoadUint32(c.txWrite)
		r := atomic.LoadUint32(c.txRead)
		avail := w - r
		if avail > 0 {
			take := uint32(len(p))
			if take > avail {
				take = avail
			}
			off := r & shmRingMask
			first := shmRingSize - off
			if first >= take {
				copy(p[:take], c.txBuf[off:off+take])
			} else {
				copy(p[:first], c.txBuf[off:shmRingSize])
				copy(p[first:take], c.txBuf[0:take-first])
			}
			atomic.StoreUint32(c.txRead, r+take)
			return int(take), nil
		}
		_, _ = windows.WaitForSingleObject(c.txEvent, 500)
	}
}

func (c *shmRingConn) writeCompleteFrame(frame []byte) error {
	need := uint32(len(frame))
	for {
		if c.isClosed() {
			return io.ErrClosedPipe
		}
		w := atomic.LoadUint32(c.rxWrite)
		r := atomic.LoadUint32(c.rxRead)
		used := w - r
		free := uint32(shmRingSize-1) - used
		if free < need {
			_, _ = windows.WaitForSingleObject(c.rxEvent, 5)
			continue
		}
		off := w & shmRingMask
		first := shmRingSize - off
		if first >= need {
			copy(c.rxBuf[off:off+need], frame)
		} else {
			copy(c.rxBuf[off:shmRingSize], frame[:first])
			copy(c.rxBuf[0:need-first], frame[first:])
		}
		// Publish whole frame atomically so C# Poll() never sees a partial 4-byte length header.
		// On amd64, atomic.StoreUint32 executes XCHGL (full fence), pairing with C#'s rxWaiting Dekker check.
		// SwapUint32 clears rxWaiting synchronously on the producer before SetEvent so Broker's watcher
		// thread can never race and overwrite a subsequent rxWaiting=1.
		atomic.StoreUint32(c.rxWrite, w+need)
		if c.rxReadyEvent != 0 {
			wasWaiting := atomic.SwapUint32(c.rxWaiting, 0) != 0
			if used == 0 || wasWaiting {
				_ = windows.SetEvent(c.rxReadyEvent)
			}
		}
		return nil
	}
}

func (c *shmRingConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.isClosed() {
		return 0, io.ErrClosedPipe
	}
	if len(c.writeAcc) == 0 {
		off := 0
		for len(p)-off >= 4 {
			frameLen := binary.BigEndian.Uint32(p[off : off+4])
			if frameLen < 14 || frameLen > 1518 {
				return len(p), fmt.Errorf("bad outgoing frame length %d", frameLen)
			}
			need := 4 + int(frameLen)
			if len(p)-off < need {
				break
			}
			if err := c.writeQEMU(p[off : off+need]); err != nil {
				return 0, err
			}
			off += need
		}
		if off < len(p) {
			c.writeAcc = append(c.writeAcc, p[off:]...)
		}
		return len(p), nil
	}
	c.writeAcc = append(c.writeAcc, p...)
	for len(c.writeAcc) >= 4 {
		frameLen := binary.BigEndian.Uint32(c.writeAcc[:4])
		if frameLen < 14 || frameLen > 1518 {
			c.writeAcc = c.writeAcc[:0]
			return len(p), fmt.Errorf("bad outgoing frame length %d", frameLen)
		}
		need := 4 + int(frameLen)
		if len(c.writeAcc) < need {
			break
		}
		if err := c.writeQEMU(c.writeAcc[:need]); err != nil {
			return 0, err
		}
		rem := copy(c.writeAcc, c.writeAcc[need:])
		c.writeAcc = c.writeAcc[:rem]
	}
	return len(p), nil
}

func (c *shmRingConn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	atomic.OrUint32(c.flags, shmFlagClosed)
	_ = windows.SetEvent(c.txEvent)
	_ = windows.SetEvent(c.rxEvent)
	// Wake blocked operations before joining them. No timer or packet I/O
	// may touch the mapping once it has been unmapped.
	c.readMu.Lock()
	defer c.readMu.Unlock()
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.gso != nil && c.gso.timer != nil {
		c.gso.timer.Stop()
	}
	if c.rxReadyEvent != 0 {
		_ = windows.SetEvent(c.rxReadyEvent)
		_ = windows.CloseHandle(c.rxReadyEvent)
	}
	_ = windows.CloseHandle(c.txEvent)
	_ = windows.CloseHandle(c.rxEvent)
	_ = windows.UnmapViewOfFile(c.base)
	_ = windows.CloseHandle(c.hMap)
	return nil
}

func (c *shmRingConn) LocalAddr() net.Addr              { return &net.UnixAddr{Name: "chrix-parent", Net: "shm"} }
func (c *shmRingConn) RemoteAddr() net.Addr             { return &net.UnixAddr{Name: "chrix-worker", Net: "shm"} }
func (c *shmRingConn) SetDeadline(time.Time) error      { return nil }
func (c *shmRingConn) SetReadDeadline(time.Time) error  { return nil }
func (c *shmRingConn) SetWriteDeadline(time.Time) error { return nil }
