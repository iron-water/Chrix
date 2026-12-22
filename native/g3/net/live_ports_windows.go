// SPDX-License-Identifier: GPL-2.0-or-later
package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/tcpip"
)

func connectPortControl(name string) (net.Conn, error) {
	const prefix = "chrix-net-port-"
	if !strings.HasPrefix(name, prefix) || !validPortID(name[len(prefix):]) {
		return nil, errors.New("invalid private port-control pipe name")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := winio.DialPipeContext(ctx, `\\.\pipe\`+name)
	if err != nil {
		return nil, fmt.Errorf("port-control connection: %w", err)
	}
	var pid uint32
	if w, ok := conn.(interface{ Fd() uintptr }); !ok ||
		windows.GetNamedPipeServerProcessId(windows.Handle(w.Fd()), &pid) != nil || pid != uint32(os.Getppid()) {
		conn.Close()
		return nil, errors.New("port-control server is not the parent broker")
	}
	return conn, nil
}

// Use exclusive Windows binds, including UDP; never rely on a bind-and-release probe.
func exclusivePortSocket(_, _ string, socket syscall.RawConn) error {
	const soExclusiveAddrUse = -5 // Winsock SO_EXCLUSIVEADDRUSE = ~SO_REUSEADDR.
	var optionErr error
	if err := socket.Control(func(fd uintptr) {
		optionErr = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, soExclusiveAddrUse, 1)
	}); err != nil {
		return err
	}
	return optionErr
}

// Match the high-resolution monotonic source of the pinned upstream Windows
// stack: coarse Go 1.27 ticks are not suitable for local TCP RTT measurement.
type liveQPCClock struct {
	tcpip.Clock
	counter    uintptr
	freq, base int64
}

func (c *liveQPCClock) ticks() int64 {
	var count int64
	_, _, _ = syscall.SyscallN(c.counter, uintptr(unsafe.Pointer(&count))) // local scalar, no guest memory
	return count
}

func (c *liveQPCClock) NowMonotonic() tcpip.MonotonicTime {
	t := c.ticks() - c.base
	return tcpip.MonotonicTime{}.Add(time.Duration(t/c.freq)*time.Second + time.Duration(t%c.freq*int64(time.Second)/c.freq))
}

func liveStackClock() tcpip.Clock {
	dll := windows.NewLazySystemDLL("kernel32.dll")
	counter, frequency := dll.NewProc("QueryPerformanceCounter"), dll.NewProc("QueryPerformanceFrequency")
	if counter.Find() != nil || frequency.Find() != nil {
		return nil
	}
	var freq int64
	if ok, _, _ := frequency.Call(uintptr(unsafe.Pointer(&freq))); ok == 0 || freq <= 0 {
		return nil
	}
	c := &liveQPCClock{Clock: tcpip.NewStdClock(), counter: counter.Addr(), freq: freq}
	c.base = c.ticks()
	return c
}

func portBindError(err error) string {
	switch {
	case errors.Is(err, windows.WSAEADDRINUSE):
		return "conflict"
	case errors.Is(err, windows.WSAEACCES), errors.Is(err, windows.WSAEADDRNOTAVAIL):
		// Windows also uses AccessDenied for administratively excluded ports; do not
		// assume these are ordinary collisions and silently choose another port.
		return "denied"
	default:
		return "unavailable"
	}
}
