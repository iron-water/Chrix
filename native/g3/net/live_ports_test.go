// SPDX-License-Identifier: GPL-2.0-or-later
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/link/loopback"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const (
	idA = "11111111111111111111111111111111"
	idB = "22222222222222222222222222222222"
)

func expectPortStatus(t *testing.T, set *livePortSet, q portCommand, status string) portAnswer {
	t.Helper()
	r := set.command(q)
	if r.Status != status {
		t.Fatalf("%s: wanted %s, got %#v", q.Op, status, r)
	}
	return r
}

func testCandidate(t *testing.T, protocol string) uint16 {
	t.Helper()
	// Fixture setup only; real reservations are never released before commit.
	if protocol == "udp" {
		l, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return uint16(l.LocalAddr().(*net.UDPAddr).Port)
	}
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return uint16(l.Addr().(*net.TCPAddr).Port)
}

func TestLivePortTCPReserveCommitRevoke(t *testing.T) {
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			conn, err := backend.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); _, _ = io.Copy(conn, conn) }()
		}
	}()
	dial := func(ctx context.Context, binding portBinding, _ net.Addr) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(binding.GuestPort))))
	}
	s := newLivePortSet(dial, nil)
	defer s.close()
	b := portBinding{"tcp", "127.0.0.1", testCandidate(t, "tcp"), uint16(backend.Addr().(*net.TCPAddr).Port)}
	expectPortStatus(t, s, portCommand{Op: "reserve", ID: idA, Binding: b}, "ok")
	expectPortStatus(t, s, portCommand{Op: "reserve", ID: idB, Binding: b}, "conflict")
	expectPortStatus(t, s, portCommand{Op: "commit", IDs: []string{idA, idB}}, "invalid")
	if len(expectPortStatus(t, s, portCommand{Op: "list"}, "ok").Ports) != 0 {
		t.Fatal("partial commit exposed a reserved route")
	}
	expectPortStatus(t, s, portCommand{Op: "commit", IDs: []string{idA}}, "ok")
	addr := net.JoinHostPort(b.HostAddress, strconv.Itoa(int(b.HostPort)))
	conn, err := net.DialTimeout("tcp4", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := conn.Write([]byte("p1-net")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 6)
	read(t, conn, got)
	if string(got) != "p1-net" {
		t.Fatalf("incorrect relay: %q", got)
	}
	expectPortStatus(t, s, portCommand{Op: "remove", ID: idA}, "ok")
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("active connection not immediately closed: %v", err)
	}
	if next, err := net.DialTimeout("tcp4", addr, 150*time.Millisecond); err == nil {
		next.Close()
		t.Fatal("revoked listener accepted a new connection")
	}
}

func isTimeout(err error) bool {
	e, ok := err.(net.Error)
	return ok && e.Timeout()
}

func read(t *testing.T, r io.Reader, b []byte) {
	t.Helper()
	if _, err := io.ReadFull(r, b); err != nil {
		t.Fatal(err)
	}
}

func TestLivePortUDPForwardAndRelease(t *testing.T) {
	backend, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		var buf [64]byte
		for {
			n, peer, err := backend.ReadFromUDP(buf[:])
			if err != nil {
				return
			}
			_, _ = backend.WriteToUDP(buf[:n], peer)
		}
	}()
	dial := func(ctx context.Context, _ portBinding, _ net.Addr) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp4", backend.LocalAddr().String())
	}
	s := newLivePortSet(dial, nil)
	defer s.close()
	b := portBinding{"udp", "127.0.0.1", testCandidate(t, "udp"), uint16(backend.LocalAddr().(*net.UDPAddr).Port)}
	expectPortStatus(t, s, portCommand{Op: "reserve", ID: idA, Binding: b}, "ok")
	expectPortStatus(t, s, portCommand{Op: "commit", IDs: []string{idA}}, "ok")
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(b.HostPort)}
	conn, err := net.DialUDP("udp4", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	for _, data := range []string{"udp", "", "after empty"} {
		if _, err = conn.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
		var buf [64]byte
		n, err := conn.Read(buf[:])
		if err != nil || string(buf[:n]) != data {
			t.Fatalf("wrong UDP datagram: %q, %v", buf[:n], err)
		}
	}
	expectPortStatus(t, s, portCommand{Op: "remove", ID: idA}, "ok")
	ln, err := net.ListenUDP("udp4", addr)
	if err != nil {
		t.Fatal("UDP socket still bound after revoke:", err)
	}
	ln.Close()
}

func TestLivePortControlEOFRelinquishesListeners(t *testing.T) {
	private, parent := net.Pipe()
	s := newLivePortSet(nil, func() { _ = private.Close() })
	done := make(chan error, 1)
	go func() { defer private.Close(); done <- s.serve(private) }()
	defer parent.Close()
	_ = parent.SetDeadline(time.Now().Add(2 * time.Second))
	command := func(q portCommand) portAnswer {
		t.Helper()
		b, _ := json.Marshal(q)
		var h [4]byte
		binary.LittleEndian.PutUint32(h[:], uint32(len(b)))
		if _, err := parent.Write(h[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := parent.Write(b); err != nil {
			t.Fatal(err)
		}
		read(t, parent, h[:])
		response := make([]byte, binary.LittleEndian.Uint32(h[:]))
		read(t, parent, response)
		var reply portAnswer
		if err := json.Unmarshal(response, &reply); err != nil || reply.Status != "ok" {
			t.Fatalf("response: %q (%v)", response, err)
		}
		return reply
	}
	if reply := command(portCommand{Op: "hello"}); reply.Version != portWireVersion {
		t.Fatal(reply)
	}
	b := portBinding{"tcp", "127.0.0.1", testCandidate(t, "tcp"), 8080}
	command(portCommand{Op: "reserve", ID: idA, Binding: b})
	command(portCommand{Op: "commit", IDs: []string{idA}})
	_ = parent.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("parent EOF did not stop the private session")
	}
	a := net.JoinHostPort(b.HostAddress, strconv.Itoa(int(b.HostPort)))
	ln, err := net.Listen("tcp4", a)
	if err != nil {
		t.Fatal("listener not closed by parent EOF:", err)
	}
	ln.Close()
}

func TestLivePortStrictGVisorDial(t *testing.T) {
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}, Clock: liveStackClock()})
	defer s.Close()
	addr := tcpip.AddrFrom4([4]byte{127, 0, 0, 1})
	if err := s.CreateNIC(1, loopback.New()); err != nil {
		t.Fatal(err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: addr.WithPrefix()}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: addr.WithPrefix().Subnet(), NIC: 1}})
	filter := newEgressFilterConn(nil, 8888, nil)
	network := &liveNetwork{stack: s, guest: addr, gateway: addr, strict: filter}
	ln, err := gonet.ListenTCP(s, tcpip.FullAddress{NIC: 1, Addr: addr, Port: 8080}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}
	}()
	udpAddr := tcpip.FullAddress{NIC: 1, Addr: addr, Port: 8081}
	packet, err := gonet.DialUDP(s, &udpAddr, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	go func() {
		var b [16]byte
		if n, peer, err := packet.ReadFrom(b[:]); err == nil {
			_, _ = packet.WriteTo(b[:n], peer)
		}
	}()
	for i, proto := range []string{"tcp", "udp"} {
		guest := uint16(8080 + i)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		c, err := network.dial(ctx, portBinding{Protocol: proto, GuestPort: guest}, nil)
		cancel()
		if err != nil {
			t.Fatalf("%s dial: %v", proto, err)
		}
		defer c.Close()
		var peer uint16
		ipProto := byte(6)
		if a, ok := c.LocalAddr().(*net.TCPAddr); ok {
			peer = uint16(a.Port)
		} else {
			peer = uint16(c.LocalAddr().(*net.UDPAddr).Port)
			ipProto = 17
		}
		var payload [20]byte
		payload[13] = 0x10
		if !filter.forwardReply(ipProto, guest, peer, payload[:]) {
			t.Fatalf("%s missing selected reply tuple", proto)
		}
		_ = c.SetDeadline(time.Now().Add(time.Second))
		if _, err := c.Write([]byte("echo")); err != nil {
			t.Fatal(err)
		}
		var echo [4]byte
		read(t, c, echo[:])
		if string(echo[:]) != "echo" {
			t.Fatalf("got %q", echo)
		}
		_ = c.Close()
		if filter.forwardReply(ipProto, guest, peer, payload[:]) {
			t.Fatalf("%s reply tuple survived close", proto)
		}
	}
}

func TestLivePortEgressOnlyFlowReplies(t *testing.T) {
	f := newEgressFilterConn(nil, 8888, map[string]string{"127.0.0.1:22": "192.168.127.2:22"})
	remove := f.allowPortReply(17, 1234, 5678)
	if !f.forwardReply(17, 1234, 5678, nil) || f.forwardReply(17, 1234, 12345, nil) || f.forwardReply(6, 1234, 5678, nil) {
		t.Fatal("wrong active reply tuple")
	}
	remove()
	if f.forwardReply(17, 1234, 5678, nil) || !f.forwardReply(6, 22, 1024, nil) {
		t.Fatal("revocation should change only the dynamic reply scope")
	}
	defer f.allowPortReply(6, 1234, 5678)()
	var tcp [20]byte
	tcp[13] = 0x02
	if f.forwardReply(6, 1234, 5678, tcp[:]) {
		t.Fatal("independent TCP SYN is not a reply")
	}
	tcp[13] = 0x12
	if !f.forwardReply(6, 1234, 5678, tcp[:]) {
		t.Fatal("SYN+ACK must reach the established forwarding tuple")
	}
}
