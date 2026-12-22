// SPDX-License-Identifier: GPL-2.0-or-later
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

const (
	portWireVersion = 1
	portFrameLimit  = 64 << 10
	publicationMax  = 256
	flowMax         = 256 // TCP connections and UDP peers, per network helper.
	udpIdle         = 60 * time.Second
	udpMaxPayload   = 65507
)

// This address describes the Windows listener; only guestPort denotes the target.
// Neither a destination IP nor a command is supplied over the private channel.
type portBinding struct {
	Protocol    string `json:"protocol"`
	HostAddress string `json:"hostAddress"`
	HostPort    uint16 `json:"hostPort"`
	GuestPort   uint16 `json:"guestPort"`
}

func (b portBinding) valid() bool {
	ip, err := netip.ParseAddr(b.HostAddress)
	return err == nil && ip.Is4() && ip.String() == b.HostAddress && ip.As4()[0] != 0 &&
		!ip.IsMulticast() && ip != netip.AddrFrom4([4]byte{255, 255, 255, 255}) &&
		(b.Protocol == "tcp" || b.Protocol == "udp") && b.HostPort != 0 && b.GuestPort != 0
}

func validPortID(s string) bool {
	if len(s) != 32 || s == "00000000000000000000000000000000" {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

type portCommand struct {
	Op         string      `json:"op"`
	ID         string      `json:"id,omitempty"`
	Binding    portBinding `json:"binding,omitempty"`
	IDs        []string    `json:"ids,omitempty"`
	Generation uint64      `json:"generation,omitempty"`
}

type portRecord struct {
	ID      string      `json:"id"`
	Binding portBinding `json:"binding"`
}

type portAnswer struct {
	Status     string       `json:"status"`
	Version    int          `json:"version,omitempty"`
	Ports      []portRecord `json:"ports,omitempty"`
	Generation uint64       `json:"generation,omitempty"`
}

type portDialer func(context.Context, portBinding, net.Addr) (net.Conn, error)

type livePortSet struct {
	mu      sync.Mutex
	byID    map[string]*liveSocket
	ingress map[string]*isolatedIngress
	closed  bool
	dial    portDialer
	budget  chan struct{}
	fault   func()
}

func newLivePortSet(dial portDialer, fault func()) *livePortSet {
	return &livePortSet{byID: make(map[string]*liveSocket), ingress: make(map[string]*isolatedIngress), dial: dial, budget: make(chan struct{}, flowMax), fault: fault}
}

func (s *livePortSet) command(q portCommand) portAnswer {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return portAnswer{Status: "unavailable"}
	}
	status := func(code string) portAnswer { return portAnswer{Status: code} }
	switch q.Op {
	case "hello", "isolated-hello":
		return portAnswer{Status: "ok", Version: portWireVersion}
	case "reserve":
		if !validPortID(q.ID) || !q.Binding.valid() {
			return status("invalid")
		}
		if len(s.byID) == publicationMax || s.byID[q.ID] != nil {
			return status("limit")
		}
		for _, p := range s.byID {
			b := p.Binding
			if b.Protocol == q.Binding.Protocol && b.HostAddress == q.Binding.HostAddress && b.HostPort == q.Binding.HostPort {
				return status("conflict")
			}
		}
		p, err := bindLiveSocket(portRecord{q.ID, q.Binding})
		if err != nil {
			return status(portBindError(err))
		}
		s.byID[q.ID] = p
		return status("ok")
	case "commit", "isolated-commit":
		if len(q.IDs) == 0 || len(q.IDs) > publicationMax {
			return status("invalid")
		}
		seen := make(map[string]bool, len(q.IDs))
		for _, id := range q.IDs {
			if !validPortID(id) || seen[id] || s.byID[id] == nil || s.byID[id].active {
				return status("invalid")
			}
			seen[id] = true
		}
		// Reserve/validate the entire batch before any forwarding goroutine starts.
		if q.Op == "isolated-commit" {
			if !validPortID(q.ID) || s.ingress[q.ID] != nil {
				return status("invalid")
			}
			fence := newIsolatedIngress(false)
			if !fence.commit() {
				return status("unavailable")
			}
			s.ingress[q.ID] = fence
			for _, id := range q.IDs {
				s.byID[id].lease, s.byID[id].ingress = q.ID, fence
			}
		}
		for _, id := range q.IDs {
			s.byID[id].active = true
		}
		for _, id := range q.IDs {
			go s.byID[id].run(s)
		}
		return status("ok")
	case "isolated-freeze", "isolated-check", "isolated-thaw":
		fence := s.ingress[q.ID]
		if fence == nil {
			return status("notFound")
		}
		switch q.Op {
		case "isolated-freeze":
			if generation, ok := fence.freeze(3 * time.Second); ok {
				return portAnswer{Status: "ok", Generation: generation}
			}
		case "isolated-check":
			if fence.validCapture(q.Generation) {
				return status("ok")
			}
		case "isolated-thaw":
			fence.resume(q.Generation)
			return status("ok")
		}
		return status("conflict")
	case "remove":
		if !validPortID(q.ID) {
			return status("invalid")
		}
		p := s.byID[q.ID]
		if p == nil {
			return status("notFound")
		}
		s.remove(p)
		return status("ok")
	case "list":
		res := status("ok")
		for _, p := range s.byID {
			if p.active {
				res.Ports = append(res.Ports, p.portRecord)
			}
		}
		return res
	case "stop":
		s.closeLocked()
		return status("ok")
	default:
		return status("invalid")
	}
}

func (s *livePortSet) remove(p *liveSocket) {
	if p.ingress != nil {
		p.ingress.close()
		delete(s.ingress, p.lease)
	}
	p.close()
	delete(s.byID, p.ID)
}

func (s *livePortSet) closeLocked() {
	s.closed = true
	for _, p := range s.byID {
		s.remove(p)
	}
}

func (s *livePortSet) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeLocked()
}

func (s *livePortSet) serve(conn net.Conn) error {
	defer s.close()
	var h [4]byte
	for {
		if _, err := io.ReadFull(conn, h[:]); err != nil {
			return err
		}
		n := binary.LittleEndian.Uint32(h[:])
		if n == 0 || n > portFrameLimit {
			return errors.New("invalid private port request length")
		}
		if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			return err
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(conn, b); err != nil {
			return err
		}
		_ = conn.SetReadDeadline(time.Time{})
		var q portCommand
		d := json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		if err := d.Decode(&q); err != nil || d.Decode(new(any)) != io.EOF {
			return errors.New("invalid private port request")
		}
		response := s.command(q)
		b, err := json.Marshal(response)
		if err != nil || len(b) > portFrameLimit {
			return errors.New("private port response limit")
		}
		binary.LittleEndian.PutUint32(h[:], uint32(len(b)))
		if err = conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
			return err
		}
		for _, part := range [][]byte{h[:], b} {
			if k, err := conn.Write(part); err != nil || k != len(part) {
				if err != nil {
					return err
				}
				return io.ErrShortWrite
			}
		}
		if q.Op == "stop" {
			return nil
		}
	}
}

type liveSocket struct {
	portRecord
	ctx     context.Context
	cancel  context.CancelFunc
	tcp     net.Listener
	udp     *net.UDPConn
	active  bool // guarded by livePortSet.mu
	lease   string
	ingress *isolatedIngress // assigned before the forwarding goroutine starts

	mu      sync.Mutex
	closed  bool
	tracked map[net.Conn]struct{}
}

func bindLiveSocket(record portRecord) (*liveSocket, error) {
	binding := record.Binding
	p := &liveSocket{portRecord: record, tracked: make(map[net.Conn]struct{})}
	addr := net.JoinHostPort(binding.HostAddress, strconv.Itoa(int(binding.HostPort)))
	cfg := net.ListenConfig{Control: exclusivePortSocket}
	if binding.Protocol == "tcp" {
		ln, err := cfg.Listen(context.Background(), "tcp4", addr)
		if err != nil {
			return nil, err
		}
		p.tcp = ln
	} else {
		ln, err := cfg.ListenPacket(context.Background(), "udp4", addr)
		if err != nil {
			return nil, err
		}
		p.udp = ln.(*net.UDPConn)
	}
	p.ctx, p.cancel = context.WithCancel(context.Background())
	return p, nil
}

func (p *liveSocket) track(conn net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		conn.Close()
		return false
	}
	p.tracked[conn] = struct{}{}
	return true
}

func (p *liveSocket) drop(conn net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, active := p.tracked[conn]; active {
		conn.Close()
		delete(p.tracked, conn)
	}
}

func (p *liveSocket) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	p.cancel()
	// Shut active flows before returning the bind; the frontend must never report
	// removal while a tracked host connection can still address the old run.
	if p.tcp != nil {
		p.tcp.Close()
	}
	if p.udp != nil {
		p.udp.Close()
	}
	for conn := range p.tracked {
		if tcp, ok := conn.(*net.TCPConn); ok {
			_ = tcp.SetLinger(0)
		}
		conn.Close()
		delete(p.tracked, conn)
	}
}

func (p *liveSocket) run(s *livePortSet) {
	if p.tcp != nil {
		p.runTCP(s)
	} else {
		p.runUDP(s)
	}
	// Without an authoritative listener, fail the private session instead of
	// reporting a stale publication from the broker's next list/checkpoint.
	if p.ctx.Err() == nil && s.fault != nil {
		s.fault()
	}
}

func (p *liveSocket) runTCP(s *livePortSet) {
	for {
		from, err := p.tcp.Accept()
		if err != nil {
			return
		}
		select {
		case s.budget <- struct{}{}:
			if !p.track(from) {
				<-s.budget
				return
			}
			go p.proxyTCP(s, from)
		default:
			from.Close()
		}
	}
}

func (p *liveSocket) proxyTCP(s *livePortSet, from net.Conn) {
	defer func() { p.drop(from); <-s.budget }()
	ctx, cancel := context.WithTimeout(p.ctx, 10*time.Second)
	if p.ingress != nil && !p.ingress.admit(ctx) {
		cancel()
		return
	}
	to, err := s.dial(ctx, p.Binding, from.RemoteAddr())
	cancel()
	if err != nil || !p.track(to) {
		return
	}
	defer p.drop(to)
	results := make(chan error, 2)
	copyHalf := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if err == nil {
			if writer, ok := dst.(interface{ CloseWrite() error }); ok {
				err = writer.CloseWrite()
			} else {
				err = errors.New("TCP relay lacks half-close")
			}
		}
		results <- err
	}
	go copyHalf(to, from)
	go copyHalf(from, to)
	if <-results == nil {
		<-results
	} else {
		_ = from.Close()
		_ = to.Close()
		<-results
	}
}

func (p *liveSocket) runUDP(s *livePortSet) {
	var mu sync.Mutex
	peers := make(map[netip.AddrPort]net.Conn)
	buf := make([]byte, udpMaxPayload)
	for {
		n, from, err := p.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		if p.ingress != nil && !p.ingress.admit(p.ctx) {
			continue
		}
		mu.Lock()
		peer := peers[from]
		if peer == nil && len(peers) < 32 {
			select {
			case s.budget <- struct{}{}:
				peer, err = s.dial(p.ctx, p.Binding, net.UDPAddrFromAddrPort(from))
				if err != nil || !p.track(peer) {
					peer = nil
					<-s.budget
				} else {
					peers[from] = peer
					go func(peer net.Conn, to netip.AddrPort) {
						defer func() {
							mu.Lock()
							delete(peers, to)
							mu.Unlock()
							p.drop(peer)
							<-s.budget
						}()
						data := make([]byte, udpMaxPayload)
						for {
							_ = peer.SetReadDeadline(time.Now().Add(udpIdle))
							size, err := peer.Read(data)
							if err != nil {
								return
							}
							if _, err = p.udp.WriteToUDPAddrPort(data[:size], to); err != nil {
								return
							}
						}
					}(peer, from)
				}
			default:
			}
		}
		mu.Unlock()
		if peer != nil {
			_ = peer.SetReadDeadline(time.Now().Add(udpIdle))
			_ = peer.SetWriteDeadline(time.Now().Add(time.Second))
			_, _ = peer.Write(buf[:n]) // one datagram, including a valid zero-length datagram
		}
	}
}
