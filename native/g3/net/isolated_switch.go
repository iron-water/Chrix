// SPDX-License-Identifier: GPL-2.0-or-later
package main

import (
	"errors"
	"regexp"
	"sync"
)

// IsolatedSwitch is owned by the trusted network controller. A link is registered
// only after admission of its network ID, project, machine instance and generation.
// This component never listens on the host, uses a host adapter, or accepts scope
// claims from packet data. It only joins explicitly admitted guest links.
type IsolatedSwitch struct {
	mu   sync.Mutex
	nets map[string]*isolatedNetwork
}

type isolatedNetwork struct {
	scope string
	links map[string]*IsolatedLink
	macs  map[[6]byte]*IsolatedLink
}

type IsolatedLink struct {
	sw                    *IsolatedSwitch
	network, machine, run string
	macs                  map[[6]byte]bool
	queue                 chan []byte
	closed                bool
}

var isolatedID = regexp.MustCompile(`^[0-9a-f]{32,64}$`)

// Attach binds an authorized link's complete source MAC set. The chrixd caller
// is responsible for allocating this disjoint set and disposing old generations.
func (s *IsolatedSwitch) Attach(network, scope, machine, run string, macs [][6]byte) (*IsolatedLink, error) {
	if !isolatedID.MatchString(network) || !isolatedID.MatchString(machine) || !isolatedID.MatchString(run) || len(scope) == 0 || len(scope) > 256 || len(macs) == 0 || len(macs) > 64 {
		return nil, errors.New("invalid isolated network binding")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.nets == nil {
		s.nets = make(map[string]*isolatedNetwork)
	}
	n := s.nets[network]
	if n == nil {
		if len(s.nets) >= 256 {
			return nil, errors.New("isolated network limit reached")
		}
		n = &isolatedNetwork{scope: scope, links: make(map[string]*IsolatedLink), macs: make(map[[6]byte]*IsolatedLink)}
	}
	if n.scope != scope || n.links[machine] != nil || len(n.links) >= 64 {
		return nil, errors.New("network scope or generation conflict")
	}
	l := &IsolatedLink{sw: s, network: network, machine: machine, run: run, macs: make(map[[6]byte]bool), queue: make(chan []byte, 32)}
	for _, mac := range macs {
		if mac == ([6]byte{}) || mac[0]&1 != 0 || n.macs[mac] != nil || l.macs[mac] {
			return nil, errors.New("invalid or in-use MAC address")
		}
		l.macs[mac] = true
	}
	for mac := range l.macs {
		n.macs[mac] = l
	}
	n.links[machine] = l
	s.nets[network] = n
	return l, nil
}

// Receive is a bounded copy queue. Backpressure drops only that recipient's
// frames: an inactive guest cannot stall or deny another project's data path.
func (l *IsolatedLink) Receive() <-chan []byte { return l.queue }

// Send is invoked by the admitted guest link implementation. Untagged IPv4
// and ARP only; drop other EtherTypes, unregistered source/destination and DHCP.
func (l *IsolatedLink) Send(packet []byte) error {
	if len(packet) < 14 || len(packet) > 1514 {
		return errors.New("invalid isolated Ethernet frame")
	}
	s := l.sw
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.nets[l.network]
	if l.closed || n == nil || n.links[l.machine] != l {
		return errors.New("isolated network link retired")
	}
	src, dst := [6]byte(packet[6:12]), [6]byte(packet[:6])
	if !l.macs[src] {
		return errors.New("unadmitted isolated source MAC")
	}
	switch [2]byte(packet[12:14]) {
	case [2]byte{0x08, 0x06}:
		if len(packet) < 42 || [8]byte(packet[14:22]) != ([8]byte{0, 1, 8, 0, 6, 4, 0, 1}) && [8]byte(packet[14:22]) != ([8]byte{0, 1, 8, 0, 6, 4, 0, 2}) || [6]byte(packet[22:28]) != src {
			return errors.New("invalid scoped ARP frame")
		}
	case [2]byte{0x08, 0x00}:
		// Only directed L2 traffic is useful here. Gateway/egress stays placement-local.
		if len(packet) < 34 || packet[14]>>4 != 4 || dst[0]&1 != 0 {
			return errors.New("invalid scoped IPv4 frame")
		}
	default:
		return errors.New("unsupported isolated Ethernet protocol")
	}
	deliver := func(other *IsolatedLink) {
		if other == l {
			return
		}
		select {
		case other.queue <- append([]byte(nil), packet...):
		default:
		}
	}
	if dst == ([6]byte{255, 255, 255, 255, 255, 255}) {
		for _, other := range n.links {
			deliver(other)
		}
	} else if other := n.macs[dst]; other != nil {
		deliver(other)
	}
	return nil
}

func (l *IsolatedLink) Close() {
	s := l.sw
	s.mu.Lock()
	defer s.mu.Unlock()
	if l.closed {
		return
	}
	l.closed = true
	n := s.nets[l.network]
	delete(n.links, l.machine)
	for mac := range l.macs {
		delete(n.macs, mac)
	}
	if len(n.links) == 0 {
		delete(s.nets, l.network)
	}
	for {
		select {
		case <-l.queue:
		default:
			close(l.queue)
			return
		}
	}
}
