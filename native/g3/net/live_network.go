// SPDX-License-Identifier: GPL-2.0-or-later
package main

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/containers/gvisor-tap-vsock/pkg/services/dhcp"
	"github.com/containers/gvisor-tap-vsock/pkg/services/dns"
	"github.com/containers/gvisor-tap-vsock/pkg/services/forwarder"
	"github.com/containers/gvisor-tap-vsock/pkg/tap"
	"github.com/containers/gvisor-tap-vsock/pkg/types"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// The pinned VirtualNetwork exports its TCP dialer, but not UDP-to-guest dialing or
// listener ownership. Assemble the same upstream tap/stack/services for managed
// forwarding; keep the existing unmanaged/WinTUN paths unchanged. No HTTP service
// mux (including the upstream expose API) is reachable by the guest or Windows.
type liveNetwork struct {
	stack          *stack.Stack
	switcher       *tap.Switch
	guest, gateway tcpip.Address
	closers        []io.Closer
	strict         *egressFilterConn
}

func startLiveNetwork(config types.Configuration, strict *egressFilterConn) (*liveNetwork, error) {
	pool, err := tap.NewIPPool(config.Subnet)
	if err != nil {
		return nil, err
	}
	if err := pool.Reserve(config.GatewayIP, config.GatewayMacAddress); err != nil {
		return nil, err
	}
	for ip, mac := range config.DHCPStaticLeases {
		if err := pool.Reserve(ip, mac); err != nil {
			return nil, err
		}
	}
	endpoint, err := tap.NewLinkEndpoint(config.Debug, uint32(config.MTU), config.GatewayMacAddress, config.GatewayIP, config.GatewayVirtualIPs)
	if err != nil {
		return nil, err
	}
	sw := tap.NewSwitch(config.Debug)
	sw.Connect(endpoint)
	endpoint.Connect(sw)
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
		Clock:              liveStackClock(),
	})
	n := &liveNetwork{stack: s, switcher: sw, guest: tcpip.AddrFrom4([4]byte{192, 168, 127, 2}),
		gateway: tcpip.AddrFrom4Slice(net.ParseIP(config.GatewayIP).To4()), strict: strict}
	if err = n.configure(config, pool, endpoint); err != nil {
		n.close()
		return nil, err
	}
	return n, nil
}

func (n *liveNetwork) configure(c types.Configuration, pool *tap.IPPool, ep stack.LinkEndpoint) error {
	s := n.stack
	gateway := n.gateway
	if err := s.CreateNIC(1, ep); err != nil {
		return errors.New(err.String())
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: gateway.WithPrefix()}, stack.AddressProperties{}); err != nil {
		return errors.New(err.String())
	}
	if err := s.SetSpoofing(1, true); err != nil {
		return errors.New(err.String())
	}
	if err := s.SetPromiscuousMode(1, true); err != nil {
		return errors.New(err.String())
	}
	_, parsed, err := net.ParseCIDR(c.Subnet)
	if err != nil {
		return err
	}
	subnet, sErr := tcpip.NewSubnet(tcpip.AddrFromSlice(parsed.IP), tcpip.MaskFromBytes(parsed.Mask))
	if sErr != nil {
		return sErr
	}
	s.SetRouteTable([]tcpip.Route{{Destination: subnet, NIC: 1}})
	nat := make(map[tcpip.Address]tcpip.Address)
	for src, dst := range c.NAT {
		nat[tcpip.AddrFrom4Slice(net.ParseIP(src).To4())] = tcpip.AddrFrom4Slice(net.ParseIP(dst).To4())
	}
	natLock := new(sync.Mutex)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, forwarder.TCP(s, nat, natLock, c.Ec2MetadataAccess, c.TCPMaxInFlight, time.Duration(c.TCPConnectTimeout)*time.Second).HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, forwarder.UDP(s, nat, natLock, c.Ec2MetadataAccess).HandlePacket)
	s.SetTransportProtocolHandler(icmp.ProtocolNumber4, forwarder.ICMP(s, nat, natLock).HandlePacket)
	addr := tcpip.FullAddress{NIC: 1, Addr: gateway, Port: 53}
	u, err := gonet.DialUDP(s, &addr, nil, ipv4.ProtocolNumber)
	if err != nil {
		return err
	}
	n.closers = append(n.closers, u)
	t, err := gonet.ListenTCP(s, addr, ipv4.ProtocolNumber)
	if err != nil {
		return err
	}
	n.closers = append(n.closers, t)
	d, err := dns.New(u, t, c.DNS)
	if err != nil {
		return err
	}
	h, err := dhcp.New(&c, s, pool)
	if err != nil {
		return err
	}
	n.closers = append(n.closers, h.Underlying)
	go func() { _ = d.Serve() }()
	go func() { _ = d.ServeTCP() }()
	go func() { _ = h.Serve() }()
	return nil
}

func (n *liveNetwork) close() {
	for _, closer := range n.closers {
		_ = closer.Close()
	}
	n.stack.Close()
	// Process teardown owns the tap stdio/SHM, which can block stack writes.
	// Do not Wait() on those writers on the already-closing packet path.
}

func (n *liveNetwork) dial(ctx context.Context, b portBinding, from net.Addr) (net.Conn, error) {
	dst := tcpip.FullAddress{NIC: 1, Addr: n.guest, Port: b.GuestPort}
	if n.strict != nil {
		return n.dialStrict(ctx, b, dst)
	}
	var src *tcpip.FullAddress
	switch a := from.(type) {
	case *net.TCPAddr:
		src = forwarder.SourceBindAddr(a.IP, a.Port)
	case *net.UDPAddr:
		src = forwarder.SourceBindAddr(a.IP, a.Port)
	}
	if b.Protocol == "tcp" {
		var source tcpip.FullAddress
		if src != nil {
			source = *src
		}
		return n.dialTCP(ctx, source, dst, b.GuestPort)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return gonet.DialUDP(n.stack, src, &dst, ipv4.ProtocolNumber)
}

// With strict egress, bind the actual guest-facing tuple before any packet is
// sent and scope the reply exception to that endpoint's lifetime, not to every
// outgoing socket bearing the published guest port.
func (n *liveNetwork) dialStrict(ctx context.Context, b portBinding, dst tcpip.FullAddress) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	local := tcpip.FullAddress{NIC: 1, Addr: n.gateway}
	if b.Protocol == "tcp" {
		return n.dialTCP(ctx, local, dst, b.GuestPort)
	}
	queue, endpoint, release, err := n.bindEndpoint(udp.ProtocolNumber, 17, local, b.GuestPort)
	if err != nil {
		return nil, err
	}
	if err := endpoint.Connect(dst); err != nil {
		release()
		endpoint.Close()
		return nil, errors.New(err.String())
	}
	return &scopedPortConn{Conn: gonet.NewUDPConn(queue, endpoint), release: release}, nil
}

func (n *liveNetwork) bindEndpoint(proto tcpip.TransportProtocolNumber, ipProto byte, local tcpip.FullAddress, guestPort uint16) (*waiter.Queue, tcpip.Endpoint, func(), error) {
	wq := new(waiter.Queue)
	ep, err := n.stack.NewEndpoint(proto, ipv4.ProtocolNumber, wq)
	if err != nil {
		return nil, nil, nil, errors.New(err.String())
	}
	if local != (tcpip.FullAddress{}) {
		if err = ep.Bind(local); err != nil {
			ep.Close()
			return nil, nil, nil, errors.New(err.String())
		}
	}
	release := func() {}
	if n.strict != nil {
		addr, err := ep.GetLocalAddress()
		if err != nil || addr.Port == 0 {
			ep.Close()
			return nil, nil, nil, errors.New("strict forward could not bind a guest-facing endpoint")
		}
		release = n.strict.allowPortReply(ipProto, guestPort, addr.Port)
	}
	return wq, ep, release, nil
}

func (n *liveNetwork) dialTCP(ctx context.Context, local, dst tcpip.FullAddress, guestPort uint16) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	wq, ep, release, err := n.bindEndpoint(tcp.ProtocolNumber, 6, local, guestPort)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			release()
			ep.Close()
		}
	}()
	entry, notified := waiter.NewChannelEntry(waiter.WritableEvents)
	wq.EventRegister(&entry)
	defer wq.EventUnregister(&entry)
	status := ep.Connect(dst)
	if _, started := status.(*tcpip.ErrConnectStarted); started {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-notified:
		}
		status = ep.LastError()
	}
	if status != nil {
		return nil, errors.New(status.String())
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ok = true
	return &scopedPortConn{Conn: gonet.NewTCPConn(wq, ep), release: release}, nil
}

type scopedPortConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *scopedPortConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

func (c *scopedPortConn) CloseWrite() error {
	if tcp, ok := c.Conn.(*gonet.TCPConn); ok {
		return tcp.CloseWrite()
	}
	return errors.New("half-close requires TCP")
}

func runLiveNetwork(name string, config types.Configuration, transport net.Conn, strictFilter *egressFilterConn, shared bool) error {
	conn, err := connectPortControl(name)
	if err != nil {
		return err
	}
	defer conn.Close()
	n, err := startLiveNetwork(config, strictFilter)
	if err != nil {
		return err
	}
	defer n.close()
	ports := newLivePortSet(n.dial, func() { _ = conn.Close() })
	defer ports.close()
	go func() {
		defer conn.Close() // parent EOF retires all publications without a TCP control listener
		_ = ports.serve(conn)
	}()
	if shared {
		writeShmReady()
	}
	return n.switcher.Accept(context.Background(), transport, types.QemuProtocol)
}
