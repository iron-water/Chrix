// SPDX-License-Identifier: GPL-2.0-or-later
// L2/L3 strict egress frame filter for F2.2 Secret-Injecting Egress Proxy.
// When --egress-block-direct is enabled together with --egress-proxy-port, only ARP, DHCP,
// gateway DNS (192.168.127.1:53), replies to explicitly published Forwards, and TCP to the
// host-side Secret-Injecting Egress Proxy (192.168.127.254:<port>) are admitted from the guest.
// Direct outbound TCP SYN attempts bypassing the proxy receive an immediate synthesized TCP RST|ACK.
package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

type egressFilterConn struct {
	inner           net.Conn
	proxyPort       uint16
	forwardTcpPorts map[uint16]bool
	forwardUdpPorts map[uint16]bool
	dynamicMu       sync.RWMutex
	dynamicPorts    map[portReplyKey]int

	writeMu  sync.Mutex
	writeAcc []byte
	rstQueue [][]byte
	readBuf  [4 + 1518]byte
	pending  []byte
}

func newEgressFilterConn(inner net.Conn, proxyPort uint16, forwards map[string]string) *egressFilterConn {
	tcpPorts := make(map[uint16]bool)
	udpPorts := make(map[uint16]bool)
	for hostSpec, guestSpec := range forwards {
		_, pStr, err := net.SplitHostPort(guestSpec)
		if err != nil {
			continue
		}
		p, err := strconv.ParseUint(pStr, 10, 16)
		if err != nil || p == 0 {
			continue
		}
		if strings.HasPrefix(hostSpec, "udp:") {
			udpPorts[uint16(p)] = true
		} else {
			tcpPorts[uint16(p)] = true
		}
	}
	return &egressFilterConn{
		inner:           inner,
		proxyPort:       proxyPort,
		forwardTcpPorts: tcpPorts,
		forwardUdpPorts: udpPorts,
	}
}

type portReplyKey struct {
	protocol            byte
	guestPort, peerPort uint16
}

// Dynamic publications are not direct egress grants. Admit replies only to an
// actual guest-facing endpoint allocated by an accepted proxy connection.
func (c *egressFilterConn) allowPortReply(protocol byte, guestPort, peerPort uint16) func() {
	key := portReplyKey{protocol, guestPort, peerPort}
	c.dynamicMu.Lock()
	if c.dynamicPorts == nil {
		c.dynamicPorts = make(map[portReplyKey]int)
	}
	c.dynamicPorts[key]++
	c.dynamicMu.Unlock()
	return func() {
		c.dynamicMu.Lock()
		defer c.dynamicMu.Unlock()
		if c.dynamicPorts[key] <= 1 {
			delete(c.dynamicPorts, key)
		} else {
			c.dynamicPorts[key]--
		}
	}
}

func (c *egressFilterConn) forwardReply(proto byte, src, dst uint16, part []byte) bool {
	if (proto == 6 && c.forwardTcpPorts[src]) || (proto == 17 && c.forwardUdpPorts[src]) {
		return true // existing unmanaged forward policy is unchanged
	}
	if proto == 6 && (len(part) < 20 || (part[13]&0x12) == 0x02) {
		return false // an outgoing bare SYN is not a forward reply
	}
	c.dynamicMu.RLock()
	defer c.dynamicMu.RUnlock()
	return c.dynamicPorts[portReplyKey{proto, src, dst}] != 0
}

func (c *egressFilterConn) allowFrame(frame []byte) bool {
	if len(frame) < 14 {
		return false
	}
	ethType := binary.BigEndian.Uint16(frame[12:14])
	if ethType == 0x0806 { // ARP
		return true
	}
	if ethType != 0x0800 || len(frame) < 34 { // IPv4 only
		return false
	}
	ihl := int(frame[14]&0x0f) * 4
	if ihl < 20 || 14+ihl > len(frame) {
		return false
	}
	proto := frame[14+9]
	dst := frame[14+16 : 14+20]

	// DHCP client -> server
	if proto == 17 && 14+ihl+4 <= len(frame) {
		srcPort := binary.BigEndian.Uint16(frame[14+ihl : 14+ihl+2])
		dstPort := binary.BigEndian.Uint16(frame[14+ihl+2 : 14+ihl+4])
		if srcPort == 68 && dstPort == 67 {
			return true
		}
	}

	// Gateway 192.168.127.1: DNS (53) + replies to explicitly published inbound forwards
	if dst[0] == 192 && dst[1] == 168 && dst[2] == 127 && dst[3] == 1 {
		if (proto == 17 || proto == 6) && 14+ihl+4 <= len(frame) {
			srcPort := binary.BigEndian.Uint16(frame[14+ihl : 14+ihl+2])
			dstPort := binary.BigEndian.Uint16(frame[14+ihl+2 : 14+ihl+4])
			if dstPort == 53 {
				return true
			}
			return c.forwardReply(proto, srcPort, dstPort, frame[14+ihl:])
		}
		return false
	}

	// Host Secret-Injecting Egress Proxy ONLY: TCP 192.168.127.254:<proxyPort>
	if proto == 6 && dst[0] == 192 && dst[1] == 168 && dst[2] == 127 && dst[3] == 254 && 14+ihl+4 <= len(frame) {
		dstPort := binary.BigEndian.Uint16(frame[14+ihl+2 : 14+ihl+4])
		if dstPort == c.proxyPort {
			return true
		}
	}
	return false
}

func ipChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func tcpChecksum(srcIP, dstIP, tcpSeg []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(srcIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(srcIP[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[2:4]))
	sum += 6 // IPPROTO_TCP
	sum += uint32(len(tcpSeg))
	for i := 0; i+1 < len(tcpSeg); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(tcpSeg[i : i+2]))
	}
	if len(tcpSeg)%2 == 1 {
		sum += uint32(tcpSeg[len(tcpSeg)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func (c *egressFilterConn) maybeSendTcpRst(frame []byte) {
	if len(frame) < 54 {
		return
	}
	if binary.BigEndian.Uint16(frame[12:14]) != 0x0800 {
		return
	}
	ihl := int(frame[14]&0x0f) * 4
	if ihl < 20 || 14+ihl+20 > len(frame) {
		return
	}
	if frame[14+9] != 6 { // TCP only
		return
	}
	tcpOff := 14 + ihl
	flags := frame[tcpOff+13]
	if (flags & 0x12) != 0x02 { // SYN set, ACK clear
		return
	}

	var pkt [4 + 54]byte
	binary.BigEndian.PutUint32(pkt[0:4], 54)
	f := pkt[4:]
	// Ethernet: swap dst/src MAC
	copy(f[0:6], frame[6:12])
	copy(f[6:12], frame[0:6])
	binary.BigEndian.PutUint16(f[12:14], 0x0800)

	// IPv4 (20B): swap dst/src IP
	ip := f[14:34]
	ip[0] = 0x45
	ip[1] = 0x00
	binary.BigEndian.PutUint16(ip[2:4], 40)
	binary.BigEndian.PutUint16(ip[4:6], 0)
	binary.BigEndian.PutUint16(ip[6:8], 0x4000) // DF
	ip[8] = 64
	ip[9] = 6
	copy(ip[12:16], frame[14+16:14+20])
	copy(ip[16:20], frame[14+12:14+16])
	binary.BigEndian.PutUint16(ip[10:12], ipChecksum(ip))

	// TCP (20B): swap ports, RST|ACK, ack = seq + 1
	tcp := f[34:54]
	copy(tcp[0:2], frame[tcpOff+2:tcpOff+4])
	copy(tcp[2:4], frame[tcpOff+0:tcpOff+2])
	origSeq := binary.BigEndian.Uint32(frame[tcpOff+4 : tcpOff+8])
	binary.BigEndian.PutUint32(tcp[4:8], 0)
	binary.BigEndian.PutUint32(tcp[8:12], origSeq+1)
	tcp[12] = 0x50 // 20-byte TCP header
	tcp[13] = 0x14 // RST | ACK
	binary.BigEndian.PutUint16(tcp[14:16], 0)
	binary.BigEndian.PutUint16(tcp[16:18], tcpChecksum(ip[12:16], ip[16:20], tcp))
	binary.BigEndian.PutUint16(tcp[18:20], 0)

	c.writeMu.Lock()
	if len(c.writeAcc) == 0 {
		_, _ = c.inner.Write(pkt[:])
	} else if len(c.rstQueue) < 64 {
		dup := make([]byte, len(pkt))
		copy(dup, pkt[:])
		c.rstQueue = append(c.rstQueue, dup)
	}
	c.writeMu.Unlock()
}

func (c *egressFilterConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(c.pending) > 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	for {
		if _, err := io.ReadFull(c.inner, c.readBuf[:4]); err != nil {
			return 0, err
		}
		frameLen := binary.BigEndian.Uint32(c.readBuf[:4])
		if frameLen < 14 || frameLen > 1518 {
			return 0, fmt.Errorf("egress filter invalid frame length %d", frameLen)
		}
		if _, err := io.ReadFull(c.inner, c.readBuf[4:4+frameLen]); err != nil {
			return 0, err
		}
		if !c.allowFrame(c.readBuf[4 : 4+frameLen]) {
			c.maybeSendTcpRst(c.readBuf[4 : 4+frameLen])
			continue
		}
		total := int(4 + frameLen)
		n := copy(p, c.readBuf[:total])
		if n < total {
			c.pending = append(c.pending[:0], c.readBuf[n:total]...)
		}
		return n, nil
	}
}

func (c *egressFilterConn) flushRstQueueLocked() {
	if len(c.writeAcc) != 0 || len(c.rstQueue) == 0 {
		return
	}
	for _, pkt := range c.rstQueue {
		_, _ = c.inner.Write(pkt)
	}
	c.rstQueue = c.rstQueue[:0]
}

func (c *egressFilterConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	if len(c.writeAcc) == 0 {
		off := 0
		for len(p)-off >= 4 {
			frameLen := binary.BigEndian.Uint32(p[off : off+4])
			if frameLen < 14 || frameLen > 1518 {
				return 0, fmt.Errorf("egress filter invalid outgoing frame length %d", frameLen)
			}
			need := 4 + int(frameLen)
			if len(p)-off < need {
				break
			}
			if _, err := c.inner.Write(p[off : off+need]); err != nil {
				return off, err
			}
			off += need
		}
		if off < len(p) {
			c.writeAcc = append(c.writeAcc, p[off:]...)
		} else {
			c.flushRstQueueLocked()
		}
		return len(p), nil
	}
	c.writeAcc = append(c.writeAcc, p...)
	for len(c.writeAcc) >= 4 {
		frameLen := binary.BigEndian.Uint32(c.writeAcc[:4])
		if frameLen < 14 || frameLen > 1518 {
			c.writeAcc = c.writeAcc[:0]
			return 0, fmt.Errorf("egress filter invalid outgoing frame length %d", frameLen)
		}
		need := 4 + int(frameLen)
		if len(c.writeAcc) < need {
			break
		}
		if _, err := c.inner.Write(c.writeAcc[:need]); err != nil {
			return 0, err
		}
		rem := copy(c.writeAcc, c.writeAcc[need:])
		c.writeAcc = c.writeAcc[:rem]
	}
	c.flushRstQueueLocked()
	return len(p), nil
}

func (c *egressFilterConn) Close() error                       { return c.inner.Close() }
func (c *egressFilterConn) LocalAddr() net.Addr                { return c.inner.LocalAddr() }
func (c *egressFilterConn) RemoteAddr() net.Addr               { return c.inner.RemoteAddr() }
func (c *egressFilterConn) SetDeadline(t time.Time) error      { return c.inner.SetDeadline(t) }
func (c *egressFilterConn) SetReadDeadline(t time.Time) error  { return c.inner.SetReadDeadline(t) }
func (c *egressFilterConn) SetWriteDeadline(t time.Time) error { return c.inner.SetWriteDeadline(t) }
