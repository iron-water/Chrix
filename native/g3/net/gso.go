// SPDX-License-Identifier: GPL-2.0-or-later
package main

import (
	"bytes"
	"encoding/binary"

	"gvisor.dev/gvisor/pkg/tcpip/checksum"
)

// SHM v2 keeps QEMU's BE32 length. Only the payload changes to a little-endian
// virtio_net_hdr_v1 and Ethernet. num_buffers is owned by the guest device.
const (
	virtioHdr   = 12
	ethHdr      = 14
	maxWire     = 65535
	maxEthernet = 1518
	maxSegments = 1024
	needsCsum   = 1
	gsoTCPv4    = 1
)

// tcp4Layout accepts complete, unfragmented IPv4/TCP data packets. The lengths
// come from the actual headers, not from offsets supplied by the peer.
func tcp4Layout(frame []byte) (tcpAt, headers int) {
	be := binary.BigEndian
	if len(frame) < ethHdr+40 || be.Uint16(frame[12:]) != 0x0800 {
		return 0, 0
	}
	ip := frame[ethHdr:]
	ihl := int(ip[0]&15) * 4
	if ip[0]>>4 != 4 || ihl < 20 || ihl+20 > len(ip) || ip[9] != 6 ||
		int(be.Uint16(ip[2:])) != len(ip) || be.Uint16(ip[6:])&0xbfff != 0 {
		return 0, 0
	}
	tcp := ip[ihl:]
	thl := int(tcp[12]>>4) * 4
	if thl < 20 || thl >= len(tcp) || tcp[13]&0x26 != 0 { // SYN, RST, URG
		return 0, 0
	}
	return ethHdr + ihl, ethHdr + ihl + thl
}

func tcp4Seed(ip, tcp []byte) uint16 {
	return checksum.Checksum(ip[12:20], uint16(6+len(tcp)))
}

func fixIPv4(ip []byte, total int) {
	binary.BigEndian.PutUint16(ip[2:], uint16(total))
	checksum.Put(ip[10:], 0)
	checksum.Put(ip[10:], ^checksum.Checksum(ip, 0))
}

// A bounded, lazy segmenter. Even a very small MSS needs only one MTU of
// output scratch. Each QEMU frame goes through the existing egress filter.
type txSegments struct {
	frame                       []byte
	tcpAt, headers, mss, offset int
}

func (s *txSegments) prepare(wire []byte) bool {
	*s = txSegments{}
	le := binary.LittleEndian
	if len(wire) < virtioHdr+ethHdr || len(wire) > maxWire || le.Uint16(wire[10:]) != 0 {
		return false
	}
	frame := wire[virtioHdr:]
	hint, mss := int(le.Uint16(wire[2:])), int(le.Uint16(wire[4:]))
	start, off := int(le.Uint16(wire[6:])), int(le.Uint16(wire[8:]))
	switch wire[1] {
	case 0:
		if len(frame) > maxEthernet || hint != 0 || mss != 0 {
			return false
		}
		switch wire[0] {
		case 0:
			if start != 0 || off != 0 {
				return false
			}
		case needsCsum:
			if start < ethHdr || start+off+2 > len(frame) {
				return false
			}
			// CHECKSUM_PARTIAL includes the caller's seed. This is generic
			// across protocols (including UDP, IPv6 and tunneled packets).
			sum := ^checksum.Checksum(frame[start:], 0)
			if sum == 0 { // avoid the UDP "no checksum" sentinel
				sum = 0xffff
			}
			checksum.Put(frame[start+off:], sum)
		default:
			return false
		}
	case gsoTCPv4:
		tcpAt, headers := tcp4Layout(frame)
		if wire[0] != needsCsum || headers == 0 || hint != headers || start != tcpAt || off != 16 ||
			mss == 0 || headers-ethHdr+mss > 1500 || len(frame)-headers > mss*maxSegments {
			return false
		}
		s.tcpAt, s.headers, s.mss = tcpAt, headers, mss
	default:
		return false
	}
	s.frame = frame
	return true
}

// next writes one length-prefixed frame after a successful prepare.
func (s *txSegments) next(buf []byte) []byte {
	be := binary.BigEndian
	if s.mss == 0 {
		n := copy(buf[4:], s.frame)
		s.frame = nil
		be.PutUint32(buf, uint32(n))
		return buf[:4+n]
	}
	data := s.frame[s.headers+s.offset:]
	n := min(len(data), s.mss)
	frame := buf[4 : 4+s.headers+n]
	copy(frame, s.frame[:s.headers])
	copy(frame[s.headers:], data[:n])
	ip, tcp := frame[ethHdr:s.tcpAt], frame[s.tcpAt:]
	be.PutUint16(ip[4:], be.Uint16(ip[4:])+uint16(s.offset/s.mss))
	fixIPv4(ip, len(frame)-ethHdr)
	be.PutUint32(tcp[4:], be.Uint32(tcp[4:])+uint32(s.offset))
	if s.offset != 0 {
		tcp[13] &^= 0x80 // CWR only on the first segment
	}
	if n < len(data) {
		tcp[13] &^= 0x09 // PSH and FIN only on the final segment
	} else {
		s.frame = nil
	}
	checksum.Put(tcp[16:], 0)
	checksum.Put(tcp[16:], ^checksum.Checksum(tcp, tcp4Seed(ip, tcp)))
	s.offset += n
	be.PutUint32(buf, uint32(len(frame)))
	return buf[:4+len(frame)]
}

// GRO is deliberately narrower than TSO. Only full-checksum, unicast data
// with no IP options and either no TCP options or gVisor's canonical timestamp
// layout is eligible. Everything else retains its original bytes and ordering.
func groHeaders(frame []byte) int {
	tcpAt, headers := tcp4Layout(frame)
	if tcpAt != ethHdr+20 || len(frame) > ethHdr+1500 || frame[0]&1 != 0 || frame[6]&1 != 0 {
		return 0
	}
	ip, tcp := frame[ethHdr:tcpAt], frame[tcpAt:]
	if ip[8] == 0 || ip[12] == 0 || ip[12] >= 224 || ip[16] == 0 || ip[16] >= 224 {
		return 0
	}
	if tcp[12]&15 != 0 || (tcp[13] != 0x10 && tcp[13] != 0x18) || // ACK or ACK|PSH
		tcp[18] != 0 || tcp[19] != 0 || binary.BigEndian.Uint16(tcp) == 0 || binary.BigEndian.Uint16(tcp[2:]) == 0 {
		return 0
	}
	options := frame[tcpAt+20 : headers]
	if len(options) != 0 && (len(options) != 12 || !bytes.Equal(options[:4], []byte{1, 1, 8, 10})) {
		return 0
	}
	if checksum.Checksum(ip, 0) != 0xffff || checksum.Checksum(tcp, tcp4Seed(ip, tcp)) != 0xffff {
		return 0
	}
	return headers
}

const groPrefix = 4 + virtioHdr

// Keep one adjacent run per active flow. Each run owns its first header and
// payload: tap may reuse the caller's buffer immediately after Write returns.
type groRun struct {
	buf                       [4 + maxWire]byte
	size, headers, mss, count int
}

func (b *groRun) matches(frame []byte, headers int) bool {
	if headers == 0 || b.headers != headers || len(frame)-headers > b.mss || b.size+len(frame)-headers > len(b.buf) || b.count >= maxSegments {
		return false
	}
	be := binary.BigEndian
	first := b.buf[groPrefix:b.size]
	ip, nextIP := first[ethHdr:34], frame[ethHdr:34]
	tcp, nextTCP := first[34:], frame[34:]
	// Ignore total length, the checksums, and PSH on the final packet. IDs
	// must be consecutive, or zero on atomic (DF) datagrams emitted by gVisor.
	id, nextID := be.Uint16(ip[4:]), be.Uint16(nextIP[4:])
	return (nextID == id+uint16(b.count) || (id == 0 && nextID == 0 && ip[6] == 0x40)) &&
		be.Uint32(nextTCP[4:]) == be.Uint32(tcp[4:])+uint32(len(first)-headers) &&
		bytes.Equal(first[:16], frame[:16]) && bytes.Equal(ip[6:10], nextIP[6:10]) &&
		bytes.Equal(tcp[8:13], nextTCP[8:13]) &&
		bytes.Equal(tcp[14:16], nextTCP[14:16]) && bytes.Equal(first[54:headers], frame[54:headers])
}

// A small FIFO lets interleaved TCP streams share the same bounded hold
// interval. Never postpone a flush for new arrivals or allocate per flow.
type groBatch struct {
	runs        [4]groRun
	first, used int
}

func (q *groBatch) at(i int) *groRun {
	return &q.runs[(q.first+i)%len(q.runs)]
}

// IPv4 without options: the two addresses and ports are contiguous. Only
// the newest adjacent run for this exact tuple may be extended.
func (q *groBatch) find(frame []byte) int {
	for i := range q.used {
		if bytes.Equal(q.at(i).buf[groPrefix+26:groPrefix+38], frame[26:38]) {
			return i
		}
	}
	return q.used
}

func (q *groBatch) push(frame []byte, emit func([]byte) error) error {
	h := groHeaders(frame)
	i, flush := 0, 0
	if h == 0 {
		flush = q.used // control, malformed or non-TCP: global ordering barrier
	} else {
		i = q.find(frame)
		if i < q.used && !q.at(i).matches(frame, h) {
			flush = i + 1 // gap, changed options or capacity boundary
		} else if i == len(q.runs) {
			flush = 1 // full: evict only the oldest run
		}
	}
	if flush != 0 {
		if err := q.flushN(flush, emit); err != nil {
			return err
		}
		i = q.used
	}
	b := q.at(i)
	if b.count == 0 {
		q.used++
		clear(b.buf[4:groPrefix])
		b.size = groPrefix + copy(b.buf[groPrefix:], frame)
		b.headers, b.mss = h, len(frame)-h
	} else {
		b.size += copy(b.buf[b.size:], frame[h:])
		b.buf[groPrefix+34+13] = frame[34+13]
	}
	b.count++
	if h == 0 || frame[34+13]&0x08 != 0 || len(frame)-h < b.mss || b.size == len(b.buf) || b.count == maxSegments {
		return q.flushN(i+1, emit) // PSH or short tail: send now, in first-arrival order
	}
	return nil
}

func (q *groBatch) flush(emit func([]byte) error) error {
	return q.flushN(q.used, emit)
}

func (q *groBatch) flushN(n int, emit func([]byte) error) error {
	for range n {
		err := q.at(0).flush(emit)
		q.first = (q.first + 1) % len(q.runs)
		q.used--
		if err != nil {
			return err
		}
	}
	return nil
}

func (b *groRun) flush(emit func([]byte) error) error {
	if b.count > 1 {
		v := b.buf[4:groPrefix]
		v[0], v[1] = needsCsum, gsoTCPv4
		le := binary.LittleEndian
		le.PutUint16(v[2:], uint16(b.headers))
		le.PutUint16(v[4:], uint16(b.mss))
		le.PutUint16(v[6:], 34)
		le.PutUint16(v[8:], 16)
		ip, tcp := b.buf[groPrefix+ethHdr:groPrefix+34], b.buf[groPrefix+34:b.size]
		fixIPv4(ip, 20+len(tcp))
		checksum.Put(tcp[16:], tcp4Seed(ip, tcp)) // guest completes CHECKSUM_PARTIAL
	}
	binary.BigEndian.PutUint32(b.buf[:], uint32(b.size-4))
	err := emit(b.buf[:b.size])
	b.count = 0
	return err
}
