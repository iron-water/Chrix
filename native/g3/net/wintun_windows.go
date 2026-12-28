// SPDX-License-Identifier: GPL-2.0-or-later
//go:build windows

package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Official WHQL-signed wintun.dll L2<->L3 data plane for Tier 1B elevated sessions.
// Loaded ONLY from an Authenticode-verified path passed explicitly by an elevated Broker
// with --admin-opt-in. Handles local ARP and DHCP for 192.168.127.2/24 -> 192.168.127.1
// and forwards raw IPv4 packets directly into Windows kernel networking via WinTUN.
var (
	guestMAC = [6]byte{0x02, 0x00, 0x00, 0x00, 0x03, 0x01}
	gwMAC    = [6]byte{0x5a, 0x94, 0xef, 0xe4, 0x0c, 0xdd}
	gwIP     = [4]byte{192, 168, 127, 1}
	guestIP  = [4]byte{192, 168, 127, 2}
	dnsIP    = [4]byte{1, 1, 1, 1}
)

type winTunAPI struct {
	dll                *windows.LazyDLL
	createAdapter      *windows.LazyProc
	closeAdapter       *windows.LazyProc
	startSession       *windows.LazyProc
	endSession         *windows.LazyProc
	getReadWaitEvent   *windows.LazyProc
	receivePacket      *windows.LazyProc
	releaseRecvPacket  *windows.LazyProc
	allocateSendPacket *windows.LazyProc
	sendPacket         *windows.LazyProc
}

func loadWinTun(dllPath string) (*winTunAPI, error) {
	d := windows.NewLazyDLL(dllPath)
	if err := d.Load(); err != nil {
		return nil, fmt.Errorf("load wintun.dll: %w", err)
	}
	api := &winTunAPI{
		dll:                d,
		createAdapter:      d.NewProc("WintunCreateAdapter"),
		closeAdapter:       d.NewProc("WintunCloseAdapter"),
		startSession:       d.NewProc("WintunStartSession"),
		endSession:         d.NewProc("WintunEndSession"),
		getReadWaitEvent:   d.NewProc("WintunGetReadWaitEvent"),
		receivePacket:      d.NewProc("WintunReceivePacket"),
		releaseRecvPacket:  d.NewProc("WintunReleaseReceivePacket"),
		allocateSendPacket: d.NewProc("WintunAllocateSendPacket"),
		sendPacket:         d.NewProc("WintunSendPacket"),
	}
	for _, p := range []*windows.LazyProc{
		api.createAdapter, api.closeAdapter, api.startSession, api.endSession,
		api.getReadWaitEvent, api.receivePacket, api.releaseRecvPacket,
		api.allocateSendPacket, api.sendPacket,
	} {
		if err := p.Find(); err != nil {
			return nil, fmt.Errorf("wintun export missing: %w", err)
		}
	}
	return api, nil
}

func writeFramed(w io.Writer, mu *sync.Mutex, frame []byte) error {
	var buf [4 + 1518]byte
	binary.BigEndian.PutUint32(buf[:4], uint32(len(frame)))
	copy(buf[4:], frame)
	mu.Lock()
	_, err := w.Write(buf[:4+len(frame)])
	mu.Unlock()
	return err
}

func buildArpReply(req []byte) []byte {
	if len(req) < 42 {
		return nil
	}
	// ARP op 1 (request) for 192.168.127.1
	if binary.BigEndian.Uint16(req[20:22]) != 1 {
		return nil
	}
	if req[38] != gwIP[0] || req[39] != gwIP[1] || req[40] != gwIP[2] || req[41] != gwIP[3] {
		return nil
	}
	rep := make([]byte, 42)
	copy(rep[0:6], req[6:12])
	copy(rep[6:12], gwMAC[:])
	binary.BigEndian.PutUint16(rep[12:14], 0x0806)
	binary.BigEndian.PutUint16(rep[14:16], 1)      // Ethernet
	binary.BigEndian.PutUint16(rep[16:18], 0x0800) // IPv4
	rep[18] = 6
	rep[19] = 4
	binary.BigEndian.PutUint16(rep[20:22], 2) // Reply
	copy(rep[22:28], gwMAC[:])
	copy(rep[28:32], gwIP[:])
	copy(rep[32:38], req[22:28])
	copy(rep[38:42], req[28:32])
	return rep
}

func ipv4Checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func maybeHandleDhcp(frame []byte) []byte {
	if len(frame) < 14+20+8+240 {
		return nil
	}
	ip := frame[14:]
	ihl := int(ip[0]&0x0f) * 4
	if ihl < 20 || ip[9] != 17 || len(ip) < ihl+8+240 {
		return nil
	}
	udp := ip[ihl:]
	srcPort := binary.BigEndian.Uint16(udp[0:2])
	dstPort := binary.BigEndian.Uint16(udp[2:4])
	if srcPort != 68 || dstPort != 67 {
		return nil
	}
	bootp := udp[8:]
	if bootp[0] != 1 || len(bootp) < 240 {
		return nil
	}
	if bootp[236] != 99 || bootp[237] != 130 || bootp[238] != 83 || bootp[239] != 99 {
		return nil
	}
	var msgType byte
	for i := 240; i < len(bootp); {
		opt := bootp[i]
		if opt == 255 {
			break
		}
		if opt == 0 {
			i++
			continue
		}
		if i+1 >= len(bootp) {
			break
		}
		olen := int(bootp[i+1])
		if i+2+olen > len(bootp) {
			break
		}
		if opt == 53 && olen == 1 {
			msgType = bootp[i+2]
		}
		i += 2 + olen
	}
	var repType byte
	switch msgType {
	case 1: // DISCOVER -> OFFER
		repType = 2
	case 3: // REQUEST -> ACK
		repType = 5
	default:
		return nil
	}

	opts := []byte{
		53, 1, repType,
		54, 4, gwIP[0], gwIP[1], gwIP[2], gwIP[3],
		51, 4, 0, 1, 0x51, 0x80, // 86400s
		1, 4, 255, 255, 255, 0,
		3, 4, gwIP[0], gwIP[1], gwIP[2], gwIP[3],
		6, 4, dnsIP[0], dnsIP[1], dnsIP[2], dnsIP[3],
		255,
	}
	bootpLen := 240 + len(opts)
	if bootpLen < 300 {
		bootpLen = 300
	}
	totalLen := 14 + 20 + 8 + bootpLen
	out := make([]byte, totalLen)
	copy(out[0:6], guestMAC[:])
	copy(out[6:12], gwMAC[:])
	binary.BigEndian.PutUint16(out[12:14], 0x0800)

	oip := out[14 : 14+20]
	oip[0] = 0x45
	binary.BigEndian.PutUint16(oip[2:4], uint16(20+8+bootpLen))
	oip[8] = 64
	oip[9] = 17
	copy(oip[12:16], gwIP[:])
	copy(oip[16:20], guestIP[:])
	binary.BigEndian.PutUint16(oip[10:12], ipv4Checksum(oip))

	oudp := out[14+20 : 14+20+8]
	binary.BigEndian.PutUint16(oudp[0:2], 67)
	binary.BigEndian.PutUint16(oudp[2:4], 68)
	binary.BigEndian.PutUint16(oudp[4:6], uint16(8+bootpLen))

	ob := out[14+20+8:]
	ob[0] = 2 // BOOTREPLY
	ob[1] = 1
	ob[2] = 6
	copy(ob[4:8], bootp[4:8])     // xid
	copy(ob[16:20], guestIP[:])   // yiaddr
	copy(ob[20:24], gwIP[:])      // siaddr
	copy(ob[28:44], bootp[28:44]) // chaddr
	ob[236], ob[237], ob[238], ob[239] = 99, 130, 83, 99
	copy(ob[240:], opts)
	return out
}

func startForwardProxies(ctx context.Context, fw map[string]string) ([]io.Closer, error) {
	var closers []io.Closer
	for listenSpec, targetAddr := range fw {
		if len(listenSpec) > 4 && listenSpec[:4] == "udp:" {
			return closers, fmt.Errorf("UDP publication requires the user network")
		}
		ln, err := net.Listen("tcp4", listenSpec)
		if err != nil {
			return closers, err
		}
		closers = append(closers, ln)
		go func(l net.Listener, dst string) {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func(in net.Conn) {
					defer in.Close()
					out, err := (&net.Dialer{}).DialContext(ctx, "tcp4", dst)
					if err != nil {
						return
					}
					defer out.Close()
					go func() { _, _ = io.Copy(out, in); _ = out.Close() }()
					_, _ = io.Copy(in, out)
				}(c)
			}
		}(ln, targetAddr)
	}
	return closers, nil
}

func runWinTun(ctx context.Context, transport net.Conn, dllPath, adapterName string, fw map[string]string, shm bool) error {
	api, err := loadWinTun(dllPath)
	if err != nil {
		return err
	}
	namePtr, err := windows.UTF16PtrFromString(adapterName)
	if err != nil {
		return err
	}
	typePtr, err := windows.UTF16PtrFromString("Chrix")
	if err != nil {
		return err
	}
	adapter, _, e1 := api.createAdapter.Call(uintptr(unsafe.Pointer(namePtr)), uintptr(unsafe.Pointer(typePtr)), 0)
	if adapter == 0 {
		return fmt.Errorf("WintunCreateAdapter(%s) failed: %w", adapterName, e1)
	}
	defer api.closeAdapter.Call(adapter)

	const ringCapacity = 0x400000 // 4 MiB WinTUN kernel ring
	session, _, e2 := api.startSession.Call(adapter, ringCapacity)
	if session == 0 {
		return fmt.Errorf("WintunStartSession failed: %w", e2)
	}
	defer api.endSession.Call(session)

	readEvRaw, _, _ := api.getReadWaitEvent.Call(session)
	readEv := windows.Handle(readEvRaw)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	closers, err := startForwardProxies(ctx, fw)
	defer func() {
		for _, cl := range closers {
			_ = cl.Close()
		}
	}()

	if err != nil {
		return err
	}
	// The broker may still switch to the user stack until this handshake.
	if shm {
		writeShmReady()
	}
	fmt.Fprintf(os.Stderr, "[wintun] adapter=%s ready=true\n", adapterName)

	var writeMu sync.Mutex
	errCh := make(chan error, 2)

	// Host -> Guest (WinTUN L3 IPv4 -> Ethernet L2 -> transport)
	go func() {
		framed := make([]byte, 4+14+1504)
		eth := framed[4:]
		copy(eth[0:6], guestMAC[:])
		copy(eth[6:12], gwMAC[:])
		binary.BigEndian.PutUint16(eth[12:14], 0x0800)
		for {
			select {
			case <-ctx.Done():
				errCh <- nil
				return
			default:
			}
			var pktSize uint32
			pktPtr, _, errNo := api.receivePacket.Call(session, uintptr(unsafe.Pointer(&pktSize)))
			if pktPtr != 0 {
				if pktSize >= 20 && pktSize <= 1504 {
					src := unsafe.Slice((*byte)(unsafe.Pointer(pktPtr)), pktSize)
					if (src[0] >> 4) == 4 {
						frameLen := 14 + pktSize
						binary.BigEndian.PutUint32(framed[:4], frameLen)
						copy(eth[14:frameLen], src)
						writeMu.Lock()
						_, err := transport.Write(framed[:4+frameLen])
						writeMu.Unlock()
						if err != nil {
							api.releaseRecvPacket.Call(session, pktPtr)
							errCh <- err
							return
						}
					}
				}
				api.releaseRecvPacket.Call(session, pktPtr)
				continue
			}
			if errNo == windows.ERROR_NO_MORE_ITEMS {
				_, _ = windows.WaitForSingleObject(readEv, 25)
				continue
			}
			errCh <- fmt.Errorf("WintunReceivePacket: %w", errNo)
			return
		}
	}()

	// Guest -> Host (transport L2 Ethernet -> ARP/DHCP or WinTUN L3 IPv4)
	go func() {
		br := bufio.NewReaderSize(transport, 128*1024)
		var hdr [4]byte
		buf := make([]byte, 1536)
		for {
			if _, err := io.ReadFull(br, hdr[:]); err != nil {
				errCh <- err
				return
			}
			n := binary.BigEndian.Uint32(hdr[:])
			if n < 14 || n > 1518 {
				errCh <- fmt.Errorf("bad frame length %d", n)
				return
			}
			frame := buf[:n]
			if _, err := io.ReadFull(br, frame); err != nil {
				errCh <- err
				return
			}
			etherType := binary.BigEndian.Uint16(frame[12:14])
			if etherType == 0x0806 {
				if rep := buildArpReply(frame); rep != nil {
					_ = writeFramed(transport, &writeMu, rep)
				}
				continue
			}
			if etherType != 0x0800 || len(frame) < 34 {
				continue
			}
			if rep := maybeHandleDhcp(frame); rep != nil {
				_ = writeFramed(transport, &writeMu, rep)
				continue
			}
			ipPkt := frame[14:]
			outPtr, _, _ := api.allocateSendPacket.Call(session, uintptr(len(ipPkt)))
			if outPtr != 0 {
				dst := unsafe.Slice((*byte)(unsafe.Pointer(outPtr)), len(ipPkt))
				copy(dst, ipPkt)
				api.sendPacket.Call(session, outPtr)
			}
		}
	}()

	err = <-errCh
	cancel()
	if err == io.EOF {
		return nil
	}
	return err
}
