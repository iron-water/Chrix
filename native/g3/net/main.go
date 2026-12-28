// SPDX-License-Identifier: GPL-2.0-or-later
// IPv4 user-mode network helper. Packet transport is private parent/child stdio or SHM.
// Never listen for administration, open a TAP, change a route, or configure the Windows firewall.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/containers/gvisor-tap-vsock/pkg/types"
	"github.com/containers/gvisor-tap-vsock/pkg/virtualnetwork"
)

type pipe struct {
	r io.Reader
	w io.Writer
}
func (p pipe) Read(b []byte) (int,error) { return p.r.Read(b) }
func (p pipe) Write(b []byte) (int,error) { return p.w.Write(b) }
func (pipe) Close() error { return nil }
func (pipe) LocalAddr() net.Addr { return &net.UnixAddr{Name:"chrix-parent",Net:"stdio"} }
func (pipe) RemoteAddr() net.Addr { return &net.UnixAddr{Name:"chrix-worker",Net:"stdio"} }
func (pipe) SetDeadline(time.Time) error { return nil }
func (pipe) SetReadDeadline(time.Time) error { return nil }
func (pipe) SetWriteDeadline(time.Time) error { return nil }

func run() error {
	fast := false
	shmTag := ""
	winTunDll := ""
	winTunAdapter := ""
	portControl := ""
	egressProxyPort := uint16(0)
	egressBlockDirect := false
	args := os.Args[1:]
	for len(args) > 0 {
		switch {
		case args[0] == "--fast":
			fast = true
			args = args[1:]
		case args[0] == "--shm-ring" && len(args) >= 2:
			shmTag = args[1]
			args = args[2:]
		case args[0] == "--wintun-dll" && len(args) >= 2:
			winTunDll = args[1]
			args = args[2:]
		case args[0] == "--wintun-adapter" && len(args) >= 2:
			winTunAdapter = args[1]
			args = args[2:]
		case args[0] == "--port-control" && len(args) >= 2 && portControl == "":
			portControl = args[1]
			if portControl == "" {
				return errors.New("empty port-control name")
			}
			args = args[2:]
		case args[0] == "--egress-proxy-port" && len(args) >= 2:
			p, err := strconv.ParseUint(args[1], 10, 16)
			if err != nil || p == 0 {
				return fmt.Errorf("invalid --egress-proxy-port")
			}
			egressProxyPort = uint16(p)
			args = args[2:]
		case args[0] == "--egress-block-direct":
			egressBlockDirect = true
			args = args[1:]
		default:
			goto doneFlags
		}
	}
doneFlags:
	if egressBlockDirect && egressProxyPort == 0 {
		return fmt.Errorf("--egress-block-direct requires --egress-proxy-port")
	}
	if portControl != "" && (winTunDll != "" || len(args) != 0) {
		return errors.New("managed ports cannot be mixed with WinTUN or legacy listeners")
	}
	fw:=map[string]string{}
	for _,s:=range args { // hostIP:hostPort=guestPort; an explicit unicast binding, never a wildcard/broadcast/multicast
		proto:="";if strings.HasPrefix(s,"udp:"){proto="udp:";s=strings.TrimPrefix(s,"udp:")}
		parts:=strings.SplitN(s,"=",2);if len(parts)!=2{return fmt.Errorf("invalid port publication")}
		h,p,e:=net.SplitHostPort(parts[0])
		ip4:=net.ParseIP(h).To4()
		if e!=nil||ip4==nil{return fmt.Errorf("IPv4 listen address required")}
		if ip4.IsUnspecified()||ip4[0]==0||ip4.Equal(net.IPv4bcast)||ip4.IsMulticast(){return fmt.Errorf("wildcard, broadcast, or multicast listen address is disallowed: %s",h)}
		hp,e:=strconv.ParseUint(p,10,16);gp,f:=strconv.ParseUint(parts[1],10,16);if e!=nil||f!=nil||hp==0||gp==0{return fmt.Errorf("invalid port")}
		fw[proto+net.JoinHostPort(ip4.String(),strconv.Itoa(int(hp)))]=net.JoinHostPort("192.168.127.2",strconv.Itoa(int(gp)))
	}
	var transport net.Conn
	if shmTag != "" {
		ring, err := openShmRing(shmTag)
		if err != nil {
			return err
		}
		defer ring.Close()
		// Use the original command line so either endpoint can still run v1.
		if fast && winTunDll == "" && winTunAdapter == "" {
			ring.negotiateGSO()
		}
		transport = ring
	} else if fast {
		transport = pipe{r: bufio.NewReaderSize(os.Stdin, 256*1024), w: os.Stdout}
	} else {
		transport = pipe{r: os.Stdin, w: os.Stdout}
	}
	if winTunDll != "" {
		if egressBlockDirect {
			return fmt.Errorf("--egress-block-direct cannot be combined with --net-wintun")
		}
		if winTunAdapter == "" {
			winTunAdapter = "ChrixTun"
		}
		return runWinTun(context.Background(), transport, winTunDll, winTunAdapter, fw, shmTag != "")
	}
	var strictFilter *egressFilterConn
	if egressBlockDirect {
		strictFilter = newEgressFilterConn(transport, egressProxyPort, fw)
		transport = strictFilter
	}
	inFlight := 32
	if fast || shmTag != "" {
		inFlight = 256
	}
	config:=types.Configuration{MTU:1500,Subnet:"192.168.127.0/24",GatewayIP:"192.168.127.1",GatewayMacAddress:"5a:94:ef:e4:0c:dd",DHCPStaticLeases:map[string]string{"192.168.127.2":"02:00:00:00:03:01"},GatewayVirtualIPs:[]string{"192.168.127.254"},NAT:map[string]string{"192.168.127.254":"127.0.0.1"},Forwards:fw,TCPMaxInFlight:inFlight,TCPConnectTimeout:10}
	config.DNS=[]types.Zone{{Name:"chrix.internal.",Protected:true,Records:[]types.Record{{Name:"host",IP:net.IPv4(192,168,127,254)}}}}
	if portControl != "" {
		err := runLiveNetwork(portControl, config, transport, strictFilter, shmTag != "")
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	v,err:=virtualnetwork.New(&config);if err!=nil{return err};defer v.Close()
	if shmTag != "" {
		// Signal Broker only after virtualnetwork + all explicit forward listeners are bound cleanly (fail-closed on bind error).
		fmt.Fprintln(os.Stdout, "SHM_READY")
	}
	if err := v.AcceptQemu(context.Background(), transport); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}
func writeShmReady() { fmt.Fprintln(os.Stdout, "SHM_READY") }
func main(){if err:=run();err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(1)}}
