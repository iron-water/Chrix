// SPDX-License-Identifier: GPL-2.0-or-later
// Guest-only BuildKit bridge. The authenticated Python guest dispatcher supplies
// an already-connected private socket on fd 3 and session metadata on stdin.
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"time"

	control "github.com/moby/buildkit/api/services/control"
	"golang.org/x/net/http2"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const (
	artifactData  = 1
	artifactStart = 2
	exit          = 3
	ready         = 4
	data          = 5
	end           = 6
	commit        = 7
	blockSize     = 32 << 10
	maxFrame      = 64 << 10
	maxMessage    = 16 << 20
	platform      = "linux/" + runtime.GOARCH
	buildkitSock  = "/run/buildkit/buildkitd.sock"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 2 {
		return errors.New("expected probe, control or session")
	}
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		return errors.New("unsupported isolated BuildKit guest architecture")
	}
	backend, err := grpc.NewClient("unix://"+buildkitSock,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxMessage), grpc.MaxCallSendMsgSize(maxMessage)))
	if err != nil {
		return err
	}
	defer backend.Close()
	api := control.NewControlClient(backend)
	if os.Args[1] == "probe" {
		return probe(api)
	}
	file := os.NewFile(3, "private-buildkit-stream")
	peer, err := net.FileConn(file)
	file.Close()
	if err != nil {
		return err
	}
	defer peer.Close()
	wire := &bridgeWire{Conn: peer}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	switch os.Args[1] {
	case "control":
		err = serveControl(ctx, wire, backend)
	case "session":
		err = serveSession(ctx, wire, api)
	default:
		return errors.New("expected probe, control or session")
	}
	var result [4]byte
	if err != nil {
		result[3] = byte(status.Code(err))
	}
	_ = wire.send(exit, result[:])
	return err
}

func probe(api control.ControlClient) error {
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	workers, err := api.ListWorkers(ctx, &control.ListWorkersRequest{}, grpc.WaitForReady(true))
	if err != nil {
		return err
	}
	if len(workers.Record) != 1 {
		return errors.New("expected one private BuildKit worker")
	}
	worker := workers.Record[0]
	if worker.ID == "" || worker.Labels["org.mobyproject.buildkit.worker.executor"] != "containerd" ||
		worker.Labels["org.mobyproject.buildkit.worker.snapshotter"] != "overlayfs" {
		return errors.New("unexpected private BuildKit worker configuration")
	}
	if runtime.GOARCH == "arm64" {
		native := false
		for _, candidate := range worker.Platforms {
			if candidate != nil && candidate.OS == "linux" && candidate.Architecture == runtime.GOARCH && (candidate.Variant == "" || candidate.Variant == "v8") {
				native = true
				break
			}
		}
		if !native {
			return errors.New("BuildKit does not advertise its native ARM64 worker platform")
		}
	}
	info, err := api.Info(ctx, &control.InfoRequest{})
	if err != nil {
		return err
	}
	version := info.GetBuildkitVersion()
	if version.GetVersion() == "" || version.GetRevision() == "" {
		return errors.New("BuildKit did not report its server identity")
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]string{
		"version": version.Version, "revision": version.Revision, "worker": worker.ID,
	})
}

type bridgeWire struct {
	net.Conn
	mu sync.Mutex
}

func (w *bridgeWire) send(kind byte, payload []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	var header [5]byte
	header[0] = kind
	binary.BigEndian.PutUint32(header[1:], uint32(len(payload)))
	if _, err := w.Conn.Write(header[:]); err != nil {
		return err
	}
	if len(payload) != 0 {
		_, err := w.Conn.Write(payload)
		return err
	}
	return nil
}

func (w *bridgeWire) receive() (byte, []byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(w, header[:]); err != nil {
		return 0, nil, err
	}
	size := binary.BigEndian.Uint32(header[1:])
	if size > maxFrame {
		return 0, nil, errors.New("oversize private BuildKit frame")
	}
	payload := make([]byte, size)
	_, err := io.ReadFull(w, payload)
	return header[0], payload, err
}

func (w *bridgeWire) pumpInput(forward func([]byte) error, halfClose func() error, ack chan<- []byte) error {
	ended := false
	for {
		kind, payload, err := w.receive()
		if err != nil {
			return err
		}
		switch {
		case kind == data && !ended && len(payload) > 0:
			if err := forward(payload); err != nil {
				return err
			}
		case kind == end && !ended && len(payload) == 0:
			if err := halfClose(); err != nil {
				return err
			}
			if ack == nil {
				return nil
			}
			ended = true
		case kind == commit && ack != nil:
			select {
			case ack <- payload:
			default:
				return errors.New("unexpected private BuildKit commit reply")
			}
		default:
			return errors.New("unexpected private BuildKit input frame")
		}
	}
}

// The outer HTTP upgrade is handled by chrixd. This connection starts with the
// HTTP/2 preface over a private socket pair. There is no guest TCP API listener.
func serveControl(ctx context.Context, wire *bridgeWire, backend *grpc.ClientConn) error {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	open := func(fd int) (*net.UnixConn, error) {
		file := os.NewFile(uintptr(fd), "buildkit-h2c")
		defer file.Close()
		conn, err := net.FileConn(file)
		if err != nil {
			return nil, err
		}
		return conn.(*net.UnixConn), nil
	}
	transport, err := open(fds[0])
	if err != nil {
		unix.Close(fds[1])
		return err
	}
	defer transport.Close()
	serverConn, err := open(fds[1])
	if err != nil {
		return err
	}
	defer serverConn.Close()
	proxy := &controlProxy{backend: backend, wire: wire, committed: make(chan []byte, 1)}
	server := grpc.NewServer(grpc.ForceServerCodec(rawCodec{}), grpc.UnknownServiceHandler(proxy.handle),
		grpc.MaxRecvMsgSize(maxMessage), grpc.MaxSendMsgSize(maxMessage), grpc.MaxConcurrentStreams(64))
	defer server.Stop()
	if err := wire.send(ready, nil); err != nil {
		return err
	}
	go (&http2.Server{MaxConcurrentStreams: 64}).ServeConn(serverConn, &http2.ServeConnOpts{Context: ctx, Handler: server})
	result := make(chan error, 2)
	go func() {
		result <- wire.pumpInput(func(bytes []byte) error { _, err := transport.Write(bytes); return err },
			transport.CloseWrite, proxy.committed)
	}()
	go func() {
		buffer := make([]byte, blockSize)
		for {
			n, err := transport.Read(buffer)
			if n > 0 {
				if e := wire.send(data, buffer[:n]); e != nil {
					result <- e
					return
				}
			}
			if err != nil {
				result <- err
				return
			}
		}
	}()
	err = <-result
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func serveSession(ctx context.Context, wire *bridgeWire, api control.ControlClient) error {
	var headers map[string][]string
	if err := json.NewDecoder(io.LimitReader(os.Stdin, maxFrame)).Decode(&headers); err != nil {
		return err
	}
	md := metadata.MD{}
	for key, values := range headers {
		md.Append(key, values...)
	}
	ctx, cancel := context.WithCancel(metadata.NewOutgoingContext(ctx, md))
	defer cancel()
	stream, err := api.Session(ctx, grpc.WaitForReady(true))
	if err != nil {
		return err
	}
	if err := wire.send(ready, nil); err != nil {
		return err
	}
	go func() {
		err := wire.pumpInput(func(bytes []byte) error { return stream.Send(&control.BytesMessage{Data: bytes}) },
			stream.CloseSend, nil)
		if err != nil {
			cancel()
		}
	}()
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		for offset := 0; offset < len(msg.Data); offset += blockSize {
			if err := wire.send(data, msg.Data[offset:min(offset+blockSize, len(msg.Data))]); err != nil {
				return err
			}
		}
	}
}
