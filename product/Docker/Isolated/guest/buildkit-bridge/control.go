// SPDX-License-Identifier: GPL-2.0-or-later
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	control "github.com/moby/buildkit/api/services/control"
	"github.com/moby/buildkit/client/buildid"
	"github.com/moby/buildkit/exporter/containerimage/exptypes"
	gateway "github.com/moby/buildkit/frontend/gateway/pb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	controlService   = "/moby.buildkit.v1.Control/"
	gatewayService   = "/moby.buildkit.v1.frontend.LLBBridge/"
	exportNamespace  = "chrix-isolated-buildkit"
	maxArchiveLength = 4 << 30
	buildRoot        = "/var/lib/chrix-isolated"
)

type rawMessage []byte

type rawCodec struct{}

func (rawCodec) Name() string                        { return "proto" }
func (rawCodec) Marshal(message any) ([]byte, error) { return *message.(*rawMessage), nil }
func (rawCodec) Unmarshal(data []byte, message any) error {
	*message.(*rawMessage) = append(rawMessage(nil), data...)
	return nil
}

type controlProxy struct {
	backend    *grpc.ClientConn
	wire       *bridgeWire
	artifactMu sync.Mutex
	committed  chan []byte
}

func (p *controlProxy) handle(_ any, stream grpc.ServerStream) error {
	method, _ := grpc.MethodFromServerStream(stream)
	ctx := stream.Context()
	var request rawMessage
	if err := stream.RecvMsg(&request); err != nil {
		return err
	}
	switch method {
	case controlService + "Solve":
		return p.solve(ctx, stream, request)
	case controlService + "Status", controlService + "ListenBuildHistory":
		return p.relayStream(ctx, method, stream, &request)
	case controlService + "Info", controlService + "ListWorkers", controlService + "DiskUsage":
	case gatewayService + "Ping", gatewayService + "Solve", gatewayService + "Return", gatewayService + "Inputs",
		gatewayService + "ResolveImageConfig", gatewayService + "ResolveSourceMeta", gatewayService + "ReadFile",
		gatewayService + "ReadDir", gatewayService + "StatFile", gatewayService + "Evaluate":
		if id := buildid.FromIncomingContext(ctx); id != "" {
			ctx = buildid.AppendToOutgoingContext(ctx, id)
		}
		if method == gatewayService+"Solve" {
			var input gateway.SolveRequest
			if err := proto.Unmarshal(request, &input); err != nil {
				return status.Error(codes.InvalidArgument, "invalid gateway Solve request")
			}
			if err := localContext(input.Frontend, input.FrontendOpt); err != nil {
				return err
			}
		}
	default:
		return status.Error(codes.Unimplemented, "BuildKit operation unavailable in the isolated endpoint")
	}
	var response rawMessage
	var header, trailer metadata.MD
	err := p.backend.Invoke(ctx, method, &request, &response, grpc.ForceCodec(rawCodec{}), grpc.Header(&header), grpc.Trailer(&trailer))
	stream.SetTrailer(trailer)
	if err != nil {
		return err
	}
	if err := stream.SetHeader(header); err != nil {
		return err
	}
	return stream.SendMsg(&response)
}

func (p *controlProxy) relayStream(ctx context.Context, method string, target grpc.ServerStream, request *rawMessage) error {
	upstream, err := p.backend.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true}, method, grpc.ForceCodec(rawCodec{}))
	if err != nil {
		return err
	}
	if err := upstream.SendMsg(request); err != nil {
		return err
	}
	if err := upstream.CloseSend(); err != nil {
		return err
	}
	if header, err := upstream.Header(); err == nil {
		if err := target.SetHeader(header); err != nil {
			return err
		}
	}
	defer func() { target.SetTrailer(upstream.Trailer()) }()
	for {
		var message rawMessage
		err := upstream.RecvMsg(&message)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := target.SendMsg(&message); err != nil {
			return err
		}
	}
}

func localContext(frontend string, options map[string]string) error {
	if frontend != "" && frontend != "dockerfile.v0" {
		return status.Error(codes.Unimplemented, "isolated build requires the Dockerfile frontend")
	}
	for name, value := range options {
		if (name == "context" || strings.HasPrefix(name, "context:")) && value != "" &&
			!strings.HasPrefix(value, "local:") && !strings.HasPrefix(value, "input:") && !strings.HasPrefix(value, "docker-image:") {
			return status.Error(codes.Unimplemented, "remote build contexts are unavailable")
		}
	}
	if value := options["platform"]; value != "" && value != platform && !(platform == "linux/arm64" && value == "linux/arm64/v8") {
		return status.Error(codes.Unimplemented, "build platform unavailable in the isolated worker")
	}
	return nil
}

func isolatedExporter(request *control.SolveRequest, image string) ([]string, bool, error) {
	exports := request.Exporters
	if len(exports) == 0 && request.ExporterDeprecated != "" {
		exports = []*control.Exporter{{Type: request.ExporterDeprecated, Attrs: request.ExporterAttrsDeprecated}}
	}
	cache := request.Cache
	if len(request.Entitlements) != 0 || request.ProxyNetwork || request.EnableSessionExporter ||
		(cache != nil && (len(cache.Exports) != 0 || len(cache.Imports) != 0 || cache.ExportRefDeprecated != "" || len(cache.ImportRefsDeprecated) != 0)) {
		return nil, false, status.Error(codes.Unimplemented, "external cache, session exporters and explicit entitlements are unavailable")
	}
	if len(exports) == 0 {
		return nil, false, nil
	}
	if len(exports) != 1 || exports[0] == nil || (exports[0].Type != "moby" && exports[0].Type != "image") {
		return nil, false, status.Error(codes.Unimplemented, "isolated BuildKit supports one locally imported image output")
	}
	attrs := exports[0].Attrs
	for key, value := range attrs {
		switch key {
		case "name", "prefer-image-digest", "oci-artifact", "source-date-epoch":
		case "push", "push-by-digest", "registry.insecure", "unpack":
			if value != "false" {
				return nil, false, status.Error(codes.Unimplemented, "isolated BuildKit image output stays local")
			}
		default:
			return nil, false, status.Error(codes.Unimplemented, "unsupported isolated image export option: "+key)
		}
	}
	names := []string{}
	if value := attrs["name"]; value != "" {
		names = strings.Split(value, ",")
		if len(names) > 64 || len(value) > blockSize {
			return nil, false, status.Error(codes.InvalidArgument, "too many isolated image tags")
		}
		for _, name := range names {
			if name == "" || strings.Contains(name, "@") {
				return nil, false, status.Error(codes.InvalidArgument, "invalid isolated image tag")
			}
		}
	}
	output := map[string]string{"name": image, "oci-mediatypes": "true", "compression": "gzip"}
	if value, ok := attrs["source-date-epoch"]; ok {
		output["source-date-epoch"] = value
	}
	request.ExporterDeprecated = ""
	request.ExporterAttrsDeprecated = nil
	request.Exporters = []*control.Exporter{{Type: "image", Attrs: output}}
	return names, true, nil
}

func (p *controlProxy) solve(ctx context.Context, stream grpc.ServerStream, raw rawMessage) error {
	ctx, cancel := context.WithTimeout(ctx, 18*time.Minute)
	defer cancel()
	var request control.SolveRequest
	if err := proto.Unmarshal(raw, &request); err != nil {
		return status.Error(codes.InvalidArgument, "invalid BuildKit Solve request")
	}
	if err := localContext(request.Frontend, request.FrontendAttrs); err != nil {
		return err
	}
	// Use a fresh containerd reference for every Solve, independent of tag and
	// ref values supplied by a client or of overlapping Windows connections.
	id, err := os.MkdirTemp(buildRoot, "bridge-")
	if err != nil {
		return status.Error(codes.Internal, "unable to stage BuildKit image")
	}
	defer os.RemoveAll(id)
	guestName := "chrix.local/isolated/build/" + filepath.Base(id) + ":staged"
	names, exporting, err := isolatedExporter(&request, guestName)
	if err != nil {
		return err
	}
	if exporting {
		defer func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = ctr(cleanup, "rm", guestName).Run()
		}()
	}
	response, err := control.NewControlClient(p.backend).Solve(ctx, &request)
	if err != nil {
		return err
	}
	if exporting {
		archive := filepath.Join(id, "image.tar")
		if err := ctr(ctx, "export", "--local", "--skip-manifest-json", "--platform", platform, archive, guestName).Run(); err != nil {
			return status.Error(codes.Internal, "BuildKit did not export the staged image")
		}
		image, err := p.publish(ctx, archive, names)
		if err != nil {
			return status.Error(codes.Internal, "isolated image store rejected the BuildKit result")
		}
		if response.ExporterResponse == nil {
			response.ExporterResponse = make(map[string]string)
		}
		if response.ExporterResponse[exptypes.ExporterImageDigestKey] != image.Manifest {
			delete(response.ExporterResponse, exptypes.ExporterImageDescriptorKey)
		}
		response.ExporterResponse[exptypes.ExporterImageDigestKey] = image.Manifest
		response.ExporterResponse[exptypes.ExporterImageConfigDigestKey] = image.Config
		response.ExporterResponse[exptypes.ExporterImageNameKey] = strings.Join(names, ",")
	}
	bytes, err := proto.Marshal(response)
	if err != nil {
		return err
	}
	message := rawMessage(bytes)
	return stream.SendMsg(&message)
}

func ctr(ctx context.Context, args ...string) *exec.Cmd {
	command := []string{"--address", "/run/containerd/containerd.sock", "--namespace", exportNamespace, "images"}
	return exec.CommandContext(ctx, "/usr/bin/ctr", append(command, args...)...)
}

type imageIdentity struct {
	Manifest string `json:"manifest"`
	Config   string `json:"config"`
}

func (p *controlProxy) publish(ctx context.Context, path string, tags []string) (imageIdentity, error) {
	var image imageIdentity
	file, err := os.Open(path)
	if err != nil {
		return image, err
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil || stat.Size() == 0 || stat.Size() > maxArchiveLength {
		return image, errors.New("invalid private BuildKit image length")
	}
	p.artifactMu.Lock()
	defer p.artifactMu.Unlock()
	if err := ctx.Err(); err != nil {
		return image, err
	}
	names, err := json.Marshal(tags)
	if err != nil || len(names) > maxFrame {
		return image, errors.New("invalid private BuildKit image names")
	}
	// Once transfer starts, a canceled transfer retires this bridge. A later
	// solve must never accidentally consume the canceled transfer's reply.
	dealt := false
	defer func() {
		if !dealt {
			_ = p.wire.Close()
		}
	}()
	if err := p.wire.send(artifactStart, names); err != nil {
		return image, err
	}
	block := make([]byte, blockSize)
	for {
		n, err := file.Read(block)
		if n > 0 {
			if err := ctx.Err(); err != nil {
				return image, err
			}
			if err := p.wire.send(artifactData, block[:n]); err != nil {
				return image, err
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return image, err
		}
	}
	if err := p.wire.send(end, nil); err != nil {
		return image, err
	}
	select {
	case reply := <-p.committed:
		dealt = true
		if err := json.Unmarshal(reply, &image); err != nil || !sha256ID(image.Manifest) || !sha256ID(image.Config) {
			return imageIdentity{}, errors.New("image publication was not acknowledged")
		}
		return image, nil
	case <-ctx.Done():
		return image, ctx.Err()
	}
}

func sha256ID(value string) bool {
	if len(value) != 71 || !strings.HasPrefix(value, "sha256:") || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value[7:])
	return err == nil
}
