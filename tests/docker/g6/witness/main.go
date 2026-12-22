// SPDX-License-Identifier: GPL-2.0-or-later
// G6 Ryuk witness: start one stock Testcontainers busybox container and one
// session-labelled volume, print their IDs, then exit without cleanup.
// The real Ryuk reaper (not this program) must retire both session resources.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/docker/docker/api/types/volume"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

type receipt struct {
	ContainerID string `json:"containerId"`
	SessionID   string `json:"sessionId"`
	Volume      string `json:"volume"`
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "ryuk-witness: "+format+"\n", args...)
	os.Exit(1)
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	ctr, err := testcontainers.Run(ctx, "busybox:1.38.0",
		testcontainers.WithCmd("sh", "-c", "echo started; exec sleep 600"),
		testcontainers.WithWaitStrategy(wait.ForLog("started").WithStartupTimeout(60*time.Second)),
	)
	if err != nil {
		fail("start stock container: %v", err)
	}
	session := ctr.SessionID()
	cli, err := testcontainers.NewDockerClientWithOpts(ctx)
	if err != nil {
		fail("docker client: %v", err)
	}
	volumeName := "g6-session-volume-" + session[:12]
	if _, err := cli.VolumeCreate(ctx, volume.CreateOptions{Name: volumeName, Labels: testcontainers.GenericLabels()}); err != nil {
		fail("session volume: %v", err)
	}
	// Deliberately skip Terminate/cleanup: process exit closes the Ryuk
	// connection and the real Ryuk must retire the labelled session resources.
	encoded, err := json.Marshal(receipt{ContainerID: ctr.GetContainerID(), SessionID: session, Volume: volumeName})
	if err != nil {
		fail("encode receipt: %v", err)
	}
	fmt.Println(string(encoded))
	os.Exit(0)
}
