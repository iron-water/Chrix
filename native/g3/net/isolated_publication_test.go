// SPDX-License-Identifier: GPL-2.0-or-later
package main

import (
	"context"
	"errors"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestIsolatedPublicationFencesFirstAttempt(t *testing.T) {
	for _, protocol := range []string{"tcp", "udp"} {
		t.Run(protocol, func(t *testing.T) {
			attempt := make(chan struct{}, 1)
			set := newLivePortSet(func(context.Context, portBinding, net.Addr) (net.Conn, error) {
				attempt <- struct{}{}
				return nil, errors.New("fixture guest does not accept connections")
			}, nil)
			defer set.close()
			bind := portBinding{protocol, "127.0.0.1", testCandidate(t, protocol), 8080}
			expectPortStatus(t, set, portCommand{Op: "reserve", ID: idA, Binding: bind}, "ok")
			expectPortStatus(t, set, portCommand{Op: "isolated-commit", ID: idB, IDs: []string{idA}}, "ok")
			fence := expectPortStatus(t, set, portCommand{Op: "isolated-freeze", ID: idB}, "ok")
			client, err := net.DialTimeout(protocol+"4", net.JoinHostPort(bind.HostAddress, strconv.Itoa(int(bind.HostPort))), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if protocol == "udp" {
				if _, err := client.Write([]byte("held")); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-attempt:
				t.Fatal("guest dial started before thaw")
			case <-time.After(50 * time.Millisecond):
			}
			expectPortStatus(t, set, portCommand{Op: "isolated-check", ID: idB, Generation: fence.Generation}, "ok")
			expectPortStatus(t, set, portCommand{Op: "isolated-thaw", ID: idB, Generation: fence.Generation}, "ok")
			select {
			case <-attempt:
			case <-time.After(time.Second):
				t.Fatal("no guest dial after thaw")
			}
			expectPortStatus(t, set, portCommand{Op: "isolated-freeze", ID: idB}, "conflict")
			expectPortStatus(t, set, portCommand{Op: "remove", ID: idA}, "ok")
			expectPortStatus(t, set, portCommand{Op: "isolated-check", ID: idB, Generation: fence.Generation}, "notFound")
		})
	}
}
