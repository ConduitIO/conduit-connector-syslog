// Copyright © 2026 Meroxa, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package syslog

import (
	"context"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestSource_RefusesUDPWhenOverflowUnobservable: where the kernel cannot
// report socket buffer drops, Open refuses UDP. The platform check is forced
// to "unobservable", so this runs (and kills the guard's mutant) on Linux too.
func TestSource_RefusesUDPWhenOverflowUnobservable(t *testing.T) {
	prev := udpOverflowObservable
	udpOverflowObservable = func() bool { return false }
	t.Cleanup(func() { udpOverflowObservable = prev })
	ctx := context.Background()
	_, src, err := parse(ctx, baseConfig(map[string]string{"transport": "udp", "listen.addr": "127.0.0.1:0"}))
	if err != nil {
		t.Fatal(err)
	}
	err = src.Open(ctx, nil)
	_ = src.Teardown(ctx)
	wantCode(t, err, CodeUDPOverflowUnobservable)
}

// TestSource_UDPOverflowObservability: off Linux UDP is refused; on Linux the
// kernel's drops are counted.
func TestSource_UDPOverflowObservability(t *testing.T) {
	if runtime.GOOS != "linux" {
		ctx := context.Background()
		_, src, err := parse(ctx, baseConfig(map[string]string{"transport": "udp"}))
		if err != nil {
			t.Fatal(err)
		}
		wantCode(t, src.Open(ctx, nil), CodeUDPOverflowUnobservable)
		_ = src.Teardown(ctx)
		return
	}
	h := open(t, map[string]string{"transport": "udp", "maxInFlight": "1", "udp.readBufferBytes": "4096"})
	c, err := net.Dial("udp", h.inner.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// The pipeline does not read: one record waits, the reader blocks, the
	// socket buffer fills and the kernel drops.
	payload := "<13>1 - - - - - - " + strings.Repeat("x", 400)
	for i := 0; i < 2000; i++ {
		_, _ = c.Write([]byte(payload))
	}
	deadline := time.Now().Add(10 * time.Second)
	for h.inner.UDPSocketOverflow() == 0 && time.Now().Before(deadline) {
		for _, r := range h.read(1) {
			if err := h.src.Ack(h.ctx, r.Position); err != nil {
				t.Fatal(err)
			}
		}
		// keep a datagram coming so the kernel reports the count
		_, _ = c.Write([]byte(payload))
	}
	if h.inner.UDPSocketOverflow() == 0 {
		t.Fatal("no socket overflow counted although the buffer overflowed")
	}
}

func TestSource_UDPDatagrams(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("UDP is refused off Linux (TestSource_UDPOverflowObservability)")
	}
	h := open(t, map[string]string{"transport": "udp", "maxMessageBytes": "500"})
	c, err := net.Dial("udp", h.inner.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte(msg5424)); err != nil {
		t.Fatal(err)
	}
	if r := h.read(1)[0]; r.Metadata[MetadataTransport] != "udp" {
		t.Fatalf("record %+v", r)
	}
	if _, err := c.Write([]byte(strings.Repeat("a", 600))); err != nil {
		t.Fatal(err)
	}
	_, err = h.readErr()
	wantCode(t, err, CodeFrameInvalid)
}
