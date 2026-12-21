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
	"fmt"
	"net"
	"testing"
	"time"

	"go.uber.org/goleak"
)

// freeAddr returns a loopback address nothing listens on now.
func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

// TestSource_OpenFailureReleasesEverything: Open fails after the listener and
// its goroutines started (the metrics port is taken). Nothing may stay behind
// and nobody calls Teardown: the SDK contract does not promise one.
func TestSource_OpenFailureReleasesEverything(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	listenAddr := freeAddr(t)

	ctx := context.Background()
	inner, _, err := parse(ctx, baseConfig(map[string]string{
		"listen.addr":  listenAddr,
		"metrics.addr": busy.Addr().String(),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if err := inner.Open(ctx, nil); err == nil {
		_ = inner.Teardown(ctx)
		t.Fatal("Open succeeded with the metrics port taken")
	}
	// The listener is released: the address can be bound again.
	l, err := net.Listen("tcp", listenAddr)
	if err != nil {
		t.Fatalf("the listener of the failed Open is still bound: %v", err)
	}
	_ = l.Close()
}

// TestSource_TeardownAfterFailedOpen: the Teardown that follows a failed Open
// returns without error.
func TestSource_TeardownAfterFailedOpen(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	ctx := context.Background()
	_, src, err := parse(ctx, baseConfig(map[string]string{"metrics.addr": busy.Addr().String()}))
	if err != nil {
		t.Fatal(err)
	}
	if err := src.Open(ctx, nil); err == nil {
		t.Fatal("Open succeeded with the metrics port taken")
	}
	if err := src.Teardown(ctx); err != nil {
		t.Fatalf("teardown after a failed Open: %v", err)
	}
}

// TestSource_TeardownWithoutOpen: Teardown on a source that never opened (or
// whose Open failed before any listener) returns without error.
func TestSource_TeardownWithoutOpen(t *testing.T) {
	_, src, err := parse(context.Background(), baseConfig(nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := src.Teardown(context.Background()); err != nil {
		t.Fatalf("teardown without open: %v", err)
	}
}

func teardownTransports(t *testing.T) map[string]map[string]string {
	t.Helper()
	m := map[string]map[string]string{
		"tcp":  nil,
		"relp": relpConfig(nil),
	}
	if udpOverflowObservable() {
		m["udp"] = map[string]string{"transport": "udp"}
	}
	return m
}

// TestSource_TeardownWhileReadBlocked: Teardown returns promptly, without
// sdk.source.reader_not_stopped, while a ReadN waits for records, and leaves
// no goroutine behind. The source runs behind the SDK's real middleware.
func TestSource_TeardownWhileReadBlocked(t *testing.T) {
	for name, over := range teardownTransports(t) {
		t.Run(name, func(t *testing.T) {
			defer goleak.VerifyNone(t, goleak.IgnoreCurrent())
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			over = mergeCfg(over, map[string]string{"transport.allowUnacknowledged": "true"})
			_, src, err := parse(ctx, baseConfig(over))
			if err != nil {
				t.Fatal(err)
			}
			if err := src.Open(ctx, nil); err != nil {
				t.Fatal(err)
			}
			readErr := make(chan error, 1)
			go func() {
				_, err := src.ReadN(ctx, 10)
				readErr <- err
			}()
			time.Sleep(200 * time.Millisecond) // the read is waiting

			tctx, tcancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer tcancel()
			start := time.Now()
			if err := src.Teardown(tctx); err != nil {
				t.Fatalf("teardown with a read in flight: %v (after %s)", err, time.Since(start))
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Fatalf("teardown took %s", d)
			}
			select {
			case <-readErr:
			case <-time.After(5 * time.Second):
				t.Fatal("ReadN still blocked after Teardown")
			}
		})
	}
}

func mergeCfg(a, b map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range b {
		out[k] = v
	}
	for k, v := range a {
		out[k] = v
	}
	return out
}

// TestSource_TeardownUnblocksBlockedSender: a connection goroutine blocked on
// the full records queue (maxInFlight reached, nobody reading) ends at
// Teardown, and Teardown does not wait for a reader that is not there.
func TestSource_TeardownUnblocksBlockedSender(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	inner, _, err := parse(ctx, baseConfig(map[string]string{"maxInFlight": "1"}))
	if err != nil {
		t.Fatal(err)
	}
	// The connector itself, without the middleware: the SDK's read-ahead would
	// drain the queue and the sender would never block.

	if err := inner.Open(ctx, nil); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", inner.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := 0; i < 5; i++ {
		if _, err := c.Write(octet(fmt.Sprintf("<13>1 - - - - - - m%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(inner.out) < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond) // the connection goroutine is now blocked in enqueue

	cancel() // the stop signal, as Conduit sends it before Teardown
	tctx, tcancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer tcancel()
	if err := inner.Teardown(tctx); err != nil {
		t.Fatalf("teardown with a sender blocked on a full queue: %v", err)
	}
}

// TestSource_OpenAfterShutdownFailsClosed: an instance whose Open failed (or
// that was torn down) cannot be opened again. Conduit builds a new instance
// per Open and the SDK middleware does not stop a second Open after a failed
// one, so the connector must refuse it with a coded error instead of
// listening on an instance that accepts nothing and never cleans up.
func TestSource_OpenAfterShutdownFailsClosed(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	ctx := context.Background()

	t.Run("after a failed Open", func(t *testing.T) {
		inner, _, err := parse(ctx, baseConfig(map[string]string{"metrics.addr": busy.Addr().String()}))
		if err != nil {
			t.Fatal(err)
		}
		if err := inner.Open(ctx, nil); err == nil {
			t.Fatal("Open succeeded with the metrics port taken")
		}
		inner.config.MetricsAddr = ""
		err = inner.Open(ctx, nil)
		if err == nil {
			_ = inner.Teardown(ctx)
		}
		wantCode(t, err, CodeSourceClosed)
	})
	t.Run("after Teardown", func(t *testing.T) {
		inner, _, err := parse(ctx, baseConfig(nil))
		if err != nil {
			t.Fatal(err)
		}
		if err := inner.Open(ctx, nil); err != nil {
			t.Fatal(err)
		}
		if err := inner.Teardown(ctx); err != nil {
			t.Fatal(err)
		}
		wantCode(t, inner.Open(ctx, nil), CodeSourceClosed)
	})
}
