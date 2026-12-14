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

//go:build integration

package syslog

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/conduitio/conduit-commons/opencdc"
)

const (
	itProject = "syslog-relp-it"
	itPort    = "56190"
	itCount   = 200
	itAckOnly = 100
)

func compose(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("docker", append([]string{"compose", "-p", itProject, "-f", filepath.Join("test", "relp", "docker-compose.yml")}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("docker compose %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// sendToRsyslog logs messages into rsyslog, which forwards them over RELP.
func sendToRsyslog(t *testing.T, prefix string, from, to int) {
	t.Helper()
	script := fmt.Sprintf(`import socket
s=socket.create_connection(("127.0.0.1",10514))
for i in range(%d,%d):
    s.sendall(("<13>1 2026-12-14T00:00:00Z ithost itapp - - - %s-%%03d\n"%%i).encode())
s.close()`, from, to+1, prefix)
	compose(t, "exec", "-T", "rsyslog", "python3", "-c", script)
}

// conduitProcess is a source in a separate process, so it can be SIGKILLed.
type conduitProcess struct {
	cmd *exec.Cmd
	mu  sync.Mutex
	got []string // messages read
	ack []string // messages acked
}

func startConduit(t *testing.T, ackLimit int) *conduitProcess {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestRELPIntegrationHelper$", "-test.v")
	cmd.Env = append(os.Environ(), "SYSLOG_IT_HELPER=1", "SYSLOG_IT_ACK_LIMIT="+strconv.Itoa(ackLimit))
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := &conduitProcess{cmd: cmd}
	ready := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			line := sc.Text()
			switch {
			case line == "READY":
				close(ready)
			case strings.HasPrefix(line, "READ "):
				p.mu.Lock()
				p.got = append(p.got, strings.TrimPrefix(line, "READ "))
				p.mu.Unlock()
			case strings.HasPrefix(line, "ACKED "):
				p.mu.Lock()
				p.ack = append(p.ack, strings.TrimPrefix(line, "ACKED "))
				p.mu.Unlock()
			}
		}
	}()
	select {
	case <-ready:
	case <-time.After(20 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("conduit process did not start")
	}
	return p
}

func (p *conduitProcess) counts() (got, acked int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.got), len(p.ack)
}

func waitFor(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// TestRELPIntegration: rsyslog 8.2610.0 forwards over RELP to the source,
// which runs in its own process. The process acks 100 of 200 messages and is
// SIGKILLed with the rest read and unacked. A new process starts, rsyslog gets
// trigger messages every 3 s (it notices the broken session only when it has
// traffic, docs/premises.md S1), and every message that was not acked before
// the kill must arrive at the new process.
func TestRELPIntegration(t *testing.T) {
	compose(t, "down", "-v", "-t", "1")
	compose(t, "up", "-d", "--build")
	t.Cleanup(func() { compose(t, "down", "-v", "-t", "1") })
	time.Sleep(2 * time.Second)

	first := startConduit(t, itAckOnly)
	sendToRsyslog(t, "it", 1, itCount)
	waitFor(t, "the first process to ack 100 and read more", 60*time.Second, func() bool {
		got, acked := first.counts()
		return acked == itAckOnly && got > itAckOnly
	})
	time.Sleep(time.Second)
	got1, acked1 := first.counts()
	if err := first.cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_ = first.cmd.Wait()
	t.Logf("first process: read %d, acked %d, then SIGKILL", got1, acked1)

	second := startConduit(t, 1<<30)
	defer func() { _ = second.cmd.Process.Kill(); _ = second.cmd.Wait() }()

	re := regexp.MustCompile(`it-(\d{3})$`)
	ackedBefore := map[int]bool{}
	for _, m := range first.ack {
		if g := re.FindStringSubmatch(m); g != nil {
			n, _ := strconv.Atoi(g[1])
			ackedBefore[n] = true
		}
	}
	missing := func() []int {
		second.mu.Lock()
		defer second.mu.Unlock()
		seen := map[int]bool{}
		for _, m := range second.got {
			if g := re.FindStringSubmatch(m); g != nil {
				n, _ := strconv.Atoi(g[1])
				seen[n] = true
			}
		}
		var out []int
		for i := 1; i <= itCount; i++ {
			if !ackedBefore[i] && !seen[i] {
				out = append(out, i)
			}
		}
		return out
	}
	// rsyslog finds the broken session only when it sends. The write right
	// after the peer died can still succeed (the RST arrives after it), so one
	// message is not always enough: keep logging, as a live sender does, and
	// report how many messages it took.
	triggers := 0
	deadline := time.Now().Add(90 * time.Second)
	for len(missing()) > 0 && time.Now().Before(deadline) {
		if triggers < 30 {
			triggers++
			sendToRsyslog(t, "trigger", triggers, triggers)
		}
		for i := 0; i < 6 && len(missing()) > 0; i++ {
			time.Sleep(500 * time.Millisecond)
		}
	}
	if m := missing(); len(m) > 0 {
		got2, _ := second.counts()
		t.Log(compose(t, "logs", "--tail", "40", "rsyslog"))
		t.Fatalf("%d of %d unacked messages never reached the second process (it read %d records): %v",
			len(m), itCount-len(ackedBefore), got2, m)
	}
	got2, _ := second.counts()
	t.Logf("second process: read %d (unacked before the kill: %d) after %d trigger message(s); missing: %v", got2, itCount-len(ackedBefore), triggers, missing())
}

// TestRELPIntegrationHelper is the Conduit process of TestRELPIntegration.
func TestRELPIntegrationHelper(t *testing.T) {
	if os.Getenv("SYSLOG_IT_HELPER") != "1" {
		t.Skip("run by TestRELPIntegration")
	}
	ackLimit, _ := strconv.Atoi(os.Getenv("SYSLOG_IT_ACK_LIMIT"))
	ctx := context.Background()
	_, src, err := parse(ctx, baseConfig(relpConfig(map[string]string{"listen.addr": "0.0.0.0:" + itPort, "maxInFlight": "1000"})))
	if err != nil {
		t.Fatal(err)
	}
	if err := src.Open(ctx, nil); err != nil {
		t.Fatal(err)
	}
	fmt.Println("READY")
	acked := 0
	for {
		recs, err := src.ReadN(ctx, 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range recs {
			m := fmt.Sprint(r.Payload.After.(opencdc.StructuredData)["message"])
			fmt.Println("READ " + m)
			if acked < ackLimit {
				if err := src.Ack(ctx, r.Position); err != nil {
					t.Fatal(err)
				}
				acked++
				fmt.Println("ACKED " + m)
			}
		}
	}
}
