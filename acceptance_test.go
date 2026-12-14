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
	"bufio"
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/conduitio/conduit-commons/opencdc"
	sdk "github.com/conduitio/conduit-connector-sdk"
	"github.com/conduitio/conduit-connector-syslog/internal/relp"
)

// durableSender is the RELP sender of the acceptance test. It behaves like
// rsyslog with a disk queue and unlimited retries (docs/premises.md): it keeps
// every message until the source answers it, reconnects after a broken
// session and resends everything unanswered. Unlike rsyslog it resends at once
// rather than when it next has traffic, and it never restarts, so the window
// loss that transport.allowSenderWindowLoss names does not occur here.
type durableSender struct {
	addr string

	mu     sync.Mutex
	cond   *sync.Cond
	msgs   [][]byte
	acked  []bool
	closed bool
	done   chan struct{}
}

func newDurableSender(addr string) *durableSender {
	s := &durableSender{addr: addr, done: make(chan struct{})}
	s.cond = sync.NewCond(&s.mu)
	go s.run()
	return s
}

func (s *durableSender) enqueue(m []byte) {
	s.mu.Lock()
	s.msgs = append(s.msgs, append([]byte(nil), m...))
	s.acked = append(s.acked, false)
	s.mu.Unlock()
	s.cond.Broadcast()
}

func (s *durableSender) reset() {
	s.mu.Lock()
	s.msgs, s.acked = nil, nil
	s.mu.Unlock()
	s.cond.Broadcast()
}

func (s *durableSender) close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.cond.Broadcast()
	<-s.done
}

func (s *durableSender) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *durableSender) run() {
	defer close(s.done)
	for !s.isClosed() {
		conn, err := net.DialTimeout("tcp", s.addr, time.Second)
		if err != nil {
			time.Sleep(20 * time.Millisecond)
			continue
		}
		s.session(conn)
		_ = conn.Close()
	}
}

// session sends every unanswered message, then new ones as they come, until
// the connection breaks or the sender is closed.
func (s *durableSender) session(conn net.Conn) {
	r := bufio.NewReader(conn)
	if _, err := conn.Write(relp.AppendFrame(nil, relp.Frame{Txnr: 1, Command: relp.CmdOpen, Data: []byte("relp_version=0\ncommands=syslog")})); err != nil {
		return
	}
	if f, err := relp.ReadFrame(r, 1<<20); err != nil || f.Command != relp.CmdRsp {
		return
	}
	var tmu sync.Mutex
	byTxnr := map[int]int{} // txnr -> message index
	broken := make(chan struct{})
	go func() {
		defer close(broken)
		for {
			f, err := relp.ReadFrame(r, 1<<20)
			if err != nil || f.Command == relp.CmdServerClose {
				_ = conn.Close()
				s.cond.Broadcast()
				return
			}
			tmu.Lock()
			i, ok := byTxnr[f.Txnr]
			tmu.Unlock()
			if ok && string(f.Data) == "200 OK" {
				s.mu.Lock()
				if i < len(s.acked) {
					s.acked[i] = true
				}
				s.mu.Unlock()
			}
		}
	}()
	txnr, next := 1, 0 // next: first message not yet sent in this session
	sentGen := len(s.msgs)
	_ = sentGen
	for {
		s.mu.Lock()
		for next >= len(s.msgs) && !s.closed && !isClosedChan(broken) {
			s.cond.Wait()
		}
		if s.closed || isClosedChan(broken) {
			s.mu.Unlock()
			return
		}
		var batch []relp.Frame
		for ; next < len(s.msgs); next++ {
			if s.acked[next] {
				continue
			}
			txnr++
			tmu.Lock()
			byTxnr[txnr] = next
			tmu.Unlock()
			batch = append(batch, relp.Frame{Txnr: txnr, Command: relp.CmdSyslog, Data: s.msgs[next]})
		}
		s.mu.Unlock()
		for _, f := range batch {
			if _, err := conn.Write(relp.AppendFrame(nil, f)); err != nil {
				return
			}
		}
	}
}

func isClosedChan(c chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

// registry keeps the sources the acceptance test opens, so that a "kill" can
// close their sockets the way process death does.
type registry struct {
	mu   sync.Mutex
	srcs []*Source
}

func (g *registry) add(s *Source) {
	g.mu.Lock()
	g.srcs = append(g.srcs, s)
	g.mu.Unlock()
}

// abortAll closes the listener and every connection of each source without
// answering anything, as the death of the process would.
func (g *registry) abortAll() {
	g.mu.Lock()
	srcs := g.srcs
	g.srcs = nil
	g.mu.Unlock()
	for _, s := range srcs {
		if s.done == nil {
			continue
		}
		s.closeListeners()
		s.mu.Lock()
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()
	}
}

type acceptanceDriver struct {
	sdk.ConfigurableAcceptanceTestDriver
	sender *durableSender
	reg    *registry
}

func (d *acceptanceDriver) WriteToSource(_ *testing.T, recs []opencdc.Record) []opencdc.Record {
	for _, r := range recs {
		d.sender.enqueue(r.Payload.After.Bytes())
	}
	return recs
}

func (d *acceptanceDriver) KilledSessionID(*testing.T) string { return "relp-listener" }

func (d *acceptanceDriver) ReleaseSession(context.Context, string) error {
	d.reg.abortAll()
	return nil
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// TestAcceptanceV2 runs SDK suite v2 against the RELP source. The durable
// sender above stands in for rsyslog; the real rsyslog runs in
// TestRELPIntegration (-tags integration). A kill in this suite is in-process,
// so the process-death hook closes the killed source's sockets, which the
// report records as an exception; the real SIGKILL test is TestRELPIntegration.
func TestAcceptanceV2(t *testing.T) {
	addr := freePort(t)
	sender := newDurableSender(addr)
	t.Cleanup(sender.close)
	reg := &registry{}
	conn := Connector
	conn.NewSource = func() sdk.Source {
		s := newSource()
		reg.add(s)
		return sdk.SourceWithMiddleware(s)
	}
	driver := &acceptanceDriver{
		sender: sender,
		reg:    reg,
		ConfigurableAcceptanceTestDriver: sdk.ConfigurableAcceptanceTestDriver{
			Config: sdk.ConfigurableAcceptanceTestDriverConfig{
				Connector: conn,
				SourceConfig: map[string]string{
					"transport": "relp", "listen.addr": addr, "format": "raw",
					"transport.allowSenderWindowLoss": "true", "sender.profile": "rsyslog-disk-queue",
					"maxMessageBytes": "4194304",
				},
				GenerateDataType: sdk.GenerateRawData,
				BeforeTest: func(*testing.T) {
					reg.abortAll()
					sender.reset()
				},
				GoleakIgnoreFunctions: []string{
					"github.com/conduitio/conduit-connector-syslog.(*durableSender).run",
					"github.com/conduitio/conduit-connector-syslog.(*durableSender).session",
					"github.com/conduitio/conduit-connector-syslog.(*durableSender).session.func1",
				},
				Skip: []string{
					// a source-only connector
					`/DST-`, `TestDestination_`,
				},
			},
		},
	}
	sdk.AcceptanceTestV2(t, driver)
}
