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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/conduitio/conduit-commons/opencdc"
	sdk "github.com/conduitio/conduit-connector-sdk"
	"github.com/conduitio/conduit-connector-syslog/internal/relp"
)

const msg5424 = "<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 [exampleSDID@32473 iut=\"3\"] An application event"

func baseConfig(over map[string]string) map[string]string {
	cfg := map[string]string{
		"transport":                     "tcp",
		"listen.addr":                   "127.0.0.1:0",
		"transport.allowUnacknowledged": "true",
		// The tests look at the payload the source builds; the SDK's schema
		// middleware would encode it. TestSource_SchemaMiddleware keeps it on.
		"sdk.schema.extract.payload.enabled": "false",
		"sdk.schema.extract.key.enabled":     "false",
	}
	maps.Copy(cfg, over)
	return cfg
}

// parse configures a source like Conduit does (middleware, spec, Validate)
// without opening it.
func parse(ctx context.Context, cfg map[string]string) (*Source, sdk.Source, error) {
	inner := newSource()
	src := sdk.SourceWithMiddleware(inner)
	err := sdk.Util.ParseConfig(ctx, cfg, src.Config(), Connector.NewSpecification().SourceParams)
	if err == nil {
		err = src.Config().Validate(ctx)
	}
	return inner, src, err
}

type harness struct {
	t     *testing.T
	inner *Source
	src   sdk.Source
	ctx   context.Context
}

func open(t *testing.T, over map[string]string) *harness {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	inner, src, err := parse(ctx, baseConfig(over))
	if err != nil {
		cancel()
		t.Fatalf("configure: %v", err)
	}
	if err := src.Open(ctx, nil); err != nil {
		cancel()
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		tctx, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		if err := src.Teardown(tctx); err != nil {
			t.Errorf("teardown: %v", err)
		}
	})
	return &harness{t: t, inner: inner, src: src, ctx: ctx}
}

// read reads exactly n records or fails.
func (h *harness) read(n int) []opencdc.Record {
	h.t.Helper()
	var out []opencdc.Record
	ctx, cancel := context.WithTimeout(h.ctx, 5*time.Second)
	defer cancel()
	for len(out) < n {
		recs, err := h.src.ReadN(ctx, n-len(out))
		if err != nil {
			h.t.Fatalf("read after %d of %d records: %v", len(out), n, err)
		}
		out = append(out, recs...)
	}
	return out
}

// readErr reads until an error and returns the records read before it.
func (h *harness) readErr() ([]opencdc.Record, error) {
	h.t.Helper()
	var out []opencdc.Record
	ctx, cancel := context.WithTimeout(h.ctx, 5*time.Second)
	defer cancel()
	for {
		recs, err := h.src.ReadN(ctx, 100)
		if err != nil {
			return out, err
		}
		out = append(out, recs...)
	}
}

func (h *harness) dial() net.Conn {
	h.t.Helper()
	c, err := net.Dial("tcp", h.inner.Addr())
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = c.Close() })
	return c
}

func octet(msgs ...string) []byte {
	var b []byte
	for _, m := range msgs {
		b = append(append(append(b, strconv.Itoa(len(m))...), ' '), m...)
	}
	return b
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var ce *Error
	if !errors.As(err, &ce) {
		// Errors from Configure are joined and wrapped; the code must still be
		// a token of the message.
		if err == nil || !strings.Contains(err.Error(), code) {
			t.Fatalf("want %s, got %v", code, err)
		}
		return
	}
	if ce.Code != code && !strings.Contains(err.Error(), code) {
		t.Fatalf("want %s, got %v", code, err)
	}
}

func TestConfig_RefusesUnacknowledgedTransports(t *testing.T) {
	ctx := context.Background()
	for _, tr := range []string{"tcp", "tls", "udp"} {
		over := map[string]string{"transport": tr, "transport.allowUnacknowledged": "false"}
		if tr == "tls" {
			over["tls.certFile"], over["tls.keyFile"] = "c", "k"
		}
		_, _, err := parse(ctx, baseConfig(over))
		wantCode(t, err, CodeTransportUnacknowledged)
		// the opt-in admits it, and the dotted key next to "transport" decodes
		over["transport.allowUnacknowledged"] = "true"
		inner, _, err := parse(ctx, baseConfig(over))
		if err != nil || !inner.config.AllowUnacknowledged || inner.config.Transport != tr {
			t.Fatalf("%s with the opt-in: %v %+v", tr, err, inner.config)
		}
	}
}

func TestConfig_RefusesNonTransparentFraming(t *testing.T) {
	ctx := context.Background()
	_, _, err := parse(ctx, baseConfig(map[string]string{"framing": "non-transparent"}))
	wantCode(t, err, CodeFramingAmbiguous)
	inner, _, err := parse(ctx, baseConfig(map[string]string{"framing": "non-transparent", "framing.allowNonTransparent": "true"}))
	if err != nil || inner.config.Framing != FramingNonTransparent || !inner.config.AllowNonTransparent {
		t.Fatalf("with the opt-in: %v", err)
	}
	// UDP has no framing
	if _, _, err := parse(ctx, baseConfig(map[string]string{"transport": "udp", "framing": "non-transparent"})); err != nil {
		t.Fatalf("udp: %v", err)
	}
}

func TestConfig_SenderProfiles(t *testing.T) {
	ctx := context.Background()
	relpCfg := func(over map[string]string) map[string]string {
		c := baseConfig(map[string]string{"transport": "relp", "transport.allowUnacknowledged": "false", "transport.allowSenderWindowLoss": "true"})
		maps.Copy(c, over)
		return c
	}
	for _, tc := range []struct {
		over map[string]string
		code string
	}{
		{map[string]string{}, CodeSenderRequired},
		{map[string]string{"sender.profile": "rsyslog-memory-queue"}, CodeSenderCannotReplay},
		{map[string]string{"sender.profile": "rsyslog-disk-assisted-queue"}, CodeSenderCannotReplay},
		{map[string]string{"sender.profile": "custom", "sender.queue": "disk-assisted", "sender.retryUnbounded": "true"}, CodeSenderCannotReplay},
		{map[string]string{"sender.profile": "custom", "sender.queue": "", "sender.retryUnbounded": "true"}, CodeSenderCannotReplay},
		{map[string]string{"sender.profile": "custom", "sender.queue": "memory", "sender.retryUnbounded": "true"}, CodeSenderCannotReplay},
		{map[string]string{"sender.profile": "custom", "sender.queue": "disk", "sender.retryWindow": "30m"}, CodeSenderCannotReplay},
		{map[string]string{"sender.profile": "custom", "sender.queue": "disk", "sender.retryWindow": "10m", "minSenderRetryWindow": "5m"}, CodeConfigInvalid},
		{map[string]string{"sender.profile": "nope"}, CodeConfigInvalid},
		{map[string]string{"sender.profile": "rsyslog-disk-queue"}, ""},
		{map[string]string{"sender.profile": "custom", "sender.queue": "disk", "sender.retryUnbounded": "true"}, ""},
		{map[string]string{"sender.profile": "custom", "sender.queue": "disk", "sender.retryWindow": "2h"}, ""},
	} {
		_, _, err := parse(ctx, relpCfg(tc.over))
		if tc.code == "" {
			if err != nil {
				t.Errorf("%v: want admitted, got %v", tc.over, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.code) {
			t.Errorf("%v: want %s, got %v", tc.over, tc.code, err)
		}
	}
}

func TestConfig_Bounds(t *testing.T) {
	ctx := context.Background()
	for _, over := range []map[string]string{
		{"maxMessageBytes": "100"},
		{"maxInFlight": "0"},
		{"rfc3164.timezone": "Mars/Base"},
		{"tls.certFile": "c", "tls.keyFile": "k"}, // tls.* without transport tls
		{"transport": "tls"},                      // tls without a certificate
	} {
		_, _, err := parse(ctx, baseConfig(over))
		wantCode(t, err, CodeConfigInvalid)
	}
}

func TestSource_RefusesRELPWithoutWindowLoss(t *testing.T) {
	ctx := context.Background()
	_, src, err := parse(ctx, baseConfig(map[string]string{"transport": "relp", "sender.profile": "rsyslog-disk-queue"}))
	if err != nil {
		t.Fatal(err)
	}
	err = src.Open(ctx, nil)
	wantCode(t, err, CodeRELPWindowUnprotected)
	_ = src.Teardown(ctx)
}

func TestSource_TCPRecords(t *testing.T) {
	h := open(t, nil)
	c := h.dial()
	if _, err := c.Write(octet(msg5424, msg5424)); err != nil {
		t.Fatal(err)
	}
	recs := h.read(2)
	if string(recs[0].Position) == string(recs[1].Position) {
		t.Fatal("positions are not unique")
	}
	sd, ok := recs[0].Payload.After.(opencdc.StructuredData)
	if !ok {
		t.Fatalf("payload %T", recs[0].Payload.After)
	}
	if sd["hostname"] != "mymachine.example.com" || sd["message"] != "An application event" || sd["priority"] != 165 {
		t.Fatalf("payload %v", sd)
	}
	if recs[0].Metadata[MetadataTransport] != "tcp" || recs[0].Metadata[MetadataRemoteAddr] == "" || recs[0].Operation != opencdc.OperationCreate {
		t.Fatalf("record %+v", recs[0])
	}
	for _, r := range recs {
		if err := h.src.Ack(h.ctx, r.Position); err != nil {
			t.Fatal(err)
		}
	}
	if n := h.inner.inFlight(); n != 0 {
		t.Fatalf("%d in flight after acks", n)
	}
}

// TestSource_SchemaMiddleware: with the SDK defaults the structured payload,
// structured data list included, goes through schema extraction.
func TestSource_SchemaMiddleware(t *testing.T) {
	h := open(t, map[string]string{"sdk.schema.extract.payload.enabled": "true"})
	if _, err := h.dial().Write(octet(msg5424, "<13>1 - - - - - - \xff not utf-8")); err != nil {
		t.Fatal(err)
	}
	for _, r := range h.read(2) {
		if r.Metadata["opencdc.payload.schema.subject"] == "" || len(r.Payload.After.Bytes()) == 0 {
			t.Fatalf("record %+v", r)
		}
	}
}

func TestSource_RawFormatKeepsBytes(t *testing.T) {
	h := open(t, map[string]string{"format": "raw"})
	in := "not syslog at all \xff\x00"
	if _, err := h.dial().Write(octet(in)); err != nil {
		t.Fatal(err)
	}
	r := h.read(1)[0]
	if string(r.Payload.After.Bytes()) != in {
		t.Fatalf("payload %q", r.Payload.After.Bytes())
	}
}

func TestSource_StrictParseFailureStops(t *testing.T) {
	h := open(t, nil)
	if _, err := h.dial().Write(octet(msg5424, "<13>1 bad timestamp - - - - -")); err != nil {
		t.Fatal(err)
	}
	recs, err := h.readErr()
	if len(recs) != 1 {
		t.Fatalf("want the 1 good record before the stop, got %d", len(recs))
	}
	wantCode(t, err, CodeParseFailed)
}

func TestSource_RawOnFailurePassesFlagged(t *testing.T) {
	h := open(t, map[string]string{"parse": "raw-on-failure"})
	bad := "<13>1 bad timestamp - - - - -"
	if _, err := h.dial().Write(octet(bad, msg5424)); err != nil {
		t.Fatal(err)
	}
	recs := h.read(2)
	if string(recs[0].Payload.After.Bytes()) != bad || !strings.HasPrefix(recs[0].Metadata[MetadataParseError], CodeParseFailed) {
		t.Fatalf("flagged record %+v", recs[0])
	}
	if _, ok := recs[1].Payload.After.(opencdc.StructuredData); !ok || recs[1].Metadata[MetadataParseError] != "" {
		t.Fatalf("good record %+v", recs[1])
	}
}

// TestSource_NonTransparentContinuation: a message with a LF arrives as a head
// fragment, passed truncated (the documented cost of the opt-in), and a
// continuation, which never passes as a message of its own.
func TestSource_NonTransparentContinuation(t *testing.T) {
	in := "<13>1 - h app - - - first line\nsecond line\n<14>1 - h app - - - next\n"
	nt := map[string]string{"framing": "non-transparent", "framing.allowNonTransparent": "true"}

	h := open(t, nt)
	if _, err := h.dial().Write([]byte(in)); err != nil {
		t.Fatal(err)
	}
	recs, err := h.readErr()
	if len(recs) != 1 || recs[0].Payload.After.(opencdc.StructuredData)["message"] != "first line" {
		t.Fatalf("want only the head fragment before the stop, got %d records", len(recs))
	}
	wantCode(t, err, CodeFrameInvalid)

	nt["parse"] = "raw-on-failure"
	h = open(t, nt)
	if _, err := h.dial().Write([]byte(in)); err != nil {
		t.Fatal(err)
	}
	recs = h.read(3)
	if string(recs[1].Payload.After.Bytes()) != "second line" || !strings.HasPrefix(recs[1].Metadata[MetadataParseError], CodeFrameInvalid) {
		t.Fatalf("continuation %+v", recs[1])
	}
}

func TestSource_FrameInvalid(t *testing.T) {
	big := strings.Repeat("a", 600)
	h := open(t, map[string]string{"maxMessageBytes": "500"})
	if _, err := h.dial().Write(octet(msg5424, big)); err != nil {
		t.Fatal(err)
	}
	recs, err := h.readErr()
	if len(recs) != 1 {
		t.Fatalf("want 1 record before the stop, got %d", len(recs))
	}
	wantCode(t, err, CodeFrameInvalid)

	// raw-on-failure: a frame cut short by the sender is passed, flagged
	h = open(t, map[string]string{"parse": "raw-on-failure"})
	c := h.dial()
	if _, err := c.Write([]byte("100 <13>1 - - - - - - cut")); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	r := h.read(1)[0]
	if string(r.Payload.After.Bytes()) != "<13>1 - - - - - - cut" || !strings.HasPrefix(r.Metadata[MetadataParseError], CodeFrameInvalid) {
		t.Fatalf("partial frame %+v", r)
	}
}

func TestSource_AckUnknownPosition(t *testing.T) {
	h := open(t, nil)
	if _, err := h.dial().Write(octet(msg5424)); err != nil {
		t.Fatal(err)
	}
	r := h.read(1)[0]
	wantCode(t, h.src.Ack(h.ctx, opencdc.Position("syslog/v1/other/1")), CodeUnknownPosition)
	if err := h.src.Ack(h.ctx, r.Position); err != nil {
		t.Fatal(err)
	}
	// a second ack of the same position is unknown too
	wantCode(t, h.src.Ack(h.ctx, r.Position), CodeUnknownPosition)
}

// TestSource_Backpressure: with maxInFlight records waiting, a TCP listener
// stops reading; nothing is dropped.
func TestSource_Backpressure(t *testing.T) {
	h := open(t, map[string]string{"maxInFlight": "2"})
	c := h.dial()
	const n = 50
	go func() {
		for i := 0; i < n; i++ {
			_, _ = c.Write(octet(fmt.Sprintf("<13>1 - - - - - - m%d", i)))
		}
	}()
	time.Sleep(200 * time.Millisecond)
	if q := len(h.inner.out); q > 2 {
		t.Fatalf("%d records queued above maxInFlight", q)
	}
	recs := h.read(n)
	for i, r := range recs {
		if got := r.Payload.After.(opencdc.StructuredData)["message"]; got != fmt.Sprintf("m%d", i) {
			t.Fatalf("record %d is %v: order or loss", i, got)
		}
	}
}

func TestSource_TLS(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, pool := selfSigned(t, dir)
	h := open(t, map[string]string{"transport": "tls", "tls.certFile": certFile, "tls.keyFile": keyFile})
	c, err := tls.Dial("tcp", h.inner.Addr(), &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write(octet(msg5424)); err != nil {
		t.Fatal(err)
	}
	if r := h.read(1)[0]; r.Metadata[MetadataTransport] != "tls" {
		t.Fatalf("record %+v", r)
	}
}

func selfSigned(t *testing.T, dir string) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile = filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool = x509.NewCertPool()
	pool.AddCert(cert)
	return certFile, keyFile, pool
}

// relpClient is the sender side of RELP, for tests.
type relpClient struct {
	t    *testing.T
	c    net.Conn
	r    *bufio.Reader
	txnr int
}

func dialRELP(t *testing.T, addr string) *relpClient {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	rc := &relpClient{t: t, c: c, r: bufio.NewReader(c)}
	rc.send(relp.CmdOpen, "relp_version=0\nrelp_software=test\ncommands=syslog")
	if f := rc.recv(time.Second); f == nil || !strings.HasPrefix(string(f.Data), "200 OK") {
		t.Fatalf("open response %+v", f)
	}
	return rc
}

func (rc *relpClient) send(cmd, data string) int {
	rc.t.Helper()
	rc.txnr++
	if _, err := rc.c.Write(relp.AppendFrame(nil, relp.Frame{Txnr: rc.txnr, Command: cmd, Data: []byte(data)})); err != nil {
		rc.t.Fatal(err)
	}
	return rc.txnr
}

// recv returns the next frame, or nil if none arrives within d.
func (rc *relpClient) recv(d time.Duration) *relp.Frame {
	_ = rc.c.SetReadDeadline(time.Now().Add(d))
	defer func() { _ = rc.c.SetReadDeadline(time.Time{}) }()
	f, err := relp.ReadFrame(rc.r, 1<<20)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			// a timeout inside bufio leaves the reader usable only if nothing
			// was consumed, which holds between frames
			return nil
		}
		return nil
	}
	return &f
}

func relpConfig(over map[string]string) map[string]string {
	c := map[string]string{
		"transport": "relp", "transport.allowUnacknowledged": "false",
		"transport.allowSenderWindowLoss": "true", "sender.profile": "rsyslog-disk-queue",
	}
	maps.Copy(c, over)
	return c
}

func TestRELP_ResponseOnlyAfterAck(t *testing.T) {
	h := open(t, relpConfig(nil))
	rc := dialRELP(t, h.inner.Addr())
	var txnrs []int
	for i := 0; i < 3; i++ {
		txnrs = append(txnrs, rc.send(relp.CmdSyslog, fmt.Sprintf("<13>1 - - - - - - m%d", i)))
	}
	recs := h.read(3)
	if f := rc.recv(300 * time.Millisecond); f != nil {
		t.Fatalf("response before any Ack: %+v", f)
	}
	// Acks out of order: each response names its own message.
	for _, i := range []int{1, 0, 2} {
		if err := h.src.Ack(h.ctx, recs[i].Position); err != nil {
			t.Fatal(err)
		}
		f := rc.recv(2 * time.Second)
		if f == nil || f.Command != relp.CmdRsp || f.Txnr != txnrs[i] || string(f.Data) != "200 OK" {
			t.Fatalf("after Ack of record %d: %+v", i, f)
		}
	}
}

// TestRELP_TeardownLeavesUnackedUnanswered: what was not acked is never
// answered, so the sender keeps it and resends it.
func TestRELP_TeardownLeavesUnackedUnanswered(t *testing.T) {
	ctx := context.Background()
	inner, src, err := parse(ctx, baseConfig(relpConfig(nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := src.Open(ctx, nil); err != nil {
		t.Fatal(err)
	}
	rc := dialRELP(t, inner.Addr())
	rc.send(relp.CmdSyslog, "<13>1 - - - - - - m")
	if _, err := src.ReadN(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if err := src.Teardown(ctx); err != nil {
		t.Fatal(err)
	}
	for {
		f := rc.recv(time.Second)
		if f == nil {
			return
		}
		if f.Command != relp.CmdServerClose {
			t.Fatalf("unexpected frame after teardown: %+v", f)
		}
	}
}

func TestRELP_ProtocolErrorStopsUnderStrict(t *testing.T) {
	h := open(t, relpConfig(nil))
	rc := dialRELP(t, h.inner.Addr())
	if _, err := rc.c.Write([]byte("2 syslog x\n")); err != nil {
		t.Fatal(err)
	}
	_, err := h.readErr()
	wantCode(t, err, CodeFrameInvalid)
	// a connection that never completes open (a port scanner) stops nothing
	h2 := open(t, relpConfig(nil))
	c := h2.dial()
	_, _ = c.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	_ = c.Close()
	ctx, cancel := context.WithTimeout(h2.ctx, 300*time.Millisecond)
	defer cancel()
	if _, err := h2.src.ReadN(ctx, 1); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want no records and no stop, got %v", err)
	}
}

// TestSource_StopSignalStopsAccepting: after the stop signal no new
// connection is accepted, and an open RELP session still gets the responses
// of records acked while the pipeline drains (invariant 7).
func TestSource_StopSignalStopsAccepting(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	inner, src, err := parse(ctx, baseConfig(relpConfig(nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := src.Open(ctx, nil); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = src.Teardown(context.Background()) }()
	rc := dialRELP(t, inner.Addr())
	txnr := rc.send(relp.CmdSyslog, "<13>1 - - - - - - m")
	recs, err := src.ReadN(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	time.Sleep(100 * time.Millisecond)
	if c, err := net.DialTimeout("tcp", inner.Addr(), 200*time.Millisecond); err == nil {
		_ = c.Close()
		t.Fatal("a new connection was accepted after the stop signal")
	}
	if err := src.Ack(context.Background(), recs[0].Position); err != nil {
		t.Fatal(err)
	}
	if f := rc.recv(2 * time.Second); f == nil || f.Txnr != txnr || string(f.Data) != "200 OK" {
		t.Fatalf("response after the stop signal: %+v", f)
	}
}
