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
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/conduitio/conduit-commons/opencdc"
	sdk "github.com/conduitio/conduit-connector-sdk"
	"github.com/conduitio/conduit-connector-syslog/internal/framing"
	"github.com/conduitio/conduit-connector-syslog/internal/relp"
	"github.com/conduitio/conduit-connector-syslog/syslogparse"
)

// Metadata keys set on every record.
const (
	MetadataTransport  = "syslog.transport"
	MetadataRemoteAddr = "syslog.remote.addr"
	MetadataFormat     = "syslog.format"
)

var errClosed = errors.New("source closed")

// udpOverflowObservable reports whether this platform can count UDP socket
// buffer drops. It is the platform constant; a variable so that a test can
// take the refusal path on Linux, where the constant is true.
var udpOverflowObservable = func() bool { return udpOverflowSupported }

// Source is the syslog source. It is a push source: senders connect to it, so
// the position passed to Open is not used to resume. What is redelivered
// after a restart depends on the transport (see SourceConfig.Transport).
type Source struct {
	sdk.UnimplementedSource

	config SourceConfig
	loc    *time.Location
	now    func() time.Time

	boot string
	seq  atomic.Uint64
	out  chan opencdc.Record

	fatalOnce sync.Once
	fatalErr  error
	fatal     chan struct{}

	mu       sync.Mutex
	pending  map[string]func() // position -> upstream acknowledgment (nil without one)
	conns    map[net.Conn]struct{}
	sessions map[*relp.Session]struct{}
	closed   bool

	done          chan struct{}
	stopAccepting atomic.Bool
	ln            net.Listener
	udp           *net.UDPConn
	wg            sync.WaitGroup
	stats         *stats
	metrics       *metricsServer
}

// NewSource returns the syslog source wrapped in the SDK's default middleware.
func NewSource() sdk.Source {
	return sdk.SourceWithMiddleware(newSource())
}

func newSource() *Source {
	return &Source{now: time.Now, stats: &stats{}}
}

// Config implements sdk.Source.
func (s *Source) Config() sdk.SourceConfig {
	return &s.config
}

// Open starts the listener. The position is ignored: syslog senders push, and
// there is nothing to re-read.
func (s *Source) Open(ctx context.Context, pos opencdc.Position) error {
	// A Teardown or a failed Open leaves the instance closed for good
	// (shutdown is sticky). Serving from it would accept nothing and never
	// clean up, so refuse, loudly.
	// guard: syslog-open-after-close tests=^TestSource_OpenAfterShutdownFailsClosed$ pkgs=./
	if s.isClosed() {
		return codedErr(CodeSourceClosed, "", "create a new source instance and open that",
			"Open on a source that was torn down or whose Open failed; a source opens once")
	}
	c := &s.config
	if c.Transport == TransportRELP {
		// Invariant 1 and 3: a RELP sender loses its send window when it
		// restarts (P7); only a named opt-in admits that loss.
		// guard: syslog-relp-window-unprotected tests=^TestSource_RefusesRELPWithoutWindowLoss$ pkgs=./
		if !c.AllowSenderWindowLoss {
			return codedErr(CodeRELPWindowUnprotected, "transport.allowSenderWindowLoss",
				"set transport.allowSenderWindowLoss: true to accept losing up to the sender's windowSize messages each time the sender restarts",
				"a RELP sender loses every unacknowledged message in its send window when it restarts, whatever its queue type")
		}
	}
	if c.Transport == TransportUDP {
		// A UDP source must at least count what the kernel drops.
		// guard: syslog-udp-overflow-unobservable tests=^TestSource_RefusesUDPWhenOverflowUnobservable$ pkgs=./
		if !udpOverflowObservable() {
			return codedErr(CodeUDPOverflowUnobservable, "transport",
				"run the connector on Linux, or use RELP or TCP",
				"this platform cannot report UDP socket buffer drops (SO_RXQ_OVFL), so drops would be invisible")
		}
	}
	loc, err := time.LoadLocation(c.RFC3164Timezone)
	if err != nil {
		return codedErr(CodeConfigInvalid, "rfc3164.timezone", "use an IANA time zone name", "unknown time zone %q", c.RFC3164Timezone)
	}
	s.loc = loc
	if len(pos) > 0 {
		sdk.Logger(ctx).Info().Msg("syslog is a push source: the position from the last run is not used; senders redeliver what was not acknowledged")
	}

	if err := s.init(); err != nil {
		return err
	}

	switch c.Transport {
	case TransportUDP:
		s.udp, err = listenUDP(ctx, c.ListenAddr, c.UDPReadBufferBytes)
		if err != nil {
			return fmt.Errorf("listen %s: %w", c.ListenAddr, err)
		}
		s.wg.Add(1)
		go s.serveUDP(ctx)
	default:
		s.ln, err = s.listen(ctx)
		if err != nil {
			return err
		}
		s.wg.Add(1)
		go s.accept(ctx)
	}
	s.wg.Add(1)
	go s.stopAcceptingOn(ctx)
	if c.MetricsAddr != "" {
		if s.metrics, err = startMetrics(ctx, c.MetricsAddr, s); err != nil {
			// Open failed after the listener and its goroutines started. Do not
			// rely on a Teardown call that may never come: release them here.
			// A failed Open must leave no listener, no goroutine, no open port.
			// guard: syslog-open-failure-cleanup tests=^TestSource_OpenFailureReleasesEverything$ pkgs=./
			s.abortOpen(ctx)
			return fmt.Errorf("metrics.addr: %w", err)
		}
	}
	sdk.Logger(ctx).Info().Str("transport", c.Transport).Str("addr", s.Addr()).
		Bool("allow_unacknowledged", c.AllowUnacknowledged).Bool("allow_sender_window_loss", c.AllowSenderWindowLoss).
		Msg("syslog source listening")
	return nil
}

// stopAcceptingOn waits for the stop signal (the end of Open's context).
//
// Invariant 7: on the stop signal, stop accepting connections and datagrams.
// Open RELP sessions stay until Teardown, so that records acked while the
// pipeline drains still get their responses.
func (s *Source) stopAcceptingOn(ctx context.Context) {
	defer s.wg.Done()
	select {
	case <-ctx.Done():
		s.stopAccepting.Store(true)
		// guard: syslog-stop-accepting tests=^TestSource_StopSignalStopsAccepting$ pkgs=./
		s.closeListeners()
	case <-s.done:
	}
}

func (s *Source) init() error {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Errorf("boot id: %w", err)
	}
	s.boot = hex.EncodeToString(b[:])
	s.out = make(chan opencdc.Record, s.config.MaxInFlight)
	s.fatal = make(chan struct{})
	s.done = make(chan struct{})
	s.pending = make(map[string]func())
	s.conns = make(map[net.Conn]struct{})
	s.sessions = make(map[*relp.Session]struct{})
	return nil
}

// Addr is the address the listener is bound to.
func (s *Source) Addr() string {
	switch {
	case s.ln != nil:
		return s.ln.Addr().String()
	case s.udp != nil:
		return s.udp.LocalAddr().String()
	}
	return ""
}

func (s *Source) listen(ctx context.Context) (net.Listener, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", s.config.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", s.config.ListenAddr, err)
	}
	if s.config.Transport != TransportTLS {
		return ln, nil
	}
	tc, err := s.tlsConfig()
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	return tls.NewListener(ln, tc), nil
}

func (s *Source) tlsConfig() (*tls.Config, error) {
	c := &s.config
	cert, err := tls.LoadX509KeyPair(c.TLSCertFile, c.TLSKeyFile)
	if err != nil {
		return nil, codedErr(CodeConfigInvalid, "tls.certFile", "check the certificate and key files", "load key pair: %v", err)
	}
	tc := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	if c.TLSClientCAFile != "" {
		pem, err := os.ReadFile(c.TLSClientCAFile)
		if err != nil {
			return nil, codedErr(CodeConfigInvalid, "tls.clientCAFile", "check the file", "read: %v", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, codedErr(CodeConfigInvalid, "tls.clientCAFile", "use a PEM file with at least one certificate", "no certificate found")
		}
		tc.ClientCAs, tc.ClientAuth = pool, tls.RequireAndVerifyClientCert
	}
	return tc, nil
}

func (s *Source) accept(ctx context.Context) {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if !s.isClosed() && !s.stopAccepting.Load() {
				_ = s.stop(fmt.Errorf("accept: %w", err))
			}
			return
		}
		if !s.track(conn) {
			_ = conn.Close()
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.untrack(conn)
			if s.config.Transport == TransportRELP {
				s.serveRELP(ctx, conn)
			} else {
				s.serveStream(ctx, conn)
			}
		}()
	}
}

func (s *Source) serveStream(ctx context.Context, conn net.Conn) {
	var f framing.Framer
	if s.config.Framing == FramingNonTransparent {
		f = framing.NewNonTransparent(conn, s.config.MaxMessageBytes)
	} else {
		f = framing.NewOctetCounting(conn, s.config.MaxMessageBytes)
	}
	remote := conn.RemoteAddr().String()
	for {
		frame, err := f.Next()
		if err != nil {
			var fe *framing.FrameError
			if errors.As(err, &fe) && !s.isClosed() {
				_ = s.failFrame(ctx, remote, fe.Partial, fe.Error())
			}
			return
		}
		if s.config.Framing == FramingNonTransparent && s.config.Format != string(syslogparse.FormatRaw) {
			// Invariant 6: a frame with no <PRI> is the tail of a message
			// that contained a LF; never pass it as a message of its own.
			// guard: syslog-continuation-frame tests=^TestSource_NonTransparentContinuation$ pkgs=./
			if !framing.HasPRI(frame) {
				if s.failFrame(ctx, remote, frame, "frame has no <PRI> header: the continuation of a message split at a LF") != nil {
					return
				}
				continue
			}
		}
		if s.handle(ctx, remote, frame, nil) != nil {
			return
		}
	}
}

func (s *Source) serveRELP(ctx context.Context, conn net.Conn) {
	sess := relp.NewSession(conn, s.config.MaxMessageBytes)
	s.mu.Lock()
	s.sessions[sess] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.sessions, sess)
		s.mu.Unlock()
	}()
	remote := conn.RemoteAddr().String()
	err := sess.Serve(func(txnr int, msg []byte) error {
		return s.handle(ctx, remote, msg, func() {
			if err := sess.Ack(txnr); err != nil {
				// The record is acked downstream but the sender did not hear
				// it: it resends, and the pipeline sees a duplicate.
				sdk.Logger(ctx).Debug().Err(err).Int("txnr", txnr).Msg("RELP response not delivered; the sender will resend")
			}
		})
	})
	var pe *relp.ProtocolError
	if errors.As(err, &pe) && sess.Opened() && !s.isClosed() {
		// Unanswered messages are resent by the sender, so nothing is lost
		// here; a sender that keeps sending an invalid stream would loop, so
		// under strict the pipeline stops and says why.
		_ = s.failFrame(ctx, remote, nil, pe.Error())
	}
}

func (s *Source) serveUDP(ctx context.Context) {
	defer s.wg.Done()
	buf := make([]byte, s.config.MaxMessageBytes+1)
	oob := make([]byte, 128)
	for {
		n, truncated, drops, haveDrops, addr, err := readUDP(s.udp, buf, oob)
		if haveDrops {
			s.stats.setOverflow(ctx, uint64(drops))
		}
		if err != nil {
			if !s.isClosed() && !s.stopAccepting.Load() {
				_ = s.stop(fmt.Errorf("read udp: %w", err))
			}
			return
		}
		remote := ""
		if addr != nil {
			remote = addr.String()
		}
		msg := append([]byte(nil), buf[:n]...)
		if truncated || n > s.config.MaxMessageBytes {
			if s.failFrame(ctx, remote, msg, fmt.Sprintf("datagram longer than maxMessageBytes %d", s.config.MaxMessageBytes)) != nil {
				return
			}
			continue
		}
		if s.handle(ctx, remote, msg, nil) != nil {
			return
		}
	}
}

// handle turns one message into a record and queues it. ack is the upstream
// acknowledgment, run by Ack; nil when the transport has none.
func (s *Source) handle(_ context.Context, remote string, msg []byte, ack func()) error {
	payload, err := s.parse(msg)
	if err != nil {
		s.stats.parseFailures.Add(1)
		code := CodeParseFailed
		reason := err.Error()
		// Invariant 6: a message the parser refuses is never passed on as
		// parsed. strict stops; raw-on-failure passes the raw bytes, flagged.
		// guard: syslog-parse-strict tests=^TestSource_StrictParseFailureStops$ pkgs=./
		if s.config.Parse == ParseStrict {
			return s.stop(codedErr(code, "parse", "fix the sender's format, set format to match it, or set parse: raw-on-failure to pass such messages on flagged",
				"a message from %s is not valid %s (%d bytes): %s", remote, s.config.Format, len(msg), reason))
		}
		rec := s.record(remote, opencdc.RawData(msg))
		rec.Metadata[MetadataParseError] = code + ": " + reason
		return s.enqueue(rec, ack)
	}
	return s.enqueue(s.record(remote, payload), ack)
}

// failFrame handles a frame that is not a valid message: strict stops the
// source, raw-on-failure passes what was read, flagged.
func (s *Source) failFrame(_ context.Context, remote string, partial []byte, reason string) error {
	// guard: syslog-frame-invalid-strict tests=^TestSource_FrameInvalid$ pkgs=./
	if s.config.Parse == ParseStrict {
		return s.stop(codedErr(CodeFrameInvalid, "framing", "check the sender's framing and maxMessageBytes, or set parse: raw-on-failure to pass such frames on flagged",
			"invalid frame from %s: %s", remote, reason))
	}
	s.stats.parseFailures.Add(1)
	if len(partial) == 0 {
		return nil
	}
	rec := s.record(remote, opencdc.RawData(partial))
	rec.Metadata[MetadataParseError] = CodeFrameInvalid + ": " + reason
	// No upstream acknowledgment: RELP frame errors carry no message, and the
	// stream transports have none.
	return s.enqueue(rec, nil)
}

func (s *Source) parse(msg []byte) (opencdc.Data, error) {
	format := syslogparse.Format(s.config.Format)
	if format == syslogparse.FormatRaw {
		return opencdc.RawData(msg), nil
	}
	m, err := syslogparse.Parse(format, msg, syslogparse.RFC3164Options{Year: s.config.RFC3164Year, Location: s.loc, Now: s.now})
	if err != nil {
		return nil, err //nolint:wrapcheck // a *ParseError, reported with its code by the caller
	}
	return structured(m), nil
}

// structured is the record payload of a parsed message. Every field is
// present, empty when the message does not carry it. The message is a string
// when it is valid UTF-8 and the raw bytes otherwise (invariant 6).
func structured(m *syslogparse.Message) opencdc.StructuredData {
	sd := make([]any, 0, len(m.StructuredData))
	for _, el := range m.StructuredData {
		params := make([]any, 0, len(el.Params))
		for _, p := range el.Params {
			params = append(params, map[string]any{"name": p.Name, "value": p.Value})
		}
		sd = append(sd, map[string]any{"id": el.ID, "params": params})
	}
	var msg any = string(m.Msg)
	if !utf8.Valid(m.Msg) {
		msg = append([]byte(nil), m.Msg...)
	}
	t := ""
	if !m.Time.IsZero() {
		t = m.Time.Format(time.RFC3339Nano)
	}
	return opencdc.StructuredData{
		"priority": m.Priority, "facility": m.Facility, "severity": m.Severity, "version": m.Version,
		"timestamp": m.Timestamp, "time": t, "hostname": m.Hostname, "app_name": m.AppName,
		"proc_id": m.ProcID, "msg_id": m.MsgID, "structured_data": sd, "message": msg,
	}
}

func (s *Source) record(remote string, payload opencdc.Data) opencdc.Record {
	md := opencdc.Metadata{
		MetadataTransport:  s.config.Transport,
		MetadataRemoteAddr: remote,
		MetadataFormat:     s.config.Format,
	}
	md.SetCreatedAt(s.now())
	return opencdc.Record{Operation: opencdc.OperationCreate, Metadata: md, Payload: opencdc.Change{After: payload}}
}

// enqueue gives the record a position, registers its acknowledgment and
// queues it for ReadN. It blocks while maxInFlight records wait (back
// pressure).
func (s *Source) enqueue(rec opencdc.Record, ack func()) error {
	rec.Position = opencdc.Position("syslog/v1/" + s.boot + "/" + strconv.FormatUint(s.seq.Add(1), 10))
	s.mu.Lock()
	s.pending[string(rec.Position)] = ack
	s.mu.Unlock()
	select {
	case s.out <- rec:
		s.stats.read.Add(1)
		return nil
	case <-s.done:
	case <-s.fatal:
	}
	s.mu.Lock()
	delete(s.pending, string(rec.Position))
	s.mu.Unlock()
	return errClosed
}

// stop records the first coded stop; ReadN returns it from then on.
func (s *Source) stop(err error) error {
	s.fatalOnce.Do(func() {
		s.fatalErr = err
		close(s.fatal)
	})
	return err
}

// ReadN returns up to n records, waiting for the first. Records queued before
// a stop are returned before the stop's error.
func (s *Source) ReadN(ctx context.Context, n int) ([]opencdc.Record, error) {
	var recs []opencdc.Record
	select {
	case r := <-s.out:
		recs = append(recs, r)
	default:
		select {
		case r := <-s.out:
			recs = append(recs, r)
		case <-s.fatal:
			return nil, s.fatalErr
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	for len(recs) < n {
		select {
		case r := <-s.out:
			recs = append(recs, r)
		default:
			return recs, nil
		}
	}
	return recs, nil
}

// Ack runs the upstream acknowledgment of the record at position, if its
// transport has one.
func (s *Source) Ack(_ context.Context, position opencdc.Position) error {
	s.mu.Lock()
	ack, ok := s.pending[string(position)]
	delete(s.pending, string(position))
	s.mu.Unlock()
	// guard: syslog-unknown-position tests=^TestSource_AckUnknownPosition$ pkgs=./
	if !ok {
		return codedErr(CodeUnknownPosition, "", "report this as a bug: Conduit acked a position this source did not issue in this run",
			"ack for unknown position %q", position)
	}
	s.stats.acked.Add(1)
	if ack != nil {
		// Invariant 1: the RELP response for a message is sent here and
		// nowhere else, so only after Source.Ack for its record.
		// guard: syslog-relp-response-after-ack tests=^TestRELP_ResponseOnlyAfterAck$ pkgs=./
		ack()
	}
	return nil
}

// Teardown stops the listener and closes every connection. Unacknowledged RELP
// messages are not answered: the sender resends them. TCP, TLS and UDP
// messages read and not acked are lost, which transport.allowUnacknowledged
// named.
func (s *Source) Teardown(ctx context.Context) error {
	return s.shutdown(ctx)
}

// abortOpen releases what a half-finished Open started. It uses its own
// bounded context: the Open context may already be cancelled, and the
// goroutines end as soon as the listeners and connections close.
func (s *Source) abortOpen(ctx context.Context) {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := s.shutdown(cctx); err != nil {
		sdk.Logger(ctx).Warn().Err(err).Msg("syslog: releasing the listener after a failed Open")
	}
}

// shutdown closes the listeners, every connection and the metrics server and
// waits for the goroutines. It is idempotent.
func (s *Source) shutdown(ctx context.Context) error {
	if s.done == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.done)
	sessions := make([]*relp.Session, 0, len(s.sessions))
	for sess := range s.sessions {
		sessions = append(sessions, sess)
	}
	s.mu.Unlock()
	s.closeListeners()
	for _, sess := range sessions {
		_ = sess.ServerClose()
	}
	s.mu.Lock()
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	if s.metrics != nil {
		s.metrics.close(ctx)
	}
	waited := make(chan struct{})
	go func() { s.wg.Wait(); close(waited) }()
	select {
	case <-waited:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("teardown: %w", ctx.Err())
	}
}

func (s *Source) closeListeners() {
	if s.ln != nil {
		_ = s.ln.Close()
	}
	if s.udp != nil {
		_ = s.udp.Close()
	}
}

func (s *Source) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *Source) track(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *Source) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
	_ = c.Close()
}

// inFlight is the number of records handed out or queued and not yet acked.
func (s *Source) inFlight() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pending)
}
