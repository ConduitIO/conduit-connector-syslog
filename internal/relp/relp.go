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

// Package relp is the server side of RELP, the Reliable Event Logging
// Protocol (librelp, https://www.rsyslog.com/doc/relp.html), as rsyslog's
// omrelp speaks it.
//
// The package parses frames and writes responses; it never answers a syslog
// frame on its own. The caller decides when, which is how the syslog source
// holds each response until Source.Ack (invariant 1). A syslog frame is never
// answered with anything but 200: rsyslog treats a non-200 response as a
// permanent failure of that message and does not resend it.
//
// A Session is safe for one reading goroutine and any number of responding
// goroutines.
package relp

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
)

// Commands of RELP version 0.
const (
	CmdOpen        = "open"
	CmdSyslog      = "syslog"
	CmdClose       = "close"
	CmdRsp         = "rsp"
	CmdServerClose = "serverclose"
)

// Frame is one RELP frame: TXNR SP COMMAND SP DATALEN [SP DATA] LF.
type Frame struct {
	Txnr    int
	Command string
	Data    []byte
}

// ProtocolError is a stream that is not valid RELP. It never contains message
// bytes.
type ProtocolError struct{ Reason string }

func (e *ProtocolError) Error() string { return "relp: " + e.Reason }

func perr(format string, args ...any) error {
	return &ProtocolError{Reason: fmt.Sprintf(format, args...)}
}

// ReadFrame reads one frame. maxData bounds DATALEN. At a clean end of stream
// (between frames) it returns io.EOF.
func ReadFrame(r *bufio.Reader, maxData int) (Frame, error) {
	var f Frame
	txnr, err := readNumber(r, 9, true)
	if err != nil {
		return f, err
	}
	f.Txnr = txnr
	cmd := make([]byte, 0, 12)
	for {
		c, err := r.ReadByte()
		if err != nil {
			return f, perr("stream ended inside COMMAND")
		}
		if c == ' ' {
			break
		}
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') || len(cmd) == 32 {
			return f, perr("COMMAND is not 1 to 32 letters")
		}
		cmd = append(cmd, c)
	}
	if len(cmd) == 0 {
		return f, perr("COMMAND is empty")
	}
	f.Command = string(cmd)
	n, err := readNumberUntil(r, 9)
	if err != nil {
		return f, err
	}
	// guard: relp-datalen-limit tests=^TestReadFrame_DataLimit$ pkgs=./internal/relp
	if n.value > maxData {
		return f, perr("DATALEN %d above the %d byte limit", n.value, maxData)
	}
	if n.value == 0 {
		if n.end == ' ' {
			// "N cmd 0 \n" is tolerated: an empty DATA after SP.
			if c, err := r.ReadByte(); err != nil || c != '\n' {
				return f, perr("missing LF after empty DATA")
			}
		}
		return f, nil
	}
	if n.end != ' ' {
		return f, perr("missing SP before DATA")
	}
	f.Data = make([]byte, n.value)
	if _, err := io.ReadFull(r, f.Data); err != nil {
		return f, perr("stream ended inside DATA")
	}
	if c, err := r.ReadByte(); err != nil || c != '\n' {
		return f, perr("missing LF after DATA")
	}
	return f, nil
}

type number struct {
	value int
	end   byte
}

// readNumber reads digits up to SP. eofOK makes an end of stream before the
// first digit a clean io.EOF.
func readNumber(r *bufio.Reader, maxDigits int, eofOK bool) (int, error) {
	v, digits := 0, 0
	for {
		c, err := r.ReadByte()
		if err != nil {
			if eofOK && digits == 0 && errors.Is(err, io.EOF) {
				return 0, io.EOF
			}
			return 0, perr("stream ended inside TXNR")
		}
		if c == ' ' && digits > 0 {
			return v, nil
		}
		if c < '0' || c > '9' || digits == maxDigits {
			return 0, perr("TXNR is not 1 to %d digits", maxDigits)
		}
		v = v*10 + int(c-'0')
		digits++
	}
}

// readNumberUntil reads DATALEN, which ends in SP (DATA follows) or LF (no
// DATA).
func readNumberUntil(r *bufio.Reader, maxDigits int) (number, error) {
	v, digits := 0, 0
	for {
		c, err := r.ReadByte()
		if err != nil {
			return number{}, perr("stream ended inside DATALEN")
		}
		if (c == ' ' || c == '\n') && digits > 0 {
			return number{value: v, end: c}, nil
		}
		if c < '0' || c > '9' || digits == maxDigits {
			return number{}, perr("DATALEN is not 1 to %d digits", maxDigits)
		}
		v = v*10 + int(c-'0')
		digits++
	}
}

// AppendFrame encodes a frame.
func AppendFrame(dst []byte, f Frame) []byte {
	dst = strconv.AppendInt(dst, int64(f.Txnr), 10)
	dst = append(dst, ' ')
	dst = append(dst, f.Command...)
	dst = append(dst, ' ')
	dst = strconv.AppendInt(dst, int64(len(f.Data)), 10)
	if len(f.Data) > 0 {
		dst = append(dst, ' ')
		dst = append(dst, f.Data...)
	}
	return append(dst, '\n')
}

// Session is one RELP connection, server side.
type Session struct {
	conn    net.Conn
	r       *bufio.Reader
	maxData int

	wmu    sync.Mutex
	opened atomic.Bool
}

// Opened reports whether the client completed the open handshake.
func (s *Session) Opened() bool { return s.opened.Load() }

// NewSession wraps an accepted connection.
func NewSession(conn net.Conn, maxData int) *Session {
	return &Session{conn: conn, r: bufio.NewReader(conn), maxData: maxData}
}

// Handler is called for every syslog frame, in stream order. It may block,
// which stops reading from the connection (back pressure). It must arrange
// for Session.Ack to be called once the message is durably handled, and never
// before. An error ends the session without a response.
type Handler func(txnr int, msg []byte) error

// software is what the server announces in its open response.
const software = "conduit-connector-syslog"

// Serve reads frames until the client closes the session, the stream ends or
// a frame is invalid. open and close are answered here; syslog frames go to h
// and are answered only through Ack.
func (s *Session) Serve(h Handler) error {
	for {
		f, err := ReadFrame(s.r, s.maxData)
		if err != nil {
			return err
		}
		switch f.Command {
		case CmdOpen:
			if s.opened.Load() {
				return perr("second open in one session")
			}
			if !offersSyslog(f.Data) {
				_ = s.write(Frame{Txnr: f.Txnr, Command: CmdRsp, Data: []byte("500 the server only supports commands=syslog")})
				return perr("client does not offer commands=syslog")
			}
			s.opened.Store(true)
			body := "200 OK\nrelp_version=0\nrelp_software=" + software + "\ncommands=syslog"
			if err := s.write(Frame{Txnr: f.Txnr, Command: CmdRsp, Data: []byte(body)}); err != nil {
				return err
			}
		case CmdSyslog:
			if !s.opened.Load() {
				return perr("syslog frame before open")
			}
			if err := h(f.Txnr, f.Data); err != nil {
				return err
			}
		case CmdClose:
			// Messages still unanswered stay unanswered: the client resends
			// them in its next session.
			_ = s.write(Frame{Txnr: f.Txnr, Command: CmdRsp})
			return nil
		default:
			return perr("unsupported command %q", f.Command)
		}
	}
}

// Ack answers the syslog frame txnr with 200 OK. Call it only after the
// message's record was acknowledged by the pipeline.
func (s *Session) Ack(txnr int) error {
	return s.write(Frame{Txnr: txnr, Command: CmdRsp, Data: []byte("200 OK")})
}

// ServerClose tells the client that the server ends the session; unanswered
// messages are resent by the client in its next session.
func (s *Session) ServerClose() error {
	return s.write(Frame{Txnr: 0, Command: CmdServerClose})
}

func (s *Session) write(f Frame) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_, err := s.conn.Write(AppendFrame(nil, f))
	if err != nil {
		return fmt.Errorf("relp: write %s: %w", f.Command, err)
	}
	return nil
}

func offersSyslog(data []byte) bool {
	for _, line := range bytes.Split(data, []byte("\n")) {
		k, v, ok := bytes.Cut(line, []byte("="))
		if !ok || string(k) != "commands" {
			continue
		}
		for _, c := range bytes.Split(v, []byte(",")) {
			if string(bytes.TrimSpace(c)) == CmdSyslog {
				return true
			}
		}
	}
	return false
}
