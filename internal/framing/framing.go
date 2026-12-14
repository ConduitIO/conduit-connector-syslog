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

// Package framing splits a syslog byte stream (TCP or TLS) into messages, by
// RFC 6587 octet counting or by non-transparent framing (a LF ends a message).
//
// Octet counting is unambiguous: every frame states its length. Non-transparent
// framing cannot tell a message that contains a LF from two messages, so the
// source only uses it when framing.allowNonTransparent is named, and checks
// each frame with [HasPRI] to catch continuation fragments.
//
// A [Framer] is not safe for concurrent use; each connection has its own.
package framing

import (
	"bufio"
	"errors"
	"fmt"
	"io"

	"github.com/conduitio/conduit-connector-syslog/syslogparse"
)

// Framer returns one message per call to Next. At a clean end of stream
// (between frames) Next returns io.EOF. Any other error is a *FrameError, after
// which the stream cannot be resynchronized and the connection must be closed.
type Framer interface {
	Next() ([]byte, error)
}

// FrameError says why the stream is not valid framing and at which stream
// offset. It never contains message bytes.
type FrameError struct {
	Offset int64
	Reason string
	// Partial holds bytes of the frame read before the error (for example a
	// message cut short by the end of the stream). It may be empty.
	Partial []byte
}

func (e *FrameError) Error() string {
	return fmt.Sprintf("offset %d: %s", e.Offset, e.Reason)
}

// HasPRI reports whether frame starts with a valid syslog "<PRI>" header. A
// non-transparent frame without one is the continuation of a message that
// contained a LF.
func HasPRI(frame []byte) bool {
	_, _, err := syslogparse.ParsePRI(frame)
	return err == nil
}

// OctetCounting reads RFC 6587 section 3.4.1 frames: MSG-LEN SP SYSLOG-MSG,
// where MSG-LEN is a decimal without leading zeros.
type OctetCounting struct {
	r   *bufio.Reader
	max int
	off int64
}

// NewOctetCounting returns a Framer that refuses frames longer than maxBytes.
func NewOctetCounting(r io.Reader, maxBytes int) *OctetCounting {
	return &OctetCounting{r: bufio.NewReader(r), max: maxBytes}
}

// Next implements Framer.
func (o *OctetCounting) Next() ([]byte, error) {
	start := o.off
	n, digits := 0, 0
	for {
		c, err := o.r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && digits == 0 {
				return nil, io.EOF
			}
			return nil, o.ferr(start, "stream ended inside MSG-LEN", err)
		}
		o.off++
		if c == ' ' {
			break
		}
		switch {
		case c < '0' || c > '9':
			return nil, o.ferr(start, "MSG-LEN has a non-digit byte", nil)
		case digits == 0 && c == '0':
			return nil, o.ferr(start, "MSG-LEN is 0 or has a leading zero", nil)
		}
		n = n*10 + int(c-'0')
		digits++
		// guard: framing-octet-limit tests=^TestOctetCounting_Refusals$ pkgs=./internal/framing
		if n > o.max {
			return nil, o.ferr(start, fmt.Sprintf("MSG-LEN above the %d byte limit", o.max), nil)
		}
	}
	if digits == 0 {
		return nil, o.ferr(start, "MSG-LEN missing", nil)
	}
	buf := make([]byte, n)
	got, err := io.ReadFull(o.r, buf)
	o.off += int64(got)
	if err != nil {
		return nil, &FrameError{Offset: start, Reason: fmt.Sprintf("stream ended %d bytes into a %d byte frame", got, n), Partial: buf[:got]}
	}
	return buf, nil
}

func (o *OctetCounting) ferr(start int64, reason string, err error) *FrameError {
	if err != nil && !errors.Is(err, io.EOF) {
		reason += ": " + err.Error()
	}
	return &FrameError{Offset: start, Reason: reason}
}

// NonTransparent reads RFC 6587 section 3.4.2 frames: a message ended by LF.
// The LF is removed; every other byte, a CR included, stays in the frame.
// Empty frames (blank lines) are skipped: they carry no data.
type NonTransparent struct {
	r   *bufio.Reader
	max int
	off int64
}

// NewNonTransparent returns a Framer that refuses frames longer than maxBytes.
func NewNonTransparent(r io.Reader, maxBytes int) *NonTransparent {
	return &NonTransparent{r: bufio.NewReader(r), max: maxBytes}
}

// Next implements Framer. A last message the sender ended by closing the
// stream instead of a LF is returned as a frame.
func (t *NonTransparent) Next() ([]byte, error) {
	for {
		start := t.off
		var frame []byte
		for {
			chunk, err := t.r.ReadSlice('\n')
			t.off += int64(len(chunk))
			frame = append(frame, chunk...)
			// guard: framing-nontransparent-limit tests=^TestNonTransparent_Edges$ pkgs=./internal/framing
			if len(frame) > t.max+1 || (len(frame) > t.max && frame[len(frame)-1] != '\n') {
				return nil, &FrameError{Offset: start, Reason: fmt.Sprintf("frame longer than the %d byte limit", t.max), Partial: frame}
			}
			if err == nil {
				frame = frame[:len(frame)-1]
				break
			}
			if errors.Is(err, bufio.ErrBufferFull) {
				continue
			}
			if errors.Is(err, io.EOF) {
				if len(frame) == 0 {
					return nil, io.EOF
				}
				return frame, nil
			}
			return nil, &FrameError{Offset: start, Reason: "read failed: " + err.Error(), Partial: frame}
		}
		if len(frame) > 0 {
			return frame, nil
		}
	}
}
