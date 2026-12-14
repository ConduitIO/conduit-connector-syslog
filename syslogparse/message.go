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

package syslogparse

import (
	"fmt"
	"time"
)

// Format names a syslog message format.
type Format string

// Formats the package parses.
const (
	FormatRFC5424 Format = "rfc5424"
	FormatRFC3164 Format = "rfc3164"
	FormatRaw     Format = "raw"
)

// Message is a parsed syslog message. Fields the format does not carry, or
// that the message gives as the NILVALUE "-", are empty.
type Message struct {
	Format   Format
	Priority int // PRI value, 0..191.
	Facility int // Priority / 8.
	Severity int // Priority % 8.
	Version  int // RFC 5424 VERSION; 0 for RFC 3164.

	// Timestamp is the timestamp exactly as it appears in the message; empty
	// for the NILVALUE.
	Timestamp string
	// Time is Timestamp resolved to an instant; zero when Timestamp is empty.
	// For RFC 3164 the year and time zone come from [RFC3164Options].
	Time time.Time

	Hostname string
	AppName  string // RFC 5424 APP-NAME, RFC 3164 TAG.
	ProcID   string
	MsgID    string

	// StructuredData holds the RFC 5424 SD-ELEMENTs in message order.
	StructuredData []SDElement

	// Msg is the MSG part verbatim; nil when the message has none.
	Msg []byte
}

// SDElement is one RFC 5424 SD-ELEMENT.
type SDElement struct {
	ID     string
	Params []SDParam
}

// SDParam is one SD-PARAM, with the escapes \" \\ \] resolved.
type SDParam struct {
	Name  string
	Value string
}

// ParseError reports why a message is not valid in the requested format and
// at which byte offset parsing stopped. It never contains message bytes, so
// it is safe to log.
type ParseError struct {
	Format Format
	Offset int
	Reason string
}

func (e *ParseError) Error() string {
	return fmt.Sprintf("%s: offset %d: %s", e.Format, e.Offset, e.Reason)
}

func perr(f Format, off int, format string, args ...any) *ParseError {
	return &ParseError{Format: f, Offset: off, Reason: fmt.Sprintf(format, args...)}
}

// ParsePRI parses the "<PRI>" header at the start of b and returns the
// priority and the number of bytes it takes. PRI is 1 to 3 digits, 0..191,
// without leading zeros (RFC 5424 section 6.2.1; "<0>" is valid).
func ParsePRI(b []byte) (pri, n int, err error) {
	return parsePRI(FormatRaw, b)
}

func parsePRI(f Format, b []byte) (pri, n int, err error) {
	if len(b) == 0 || b[0] != '<' {
		return 0, 0, perr(f, 0, "missing '<' of PRI")
	}
	i := 1
	for i < len(b) && i <= 4 && isDigit(b[i]) {
		pri = pri*10 + int(b[i]-'0')
		i++
	}
	digits := i - 1
	switch {
	case digits == 0:
		return 0, 0, perr(f, i, "PRI has no digits")
	case digits > 3:
		return 0, 0, perr(f, i, "PRI longer than 3 digits")
	case digits > 1 && b[1] == '0':
		return 0, 0, perr(f, 1, "PRI has a leading zero")
	case pri > 191:
		return 0, 0, perr(f, 1, "PRI %d above 191", pri)
	}
	if i >= len(b) || b[i] != '>' {
		return 0, 0, perr(f, i, "missing '>' of PRI")
	}
	return pri, i + 1, nil
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// isPrintUSASCII is PRINTUSASCII: %d33-126.
func isPrintUSASCII(c byte) bool { return c >= 33 && c <= 126 }

func (m *Message) setPRI(pri int) {
	m.Priority, m.Facility, m.Severity = pri, pri/8, pri%8
}
