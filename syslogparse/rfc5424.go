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
	"bytes"
	"time"
	"unicode/utf8"
)

const nilValue = "-"

// ParseRFC5424 parses b as one RFC 5424 SYSLOG-MSG. b is the message only,
// with any transport framing already removed.
func ParseRFC5424(b []byte) (*Message, error) {
	f := FormatRFC5424
	pri, i, err := parsePRI(f, b)
	if err != nil {
		return nil, err
	}
	m := &Message{Format: f}
	m.setPRI(pri)

	// VERSION = NONZERO-DIGIT 0*2DIGIT
	start := i
	for i < len(b) && isDigit(b[i]) && i-start < 3 {
		m.Version = m.Version*10 + int(b[i]-'0')
		i++
	}
	if i == start || b[start] == '0' {
		return nil, perr(f, start, "VERSION missing or starts with 0")
	}
	if i, err = sp(f, b, i, "VERSION"); err != nil {
		return nil, err
	}

	var ts string
	if ts, i, err = field(f, b, i, 0, "TIMESTAMP"); err != nil {
		return nil, err
	}
	if ts != nilValue {
		t, perr := parse5424Time(ts)
		if perr != "" {
			return nil, &ParseError{Format: f, Offset: i - len(ts), Reason: perr}
		}
		m.Timestamp, m.Time = ts, t
	}
	if i, err = sp(f, b, i, "TIMESTAMP"); err != nil {
		return nil, err
	}

	if i, err = parseHeaderFields(b, i, m); err != nil {
		return nil, err
	}

	if m.StructuredData, i, err = parseSD(b, i); err != nil {
		return nil, err
	}
	switch {
	case i == len(b):
	case b[i] == ' ':
		m.Msg = b[i+1:]
	default:
		return nil, perr(f, i, "expected SP or end after STRUCTURED-DATA")
	}
	return m, nil
}

// parseHeaderFields reads HOSTNAME, APP-NAME, PROCID and MSGID, each
// followed by SP.
func parseHeaderFields(b []byte, i int, m *Message) (int, error) {
	f := FormatRFC5424
	var err error
	for _, h := range []struct {
		dst  *string
		max  int
		name string
	}{{&m.Hostname, 255, "HOSTNAME"}, {&m.AppName, 48, "APP-NAME"}, {&m.ProcID, 128, "PROCID"}, {&m.MsgID, 32, "MSGID"}} {
		var v string
		if v, i, err = field(f, b, i, h.max, h.name); err != nil {
			return 0, err
		}
		if v != nilValue {
			*h.dst = v
		}
		if i, err = sp(f, b, i, h.name); err != nil {
			return 0, err
		}
	}

	return i, nil
}

// sp consumes the single SP that must follow a header field.
func sp(f Format, b []byte, i int, after string) (int, error) {
	if i >= len(b) || b[i] != ' ' {
		return 0, perr(f, i, "expected SP after %s", after)
	}
	return i + 1, nil
}

// field reads a run of PRINTUSASCII up to the next SP; max 0 means no limit.
func field(f Format, b []byte, i, maxLen int, name string) (string, int, error) {
	start := i
	for i < len(b) && b[i] != ' ' {
		if !isPrintUSASCII(b[i]) {
			return "", 0, perr(f, i, "%s has a byte outside PRINTUSASCII", name)
		}
		i++
	}
	if i == start {
		return "", 0, perr(f, i, "%s is empty", name)
	}
	if maxLen > 0 && i-start > maxLen {
		return "", 0, perr(f, start, "%s longer than %d", name, maxLen)
	}
	return string(b[start:i]), i, nil
}

// parse5424Time accepts FULL-DATE "T" FULL-TIME with 1 to 6 fraction digits
// and a Z or numeric offset (RFC 5424 section 6.2.3); a leap second is
// refused, as the RFC requires.
func parse5424Time(s string) (time.Time, string) {
	// Shape check first: time.Parse accepts more than the RFC allows (a
	// lower-case t or z, a 9-digit fraction).
	if len(s) < 20 || s[10] != 'T' {
		return time.Time{}, "TIMESTAMP is not FULL-DATE \"T\" FULL-TIME"
	}
	rest := s[19:]
	if rest[0] == '.' {
		n := 1
		for n < len(rest) && isDigit(rest[n]) {
			n++
		}
		if n == 1 || n > 7 {
			return time.Time{}, "TIMESTAMP fraction must have 1 to 6 digits"
		}
		rest = rest[n:]
	}
	if rest != "Z" && (len(rest) != 6 || (rest[0] != '+' && rest[0] != '-') || rest[3] != ':') {
		return time.Time{}, "TIMESTAMP offset must be Z or +hh:mm/-hh:mm"
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, "TIMESTAMP is not a valid date and time"
	}
	return t, ""
}

func parseSD(b []byte, i int) ([]SDElement, int, error) {
	f := FormatRFC5424
	if i >= len(b) {
		return nil, 0, perr(f, i, "STRUCTURED-DATA missing")
	}
	if b[i] == '-' {
		return nil, i + 1, nil
	}
	var out []SDElement
	for i < len(b) && b[i] == '[' {
		var el SDElement
		var err error
		if el.ID, i, err = sdName(b, i+1, "SD-ID"); err != nil {
			return nil, 0, err
		}
		for i < len(b) && b[i] == ' ' {
			var p SDParam
			if p.Name, i, err = sdName(b, i+1, "PARAM-NAME"); err != nil {
				return nil, 0, err
			}
			if i+1 >= len(b) || b[i] != '=' || b[i+1] != '"' {
				return nil, 0, perr(f, i, "expected =\" after PARAM-NAME")
			}
			if p.Value, i, err = sdValue(b, i+2); err != nil {
				return nil, 0, err
			}
			el.Params = append(el.Params, p)
		}
		if i >= len(b) || b[i] != ']' {
			return nil, 0, perr(f, i, "expected ] to close SD-ELEMENT")
		}
		i++
		out = append(out, el)
	}
	if len(out) == 0 {
		return nil, 0, perr(f, i, "STRUCTURED-DATA is neither - nor an SD-ELEMENT")
	}
	return out, i, nil
}

// sdName reads an SD-NAME: 1 to 32 PRINTUSASCII except = SP ] ".
func sdName(b []byte, i int, what string) (string, int, error) {
	start := i
	for i < len(b) && isPrintUSASCII(b[i]) && b[i] != '=' && b[i] != ']' && b[i] != '"' {
		i++
	}
	if i == start || i-start > 32 {
		return "", 0, perr(FormatRFC5424, start, "%s must be 1 to 32 characters", what)
	}
	return string(b[start:i]), i, nil
}

// sdValue reads a PARAM-VALUE up to the closing quote. Only \" \\ and \] are
// escapes; a backslash before any other byte is kept as is (RFC 5424 section
// 6.3.3). The value must be UTF-8.
func sdValue(b []byte, i int) (string, int, error) {
	start := i
	var v bytes.Buffer
	for i < len(b) {
		switch c := b[i]; {
		case c == '"':
			if !utf8.Valid(v.Bytes()) {
				return "", 0, perr(FormatRFC5424, start, "PARAM-VALUE is not UTF-8")
			}
			return v.String(), i + 1, nil
		case c == '\\' && i+1 < len(b) && (b[i+1] == '"' || b[i+1] == '\\' || b[i+1] == ']'):
			v.WriteByte(b[i+1])
			i += 2
		case c == ']':
			return "", 0, perr(FormatRFC5424, i, "unescaped ] in PARAM-VALUE")
		default:
			v.WriteByte(c)
			i++
		}
	}
	return "", 0, perr(FormatRFC5424, i, "PARAM-VALUE has no closing quote")
}
