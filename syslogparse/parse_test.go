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
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestParseRFC5424_Examples(t *testing.T) {
	// The four examples of RFC 5424 section 6.5, plus edge cases.
	tests := []struct {
		name string
		in   string
		want Message
	}{{
		name: "rfc example 1 with BOM",
		in:   "<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - \xef\xbb\xbf'su root' failed for lonvick on /dev/pts/8",
		want: Message{
			Format: FormatRFC5424, Priority: 34, Facility: 4, Severity: 2, Version: 1,
			Timestamp: "2003-10-11T22:14:15.003Z", Time: time.Date(2003, 10, 11, 22, 14, 15, 3e6, time.UTC),
			Hostname: "mymachine.example.com", AppName: "su", MsgID: "ID47",
			Msg: []byte("\xef\xbb\xbf'su root' failed for lonvick on /dev/pts/8"),
		},
	}, {
		name: "rfc example 2 with offset",
		in:   "<165>1 2003-08-24T05:14:15.000003-07:00 192.0.2.1 myproc 8710 - - %% It's time to make the do-nuts.",
		want: Message{
			Format: FormatRFC5424, Priority: 165, Facility: 20, Severity: 5, Version: 1,
			Timestamp: "2003-08-24T05:14:15.000003-07:00",
			Time:      time.Date(2003, 8, 24, 5, 14, 15, 3000, time.FixedZone("", -7*3600)),
			Hostname:  "192.0.2.1", AppName: "myproc", ProcID: "8710",
			Msg: []byte("%% It's time to make the do-nuts."),
		},
	}, {
		name: "rfc example 4 with structured data and repeated param",
		in:   `<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 [exampleSDID@32473 iut="3" eventSource="App\"li\]c\\ation" eventID="1011"][examplePriority@32473 class="high" class="low"]`,
		want: Message{
			Format: FormatRFC5424, Priority: 165, Facility: 20, Severity: 5, Version: 1,
			Timestamp: "2003-10-11T22:14:15.003Z", Time: time.Date(2003, 10, 11, 22, 14, 15, 3e6, time.UTC),
			Hostname: "mymachine.example.com", AppName: "evntslog", MsgID: "ID47",
			StructuredData: []SDElement{
				{ID: "exampleSDID@32473", Params: []SDParam{{"iut", "3"}, {"eventSource", `App"li]c\ation`}, {"eventID", "1011"}}},
				{ID: "examplePriority@32473", Params: []SDParam{{"class", "high"}, {"class", "low"}}},
			},
		},
	}, {
		name: "all nil, no msg",
		in:   "<0>1 - - - - - -",
		want: Message{Format: FormatRFC5424, Version: 1},
	}, {
		name: "empty msg after SP is kept as empty, not nil",
		in:   "<0>1 - - - - - - ",
		want: Message{Format: FormatRFC5424, Version: 1, Msg: []byte{}},
	}, {
		name: "unknown escape kept verbatim",
		in:   `<13>1 - h a - - [x a="b\nc"] m`,
		want: Message{
			Format: FormatRFC5424, Priority: 13, Facility: 1, Severity: 5, Version: 1, Hostname: "h", AppName: "a",
			StructuredData: []SDElement{{ID: "x", Params: []SDParam{{"a", `b\nc`}}}}, Msg: []byte("m"),
		},
	}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseRFC5424([]byte(tt.in))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !got.Time.Equal(tt.want.Time) {
				t.Fatalf("time: got %v, want %v", got.Time, tt.want.Time)
			}
			got.Time, tt.want.Time = time.Time{}, time.Time{}
			if !reflect.DeepEqual(*got, tt.want) {
				t.Fatalf("got  %+v\nwant %+v", *got, tt.want)
			}
		})
	}
}

func TestParseRFC5424_Refusals(t *testing.T) {
	for _, in := range []string{
		"",
		"no pri",
		"<>1 - - - - - -",
		"<192>1 - - - - - -",
		"<01>1 - - - - - -",
		"<1234>1 - - - - - -",
		"<13>0 - - - - - -",
		"<13> - - - - - -",
		"<13>1  - - - - -",
		"<13>1 2003-10-11T22:14:15.0000003Z - - - - -",                    // 7 fraction digits
		"<13>1 2003-10-11t22:14:15Z - - - - -",                            // lower-case t
		"<13>1 2003-10-11T22:14:15 - - - - -",                             // no offset
		"<13>1 2003-10-11T22:14:60Z - - - - -",                            // leap second
		"<13>1 2003-02-30T22:14:15Z - - - - -",                            // no such day
		"<13>1 - h a - - [x a=\"b\"",                                      // SD not closed
		"<13>1 - h a - - [x a=\"b]\"] m",                                  // unescaped ]
		"<13>1 - h a - - [x a=\"\xff\"] m",                                // value not UTF-8
		"<13>1 - h a - - x",                                               // SD not - or [
		"<13>1 - h a - - -m",                                              // no SP before MSG
		"<13>1 - h\x01 a - - - m",                                         // control byte in HOSTNAME
		"<13>1 - h " + string(bytes.Repeat([]byte("a"), 49)) + " - - - m", // APP-NAME too long
		"<13>1 - h a - - [" + string(bytes.Repeat([]byte("a"), 33)) + "] m",
	} {
		m, err := ParseRFC5424([]byte(in))
		var pe *ParseError
		if !errors.As(err, &pe) {
			t.Errorf("%q: want ParseError, got %+v, %v", in, m, err)
			continue
		}
		if pe.Offset < 0 || pe.Offset > len(in) {
			t.Errorf("%q: offset %d out of range", in, pe.Offset)
		}
	}
}

func TestParseRFC3164(t *testing.T) {
	ny, _ := time.LoadLocation("America/New_York")
	now := func() time.Time { return time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC) }
	tests := []struct {
		name string
		in   string
		opts RFC3164Options
		want Message
	}{{
		name: "rfc 3164 example, December read in January goes to the previous year",
		in:   "<34>Dec 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8",
		opts: RFC3164Options{Now: now},
		want: Message{
			Format: FormatRFC3164, Priority: 34, Facility: 4, Severity: 2, Timestamp: "Dec 11 22:14:15",
			Time: time.Date(2025, 12, 11, 22, 14, 15, 0, time.UTC), Hostname: "mymachine", AppName: "su",
			Msg: []byte("'su root' failed for lonvick on /dev/pts/8"),
		},
	}, {
		name: "space-padded day, procid, configured year and zone",
		in:   "<13>Feb  5 01:02:03 host sshd[4242]: Accepted publickey",
		opts: RFC3164Options{Year: 2024, Location: ny},
		want: Message{
			Format: FormatRFC3164, Priority: 13, Facility: 1, Severity: 5, Timestamp: "Feb  5 01:02:03",
			Time: time.Date(2024, 2, 5, 1, 2, 3, 0, ny), Hostname: "host", AppName: "sshd", ProcID: "4242",
			Msg: []byte("Accepted publickey"),
		},
	}, {
		name: "no tag shape keeps the whole content",
		in:   "<13>Feb 05 01:02:03 host just some text: here",
		opts: RFC3164Options{Year: 2024},
		want: Message{
			Format: FormatRFC3164, Priority: 13, Facility: 1, Severity: 5, Timestamp: "Feb 05 01:02:03",
			Time: time.Date(2024, 2, 5, 1, 2, 3, 0, time.UTC), Hostname: "host",
			Msg: []byte("just some text: here"),
		},
	}, {
		name: "second SP after the colon is kept",
		in:   "<13>Feb 05 01:02:03 host app:  two",
		opts: RFC3164Options{Year: 2024},
		want: Message{
			Format: FormatRFC3164, Priority: 13, Facility: 1, Severity: 5, Timestamp: "Feb 05 01:02:03",
			Time: time.Date(2024, 2, 5, 1, 2, 3, 0, time.UTC), Hostname: "host", AppName: "app",
			Msg: []byte(" two"),
		},
	}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseRFC3164([]byte(tt.in), tt.opts)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !got.Time.Equal(tt.want.Time) {
				t.Fatalf("time: got %v, want %v", got.Time, tt.want.Time)
			}
			got.Time, tt.want.Time = time.Time{}, time.Time{}
			if !reflect.DeepEqual(*got, tt.want) {
				t.Fatalf("got  %+v\nwant %+v", *got, tt.want)
			}
		})
	}
}

func TestParseRFC3164_Refusals(t *testing.T) {
	for _, in := range []string{
		"Dec 11 22:14:15 host app: no pri",
		"<13>Dex 11 22:14:15 host app: x",
		"<13>Dec 11 24:14:15 host app: x",
		"<13>Dec 32 22:14:15 host app: x",
		"<13>Feb 29 22:14:15 host app: x", // 2025 has no Feb 29
		"<13>Dec 11 22:14:15",
		"<13>Dec 11 22:14:15 host",
		"<13>2026-01-01T00:00:00Z host app: rfc 5424 timestamp",
	} {
		_, err := ParseRFC3164([]byte(in), RFC3164Options{Year: 2025})
		var pe *ParseError
		if !errors.As(err, &pe) {
			t.Errorf("%q: want ParseError, got %v", in, err)
		}
	}
}

func TestParseRaw(t *testing.T) {
	in := []byte("anything \x00 at all")
	m, err := Parse(FormatRaw, in, RFC3164Options{})
	if err != nil || !bytes.Equal(m.Msg, in) {
		t.Fatalf("got %+v, %v", m, err)
	}
}

func checkParsed(t *testing.T, in []byte, m *Message, err error) {
	t.Helper()
	if err != nil {
		var pe *ParseError
		if !errors.As(err, &pe) {
			t.Fatalf("error is not a ParseError: %v", err)
		}
		if pe.Offset < 0 || pe.Offset > len(in) {
			t.Fatalf("offset %d outside 0..%d", pe.Offset, len(in))
		}
		if m != nil {
			t.Fatal("message returned with an error")
		}
		return
	}
	// Invariant 6: MSG is the verbatim tail of the input, header fields are
	// substrings of it, PRI is consistent.
	if !bytes.HasSuffix(in, m.Msg) {
		t.Fatalf("Msg %q is not the tail of the input", m.Msg)
	}
	for _, s := range []string{m.Timestamp, m.Hostname, m.AppName, m.ProcID, m.MsgID} {
		if !bytes.Contains(in, []byte(s)) {
			t.Fatalf("field %q is not in the input", s)
		}
	}
	if m.Priority < 0 || m.Priority > 191 || m.Facility*8+m.Severity != m.Priority {
		t.Fatalf("bad PRI %d/%d/%d", m.Priority, m.Facility, m.Severity)
	}
	if m.Timestamp == "" != m.Time.IsZero() {
		t.Fatalf("Timestamp %q and Time %v disagree", m.Timestamp, m.Time)
	}
}

func FuzzParseRFC5424(f *testing.F) {
	for _, s := range []string{
		"<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - 'su root' failed",
		`<165>1 2003-10-11T22:14:15.003Z h evntslog - ID47 [a@1 x="1" y="\"\]\\"][b z=""] msg`,
		"<0>1 - - - - - -",
		"<191>99 - - - - - - \xef\xbb\xbf",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		m, err := ParseRFC5424(in)
		checkParsed(t, in, m, err)
	})
}

func FuzzParseRFC3164(f *testing.F) {
	for _, s := range []string{
		"<34>Oct 11 22:14:15 mymachine su: 'su root' failed",
		"<13>Feb  5 01:02:03 host sshd[4242]: Accepted",
		"<13>Feb 29 01:02:03 host x",
	} {
		f.Add([]byte(s), 2024)
	}
	f.Fuzz(func(t *testing.T, in []byte, year int) {
		if year < 0 || year > 9999 {
			return
		}
		m, err := ParseRFC3164(in, RFC3164Options{Year: year})
		checkParsed(t, in, m, err)
	})
}
