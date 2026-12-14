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
	"time"
)

// RFC3164Options says how to resolve an RFC 3164 timestamp, which has no year
// and no time zone.
type RFC3164Options struct {
	// Year is the year to assume. 0 means the year of Now in Location,
	// moved back one year when that would put the message more than a month
	// in the future (a December message read in January) and forward one year
	// when it would put it more than eleven months in the past.
	Year int
	// Location is the time zone of the sender's clock. nil means UTC.
	Location *time.Location
	// Now returns the current time; nil means time.Now. Tests set it.
	Now func() time.Time
}

var months = map[string]time.Month{
	"Jan": time.January, "Feb": time.February, "Mar": time.March, "Apr": time.April,
	"May": time.May, "Jun": time.June, "Jul": time.July, "Aug": time.August,
	"Sep": time.September, "Oct": time.October, "Nov": time.November, "Dec": time.December,
}

// ParseRFC3164 parses b as one RFC 3164 message:
//
//	<PRI>Mmm dd hh:mm:ss HOSTNAME [TAG[[PROCID]]:[SP]]CONTENT
//
// PRI, the timestamp and the hostname are required: a message without them is
// a ParseError, not a guess. TAG is a leading run of bytes other than SP, '['
// and ':' that ends in ':' or in "[PROCID]:"; without that shape there is no
// TAG and the whole remainder is Msg. One SP after the ':' is part of the
// separator and is not kept in Msg; any further bytes are.
func ParseRFC3164(b []byte, opts RFC3164Options) (*Message, error) {
	f := FormatRFC3164
	pri, i, err := parsePRI(f, b)
	if err != nil {
		return nil, err
	}
	m := &Message{Format: f}
	m.setPRI(pri)

	if len(b)-i < 16 || b[i+15] != ' ' {
		return nil, perr(f, i, "TIMESTAMP is not \"Mmm dd hh:mm:ss\" followed by SP")
	}
	ts := string(b[i : i+15])
	t, reason := resolve3164Time(ts, opts)
	if reason != "" {
		return nil, perr(f, i, "%s", reason)
	}
	m.Timestamp, m.Time = ts, t
	i += 16

	start := i
	for i < len(b) && b[i] != ' ' {
		if !isPrintUSASCII(b[i]) {
			return nil, perr(f, i, "HOSTNAME has a byte outside PRINTUSASCII")
		}
		i++
	}
	if i == start || i >= len(b) {
		return nil, perr(f, i, "HOSTNAME missing or not followed by SP")
	}
	m.Hostname = string(b[start:i])
	i++

	m.AppName, m.ProcID, i = parseTag(b, i)
	if i < len(b) {
		m.Msg = b[i:]
	}
	return m, nil
}

// parseTag returns the TAG and PROCID at b[i:] and the offset of CONTENT; if
// the bytes have no TAG shape it returns i unchanged.
func parseTag(b []byte, i int) (tag, procID string, next int) {
	j := i
	for j < len(b) && j-i < 48 && b[j] != ' ' && b[j] != '[' && b[j] != ':' && isPrintUSASCII(b[j]) {
		j++
	}
	if j == i || j >= len(b) {
		return "", "", i
	}
	k := j
	if b[k] == '[' {
		e := k + 1
		for e < len(b) && e-k <= 128 && b[e] != ']' && isPrintUSASCII(b[e]) {
			e++
		}
		if e >= len(b) || b[e] != ']' || e == k+1 {
			return "", "", i
		}
		procID = string(b[k+1 : e])
		k = e + 1
	}
	if k >= len(b) || b[k] != ':' {
		return "", "", i
	}
	k++
	if k < len(b) && b[k] == ' ' {
		k++
	}
	return string(b[i:j]), procID, k
}

func resolve3164Time(ts string, opts RFC3164Options) (time.Time, string) {
	const bad = "TIMESTAMP is not \"Mmm dd hh:mm:ss\""
	mon, ok := months[ts[0:3]]
	if !ok || ts[3] != ' ' || ts[6] != ' ' || ts[9] != ':' || ts[12] != ':' {
		return time.Time{}, bad
	}
	day, ok1 := num(ts[4:6], true)
	hh, ok2 := num(ts[7:9], false)
	mm, ok3 := num(ts[10:12], false)
	ss, ok4 := num(ts[13:15], false)
	if !ok1 || !ok2 || !ok3 || !ok4 || day < 1 || hh > 23 || mm > 59 || ss > 59 {
		return time.Time{}, bad
	}
	loc := opts.Location
	if loc == nil {
		loc = time.UTC
	}
	year := opts.Year
	var now time.Time
	if year == 0 {
		if opts.Now != nil {
			now = opts.Now()
		} else {
			now = time.Now()
		}
		now = now.In(loc)
		year = now.Year()
	}
	t, ok := date(year, mon, day, hh, mm, ss, loc)
	if opts.Year == 0 && ok {
		switch {
		case t.After(now.AddDate(0, 1, 0)):
			t, ok = date(year-1, mon, day, hh, mm, ss, loc)
		case t.Before(now.AddDate(0, -11, 0)):
			t, ok = date(year+1, mon, day, hh, mm, ss, loc)
		}
	}
	if !ok {
		// Feb 29 in a year without one: time.Date would move it to Mar 1.
		return time.Time{}, "TIMESTAMP day does not exist in the resolved year"
	}
	return t, ""
}

func date(y int, mon time.Month, d, hh, mm, ss int, loc *time.Location) (time.Time, bool) {
	t := time.Date(y, mon, d, hh, mm, ss, 0, loc)
	return t, t.Month() == mon && t.Day() == d
}

// num parses two digits; for the day a leading space (RFC 3164, "Jan  5")
// or a leading zero (common in practice, "Jan 05") is allowed.
func num(s string, spacePad bool) (int, bool) {
	a, b := s[0], s[1]
	if spacePad && a == ' ' {
		a = '0'
	}
	if !isDigit(a) || !isDigit(b) {
		return 0, false
	}
	return int(a-'0')*10 + int(b-'0'), true
}
