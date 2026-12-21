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

package framing

import (
	"bytes"
	"errors"
	"io"
	"strconv"
	"strings"
	"testing"
	"time"
)

func all(t *testing.T, f Framer) ([][]byte, error) {
	t.Helper()
	var out [][]byte
	for {
		b, err := f.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return out, nil
			}
			return out, err
		}
		out = append(out, b)
	}
}

// perInputBound is how long one fuzz input may take to frame. The fuzz inputs
// come from a bytes.Reader, which never blocks, so a framer that runs past it
// hangs on that input. allWithin fails the input with that message, and the
// engine writes it under testdata/fuzz, well before its own hang detection
// (10 s) and with a cause that cannot be mistaken for the engine's
// "context deadline exceeded" at the end of -fuzztime (#17).
const perInputBound = 5 * time.Second

// allWithin is all with perInputBound applied. On timeout the framer's
// goroutine is left running; the input has failed and the worker is replaced.
func allWithin(t *testing.T, f Framer) ([][]byte, error) {
	t.Helper()
	type result struct {
		frames [][]byte
		err    error
	}
	done := make(chan result, 1)
	go func() {
		frames, err := all(t, f)
		done <- result{frames, err}
	}()
	timer := time.NewTimer(perInputBound)
	defer timer.Stop()
	select {
	case r := <-done:
		return r.frames, r.err
	case <-timer.C:
		t.Fatalf("framer did not return within %s: it hangs on this input", perInputBound)
		return nil, nil
	}
}

func TestOctetCounting(t *testing.T) {
	in := "5 hello11 hello\nworld3 a b"
	got, err := all(t, NewOctetCounting(strings.NewReader(in), 100))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"hello", "hello\nworld", "a b"}
	if len(got) != len(want) {
		t.Fatalf("got %q", got)
	}
	for i := range want {
		if string(got[i]) != want[i] {
			t.Fatalf("frame %d: got %q want %q", i, got[i], want[i])
		}
	}
}

func TestOctetCounting_Refusals(t *testing.T) {
	for _, in := range []string{"x hello", "05 hello", "0 ", " hello", "101 " + strings.Repeat("a", 101), "10 short", "12"} {
		_, err := all(t, NewOctetCounting(strings.NewReader(in), 100))
		var fe *FrameError
		if !errors.As(err, &fe) {
			t.Errorf("%q: want FrameError, got %v", in, err)
		}
	}
}

// TestNonTransparent_SplitMessage is the ambiguity the design names: a message
// that contains a LF arrives as two frames, and only the second one can be
// recognized (it has no <PRI>). The head fragment looks like a whole message.
func TestNonTransparent_SplitMessage(t *testing.T) {
	in := "<13>1 - h app - - - first line\nsecond line\n<14>1 - h app - - - next\n"
	got, err := all(t, NewNonTransparent(strings.NewReader(in), 100))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d frames %q", len(got), got)
	}
	if string(got[0]) != "<13>1 - h app - - - first line" || !HasPRI(got[0]) {
		t.Fatalf("head fragment %q", got[0])
	}
	if string(got[1]) != "second line" || HasPRI(got[1]) {
		t.Fatalf("continuation %q must have no PRI", got[1])
	}
	if !HasPRI(got[2]) {
		t.Fatalf("third frame %q", got[2])
	}
}

func TestNonTransparent_Edges(t *testing.T) {
	got, err := all(t, NewNonTransparent(strings.NewReader("\n\na\r\n\nb"), 100))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || string(got[0]) != "a\r" || string(got[1]) != "b" {
		t.Fatalf("got %q", got)
	}
	// exactly at the limit is fine, one more byte is not
	if _, err := all(t, NewNonTransparent(strings.NewReader(strings.Repeat("a", 100)+"\n"), 100)); err != nil {
		t.Fatal(err)
	}
	_, err = all(t, NewNonTransparent(strings.NewReader(strings.Repeat("a", 101)+"\n"), 100))
	var fe *FrameError
	if !errors.As(err, &fe) {
		t.Fatalf("want FrameError, got %v", err)
	}
	// longer than bufio's buffer and within the limit
	long := strings.Repeat("b", 10000)
	got, err = all(t, NewNonTransparent(strings.NewReader(long+"\n"), 20000))
	if err != nil || len(got) != 1 || string(got[0]) != long {
		t.Fatalf("long frame: %v", err)
	}
}

func FuzzOctetCounting(f *testing.F) {
	f.Add([]byte("5 hello3 a b"), uint16(64))
	f.Add([]byte("x"), uint16(1))
	f.Fuzz(func(t *testing.T, in []byte, maxB uint16) {
		maxBytes := int(maxB) + 1
		// Property 1: frames decoded from arbitrary input re-encode to a
		// prefix of the input (nothing invented, nothing reordered).
		got, err := allWithin(t, NewOctetCounting(bytes.NewReader(in), maxBytes))
		var enc []byte
		for _, fr := range got {
			if len(fr) > maxBytes {
				t.Fatalf("frame of %d bytes above the limit %d", len(fr), maxBytes)
			}
			enc = append(append(append(enc, strconv.Itoa(len(fr))...), ' '), fr...)
		}
		if !bytes.HasPrefix(in, enc) {
			t.Fatal("decoded frames are not a prefix of the input")
		}
		if err == nil && !bytes.Equal(in, enc) {
			t.Fatal("clean EOF but input not fully consumed")
		}
		// Property 2: encoding the input as frames round-trips.
		if len(in) > 0 && len(in) <= maxBytes {
			stream := append(append([]byte(strconv.Itoa(len(in))+" "), in...), []byte(strconv.Itoa(len(in))+" ")...)
			stream = append(stream, in...)
			rt, err := allWithin(t, NewOctetCounting(bytes.NewReader(stream), maxBytes))
			if err != nil || len(rt) != 2 || !bytes.Equal(rt[0], in) || !bytes.Equal(rt[1], in) {
				t.Fatalf("round trip failed: %v", err)
			}
		}
	})
}

func FuzzNonTransparent(f *testing.F) {
	f.Add([]byte("<13>a\nb\n\nc"), uint16(64))
	f.Fuzz(func(t *testing.T, in []byte, maxB uint16) {
		maxBytes := int(maxB) + 1
		got, err := allWithin(t, NewNonTransparent(bytes.NewReader(in), maxBytes))
		// Property: the frames are exactly the non-empty LF-separated pieces of
		// the input, in order, for as far as the framer got.
		var pieces [][]byte
		for _, p := range bytes.Split(in, []byte("\n")) {
			if len(p) > 0 {
				pieces = append(pieces, p)
			}
		}
		if len(got) > len(pieces) {
			t.Fatalf("%d frames from %d pieces", len(got), len(pieces))
		}
		for i := range got {
			if bytes.IndexByte(got[i], '\n') >= 0 || !bytes.Equal(got[i], pieces[i]) {
				t.Fatalf("frame %d = %q, want %q", i, got[i], pieces[i])
			}
		}
		if err == nil && len(got) != len(pieces) {
			t.Fatalf("clean end after %d of %d pieces", len(got), len(pieces))
		}
		if err != nil {
			var fe *FrameError
			if !errors.As(err, &fe) || len(pieces[len(got)]) <= maxBytes {
				t.Fatalf("error %v for a piece within the limit", err)
			}
		}
	})
}
