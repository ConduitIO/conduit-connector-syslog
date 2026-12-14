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

package relp

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestReadFrame(t *testing.T) {
	offers := "relp_version=0\nrelp_software=librelp,1.15.0,http://librelp.adiscon.com\ncommands=syslog"
	in := "1 open " + strconv.Itoa(len(offers)) + " " + offers + "\n2 syslog 5 hello\n3 close 0\n"
	r := bufio.NewReader(strings.NewReader(in))
	want := []Frame{
		{1, "open", []byte("relp_version=0\nrelp_software=librelp,1.15.0,http://librelp.adiscon.com\ncommands=syslog")},
		{2, "syslog", []byte("hello")},
		{3, "close", nil},
	}
	for _, w := range want {
		f, err := ReadFrame(r, 1000)
		if err != nil {
			t.Fatal(err)
		}
		if f.Txnr != w.Txnr || f.Command != w.Command || !bytes.Equal(f.Data, w.Data) {
			t.Fatalf("got %+v want %+v", f, w)
		}
	}
	if _, err := ReadFrame(r, 1000); !errors.Is(err, io.EOF) {
		t.Fatalf("want EOF, got %v", err)
	}
}

func TestReadFrame_Refusals(t *testing.T) {
	for _, in := range []string{
		"x syslog 1 a\n", "1 syslog 1 ab\n", "1 sys1og 1 a\n", "1 syslog 2000 a\n",
		"1 syslog 5 abc", "1  syslog 1 a\n", "1 syslog 1a\n", "1234567890 syslog 1 a\n", "1 syslog",
	} {
		_, err := ReadFrame(bufio.NewReader(strings.NewReader(in)), 1000)
		var pe *ProtocolError
		if !errors.As(err, &pe) {
			t.Errorf("%q: want ProtocolError, got %v", in, err)
		}
	}
}

// TestSession_AnswersSyslogOnlyThroughAck: the session answers open and close
// itself and never a syslog frame.
func TestSession_AnswersSyslogOnlyThroughAck(t *testing.T) {
	srv, cli := net.Pipe()
	defer cli.Close()
	got := make(chan int, 1)
	s := NewSession(srv, 1000)
	done := make(chan error, 1)
	go func() { done <- s.Serve(func(txnr int, _ []byte) error { got <- txnr; return nil }) }()

	cr := bufio.NewReader(cli)
	write := func(f Frame) {
		if _, err := cli.Write(AppendFrame(nil, f)); err != nil {
			t.Fatal(err)
		}
	}
	write(Frame{1, CmdOpen, []byte("relp_version=0\ncommands=syslog")})
	f, err := ReadFrame(cr, 1000)
	if err != nil || f.Txnr != 1 || !bytes.HasPrefix(f.Data, []byte("200 OK")) {
		t.Fatalf("open response %+v %v", f, err)
	}
	write(Frame{2, CmdSyslog, []byte("m")})
	if txnr := <-got; txnr != 2 {
		t.Fatalf("handler got txnr %d", txnr)
	}
	_ = cli.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if f, err := ReadFrame(cr, 1000); err == nil {
		t.Fatalf("syslog frame answered before Ack: %+v", f)
	}
	_ = cli.SetReadDeadline(time.Time{})
	cr = bufio.NewReader(cli)
	go func() { _ = s.Ack(2) }()
	f, err = ReadFrame(cr, 1000)
	if err != nil || f.Txnr != 2 || string(f.Data) != "200 OK" {
		t.Fatalf("ack response %+v %v", f, err)
	}
	write(Frame{3, CmdClose, nil})
	if f, err = ReadFrame(cr, 1000); err != nil || f.Txnr != 3 || f.Command != CmdRsp {
		t.Fatalf("close response %+v %v", f, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSession_RefusesClientWithoutSyslog(t *testing.T) {
	srv, cli := net.Pipe()
	defer cli.Close()
	done := make(chan error, 1)
	go func() { done <- NewSession(srv, 1000).Serve(func(int, []byte) error { return nil }) }()
	go func() {
		_, _ = cli.Write(AppendFrame(nil, Frame{1, CmdOpen, []byte("relp_version=0\ncommands=other")}))
	}()
	f, _ := ReadFrame(bufio.NewReader(cli), 1000)
	if !bytes.HasPrefix(f.Data, []byte("500")) {
		t.Fatalf("want 500, got %q", f.Data)
	}
	var pe *ProtocolError
	if err := <-done; !errors.As(err, &pe) {
		t.Fatalf("want ProtocolError, got %v", err)
	}
}

func FuzzReadFrame(f *testing.F) {
	f.Add([]byte("1 open 14 commands=syslog\n2 syslog 5 hello\n3 close 0\n"))
	f.Add([]byte("0 serverclose 0\n"))
	f.Fuzz(func(t *testing.T, in []byte) {
		r := bufio.NewReader(bytes.NewReader(in))
		var enc []byte
		for {
			fr, err := ReadFrame(r, 4096)
			if err != nil {
				var pe *ProtocolError
				if !errors.Is(err, io.EOF) && !errors.As(err, &pe) {
					t.Fatalf("unexpected error type %T", err)
				}
				break
			}
			if len(fr.Data) > 4096 {
				t.Fatal("DATA above the limit")
			}
			enc = AppendFrame(enc, fr)
		}
		// Every frame read re-encodes and parses back to itself.
		r2 := bufio.NewReader(bytes.NewReader(enc))
		var enc2 []byte
		for {
			fr, err := ReadFrame(r2, 4096)
			if err != nil {
				if !errors.Is(err, io.EOF) {
					t.Fatalf("re-encoded frames do not parse: %v", err)
				}
				break
			}
			enc2 = AppendFrame(enc2, fr)
		}
		if !bytes.Equal(enc, enc2) {
			t.Fatal("round trip changed the frames")
		}
	})
}

// TestReadFrame_DataLimit: a complete frame whose DATA is one byte over the
// limit is refused before DATA is read.
func TestReadFrame_DataLimit(t *testing.T) {
	_, err := ReadFrame(bufio.NewReader(strings.NewReader("1 syslog 5 hello\n")), 4)
	var pe *ProtocolError
	if !errors.As(err, &pe) {
		t.Fatalf("want ProtocolError, got %v", err)
	}
	if _, err := ReadFrame(bufio.NewReader(strings.NewReader("1 syslog 4 hell\n")), 4); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
}
