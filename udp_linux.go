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

//go:build linux

package syslog

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// udpOverflowObservable: Linux reports socket buffer drops with SO_RXQ_OVFL.
const udpOverflowObservable = true

func listenUDP(ctx context.Context, addr string, rcvbuf int) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RXQ_OVFL, 1) //nolint:gosec // a file descriptor
			if serr == nil && rcvbuf > 0 {
				serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, rcvbuf) //nolint:gosec // a file descriptor
			}
		})
		if err != nil {
			return fmt.Errorf("control: %w", err)
		}
		if serr != nil {
			return fmt.Errorf("setsockopt: %w", serr)
		}
		return nil
	}}
	pc, err := lc.ListenPacket(ctx, "udp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}
	return pc.(*net.UDPConn), nil //nolint:forcetypeassert // ListenPacket("udp") returns a *net.UDPConn
}

// readUDP reads one datagram. drops is the socket's cumulative drop count,
// present when the kernel attached it (after the first drop).
func readUDP(c *net.UDPConn, buf, oob []byte) (n int, truncated bool, drops uint32, haveDrops bool, addr *net.UDPAddr, err error) {
	n, oobn, flags, addr, err := c.ReadMsgUDP(buf, oob)
	if err != nil {
		return 0, false, 0, false, nil, fmt.Errorf("read: %w", err)
	}
	msgs, perr := unix.ParseSocketControlMessage(oob[:oobn])
	if perr == nil {
		for _, m := range msgs {
			if m.Header.Level == unix.SOL_SOCKET && m.Header.Type == unix.SO_RXQ_OVFL && len(m.Data) >= 4 {
				drops, haveDrops = binary.NativeEndian.Uint32(m.Data), true
			}
		}
	}
	return n, flags&unix.MSG_TRUNC != 0, drops, haveDrops, addr, nil
}
