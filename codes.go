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

import "fmt"

// Stable error codes. Codes are API: callers and agents match on them, so a
// code is never renamed or reused.
const (
	// CodeConfigInvalid marks a configuration value the source refuses.
	CodeConfigInvalid = "syslog.config_invalid"
	// CodeTransportUnacknowledged: TCP, TLS and UDP syslog have no
	// application acknowledgment, so a Conduit crash loses what was read and
	// not yet acked. Refused unless transport.allowUnacknowledged is true.
	CodeTransportUnacknowledged = "syslog.transport_unacknowledged"
	// CodeRELPWindowUnprotected: a RELP sender loses its unacknowledged send
	// window when it restarts (premise P7). Refused unless
	// transport.allowSenderWindowLoss is true (design decision D11).
	CodeRELPWindowUnprotected = "syslog.relp_window_unprotected" //nolint:gosec // an error code, not a credential
	// CodeSenderRequired: RELP needs sender.profile.
	CodeSenderRequired = "syslog.sender_required"
	// CodeSenderCannotReplay: the declared sender loses queued messages on its
	// own restart, or retries for less than minSenderRetryWindow.
	CodeSenderCannotReplay = "syslog.sender_cannot_replay"
	// CodeFramingAmbiguous: non-transparent framing cannot tell a message that
	// contains a LF from two messages. Refused unless
	// framing.allowNonTransparent is true.
	CodeFramingAmbiguous = "syslog.framing_ambiguous"
	// CodeFrameInvalid: a frame that is not valid framing, longer than
	// maxMessageBytes, or a non-transparent continuation fragment.
	CodeFrameInvalid = "syslog.frame_invalid"
	// CodeParseFailed: a message that is not valid in the configured format.
	CodeParseFailed = "syslog.parse_failed"
	// CodeUDPOverflowUnobservable: the platform cannot report socket buffer
	// drops (SO_RXQ_OVFL is Linux only), so UDP is refused.
	CodeUDPOverflowUnobservable = "syslog.udp_overflow_unobservable"
	// CodeUnknownPosition: Ack for a position this source did not issue in
	// this run.
	CodeUnknownPosition = "syslog.unknown_position"
	// CodeSourceClosed: Open on a source instance whose Teardown, or whose
	// failed Open, already released it. An instance opens once; open a new one.
	CodeSourceClosed = "syslog.source_closed"
)

// MetadataParseError is the metadata key set on a record that passed under
// `parse: raw-on-failure` although it failed framing or parsing. Its value
// starts with the code (syslog.parse_failed or syslog.frame_invalid).
const MetadataParseError = "syslog.parse.error"

// Error is a coded, machine-actionable error: a stable Code, the failing
// configuration Path (may be empty) and a suggested Fix. Its text never
// contains message bytes.
type Error struct {
	Code string
	Path string
	Msg  string
	Fix  string
}

// Error implements error.
func (e *Error) Error() string {
	s := e.Code
	if e.Path != "" {
		s += " (" + e.Path + ")"
	}
	s += ": " + e.Msg
	if e.Fix != "" {
		s += ". Fix: " + e.Fix
	}
	return s
}

func codedErr(code, path, fix, format string, args ...any) *Error {
	return &Error{Code: code, Path: path, Fix: fix, Msg: fmt.Sprintf(format, args...)}
}
