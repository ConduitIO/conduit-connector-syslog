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

import (
	"context"
	"errors"
	"fmt"
	"time"

	sdk "github.com/conduitio/conduit-connector-sdk"
)

// Transports.
const (
	TransportTCP  = "tcp"
	TransportTLS  = "tls"
	TransportUDP  = "udp"
	TransportRELP = "relp"
)

// Framings for TCP and TLS.
const (
	FramingOctetCounting  = "octet-counting"
	FramingNonTransparent = "non-transparent"
)

// Parse modes.
const (
	ParseStrict       = "strict"
	ParseRawOnFailure = "raw-on-failure"
)

// Sender profiles (RELP only).
const (
	// SenderRsyslogDiskQueue is rsyslog with a pure disk action queue
	// (queue.type="Disk"): queued messages survive SIGTERM and SIGKILL.
	SenderRsyslogDiskQueue = "rsyslog-disk-queue"
	// SenderRsyslogDiskAssistedQueue is rsyslog with a disk-assisted queue (a
	// LinkedList or FixedArray queue with queue.filename). Its in-memory part
	// is lost on SIGKILL (docs/premises.md S6), so it is refused.
	SenderRsyslogDiskAssistedQueue = "rsyslog-disk-assisted-queue"
	// SenderRsyslogMemoryQueue is rsyslog with an in-memory queue; refused.
	SenderRsyslogMemoryQueue = "rsyslog-memory-queue"
	SenderCustom             = "custom"

	// SenderQueueDisk is the sender.queue value of a sender that writes every
	// queued message to disk before it is acknowledged to its producer (a pure
	// disk queue). The only queue value admitted.
	SenderQueueDisk = "disk"
	// SenderQueueDiskAssisted is the sender.queue value of a queue that holds
	// messages in memory and spills to disk under pressure or at shutdown. It
	// loses the in-memory part on SIGKILL, so it is refused.
	SenderQueueDiskAssisted = "disk-assisted"
)

// MinRetryWindowFloor is the lowest minSenderRetryWindow the source accepts.
const MinRetryWindowFloor = 15 * time.Minute

// MaxMessageBytesLimit is the largest maxMessageBytes the source accepts.
const MaxMessageBytesLimit = 16 << 20

// SourceConfig is the configuration of the syslog source.
type SourceConfig struct {
	sdk.DefaultSourceMiddleware

	// Transport is the listener: `tcp` (RFC 6587), `tls` (RFC 5425), `udp`
	// (RFC 5426) or `relp`. TCP, TLS and UDP have no acknowledgment to the
	// sender, so a Conduit crash loses what was read and not yet acked: they
	// open only with transport.allowUnacknowledged. RELP answers each message
	// only after its record is acked, but a RELP sender loses its
	// unacknowledged window when it restarts: it opens only with
	// transport.allowSenderWindowLoss.
	Transport string `json:"transport" validate:"required,inclusion=tcp|tls|udp|relp"`
	// ListenAddr is the host:port the listener binds to.
	ListenAddr string `json:"listen.addr" validate:"required"`
	// AllowUnacknowledged admits TCP, TLS and UDP. With it, records that were
	// read but not yet acked are lost when Conduit crashes, and with UDP,
	// datagrams dropped in the network are lost without a trace; only drops in
	// the socket buffer are counted (conduit_syslog_udp_socket_overflow_total).
	AllowUnacknowledged bool `json:"transport.allowUnacknowledged" default:"false"`
	// AllowSenderWindowLoss admits RELP. The source sends the RELP response
	// for a message only after the pipeline acked its record, so a Conduit
	// crash or a network break loses nothing: the sender resends every
	// unanswered message once it next has a message to send. A restart of the
	// sender itself does lose data: every message in its RELP send window, up
	// to the sender's windowSize messages per restart, whatever its queue type
	// (verified against rsyslog 8.2610.0, see docs/premises.md). While the
	// pipeline is behind, that window is full. Without this setting RELP is
	// refused with syslog.relp_window_unprotected.
	AllowSenderWindowLoss bool `json:"transport.allowSenderWindowLoss" default:"false"`

	// Framing splits a TCP or TLS stream into messages: `octet-counting`
	// (each message is prefixed with its length) or `non-transparent` (a LF
	// ends a message). Ignored for UDP, where a datagram is one message.
	Framing string `json:"framing" default:"octet-counting" validate:"inclusion=octet-counting|non-transparent"`
	// AllowNonTransparent admits non-transparent framing. A message that
	// contains a LF is split: the continuation fragment has no <PRI> header and
	// fails with syslog.frame_invalid (see parse), but the head fragment cannot
	// be told apart from a whole message and goes downstream truncated.
	AllowNonTransparent bool `json:"framing.allowNonTransparent" default:"false"`

	// Format is the message format: `rfc5424`, `rfc3164` or `raw` (the
	// message bytes as they arrived, unparsed).
	Format string `json:"format" default:"rfc5424" validate:"inclusion=rfc5424|rfc3164|raw"`
	// Parse is what happens to a message that fails framing or parsing.
	// `strict` stops the pipeline with syslog.parse_failed or
	// syslog.frame_invalid: a source cannot send a record to the DLQ, and
	// stopping is the only way to never pass a bad message on as if it were
	// good. `raw-on-failure` passes the raw bytes on with the metadata key
	// syslog.parse.error, which an `error` processor with a condition can send
	// to the DLQ. Nothing is dropped in either mode.
	Parse string `json:"parse" default:"strict" validate:"inclusion=strict|raw-on-failure"`
	// RFC3164Year is the year of RFC 3164 timestamps, which have none. 0 uses
	// the year at receipt, corrected across a new year.
	RFC3164Year int `json:"rfc3164.year" default:"0" validate:"greater-than=-1"`
	// RFC3164Timezone is the IANA time zone of RFC 3164 timestamps.
	RFC3164Timezone string `json:"rfc3164.timezone" default:"UTC"`

	// MaxMessageBytes is the largest message accepted. A longer frame or
	// datagram fails with syslog.frame_invalid.
	MaxMessageBytes int `json:"maxMessageBytes" default:"65536"`
	// MaxInFlight is how many records may wait to be read by the pipeline.
	// When it is reached a TCP or TLS listener stops reading (back pressure);
	// a UDP socket buffer fills and the kernel drops, which is counted.
	MaxInFlight int `json:"maxInFlight" default:"10000"`

	// TLSCertFile is the server certificate for `transport: tls`.
	TLSCertFile string `json:"tls.certFile"`
	// TLSKeyFile is the private key for tls.certFile.
	TLSKeyFile string `json:"tls.keyFile"`
	// TLSClientCAFile, when set, requires client certificates that chain to it.
	TLSClientCAFile string `json:"tls.clientCAFile"`

	// UDPReadBufferBytes sets SO_RCVBUF on the UDP socket; 0 keeps the system
	// default.
	UDPReadBufferBytes int `json:"udp.readBufferBytes" default:"0" validate:"greater-than=-1"`

	// MetricsAddr, when set, serves the source's counters in Prometheus text
	// format on http://<addr>/metrics, among them
	// conduit_syslog_udp_socket_overflow_total. A standalone connector has no
	// other way to export a metric.
	MetricsAddr string `json:"metrics.addr"`

	// SenderProfile declares the RELP sender: `rsyslog-disk-queue` (a pure
	// disk queue, queue.type="Disk") or `custom`. Required for RELP.
	// `rsyslog-disk-assisted-queue` and `rsyslog-memory-queue` are refused with
	// syslog.sender_cannot_replay: both lose queued messages when rsyslog is
	// killed.
	SenderProfile string `json:"sender.profile"`
	// SenderQueue is the `custom` sender's queue: `disk` (every queued message
	// on disk), `disk-assisted` or `memory`. Only `disk` is admitted.
	SenderQueue string `json:"sender.queue"`
	// SenderRetryUnbounded declares that the `custom` sender retries without
	// limit.
	SenderRetryUnbounded bool `json:"sender.retryUnbounded" default:"false"`
	// SenderRetryWindow is how long the `custom` sender keeps retrying.
	SenderRetryWindow time.Duration `json:"sender.retryWindow" default:"0s"`
	// MinSenderRetryWindow is the shortest retry window accepted; it cannot be
	// set below 15m.
	MinSenderRetryWindow time.Duration `json:"minSenderRetryWindow" default:"1h"`
}

// Validate refuses configurations that could lose or mangle data without the
// operator naming that risk. The RELP window check runs at Open.
func (c *SourceConfig) Validate(ctx context.Context) error {
	var errs []error
	if err := c.DefaultSourceMiddleware.Validate(ctx); err != nil {
		errs = append(errs, err)
	}
	switch c.Transport {
	case TransportTCP, TransportTLS, TransportUDP:
		// Invariant 1 and 3: nothing tells the sender a message was handled,
		// so a crash loses what is in flight. Only a named opt-in admits it.
		// guard: syslog-transport-unacknowledged tests=^TestConfig_RefusesUnacknowledgedTransports$ pkgs=./
		if !c.AllowUnacknowledged {
			errs = append(errs, codedErr(CodeTransportUnacknowledged, "transport.allowUnacknowledged",
				"use RELP, which loses messages only when the sender restarts, or set transport.allowUnacknowledged: true to accept the loss",
				"syslog over %s has no acknowledgment: records read but not yet acked are lost if Conduit crashes", c.Transport))
		}
	case TransportRELP:
		if err := c.validateSender(); err != nil {
			errs = append(errs, err)
		}
	}
	if c.Transport != TransportUDP && c.Framing == FramingNonTransparent {
		// Invariant 6: a LF inside a message silently splits it.
		// guard: syslog-framing-ambiguous tests=^TestConfig_RefusesNonTransparentFraming$ pkgs=./
		if !c.AllowNonTransparent {
			errs = append(errs, codedErr(CodeFramingAmbiguous, "framing.allowNonTransparent",
				"configure the sender for octet counting (rsyslog: TCP_Framing=\"octet-counted\"), or set framing.allowNonTransparent: true to accept truncated head fragments",
				"non-transparent framing splits a message that contains a LF, and the head fragment cannot be told from a whole message"))
		}
	}
	if c.Transport == TransportTLS && (c.TLSCertFile == "" || c.TLSKeyFile == "") {
		errs = append(errs, codedErr(CodeConfigInvalid, "tls.certFile", "set tls.certFile and tls.keyFile", "transport tls needs a certificate and key"))
	}
	if c.Transport != TransportTLS && (c.TLSCertFile != "" || c.TLSKeyFile != "" || c.TLSClientCAFile != "") {
		errs = append(errs, codedErr(CodeConfigInvalid, "transport", "use transport: tls, or remove the tls.* settings", "tls.* is set but transport is %s, so the listener would not use TLS", c.Transport))
	}
	if c.MaxMessageBytes < 480 || c.MaxMessageBytes > MaxMessageBytesLimit {
		// RFC 5424 section 6.1: receivers must accept 480 bytes.
		errs = append(errs, codedErr(CodeConfigInvalid, "maxMessageBytes", fmt.Sprintf("use a value from 480 to %d", MaxMessageBytesLimit), "maxMessageBytes %d is out of range", c.MaxMessageBytes))
	}
	if c.MaxInFlight < 1 {
		errs = append(errs, codedErr(CodeConfigInvalid, "maxInFlight", "use a positive value", "maxInFlight %d", c.MaxInFlight))
	}
	if _, err := time.LoadLocation(c.RFC3164Timezone); err != nil {
		errs = append(errs, codedErr(CodeConfigInvalid, "rfc3164.timezone", "use an IANA time zone name such as UTC or Europe/Berlin", "unknown time zone %q", c.RFC3164Timezone))
	}
	return errors.Join(errs...)
}

// validateSender checks the declared RELP sender: messages still queued at
// the sender survive its restart only with a disk queue, and an outage longer
// than its retry window loses them at the sender. The send window is a
// separate loss, named by transport.allowSenderWindowLoss.
func (c *SourceConfig) validateSender() error {
	// guard: syslog-sender-required tests=^TestConfig_SenderProfiles$ pkgs=./
	if c.SenderProfile == "" {
		return codedErr(CodeSenderRequired, "sender.profile", "set sender.profile to rsyslog-disk-queue (with queue.type=\"Disk\") or custom",
			"RELP needs a declared sender profile: the connector cannot see the sender's queue or retry limit")
	}
	// guard: syslog-sender-memory-queue tests=^TestConfig_SenderProfiles$ pkgs=./
	if c.SenderProfile == SenderRsyslogMemoryQueue {
		return codedErr(CodeSenderCannotReplay, "sender.profile",
			"give the rsyslog action a pure disk queue (queue.type=\"Disk\") and action.resumeRetryCount=\"-1\", and use rsyslog-disk-queue",
			"rsyslog with an in-memory queue loses every queued message when it restarts")
	}
	// Invariant 3: a disk-assisted queue keeps its in-memory part only until
	// SIGKILL (docs/premises.md S6: 0 of 20 queued messages after SIGKILL).
	// guard: syslog-sender-disk-assisted tests=^TestConfig_SenderProfiles$ pkgs=./
	if c.SenderProfile == SenderRsyslogDiskAssistedQueue {
		return codedErr(CodeSenderCannotReplay, "sender.profile",
			"use a pure disk queue (queue.type=\"Disk\") with action.resumeRetryCount=\"-1\", and set sender.profile: rsyslog-disk-queue",
			"rsyslog with a disk-assisted queue loses every queued message held in memory when it is killed")
	}
	switch c.SenderProfile {
	case SenderRsyslogDiskQueue:
		return nil
	case SenderCustom:
		// guard: syslog-min-retry-window-floor tests=^TestConfig_SenderProfiles$ pkgs=./
		if c.MinSenderRetryWindow < MinRetryWindowFloor {
			return codedErr(CodeConfigInvalid, "minSenderRetryWindow", fmt.Sprintf("use %s or more", MinRetryWindowFloor),
				"minSenderRetryWindow %s is below the floor %s", c.MinSenderRetryWindow, MinRetryWindowFloor)
		}
		// Invariant 3: only a queue that has every message on disk survives
		// the sender being killed; disk-assisted and memory queues do not.
		// guard: syslog-custom-sender-queue tests=^TestConfig_SenderProfiles$ pkgs=./
		if c.SenderQueue != SenderQueueDisk {
			why := "a sender without a disk queue loses queued messages when it restarts"
			if c.SenderQueue == SenderQueueDiskAssisted {
				why = "the in-memory part of a disk-assisted queue is lost when the sender is killed"
			}
			return codedErr(CodeSenderCannotReplay, "sender.queue", "use a sender that writes every queued message to disk and set sender.queue: disk",
				"sender.queue %q: %s", c.SenderQueue, why)
		}
		// guard: syslog-custom-sender-retry tests=^TestConfig_SenderProfiles$ pkgs=./
		if !c.SenderRetryUnbounded && c.SenderRetryWindow < c.MinSenderRetryWindow {
			return codedErr(CodeSenderCannotReplay, "sender.retryWindow",
				"use a sender that retries for at least minSenderRetryWindow, or without limit (sender.retryUnbounded: true)",
				"the sender retries for %s, below the minimum %s", c.SenderRetryWindow, c.MinSenderRetryWindow)
		}
		return nil
	default:
		return codedErr(CodeConfigInvalid, "sender.profile", "use rsyslog-disk-queue (queue.type=\"Disk\") or custom", "unknown sender profile %q", c.SenderProfile)
	}
}
