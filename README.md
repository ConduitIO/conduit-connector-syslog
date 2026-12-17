# Conduit Connector for <!-- readmegen:name -->Syslog<!-- /readmegen:name -->

[Conduit](https://conduitdata.io) source connector for syslog: RELP, TCP
([RFC 6587](https://www.rfc-editor.org/rfc/rfc6587)), TLS
([RFC 5425](https://www.rfc-editor.org/rfc/rfc5425)) and UDP
([RFC 5426](https://www.rfc-editor.org/rfc/rfc5426)), with RFC 5424, RFC 3164
and raw parsing.

<!-- readmegen:description -->
A syslog source. RELP answers each message only after the pipeline acked
its record; TCP, TLS and UDP have no acknowledgment. Every transport opens
only with the setting that names what it can lose: RELP with
transport.allowSenderWindowLoss (a sender restart loses its unacknowledged
window), TCP, TLS and UDP with transport.allowUnacknowledged (a Conduit
crash loses what was read and not yet acked). See the README.<!-- /readmegen:description -->

## What each transport can lose

Audit logs are evidence, so no transport opens until its configuration names
what it can lose.

| Transport | Conduit crash | Network break | Sender restart | Opens with |
| --- | --- | --- | --- | --- |
| `relp` | nothing: the response is sent only after the record is acked, and the sender resends | nothing: the sender reconnects and resends | **the sender's unacknowledged RELP window**, up to its `windowSize` messages per restart, whatever its queue type | `transport.allowSenderWindowLoss: true` and a `sender.profile` |
| `tcp`, `tls` | **every record read and not yet acked** | **what was in flight** | what the sender had queued in memory | `transport.allowUnacknowledged: true` |
| `udp` | **every record read and not yet acked** | **any datagram, without a trace** | what the sender had queued in memory | `transport.allowUnacknowledged: true`, and Linux (drops at the socket buffer are counted) |

Without the setting, Open or Configure fails with a coded error:
`syslog.relp_window_unprotected`, `syslog.transport_unacknowledged` or, for UDP
off Linux, `syslog.udp_overflow_unobservable`.

The RELP rows are measured against rsyslog 8.2610.0: see
[docs/premises.md](docs/premises.md). Two things follow from them:

- rsyslog notices a broken RELP session only when it next has a message to
  send. An idle sender delays the redelivery; it does not lose it.
- A restart of rsyslog loses the messages it sent and Conduit has not answered,
  with every queue type. While the pipeline is behind, that window is full.

### RELP sender profiles

`sender.profile` covers what the sender keeps queued (not yet sent) and how
long it retries:

- `rsyslog-disk-queue`: rsyslog with a **pure disk** action queue
  (`queue.type="Disk"`) and `action.resumeRetryCount="-1"`. Queued messages
  survive SIGTERM and SIGKILL (docs/premises.md S8).
- `rsyslog-disk-assisted-queue`: refused, `syslog.sender_cannot_replay`. A
  disk-assisted queue (LinkedList or FixedArray with `queue.filename`) holds
  messages in memory and loses them all on SIGKILL (S6: 0 of 20).
- `rsyslog-memory-queue`: refused, `syslog.sender_cannot_replay`.
- `custom`: needs `sender.queue: disk` (every queued message on disk) and
  either `sender.retryUnbounded: true` or `sender.retryWindow` of at least
  `minSenderRetryWindow` (default 1h, floor 15m). `sender.queue:
  disk-assisted` and `memory` are refused with `syslog.sender_cannot_replay`.

An outage longer than the sender's retry window loses data at the sender.

A minimal rsyslog action:

```
module(load="omrelp")
action(type="omrelp" target="conduit.example.com" port="2514"
       template="RSYSLOG_SyslogProtocol23Format"
       action.resumeRetryCount="-1"
       queue.type="Disk" queue.filename="conduit" queue.checkpointInterval="1")
```

## Framing

`framing: octet-counting` (the default) is unambiguous. `non-transparent`
framing (a LF ends a message) splits a message that contains a LF, and the
head fragment cannot be told apart from a whole message. It is refused
(`syslog.framing_ambiguous`) unless `framing.allowNonTransparent: true` is set.
With it, a continuation fragment (no `<PRI>` header) fails with
`syslog.frame_invalid`, and **the head fragment goes downstream truncated**.

## Parse failures

A source cannot send a record to the DLQ. So:

- `parse: strict` (default): a message that fails parsing or framing stops the
  pipeline with `syslog.parse_failed` or `syslog.frame_invalid`. Over RELP the
  message stays unanswered and the sender resends it after the restart, so fix
  the sender or change the mode before restarting. A connection that never
  completes the RELP `open` handshake (a port scanner) is closed without
  stopping anything; over TCP and UDP every frame counts, so firewall the
  listener.
- `parse: raw-on-failure`: the raw bytes pass on with the metadata key
  `syslog.parse.error` (`<code>: <reason>`). To send them to the DLQ, add an
  `error` processor with the condition
  `false`.

Nothing is dropped in either mode.

## Records

- Payload for `rfc5424` and `rfc3164`: structured data with `priority`,
  `facility`, `severity`, `version`, `timestamp` (as sent), `time` (resolved,
  RFC 3339), `hostname`, `app_name`, `proc_id`, `msg_id`, `structured_data` (a
  list of `{id, params: [{name, value}]}`, order and repeated names kept) and
  `message` (a string when the bytes are UTF-8, the bytes otherwise). For
  `raw`, the payload is the message bytes.
- Metadata: `syslog.transport`, `syslog.remote.addr`, `syslog.format`,
  `opencdc.createdAt` (time of receipt).
- RFC 3164 has no year or time zone: `rfc3164.year` (0 means the year at
  receipt, corrected across a new year) and `rfc3164.timezone`.
- The parsers are the package `syslogparse`, shared with the `syslog.parse`
  processor.

## Metrics

A standalone connector cannot export metrics to Conduit. Set `metrics.addr` to
serve `/metrics` in Prometheus text format: records read, acked and in flight,
parse failures and `conduit_syslog_udp_socket_overflow_total` (datagrams the
kernel dropped at the socket buffer, from `SO_RXQ_OVFL`; network loss is not
observable). Overflow is also logged as a warning.

## Error codes

| Code | When |
| --- | --- |
| `syslog.transport_unacknowledged` | `tcp`, `tls` or `udp` without `transport.allowUnacknowledged` (Configure) |
| `syslog.relp_window_unprotected` | `relp` without `transport.allowSenderWindowLoss` (Open) |
| `syslog.sender_required` | `relp` without `sender.profile` (Configure) |
| `syslog.sender_cannot_replay` | a sender with a memory or disk-assisted queue, or one that retries too briefly (Configure) |
| `syslog.framing_ambiguous` | `non-transparent` framing without `framing.allowNonTransparent` (Configure) |
| `syslog.frame_invalid` | an invalid or oversized frame, a continuation fragment, a RELP protocol error after `open` (stops under `strict`) |
| `syslog.parse_failed` | a message invalid in the configured format (stops under `strict`) |
| `syslog.udp_overflow_unobservable` | `udp` on a platform without `SO_RXQ_OVFL` (Open) |
| `syslog.unknown_position` | an ack for a position this source did not issue |
| `syslog.config_invalid` | any other invalid setting |

### Configuration

<!-- readmegen:source.parameters.yaml -->
```yaml
version: 2.2
pipelines:
  - id: example
    status: running
    connectors:
      - id: example
        plugin: "syslog"
        type: source
        settings:
          # ListenAddr is the host:port the listener binds to.
          # Type: string
          # Required: yes
          listen.addr: ""
          # Transport is the listener: `tcp` (RFC 6587), `tls` (RFC 5425), `udp`
          # (RFC 5426) or `relp`. TCP, TLS and UDP have no acknowledgment to the
          # sender, so a Conduit crash loses what was read and not yet acked:
          # they open only with transport.allowUnacknowledged. RELP answers each
          # message only after its record is acked, but a RELP sender loses its
          # unacknowledged window when it restarts: it opens only with
          # transport.allowSenderWindowLoss.
          # Type: string
          # Required: yes
          transport: ""
          # Format is the message format: `rfc5424`, `rfc3164` or `raw` (the
          # message bytes as they arrived, unparsed).
          # Type: string
          # Required: no
          format: "rfc5424"
          # Framing splits a TCP or TLS stream into messages: `octet-counting`
          # (each message is prefixed with its length) or `non-transparent` (a
          # LF ends a message). Ignored for UDP, where a datagram is one
          # message.
          # Type: string
          # Required: no
          framing: "octet-counting"
          # AllowNonTransparent admits non-transparent framing. A message that
          # contains a LF is split: the continuation fragment has no <PRI>
          # header and fails with syslog.frame_invalid (see parse), but the head
          # fragment cannot be told apart from a whole message and goes
          # downstream truncated.
          # Type: bool
          # Required: no
          framing.allowNonTransparent: "false"
          # MaxInFlight is how many records may wait to be read by the pipeline.
          # When it is reached a TCP or TLS listener stops reading (back
          # pressure); a UDP socket buffer fills and the kernel drops, which is
          # counted.
          # Type: int
          # Required: no
          maxInFlight: "10000"
          # MaxMessageBytes is the largest message accepted. A longer frame or
          # datagram fails with syslog.frame_invalid.
          # Type: int
          # Required: no
          maxMessageBytes: "65536"
          # MetricsAddr, when set, serves the source's counters in Prometheus
          # text format on http://<addr>/metrics, among them
          # conduit_syslog_udp_socket_overflow_total. A standalone connector has
          # no other way to export a metric.
          # Type: string
          # Required: no
          metrics.addr: ""
          # MinSenderRetryWindow is the shortest retry window accepted; it
          # cannot be set below 15m.
          # Type: duration
          # Required: no
          minSenderRetryWindow: "1h"
          # Parse is what happens to a message that fails framing or parsing.
          # `strict` stops the pipeline with syslog.parse_failed or
          # syslog.frame_invalid: a source cannot send a record to the DLQ, and
          # stopping is the only way to never pass a bad message on as if it
          # were good. `raw-on-failure` passes the raw bytes on with the
          # metadata key syslog.parse.error, which an `error` processor with a
          # condition can send to the DLQ. Nothing is dropped in either mode.
          # Type: string
          # Required: no
          parse: "strict"
          # RFC3164Timezone is the IANA time zone of RFC 3164 timestamps.
          # Type: string
          # Required: no
          rfc3164.timezone: "UTC"
          # RFC3164Year is the year of RFC 3164 timestamps, which have none. 0
          # uses the year at receipt, corrected across a new year.
          # Type: int
          # Required: no
          rfc3164.year: "0"
          # SenderProfile declares the RELP sender: `rsyslog-disk-queue` (a pure
          # disk queue, queue.type="Disk") or `custom`. Required for RELP.
          # `rsyslog-disk-assisted-queue` and `rsyslog-memory-queue` are refused
          # with syslog.sender_cannot_replay: both lose queued messages when
          # rsyslog is killed.
          # Type: string
          # Required: no
          sender.profile: ""
          # SenderQueue is the `custom` sender's queue: `disk` (every queued
          # message on disk), `disk-assisted` or `memory`. Only `disk` is
          # admitted.
          # Type: string
          # Required: no
          sender.queue: ""
          # SenderRetryUnbounded declares that the `custom` sender retries
          # without limit.
          # Type: bool
          # Required: no
          sender.retryUnbounded: "false"
          # SenderRetryWindow is how long the `custom` sender keeps retrying.
          # Type: duration
          # Required: no
          sender.retryWindow: "0s"
          # TLSCertFile is the server certificate for `transport: tls`.
          # Type: string
          # Required: no
          tls.certFile: ""
          # TLSClientCAFile, when set, requires client certificates that chain
          # to it.
          # Type: string
          # Required: no
          tls.clientCAFile: ""
          # TLSKeyFile is the private key for tls.certFile.
          # Type: string
          # Required: no
          tls.keyFile: ""
          # AllowSenderWindowLoss admits RELP. The source sends the RELP
          # response for a message only after the pipeline acked its record, so
          # a Conduit crash or a network break loses nothing: the sender resends
          # every unanswered message once it next has a message to send. A
          # restart of the sender itself does lose data: every message in its
          # RELP send window, up to the sender's windowSize messages per
          # restart, whatever its queue type (verified against rsyslog 8.2610.0,
          # see docs/premises.md). While the pipeline is behind, that window is
          # full. Without this setting RELP is refused with
          # syslog.relp_window_unprotected.
          # Type: bool
          # Required: no
          transport.allowSenderWindowLoss: "false"
          # AllowUnacknowledged admits TCP, TLS and UDP. With it, records that
          # were read but not yet acked are lost when Conduit crashes, and with
          # UDP, datagrams dropped in the network are lost without a trace; only
          # drops in the socket buffer are counted
          # (conduit_syslog_udp_socket_overflow_total).
          # Type: bool
          # Required: no
          transport.allowUnacknowledged: "false"
          # UDPReadBufferBytes sets SO_RCVBUF on the UDP socket; 0 keeps the
          # system default.
          # Type: int
          # Required: no
          udp.readBufferBytes: "0"
          # Maximum delay before an incomplete batch is read from the source. 0
          # returns what is already queued without waiting.
          # Type: duration
          # Required: no
          sdk.batch.delay: "0"
          # Maximum size of batch before it gets read from the source.
          # Type: int
          # Required: no
          sdk.batch.size: "100"
          # Specifies whether to use a schema context name. If set to false, no
          # schema context name will be used, and schemas will be saved with the
          # subject name specified in the connector (not safe because of name
          # conflicts).
          # Type: bool
          # Required: no
          sdk.schema.context.enabled: "true"
          # Schema context name to be used. Used as a prefix for all schema
          # subject names. If empty, defaults to the connector ID.
          # Type: string
          # Required: no
          sdk.schema.context.name: ""
          # Whether to extract and encode the record key with a schema.
          # Type: bool
          # Required: no
          sdk.schema.extract.key.enabled: "true"
          # The subject of the key schema. If the record metadata contains the
          # field "opencdc.collection" it is prepended to the subject name and
          # separated with a dot.
          # Type: string
          # Required: no
          sdk.schema.extract.key.subject: "key"
          # Whether to extract and encode the record payload with a schema.
          # Type: bool
          # Required: no
          sdk.schema.extract.payload.enabled: "true"
          # The subject of the payload schema. If the record metadata contains
          # the field "opencdc.collection" it is prepended to the subject name
          # and separated with a dot.
          # Type: string
          # Required: no
          sdk.schema.extract.payload.subject: "payload"
          # The type of the payload schema.
          # Type: string
          # Required: no
          sdk.schema.extract.type: "avro"
```
<!-- /readmegen:source.parameters.yaml -->

## Development

- `make install-tools`, then `make generate` (re-generates `connector.yaml`
  and this README).
- `make test`: unit tests with the race detector, including the SDK acceptance
  suite v2 against the RELP source.
- `make test-integration`: the RELP test against rsyslog in Docker (compose
  project `syslog-relp-it`, the source listens on host port 56190).
- `make guardmut`: the guard mutation gate (also the `guardmut` workflow).
  Every `// guard:` in the module must be killed by the test it names; the
  baseline is empty.
- `make fuzz`: every fuzz target for 30 s.
- `test/p7/p7.sh`: the rsyslog premise check behind docs/premises.md.
