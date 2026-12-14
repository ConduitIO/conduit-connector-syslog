# Premises verified against real systems

## P7: rsyslog `omrelp` redelivery

Design doc: `docs/design-documents/20261214-security-data-connectors.md` (ConduitIO/conduit#3799), _Premises_ P7 and
section 1a, "The ack rule per transport", RELP bullet.

Premise as stated: RELP acknowledges each message to the sender, which resends unacknowledged messages after a
reconnect; the sender's guarantee across its own restart needs a disk-assisted queue in rsyslog.

**Result: the first half holds (with a caveat). The second half is false.** A message that rsyslog has sent over RELP
and that the receiver has not yet acknowledged is lost when rsyslog restarts, gracefully or not, whatever the action
queue type (in-memory, disk-assisted with `queue.saveOnShutdown="on"`, or pure disk with
`queue.checkpointInterval="1"`). Those messages have already left the action queue: they live only in librelp's
in-memory send window, and nothing writes that window to disk. The source in section 1a holds every RELP response
until `Source.Ack`, so up to the sender's window of messages is always in that state while Conduit is working.

### Environment (2026-12-14)

- Image built from `test/p7/Dockerfile`:
  `alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc` plus
  `rsyslog-8.2610.0-r1`, `rsyslog-relp-8.2610.0-r1`, `librelp-1.15.0-r1`, `python3-3.14.11-r0` (aarch64).
- `rsyslogd -v`: `rsyslogd  8.2610.0 (aka 2026.10)`.
- Receiver: `test/p7/relp_rx.py`, a RELP server written for this check, independent of the connector code.
  `--mode noack` answers `open` and never acknowledges a `syslog` frame (a Conduit pipeline that has not acked yet);
  `--mode ack` acknowledges everything. Killing it with `pkill -9` closes its sockets the way a crashed Conduit would.
- rsyslog configurations: `test/p7/rsyslog-memory.conf` (in-memory LinkedList action queue),
  `test/p7/rsyslog-disk.conf` (disk-assisted: LinkedList with `queue.filename`, `queue.saveOnShutdown="on"`),
  `test/p7/rsyslog-diskonly.conf` (`queue.type="Disk"`, `queue.checkpointInterval="1"`, `queue.syncQueueFiles="on"`).
  All use `action.resumeRetryCount="-1"`.
- Messages enter rsyslog through `imtcp` on 127.0.0.1:10514 inside its container. No host ports.

### Commands

```sh
cd test/p7
docker compose -p syslog-p7 build
./p7.sh s1 s2 s3 s4 s5 s6 s7 s8   # output: p7-run1.txt
./p7.sh s9 s10 s11                # output: p7-run2.txt
docker compose -p syslog-p7 down -v
```

Each scenario starts from empty volumes, sends 20 messages, and counts the distinct messages an acknowledging receiver
got at the end. "In flight unacked" means the `noack` receiver had already received all 20 frames.

### Output

```
S1a memory queue, receiver dies holding 20 unacked, sender idle 15s: distinct acked-receiver=0/20 (frames=0) noack-received=20
S1b same, after the sender logs one more message: distinct acked-receiver=20/20 (frames=20) noack-received=20
S2 disk queue, no receiver, sender restarted (SIGTERM): distinct acked-receiver=20/20 (frames=21) noack-received=0
S3 disk queue, 20 in flight unacked, sender restarted (SIGTERM): distinct acked-receiver=0/20 (frames=0) noack-received=20
S4 memory queue, 20 in flight unacked, sender restarted (SIGTERM): distinct acked-receiver=0/20 (frames=0) noack-received=20
S5 disk queue, 20 in flight unacked, sender SIGKILLed: distinct acked-receiver=0/20 (frames=0) noack-received=20
S6 disk queue, no receiver, 20 queued, sender SIGKILLed: distinct acked-receiver=0/20 (frames=0) noack-received=0
S7 pure disk queue, 20 in flight unacked, sender SIGKILLed: distinct acked-receiver=0/20 (frames=0) noack-received=20
S8 pure disk queue, no receiver, 20 queued, sender SIGKILLed: distinct acked-receiver=20/20 (frames=21) noack-received=0
S9 pure disk queue, 20 in flight unacked, sender restarted (SIGTERM): distinct acked-receiver=0/20 (frames=0) noack-received=20
  frames the ack receiver got: 12
S10 S3 and 120 s of further sender traffic: distinct acked-receiver=0/20 (frames=0) noack-received=20
S11 disk queue, receiver dies holding 20 unacked, then sender restarted (SIGTERM): distinct acked-receiver=0/20 (frames=0) noack-received=20
```

`spool after stop` in S3 and S9 was empty: rsyslog wrote nothing for the 20 unacknowledged messages on shutdown. In
S10 the restarted rsyslog delivered all 12 later messages to the acknowledging receiver over 120 s (past librelp's
90 s session timeout), so the sender was healthy; the 20 never came back.

### What this means

1. **Receiver crash, sender alive (S1): redelivered.** omrelp resends every unacknowledged message after it
   reconnects. Caveat: it notices the broken session only when it next has a message to send (S1a: nothing in 15 s of
   sender idleness; S1b: all 20 right after one new message). An idle sender delays redelivery; it does not lose it.
2. **Sender restart with messages in the RELP window (S3, S4, S5, S7, S9, S11): lost, for every queue type,
   graceful or SIGKILL.** This includes S11, the correlated case: Conduit dies, then the sender restarts before it
   logs again.
3. **Sender restart with messages still in the action queue (not yet sent):** kept by a disk-assisted queue across
   SIGTERM (S2) and by a pure disk queue across SIGKILL (S8); lost by a disk-assisted queue on SIGKILL (S6), because
   its in-memory part is not on disk.

So no rsyslog configuration found makes "durable queue with unbounded retry" cover messages the receiver is still
holding. The `rsyslog-disk-queue` sender profile in section 1a would admit a configuration that loses up to the
RELP window (omrelp `windowSize`) per sender restart while Conduit is behind, with no signal to Conduit. The connector
was not built on this premise; see the report on ConduitIO/conduit#3799.
