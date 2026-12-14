# Premises verified against real systems

## P7: rsyslog `omrelp` redelivery

Design doc: `docs/design-documents/20261214-security-data-connectors.md` (ConduitIO/conduit#3799), _Premises_ P7 and
section 1a, "The ack rule per transport", RELP bullet.

Premise as stated: RELP acknowledges each message to the sender, which resends unacknowledged messages after a
reconnect; the sender's guarantee across its own restart needs a disk-assisted queue in rsyslog.

**Result: the first half holds (with a caveat). The second half is false**, which led to design decision D11: RELP
opens only with `transport.allowSenderWindowLoss: true`, and refuses with `syslog.relp_window_unprotected` otherwise. A message that rsyslog has sent over RELP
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
./p7.sh s12                       # output: p7-run3.txt
./p7.sh s13 s14                   # output: p7-run4.txt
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

S12 to S14 (added after review; `relp_rx.py --mode silent` never answers RELP `close`, `--mode acknew` never answers a
frame on its first connection and answers everything on later ones):

```
  close frames the silent receiver left unanswered: 1
  spool after stop: relpq.00000001 relpq.qi
S12 pure disk queue, 20 in flight unacked, close never answered, sender restarted (SIGTERM): distinct acked-receiver=0/20 (frames=0) silent-received=20
  receiver disconnected from syslog-p7_default
  receiver reconnected
  frames per connection:      36 acknew conn=1
  triggers that reached connection 1 after the cut: 16
S13 pure disk queue, 20 unacked on a connection cut by the network, both processes alive: redelivered on a later connection=0/20 after 150s of trigger traffic
  receiver host now answers every packet to port 2514 with RST
  rule removed
  frames per connection:      20 acknew conn=1      22 acknew conn=2
S14 pure disk queue, 20 unacked on a connection reset by the network, both processes alive: redelivered on a later connection=20/20 after 10s of trigger traffic
```

`spool after stop` in S3 and S9 was empty: rsyslog wrote nothing for the 20 unacknowledged messages on shutdown. In
S10 the restarted rsyslog delivered all 12 later messages to the acknowledging receiver over 120 s (past librelp's
90 s session timeout), so the sender was healthy; the 20 never came back.

### What S12 to S14 add

- **S12: the SIGTERM result does not depend on the RELP close handshake.** The receiver left rsyslog's `close`
  unanswered, rsyslog wrote its queue files on shutdown this time, and still none of the 20 in-flight messages came
  back.
- **S13: a short partition (about 10 s, `docker network disconnect` and `connect`) did not break the session.** The
  TCP connection survived; rsyslog kept sending on it (16 later messages arrived on connection 1) and opened no new
  one in 150 s. Nothing is lost here when the receiver later answers on that connection, and the source does. The
  test's receiver never answers on connection 1, so 0/20 reflects the receiver, not a loss. It also shows that
  librelp did not give up on 36 unanswered messages within 150 s: a receiver that stops answering is not detected
  by the sender while its window has room.
- **S14: a network break (the receiver's host answers with RST, both processes stay up) behaves like a receiver
  crash.** rsyslog opened a new connection and resent all 20 unanswered messages within 10 s of the next message.
  A silent partition long enough for TCP to give up was not tested (Linux's default `tcp_retries2` takes about 15
  minutes); by the same mechanism it should end the same way, but that is not shown here.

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

4. **Network break (S14): redelivered**, like case 1, once the sender has traffic.

So no rsyslog configuration found makes "durable queue with unbounded retry" cover messages the receiver is still
holding. The `rsyslog-disk-queue` sender profile in section 1a would admit a configuration that loses up to the
RELP window (omrelp `windowSize`) per sender restart while Conduit is behind, with no signal to Conduit. That loss is
what `transport.allowSenderWindowLoss` names.

## The source against rsyslog

`TestRELPIntegration` (`make test-integration`, compose project `syslog-relp-it`, the image above, pure disk queue)
runs the source in its own process. The process acks 100 of 200 messages and is SIGKILLed with the other 100 read and
unanswered. A second process starts, rsyslog gets a trigger message every 3 s, and the test requires every message
not acked before the kill to reach the second process. Run on 2026-12-14 (three runs, `-race`):

```
relp_integration_test.go:155: first process: read 200, acked 100, then SIGKILL
relp_integration_test.go:208: second process: read 101 (unacked before the kill: 100) after 1 trigger message(s); missing: []
--- PASS: TestRELPIntegration (5.82s)
```

One trigger is not always enough. An earlier version of the test sent exactly one trigger, and in two of about eight
runs the second process received nothing in 90 s (not even the trigger), while rsyslog stayed up. The likely cause:
the write of the trigger can succeed before the peer's RST arrives, so the trigger itself enters the dead session's
window and the break is found only on the next write. Nothing was lost (rsyslog still held every message), but
redelivery waits for further traffic from the sender, not just "the next message".
