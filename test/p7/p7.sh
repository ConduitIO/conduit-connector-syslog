#!/bin/sh
# P7 premise check. Usage: test/p7/p7.sh <scenario>...  (run from the repo root)
# Each scenario starts from empty volumes and prints what the receiver got.
set -u
cd "$(dirname "$0")"
P="docker compose -p syslog-p7"
up()     { RSYSLOG_CONF=$1 $P down -v -t 1 >/dev/null 2>&1; RSYSLOG_CONF=$1 $P up -d >/dev/null 2>&1; sleep 2; }
rx()     { $P exec -d receiver python3 /relp_rx.py --mode "$1"; sleep 1; }
rxkill() { $P exec receiver pkill -9 -f relp_rx.py; sleep 1; }
send()   { $P exec -T rsyslog python3 -c "
import socket,sys
s=socket.create_connection(('127.0.0.1',10514))
for i in range(1,int(sys.argv[2])+1):
    s.sendall(('<13>1 2026-12-14T00:00:00Z p7host p7app - - - %s-%03d\n'%(sys.argv[1],i)).encode())
s.close()" "$1" "$2"; }
got()    { $P exec -T receiver sh -c "grep '^$1 ' /data/recv.log 2>/dev/null | grep -o '$2-[0-9]*' | sort -u | wc -l"; }
total()  { $P exec -T receiver sh -c "grep '^$1 ' /data/recv.log 2>/dev/null | grep -c '$2-'"; }
waitfor(){ i=0; while [ "$(got "$1" "$2")" -lt "$3" ] && [ $i -lt "$4" ]; do sleep 1; i=$((i+1)); done; }
report() { echo "$1: distinct acked-receiver=$(got ack "$2")/$3 (frames=$(total ack "$2")) noack-received=$(got noack "$2")"; }

s1() { # in-memory queue: receiver reads 20 frames, never acks, dies; a new receiver acks
  up rsyslog-memory.conf; rx noack; send s1 20; waitfor noack s1 20 15
  rxkill; rx ack; waitfor ack s1 20 15; report "S1a memory queue, receiver dies holding 20 unacked, sender idle 15s" s1 20
  send s1t 1; waitfor ack s1 20 30; report "S1b same, after the sender logs one more message" s1 20; }
s2() { # disk-assisted: no receiver; rsyslog SIGTERM-restarted with 20 queued
  up rsyslog-disk.conf; send s2 20; sleep 3
  $P stop -t 30 rsyslog >/dev/null 2>&1; echo "  spool after stop: $($P run --rm --no-deps --entrypoint ls rsyslog /var/spool/rsyslog | tr '\n' ' ')"
  $P start rsyslog >/dev/null 2>&1; rx ack; sleep 2; send s2t 1; waitfor ack s2 20 30; report "S2 disk queue, no receiver, sender restarted (SIGTERM)" s2 20; }
s3() { # disk-assisted: 20 frames delivered but unacked when rsyslog is SIGTERM-restarted
  up rsyslog-disk.conf; rx noack; send s3 20; waitfor noack s3 20 15
  $P stop -t 30 rsyslog >/dev/null 2>&1; echo "  spool after stop: $($P run --rm --no-deps --entrypoint ls rsyslog /var/spool/rsyslog | tr '\n' ' ')"
  rxkill; rx ack; $P start rsyslog >/dev/null 2>&1; sleep 3; send s3t 1; waitfor ack s3 20 30
  report "S3 disk queue, 20 in flight unacked, sender restarted (SIGTERM)" s3 20; }
s4() { # control: S3 with the in-memory queue
  up rsyslog-memory.conf; rx noack; send s4 20; waitfor noack s4 20 15
  $P stop -t 30 rsyslog >/dev/null 2>&1; rxkill; rx ack; $P start rsyslog >/dev/null 2>&1; sleep 3; send s4t 1; waitfor ack s4 20 20
  report "S4 memory queue, 20 in flight unacked, sender restarted (SIGTERM)" s4 20; }
s5() { # disk-assisted: 20 in flight unacked, rsyslog SIGKILLed
  up rsyslog-disk.conf; rx noack; send s5 20; waitfor noack s5 20 15
  $P kill -s KILL rsyslog >/dev/null 2>&1; rxkill; rx ack; $P start rsyslog >/dev/null 2>&1; sleep 3; send s5t 1; waitfor ack s5 20 20
  report "S5 disk queue, 20 in flight unacked, sender SIGKILLed" s5 20; }
s6() { # disk-assisted: no receiver, 20 queued, rsyslog SIGKILLed
  up rsyslog-disk.conf; send s6 20; sleep 3
  $P kill -s KILL rsyslog >/dev/null 2>&1; $P start rsyslog >/dev/null 2>&1; rx ack; sleep 2; send s6t 1; waitfor ack s6 20 20
  report "S6 disk queue, no receiver, 20 queued, sender SIGKILLed" s6 20; }
s7() { # pure disk queue: 20 in flight unacked, rsyslog SIGKILLed
  up rsyslog-diskonly.conf; rx noack; send s7 20; waitfor noack s7 20 15
  $P kill -s KILL rsyslog >/dev/null 2>&1; rxkill; rx ack; $P start rsyslog >/dev/null 2>&1; sleep 3; send s7t 1; waitfor ack s7 20 20
  report "S7 pure disk queue, 20 in flight unacked, sender SIGKILLed" s7 20; }
s8() { # pure disk queue: no receiver, 20 queued, rsyslog SIGKILLed
  up rsyslog-diskonly.conf; send s8 20; sleep 3
  $P kill -s KILL rsyslog >/dev/null 2>&1; $P start rsyslog >/dev/null 2>&1; rx ack; sleep 2; send s8t 1; waitfor ack s8 20 20
  report "S8 pure disk queue, no receiver, 20 queued, sender SIGKILLed" s8 20; }
s9() { # pure disk queue: 20 in flight unacked, rsyslog SIGTERM-restarted
  up rsyslog-diskonly.conf; rx noack; send s9 20; waitfor noack s9 20 15
  $P stop -t 30 rsyslog >/dev/null 2>&1; echo "  spool after stop: $($P run --rm --no-deps --entrypoint ls rsyslog /var/spool/rsyslog 2>/dev/null | tr '\n' ' ')"
  rxkill; rx ack; $P start rsyslog >/dev/null 2>&1; sleep 3; send s9t 1; waitfor ack s9 20 20
  report "S9 pure disk queue, 20 in flight unacked, sender restarted (SIGTERM)" s9 20; }
s10() { # S3, then wait past librelp's 90 s session timeout with the sender still logging
  up rsyslog-disk.conf; rx noack; send s10 20; waitfor noack s10 20 15
  $P stop -t 30 rsyslog >/dev/null 2>&1; rxkill; rx ack; $P start rsyslog >/dev/null 2>&1
  for i in 1 2 3 4 5 6 7 8 9 10 11 12; do sleep 10; send s10t$i 1; done
  echo "  frames the ack receiver got: $($P exec -T receiver sh -c "grep -c '^ack ' /data/recv.log")"
  report "S10 S3 and 120 s of further sender traffic" s10 20; }
s11() { # receiver dies holding 20 unacked; rsyslog SIGTERM-restarted before it logs again
  up rsyslog-disk.conf; rx noack; send s11 20; waitfor noack s11 20 15
  rxkill; $P stop -t 30 rsyslog >/dev/null 2>&1; rx ack; $P start rsyslog >/dev/null 2>&1; sleep 3; send s11t 1; waitfor ack s11 20 20
  report "S11 disk queue, receiver dies holding 20 unacked, then sender restarted (SIGTERM)" s11 20; }
s12() { # S9 with a receiver that never answers RELP close: the sender's graceful
  # shutdown cannot finish the close handshake, so the result does not depend on it
  up rsyslog-diskonly.conf; rx silent; send s12 20; waitfor silent s12 20 15
  $P stop -t 30 rsyslog >/dev/null 2>&1
  echo "  close frames the silent receiver left unanswered: $($P exec -T receiver sh -c "grep -c close-not-answered /data/recv.log")"
  echo "  spool after stop: $($P run --rm --no-deps --entrypoint ls rsyslog /var/spool/rsyslog 2>/dev/null | tr '\n' ' ')"
  rxkill; rx ack; $P start rsyslog >/dev/null 2>&1; sleep 3; send s12t 1; waitfor ack s12 20 30
  echo "S12 pure disk queue, 20 in flight unacked, close never answered, sender restarted (SIGTERM): distinct acked-receiver=$(got ack s12)/20 (frames=$(total ack s12)) silent-received=$(got silent s12)"; }
s13() { # network cut between sender and receiver; neither process is killed
  up rsyslog-diskonly.conf; rx acknew; send s13 20; waitfor acknew s13 20 15
  rc=$($P ps -q receiver); net=syslog-p7_default
  docker network disconnect "$net" "$rc"; echo "  receiver disconnected from $net"
  sleep 5; send s13c 1; sleep 5        # the sender logs during the cut
  docker network connect --alias receiver "$net" "$rc"; echo "  receiver reconnected"
  i=0; n=0
  while [ $i -lt 15 ]; do
    send s13t$i 1; sleep 10; i=$((i+1))
    n=$($P exec -T receiver sh -c "grep '^acknew conn=' /data/recv.log | grep -v '^acknew conn=1 ' | grep -o 's13-[0-9]*' | sort -u | wc -l")
    [ "$n" -ge 20 ] && break
  done
  echo "  frames per connection: $($P exec -T receiver sh -c "grep -o '^acknew conn=[0-9]*' /data/recv.log | sort | uniq -c | tr '\n' ' '")"
  echo "  triggers that reached connection 1 after the cut: $($P exec -T receiver sh -c "grep '^acknew conn=1 ' /data/recv.log | grep -c 's13[ct]'")"
  echo "S13 pure disk queue, 20 unacked on a connection cut by the network, both processes alive: redelivered on a later connection=$n/20 after $((i*10))s of trigger traffic"; }
s14() { # the receiver's host resets the connection (iptables tcp-reset) while both processes stay up
  up rsyslog-diskonly.conf; rx acknew; send s14 20; waitfor acknew s14 20 15
  $P exec -T receiver iptables -A INPUT -p tcp --dport 2514 -j REJECT --reject-with tcp-reset
  echo "  receiver host now answers every packet to port 2514 with RST"
  sleep 2; send s14c 1; sleep 5       # the sender logs during the cut and gets RST
  $P exec -T receiver iptables -D INPUT -p tcp --dport 2514 -j REJECT --reject-with tcp-reset
  echo "  rule removed"
  i=0; n=0
  while [ $i -lt 15 ]; do
    send s14t$i 1; sleep 10; i=$((i+1))
    n=$($P exec -T receiver sh -c "grep '^acknew conn=' /data/recv.log | grep -v '^acknew conn=1 ' | grep -o 's14-[0-9]*' | sort -u | wc -l")
    [ "$n" -ge 20 ] && break
  done
  echo "  frames per connection: $($P exec -T receiver sh -c "grep -o '^acknew conn=[0-9]*' /data/recv.log | sort | uniq -c | tr '\n' ' '")"
  echo "S14 pure disk queue, 20 unacked on a connection reset by the network, both processes alive: redelivered on a later connection=$n/20 after $((i*10))s of trigger traffic"; }
for s in "$@"; do $s; done
