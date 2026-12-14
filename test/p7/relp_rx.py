"""Minimal RELP receiver for the P7 premise check (independent of the Go code).

--mode ack    answers every frame (open, syslog, close) with 200 OK.
--mode noack  answers "open" and "close" only and never acknowledges a syslog
              frame, like a receiver whose pipeline has not acked yet.
--mode silent answers "open" only: no syslog frame and no "close" is ever
              answered, so a sender's graceful shutdown cannot complete the
              RELP close handshake.
--mode acknew never acknowledges a frame on the first connection and
              acknowledges everything on later ones: a receiver that stays up
              while its first connection is cut by the network.
Every syslog frame received is appended to --log as "<mode> conn=<n> txnr=<t> <msg>".
"""
import argparse, socket, threading, itertools, sys

ap = argparse.ArgumentParser()
ap.add_argument("--mode", choices=["ack", "noack", "silent", "acknew"], required=True)
ap.add_argument("--port", type=int, default=2514)
ap.add_argument("--log", default="/data/recv.log")
a = ap.parse_args()
lock = threading.Lock()
ids = itertools.count(1)

def read_until(f, ch):
    out = b""
    while True:
        c = f.read(1)
        if not c:
            raise EOFError
        if c == ch:
            return out
        out += c

def handle(conn, cid):
    f = conn.makefile("rb")
    try:
        while True:
            txnr = read_until(f, b" ").decode()
            cmd = read_until(f, b" ").decode()
            # DATALEN, then SP DATA or LF when DATALEN is 0
            n = b""
            while True:
                c = f.read(1)
                if not c:
                    raise EOFError
                if c in (b" ", b"\n"):
                    break
                n += c
            ln = int(n)
            data = f.read(ln) if ln else b""
            if ln:
                f.read(1)  # trailer LF
            if cmd == "open":
                body = b"200 OK\nrelp_version=0\nrelp_software=p7rx\ncommands=syslog"
                conn.sendall(f"{txnr} rsp {len(body)} ".encode() + body + b"\n")
            elif cmd == "syslog":
                with lock, open(a.log, "a") as lf:
                    lf.write(f"{a.mode} conn={cid} txnr={txnr} {data.decode(errors='replace').strip()}\n")
                if a.mode == "ack" or (a.mode == "acknew" and cid > 1):
                    conn.sendall(f"{txnr} rsp 6 200 OK\n".encode())
            elif cmd == "close":
                if a.mode == "silent":
                    with lock, open(a.log, "a") as lf:
                        lf.write(f"{a.mode} conn={cid} txnr={txnr} close-not-answered\n")
                    continue
                conn.sendall(f"{txnr} rsp 0\n".encode())
                return
    except (EOFError, ConnectionError, OSError):
        return
    finally:
        conn.close()

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", a.port))
s.listen(16)
print(f"listening mode={a.mode}", flush=True)
while True:
    c, _ = s.accept()
    threading.Thread(target=handle, args=(c, next(ids)), daemon=True).start()
