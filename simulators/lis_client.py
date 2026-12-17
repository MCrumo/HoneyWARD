#!/usr/bin/env python3
"""Minimal ASTM E1381 receiver (a test LIS) for checking the analyser simulator.

Connects to a TCP port (e.g. the Digi's raw TCP service, --tcp 127.0.0.1:4001),
or, for local tests without QEMU, listens on a Unix socket in place of QEMU's
chardev (--unix-listen PATH). It answers ENQ and every frame with ACK, checks
each frame's checksum, and prints the records of every complete transfer.
"""
import argparse
import socket
import sys
import time

ENQ, ACK, NAK, EOT, STX, LF = 0x05, b"\x06", b"\x15", 0x04, 0x02, 0x0A


def checksum(body):
    return f"{sum(body) % 256:02X}".encode()


def serve(sock, duration):
    end = time.time() + duration
    buf, records, transfers = b"", [], 0
    sock.settimeout(1.0)
    while time.time() < end:
        try:
            got = sock.recv(4096)
        except socket.timeout:
            continue
        if not got:
            break
        buf += got
        while buf:
            b = buf[0]
            if b == ENQ:
                buf = buf[1:]
                sock.sendall(ACK)
                records = []
                print("<- ENQ   -> ACK")
            elif b == EOT:
                buf = buf[1:]
                transfers += 1
                print(f"<- EOT   transfer {transfers}: {len(records)} records")
                for r in records:
                    print("   " + r)
            elif b == STX:
                if LF not in buf:
                    break                      # frame not complete yet
                e = buf.index(LF)
                fr, buf = buf[:e + 1], buf[e + 1:]
                body = fr[1:-4]
                ok = fr[-4:-2] == checksum(body)
                records.append(body[1:-2].decode("latin-1", "replace"))
                sock.sendall(ACK if ok else NAK)
                if not ok:
                    print(f"<- frame {body[:1].decode()} BAD CHECKSUM -> NAK")
            else:
                buf = buf[1:]                  # stray byte (e.g. echo); ignore
    return transfers


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--tcp", help="HOST:PORT to connect to")
    g.add_argument("--unix-listen", help="Unix socket path to listen on (local test)")
    p.add_argument("--duration", type=float, default=60, help="seconds to listen")
    a = p.parse_args()
    if a.tcp:
        host, port = a.tcp.rsplit(":", 1)
        s = socket.create_connection((host, int(port)))
    else:
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(a.unix_listen)
        srv.listen(1)
        s, _ = srv.accept()
    try:
        n = serve(s, a.duration)
    except KeyboardInterrupt:
        print("\nstopped by user")
        sys.exit(0)
    sys.exit(0 if n else 1)


if __name__ == "__main__":
    main()
