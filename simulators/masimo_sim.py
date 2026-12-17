#!/usr/bin/env python3
"""Masimo Radical-7 pulse oximeter on one serial port of the emulated Digi.

The real device, with its serial output set to ASCII 1, writes one line per
second and ignores anything it receives. This program plays that device on
the far end of a QEMU serial chardev: QEMU listens on a Unix socket
(server=on,wait=off) and we connect to it, reconnecting whenever QEMU
restarts.

Line format, as parsed by the OpenICE driver (mdpnp/mdpnp,
devices/masimo/.../masimo-radical-7.spec):

  MM/dd/yy HH:mm:ss SN=... SPO2=..% BPM=.. PI=..% SPCO=..% SPMET=..%
  DESAT=.. PIDELTA=.. PVI=.. ALARM=.. EXC=..

The zero-padded field widths and the "--" placeholders for parameters the
unit does not measure (SpCO, SpMet without the Rainbow licence) follow the
examples in the Masimo operator manual; to be checked against lab-5475e.

Every byte in either direction is logged as one JSON object per line, so the
log shows exactly what a remote client received and sent through the Digi.
"""
import argparse
import datetime as dt
import json
import random
import socket
import sys
import time


class Vitals:
    """Slow mean-reverting drift around a per-patient baseline."""

    def __init__(self, rng):
        self.rng = rng
        self.base = {"spo2": rng.uniform(95, 99), "bpm": rng.uniform(62, 92),
                     "pi": rng.uniform(1.0, 5.0), "pvi": rng.uniform(9, 20)}
        self.cur = dict(self.base)
        self.desat_left = 0

    def step(self):
        r = self.rng
        for k, sd, pull in (("spo2", 0.15, 0.05), ("bpm", 0.8, 0.05),
                            ("pi", 0.05, 0.05), ("pvi", 0.4, 0.05)):
            self.cur[k] += pull * (self.base[k] - self.cur[k]) + r.gauss(0, sd)
        # A short desaturation now and then (about once every two hours).
        if self.desat_left == 0 and r.random() < 1 / 7200:
            self.desat_left = r.randint(20, 60)
        if self.desat_left:
            self.desat_left -= 1
            self.cur["spo2"] -= 0.4
        self.cur["spo2"] = min(100, max(80, self.cur["spo2"]))
        self.cur["bpm"] = min(180, max(40, self.cur["bpm"]))
        self.cur["pi"] = min(20, max(0.2, self.cur["pi"]))
        self.cur["pvi"] = min(60, max(1, self.cur["pvi"]))
        return self.cur


def line(now, serial, v):
    spo2 = round(v["spo2"])
    alarm = "0000" if spo2 >= 90 else "0001"
    return (f"{now:%m/%d/%y %H:%M:%S} SN={serial} SPO2={spo2:03d}% "
            f"BPM={round(v['bpm']):03d} PI={v['pi']:05.2f}% SPCO=--.-% "
            f"SPMET=--.-% DESAT=-- PIDELTA=+-- PVI={round(v['pvi']):03d} "
            f"ALARM={alarm} EXC=000000\r\n")


class Log:
    def __init__(self, path, port):
        self.f = open(path, "a", buffering=1) if path else sys.stdout
        self.port = port

    def __call__(self, kind, data=b"", **extra):
        rec = {"ts": dt.datetime.now(dt.timezone.utc).isoformat(),
               "port": self.port, "dev": "masimo-radical7", "ev": kind}
        if data:
            rec["len"] = len(data)
            rec["hex"] = data.hex()
            rec["text"] = data.decode("latin-1")
        rec.update(extra)
        self.f.write(json.dumps(rec) + "\n")


def send_paced(sock, data, baud, log):
    """Write at the line rate (10 bits per byte on 8N1), in small chunks."""
    chunk = 16
    for i in range(0, len(data), chunk):
        part = data[i:i + chunk]
        sock.sendall(part)
        time.sleep(len(part) * 10 / baud)
    log("tx", data)


def drain(sock, log):
    """Log whatever the Digi side sent; the oximeter ignores it."""
    try:
        while True:
            got = sock.recv(4096)
            if not got:
                raise ConnectionError("chardev closed")
            log("rx", got)
    except BlockingIOError:
        pass


def run(args):
    rng = random.Random(args.seed)
    vitals = Vitals(rng)
    log = Log(args.log, args.port_name)
    skew = dt.timedelta(seconds=rng.uniform(-90, 90))  # device clock is never exact
    log("start", serial=args.serial, baseline={k: round(x, 2) for k, x in vitals.base.items()})
    while True:
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(args.socket)
        except OSError:
            time.sleep(2)
            continue
        log("connect", socket=args.socket)
        s.setblocking(False)
        try:
            nxt = time.monotonic()
            while True:
                drain(s, log)
                out = line(dt.datetime.now() + skew, args.serial, vitals.step())
                s.setblocking(True)
                send_paced(s, out.encode("ascii"), args.baud, log)
                s.setblocking(False)
                nxt += 1.0
                time.sleep(max(0, nxt - time.monotonic()))
        except (ConnectionError, BrokenPipeError, OSError) as e:
            log("disconnect", reason=str(e))
            s.close()
            time.sleep(2)


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--socket", required=True, help="QEMU chardev Unix socket")
    p.add_argument("--serial", default=None, help="device serial number (SN=)")
    p.add_argument("--port-name", default="port2", help="Digi port, for the log")
    p.add_argument("--baud", type=int, default=9600)
    p.add_argument("--seed", type=int, default=None)
    p.add_argument("--log", default=None, help="JSONL log file (default stdout)")
    args = p.parse_args()
    if args.serial is None:
        args.serial = f"{random.Random(args.seed).randint(10**9, 10**10 - 1):010d}"
    run(args)


if __name__ == "__main__":
    main()
