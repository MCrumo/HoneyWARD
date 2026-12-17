#!/usr/bin/env python3
"""Blood gas analyser speaking ASTM on one serial port of the emulated Digi.

The analyser runs a sample now and then and sends the results to the LIS
through the serial port, which the Digi turns into a TCP port. Two layers:

  ASTM E1381 (CLSI LIS01-A2), low level. The sender bids for the line with
  ENQ and waits up to 15 s for ACK. Each record goes in a frame
      STX <frame no. 1-7,0,...> <record> CR ETX <checksum, 2 hex> CR LF
  where the checksum is the sum modulo 256 of the bytes from the frame
  number up to and including ETX. The receiver answers every frame with ACK
  (or NAK: resend, at most 6 times). EOT ends the transfer. If nobody
  answers ENQ, the analyser keeps the results and bids again later.

  ASTM E1394 (CLSI LIS02-A2), records: H header, P patient, O order,
  R result, L terminator; fields separated by '|', components by '^'.

The analyser also accepts transfers from the other side (the LIS may send
orders or queries): it answers ENQ with ACK, acknowledges every frame, and
logs what it received. It does not act on it.

Patients come from a JSON file written by the site generator, so the patient
records carry the site's synthetic patients (honeytokens). Every byte in
either direction is logged as JSON lines, plus protocol events.
"""
import argparse
import datetime as dt
import json
import math
import random
import socket
import sys
import time

ENQ, ACK, NAK, EOT, STX, ETX, ETB = b"\x05", b"\x06", b"\x15", b"\x04", b"\x02", b"\x03", b"\x17"
CR, LF = b"\r", b"\n"
REPLY_TIMEOUT = 15.0     # E1381: sender waits 15 s for a reply to ENQ or a frame
RECV_TIMEOUT = 30.0      # E1381: receiver waits 30 s for the next frame
MAX_RETRIES = 6

# Blood gas panel: code, units, reference range, mean, sd, decimals.
PANEL = [
    ("pH", "", (7.35, 7.45), 7.39, 0.04, 3),
    ("pCO2", "mmHg", (35, 45), 41, 5, 1),
    ("pO2", "mmHg", (80, 100), 88, 14, 1),
    ("cHCO3-", "mmol/L", (22, 26), 24.2, 2.0, 1),
    ("ABE", "mmol/L", (-2, 3), 0.2, 2.2, 1),
    ("sO2", "%", (95, 99), 96.5, 2.0, 1),
    ("ctHb", "g/dL", (12, 17.5), 12.6, 1.8, 1),
    ("cK+", "mmol/L", (3.5, 5.0), 4.1, 0.4, 1),
    ("cNa+", "mmol/L", (136, 145), 139, 3, 0),
    ("cCa2+", "mmol/L", (1.15, 1.29), 1.20, 0.06, 2),
    ("cCl-", "mmol/L", (98, 107), 103, 3, 0),
    ("cGlu", "mg/dL", (70, 110), 118, 25, 0),
    ("cLac", "mmol/L", (0.5, 1.6), 1.3, 0.6, 1),
]


def checksum(body):
    return f"{sum(body) % 256:02X}".encode()


def frame(no, record, last=True):
    body = str(no % 8).encode() + record.encode("latin-1") + CR + (ETX if last else ETB)
    return STX + body + checksum(body) + CR + LF


class Log:
    def __init__(self, path, port):
        self.f = open(path, "a", buffering=1) if path else sys.stdout
        self.port = port

    def __call__(self, kind, data=b"", **extra):
        rec = {"ts": dt.datetime.now(dt.timezone.utc).isoformat(),
               "port": self.port, "dev": "astm-bloodgas", "ev": kind}
        if data:
            rec.update(len=len(data), hex=data.hex(), text=data.decode("latin-1"))
        rec.update(extra)
        self.f.write(json.dumps(rec) + "\n")


class Analyser:
    def __init__(self, args, patients, rng, log):
        self.a, self.patients, self.rng, self.log = args, patients, rng, log
        self.skew = dt.timedelta(seconds=rng.uniform(-120, 120))
        self.queue = []          # messages (lists of records) waiting for the LIS
        self.sample_no = rng.randrange(100, 900)
        self.next_sample = time.monotonic() + args.first_delay * rng.uniform(0.5, 1.5)
        self.next_bid = 0.0
        self.sock = None
        self.buf = b""

    def now(self):
        return dt.datetime.now() + self.skew

    # --- results -------------------------------------------------------
    def message(self):
        p = self.rng.choice(self.patients)
        t = self.now()
        self.sample_no += 1
        ts = f"{t:%Y%m%d%H%M%S}"
        sid = f"{t:%y%m%d}{self.sample_no:04d}"
        recs = [
            f"H|\\^&|||{self.a.model}^{self.a.serial}^{self.a.sw}|||||||P|1|{ts}",
            f"P|1||{p['id']}||{p['family']}^{p['given']}||{p['dob']}|{p['sex']}"
            f"|||||||||||||||||{p['location']}",
            f"O|1|{sid}||^^^BG|R|{ts}|{ts}||||N||||{self.a.specimen}||||||||||F",
        ]
        derived = self.acid_base()
        for i, (code, unit, (lo, hi), mean, sd, dec) in enumerate(PANEL, 1):
            v = round(derived.get(code, self.rng.gauss(mean, sd)), dec)
            flag = "L" if v < lo else "H" if v > hi else "N"
            recs.append(f"R|{i}|^^^{code}|{v:.{dec}f}|{unit}|{lo}-{hi}|{flag}||F"
                        f"||{self.a.operator}|{ts}|{ts}|{self.a.serial}")
        recs.append("L|1|N")
        self.log("sample", sample=sid, patient=p["id"])
        return recs

    def acid_base(self):
        """pCO2, HCO3- and pO2 drawn at random; pH, base excess and sO2 derived from them,
        so that the panel is physiologically consistent."""
        r = self.rng
        pco2 = min(80, max(22, r.gauss(41, 5)))
        hco3 = min(40, max(14, r.gauss(24.2, 2.2)))
        ph = 6.1 + math.log10(hco3 / (0.0307 * pco2))                   # Henderson-Hasselbalch
        abe = 0.93 * (hco3 - 24.4 + 14.8 * (ph - 7.4))                    # Van Slyke
        po2 = min(400, max(40, r.gauss(88, 14)))
        so2 = 100 / (23400 / (po2 ** 3 + 150 * po2) + 1)                   # Severinghaus
        return {"pH": ph, "pCO2": pco2, "cHCO3-": hco3, "ABE": abe, "pO2": po2, "sO2": so2}

    # --- socket helpers ------------------------------------------------
    def send(self, data, ev="tx"):
        self.sock.sendall(data)
        time.sleep(len(data) * 10 / self.a.baud)
        self.log(ev, data)

    def read(self, timeout):
        """Return received bytes (possibly empty) within timeout."""
        self.sock.settimeout(timeout)
        try:
            got = self.sock.recv(4096)
        except socket.timeout:
            return b""
        if not got:
            raise ConnectionError("chardev closed")
        self.log("rx", got)
        return got

    def wait_reply(self):
        """Wait for ACK/NAK/ENQ/EOT from the other side; other bytes are logged and skipped."""
        end = time.monotonic() + REPLY_TIMEOUT
        while time.monotonic() < end:
            got = self.buf or self.read(end - time.monotonic())
            self.buf = b""
            for i, b in enumerate(got):
                c = bytes([b])
                if c in (ACK, NAK, ENQ, EOT):
                    self.buf = got[i + 1:]
                    return c
        return None

    # --- sending (analyser -> LIS) -------------------------------------
    def transmit(self, recs):
        self.send(ENQ)
        r = self.wait_reply()
        if r != ACK:
            self.log("bid-failed", reply=r.hex() if r else None)
            if r == ENQ:              # contention: the instrument keeps priority, the LIS must yield
                pass
            return False
        for n, rec in enumerate(recs, 1):
            f = frame(n, rec)
            for _ in range(MAX_RETRIES):
                self.send(f)
                r = self.wait_reply()
                if r == ACK:
                    break
                if r == EOT:          # receiver interrupt request
                    break
            else:
                self.send(EOT)
                self.log("transfer-aborted", frame=n)
                return False
        self.send(EOT)
        self.log("transfer-done", records=len(recs))
        return True

    # --- receiving (LIS -> analyser) -----------------------------------
    def receive(self):
        self.send(ACK)
        self.log("receive-start")
        data = self.buf
        self.buf = b""
        records = []
        end = time.monotonic() + RECV_TIMEOUT
        while time.monotonic() < end:
            if EOT in data:
                self.log("receive-done", records=records)
                self.buf = data[data.index(EOT) + 1:]
                return
            if STX in data and LF in data[data.index(STX):]:
                s = data.index(STX)
                e = data.index(LF, s)
                fr, data = data[s:e + 1], data[e + 1:]
                body = fr[1:-4]
                ok = fr[-4:-2] == checksum(body)
                records.append(body[1:-2].decode("latin-1", "replace"))
                self.send(ACK if ok else NAK)
                end = time.monotonic() + RECV_TIMEOUT
                continue
            data += self.read(max(0.1, end - time.monotonic()))
        self.log("receive-timeout", records=records)

    # --- main loop -----------------------------------------------------
    def session(self):
        while True:
            now = time.monotonic()
            if now >= self.next_sample:
                self.queue.append(self.message())
                self.next_sample = now + self.rng.uniform(*self.a.interval)
            if self.queue and now >= self.next_bid:
                if self.transmit(self.queue[0]):
                    self.queue.pop(0)
                    self.next_bid = 0.0
                else:
                    self.next_bid = time.monotonic() + self.rng.uniform(25, 40)
                    del self.queue[:-self.a.max_queue]   # oldest results are dropped
                continue
            got = self.buf or self.read(1.0)
            self.buf = b""
            if ENQ in got:
                self.buf = got[got.index(ENQ) + 1:]
                self.receive()

    def run(self):
        self.log("start", serial=self.a.serial, model=self.a.model, patients=len(self.patients))
        while True:
            try:
                self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.sock.connect(self.a.socket)
            except OSError:
                time.sleep(2)
                continue
            self.log("connect", socket=self.a.socket)
            try:
                self.session()
            except (ConnectionError, BrokenPipeError, OSError) as e:
                self.log("disconnect", reason=str(e))
                self.sock.close()
                time.sleep(2)


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--socket", required=True, help="QEMU chardev Unix socket")
    p.add_argument("--patients", required=True, help="JSON list of patients from the site generator")
    p.add_argument("--serial", default="754R1234N056", help="analyser serial number")
    p.add_argument("--model", default="ABL800")
    p.add_argument("--sw", default="6.16")
    p.add_argument("--operator", default="UCI")
    p.add_argument("--specimen", default="Arterial")
    p.add_argument("--interval", type=float, nargs=2, default=(900, 2700),
                   metavar=("MIN", "MAX"), help="seconds between samples")
    p.add_argument("--first-delay", type=float, default=120, help="seconds to the first sample (±50%%)")
    p.add_argument("--max-queue", type=int, default=20)
    p.add_argument("--port-name", default="port1")
    p.add_argument("--baud", type=int, default=9600)
    p.add_argument("--seed", type=int, default=None)
    p.add_argument("--log", default=None)
    args = p.parse_args()
    with open(args.patients) as f:
        patients = json.load(f)
    # Serial number and patients are fixed per instance; the sample stream is not, so a
    # restarted analyser does not repeat sample numbers.
    rng = random.Random(f"{args.seed}-{time.time_ns()}")
    Analyser(args, patients, rng, Log(args.log, args.port_name)).run()


if __name__ == "__main__":
    main()
