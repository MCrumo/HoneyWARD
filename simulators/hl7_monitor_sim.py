#!/usr/bin/env python3
"""Bedside patient monitor sending HL7 v2 over one serial port of the emulated Digi.

Plays a monitor of the Nihon Kohden BSM class that pushes its vital signs as
HL7 v2.4 ORU^R01 messages, once a minute by default, framed as in MLLP:

    0x0B <segments separated by CR> 0x1C 0x0D

and expects an HL7 acknowledgement (ACK with MSA|AA|<control id>) from the
receiving system. Observations use IEEE 11073 (MDC) codes and units, following
the IHE PCD-01 profile for device results; the vendor's own choices (framing
over serial, code set, HL7 version) are not documented publicly and are an
assumption.

Non-invasive blood pressure is renewed every 15 minutes, as a cuff measurement
would be; heart rate, SpO2, respiratory rate and temperature drift slowly
around a baseline fixed per patient. The patient (PID) is the one in the
monitor's bed, taken from the site's patient list, so it is one of the site's
honeytokens.

Messages sent to the monitor (e.g. ADT updates) are acknowledged with AA and
logged; their content is not acted on. Every byte in either direction is
logged as JSON lines, plus protocol events.
"""
import argparse
import datetime as dt
import json
import random
import socket
import sys
import time

VT, FS, CR = b"\x0b", b"\x1c", b"\r"
ACK_TIMEOUT = 10.0

# MDC code, name, unit code, unit name, reference range
OBS = {
    "hr": ("147842", "MDC_ECG_HEART_RATE", "264864", "MDC_DIM_BEAT_PER_MIN", (60, 100)),
    "spo2": ("150456", "MDC_PULS_OXIM_SAT_O2", "262688", "MDC_DIM_PERCENT", (92, 100)),
    "rr": ("151562", "MDC_RESP_RATE", "264928", "MDC_DIM_RESP_PER_MIN", (12, 20)),
    "sys": ("150021", "MDC_PRESS_BLD_NONINV_SYS", "266016", "MDC_DIM_MMHG", (90, 140)),
    "dia": ("150022", "MDC_PRESS_BLD_NONINV_DIA", "266016", "MDC_DIM_MMHG", (60, 90)),
    "mean": ("150023", "MDC_PRESS_BLD_NONINV_MEAN", "266016", "MDC_DIM_MMHG", (70, 105)),
    "temp": ("150344", "MDC_TEMP", "268192", "MDC_DIM_DEGC", (36.0, 37.5)),
}


class Log:
    def __init__(self, path, port):
        self.f = open(path, "a", buffering=1) if path else sys.stdout
        self.port = port

    def __call__(self, kind, data=b"", **extra):
        rec = {"ts": dt.datetime.now(dt.timezone.utc).isoformat(),
               "port": self.port, "dev": "hl7-monitor", "ev": kind}
        if data:
            rec.update(len=len(data), hex=data.hex(), text=data.decode("latin-1"))
        rec.update(extra)
        self.f.write(json.dumps(rec) + "\n")


class Vitals:
    def __init__(self, rng):
        self.r = rng
        self.base = {"hr": rng.uniform(62, 98), "spo2": rng.uniform(93, 99),
                     "rr": rng.uniform(13, 22), "temp": rng.uniform(36.2, 37.6),
                     "sys": rng.uniform(100, 145), "dia": rng.uniform(55, 85)}
        self.cur = dict(self.base)
        self.nibp = None
        self.next_nibp = 0.0

    def step(self, now):
        r = self.r
        for k, sd in (("hr", 1.5), ("spo2", 0.4), ("rr", 0.6), ("temp", 0.03)):
            self.cur[k] += 0.1 * (self.base[k] - self.cur[k]) + r.gauss(0, sd)
        self.cur["spo2"] = min(100, self.cur["spo2"])
        if now >= self.next_nibp:
            s = self.base["sys"] + r.gauss(0, 6)
            d = min(s - 25, self.base["dia"] + r.gauss(0, 4))
            self.nibp = (round(s), round(d), round(d + (s - d) / 3))
            self.next_nibp = now + 900
        return self.cur


class Monitor:
    def __init__(self, a, patient, rng, log):
        self.a, self.p, self.r, self.log = a, patient, rng, log
        self.vit = Vitals(random.Random(a.seed))          # baseline belongs to the patient
        self.skew = dt.timedelta(seconds=rng.uniform(-60, 60))
        self.ctl = rng.randrange(10**5, 10**6)
        self.sock, self.buf = None, b""

    def now(self):
        return dt.datetime.now() + self.skew

    def message(self):
        t = self.now()
        ts = f"{t:%Y%m%d%H%M%S}"
        self.ctl += 1
        ctl = f"MSG{self.ctl:06d}"
        v = self.vit.step(time.monotonic())
        s, d, m = self.vit.nibp
        vals = {"hr": f"{round(v['hr'])}", "spo2": f"{round(v['spo2'])}", "rr": f"{round(v['rr'])}",
                "sys": f"{s}", "dia": f"{d}", "mean": f"{m}", "temp": f"{v['temp']:.1f}"}
        p, a = self.p, self.a
        ward, bed = (p["location"].split("^") + [""])[:2]
        segs = [
            f"MSH|^~\\&|{a.model}^{a.vendor}|{a.station}|||{ts}||ORU^R01|{ctl}|P|2.4",
            f"PID|1||{p['id']}^^^{a.facility}^MR||{p['family']}^{p['given']}||{p['dob']}|{p['sex']}",
            f"PV1|1|I|{ward}^{bed}^1",
            f"OBR|1|||VITALS^Vital signs|||{ts}||||||||||||||||||F",
        ]
        for i, k in enumerate(("hr", "spo2", "rr", "sys", "dia", "mean", "temp"), 1):
            code, name, ucode, uname, (lo, hi) = OBS[k]
            x = float(vals[k])
            flag = "L" if x < lo else "H" if x > hi else "N"
            segs.append(f"OBX|{i}|NM|{code}^{name}^MDC||{vals[k]}|{ucode}^{uname}^MDC|{lo}-{hi}|{flag}|||F|||{ts}")
        return ctl, ("\r".join(segs) + "\r").encode("latin-1")

    def ack_for(self, msg):
        """Acknowledge a message received from the other side."""
        fields = msg.split(b"\r", 1)[0].split(b"|")
        ctl = fields[9].decode("latin-1", "replace") if len(fields) > 9 else ""
        ts = f"{self.now():%Y%m%d%H%M%S}"
        return (f"MSH|^~\\&|{self.a.model}^{self.a.vendor}|{self.a.station}|||{ts}||ACK|A{ctl}|P|2.4\r"
                f"MSA|AA|{ctl}\r").encode("latin-1")

    # --- socket --------------------------------------------------------
    def send(self, data, ev="tx"):
        self.sock.sendall(data)
        time.sleep(len(data) * 10 / self.a.baud)
        self.log(ev, data)

    def pump(self, timeout):
        """Read for up to timeout seconds; return complete MLLP messages received."""
        self.sock.settimeout(timeout)
        try:
            got = self.sock.recv(4096)
            if not got:
                raise ConnectionError("chardev closed")
            self.log("rx", got)
            self.buf += got
        except socket.timeout:
            pass
        msgs = []
        while VT in self.buf and FS in self.buf[self.buf.index(VT):]:
            s = self.buf.index(VT)
            e = self.buf.index(FS, s)
            msgs.append(self.buf[s + 1:e])
            self.buf = self.buf[e + 1:].lstrip(CR)
        if len(self.buf) > 65536:          # garbage that never forms a message
            self.buf = b""
        return msgs

    def handle(self, msgs, waiting_for=None):
        """Answer incoming messages; return True if one acknowledges waiting_for."""
        acked = False
        for m in msgs:
            if b"MSA|" in m:
                code_ctl = m.split(b"MSA|", 1)[1].split(b"\r", 1)[0].split(b"|")
                if waiting_for and len(code_ctl) > 1 and code_ctl[1].decode("latin-1") == waiting_for:
                    acked = True
                    self.log("acked", control=waiting_for, code=code_ctl[0].decode("latin-1"))
                continue
            self.log("received-message", msg=m.decode("latin-1", "replace"))
            self.send(VT + self.ack_for(m) + FS + CR)
        return acked

    def session(self):
        nxt = time.monotonic() + self.r.uniform(2, self.a.interval)
        while True:
            self.handle(self.pump(max(0.1, min(1.0, nxt - time.monotonic()))))
            if time.monotonic() < nxt:
                continue
            nxt += self.a.interval
            ctl, msg = self.message()
            self.send(VT + msg + FS + CR)
            end = time.monotonic() + ACK_TIMEOUT
            acked = False
            while time.monotonic() < end and not acked:
                acked = self.handle(self.pump(end - time.monotonic()), ctl)
            if not acked:
                self.log("no-ack", control=ctl)

    def run(self):
        self.log("start", model=self.a.model, patient=self.p["id"], bed=self.p["location"])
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
                self.buf = b""
                time.sleep(2)


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--socket", required=True, help="QEMU chardev Unix socket")
    p.add_argument("--patients", required=True, help="JSON list of patients from the site generator")
    p.add_argument("--bed", required=True, help="patient location, e.g. UCI^05")
    p.add_argument("--serial", default="", help="monitor serial number (logged only)")
    p.add_argument("--model", default="BSM-2301K")
    p.add_argument("--vendor", default="NIHON KOHDEN")
    p.add_argument("--station", default="UCI-B05", help="sending facility / bed station name")
    p.add_argument("--facility", default="HOSP", help="assigning authority of the patient ID")
    p.add_argument("--interval", type=float, default=60, help="seconds between messages")
    p.add_argument("--port-name", default="port3")
    p.add_argument("--baud", type=int, default=9600)
    p.add_argument("--seed", type=int, default=None)
    p.add_argument("--log", default=None)
    a = p.parse_args()
    with open(a.patients) as f:
        patients = [x for x in json.load(f) if x["location"] == a.bed]
    if not patients:
        sys.exit(f"no patient in bed {a.bed}")
    rng = random.Random(f"{a.seed}-{time.time_ns()}")    # control IDs differ per start
    Monitor(a, patients[0], rng, Log(a.log, a.port_name)).run()


if __name__ == "__main__":
    main()
