#!/usr/bin/env python3
"""Philips IntelliVue patient monitor on one serial port of the emulated Digi (MIB/RS232).

The monitor is silent until a client associates. Then:

  client AARQ            -> monitor AARE, then MDS Create Event Report
  client MDS create result
  client polls           -> monitor poll results (numerics, patient demographics,
                            alarm-monitor keep-alive); an extended poll with a
                            period makes the monitor stream numerics once a second
  client RLRQ            -> monitor RLRE
  no traffic for 10 s    -> monitor aborts the association (inferred behaviour)

Numerics: heart rate, SpO2, pulse rate (pleth), respiratory rate, temperature,
and non-invasive blood pressure as a compound value (systolic, diastolic, mean).
Demographics: the patient in the monitor's bed from the site's patient list
(given and family name, patient ID, date of birth, sex, height, weight), so it is
one of the site's honeytokens. Encodings follow OpenICE (see intellivue_proto.py
and INTELLIVUE_PROTOCOL.md). Every byte in either direction is logged as JSON
lines, together with protocol events.
"""
import argparse
import datetime as dt
import json
import random
import socket
import sys
import time

import intellivue_proto as iv

IDLE_TIMEOUT = 10.0      # [inferred] minimum poll period 500 ms -> 10 s association timeout
STREAM_EVERY = 1.0

# handle, physio id, unit code, label TextId, exponent
NUMERICS = [
    (1, 0x4182, 0x0AA0, 0x00024182, 0),    # heart rate (ECG), bpm
    (2, 0x4BB8, 0x0220, 0x00024BB8, 0),    # SpO2, %
    (3, 0x4822, 0x0AA0, 0x00024822, 0),    # pulse rate from pleth, bpm
    (4, 0x500A, 0x0AE0, 0x0002500A, 0),    # respiratory rate, rpm
    (5, 0x4B48, 0x17A0, 0x00024B48, -1),   # temperature, degC
]
NBP_HANDLE, NBP_LABEL = 6, 0x00024A04      # compound: 0x4A05 sys, 0x4A06 dia, 0x4A07 mean, mmHg


class Log:
    def __init__(self, path, port):
        self.f = open(path, "a", buffering=1) if path else sys.stdout
        self.port = port

    def __call__(self, kind, data=b"", **extra):
        rec = {"ts": dt.datetime.now(dt.timezone.utc).isoformat(),
               "port": self.port, "dev": "intellivue", "ev": kind}
        if data:
            rec.update(len=len(data), hex=data.hex())
        rec.update(extra)
        self.f.write(json.dumps(rec) + "\n")


class Vitals:
    def __init__(self, rng):
        self.r = rng
        self.base = {"hr": rng.uniform(60, 100), "spo2": rng.uniform(93, 99), "rr": rng.uniform(12, 22),
                     "temp": rng.uniform(36.2, 37.8), "sys": rng.uniform(100, 145), "dia": rng.uniform(55, 85)}
        self.cur = dict(self.base)
        self.nbp, self.next_nbp = None, 0.0
        self.height = round(rng.uniform(155, 185))
        self.weight = round(rng.uniform(55, 95))

    def step(self):
        r = self.r
        for k, sd in (("hr", 0.8), ("spo2", 0.2), ("rr", 0.4), ("temp", 0.01)):
            self.cur[k] += 0.05 * (self.base[k] - self.cur[k]) + r.gauss(0, sd)
        self.cur["spo2"] = min(100, self.cur["spo2"])
        if time.monotonic() >= self.next_nbp:              # cuff measurement every 15 min
            s = self.base["sys"] + r.gauss(0, 6)
            d = min(s - 25, self.base["dia"] + r.gauss(0, 4))
            self.nbp = (round(s), round(d), round(d + (s - d) / 3))
            self.next_nbp = time.monotonic() + 900
        return self.cur


class Monitor:
    def __init__(self, a, patient, log):
        self.a, self.p, self.log = a, patient, log
        self.vit = Vitals(random.Random(a.seed))
        self.boot = time.monotonic() - random.Random(a.seed).uniform(3600, 30 * 86400)   # uptime
        self.sock, self.dfr = None, iv.Deframer()
        self.reset()

    def reset(self):
        self.associated, self.stream, self.last_rx, self.invoke = False, None, 0.0, 0

    def rel_ms(self):
        return (time.monotonic() - self.boot) * 1000

    # --- output ---------------------------------------------------------
    def send(self, payload, ev):
        f = iv.frame(payload)
        self.sock.sendall(f)
        time.sleep(len(f) * 10 / self.a.baud)
        self.log("tx", f, msg=ev)

    # --- content --------------------------------------------------------
    def mds_create(self):
        mds = iv.moi(iv.MOC_MDS)
        attrs = [
            iv.attr(0x0928, iv.vlabel(self.a.vendor) + iv.vlabel(self.a.model)),        # system model
            iv.attr(0x091E, iv.ustr(self.a.bed_label)),                                 # bed label
            iv.attr(0x092D, iv.plist([iv.u16(1) + iv.u16(8) + iv.vlabel(self.a.serial)])),  # serial no.
            iv.attr(0x0987, iv.bcd_time(iv.now())),                                     # absolute time
            iv.attr(0x098F, iv.reltime_ms(self.rel_ms())),                              # relative time
        ]
        body = mds + iv.reltime_ms(self.rel_ms()) + iv.u16(iv.NOTI_MDS_CREAT) + iv.pref(mds + iv.plist(attrs))
        self.invoke += 1
        return iv.roiv(self.invoke, iv.CMD_CONF_EVENT, body)

    def numerics(self):
        v = self.vit.step()
        vals = {0x4182: v["hr"], 0x4BB8: v["spo2"], 0x4822: v["hr"] + self.vit.r.gauss(0, 1),
                0x500A: v["rr"], 0x4B48: v["temp"]}
        ts = iv.attr(0x0990, iv.bcd_time(iv.now()))
        obs = []
        for h, phys, unit, label, exp in NUMERICS:
            nov = iv.u16(phys) + iv.u16(0) + iv.u16(unit) + iv.flt(vals[phys], exp)
            obs.append((h, [iv.attr(0x0921, iv.u16(h)), iv.attr(0x0924, iv.u32(label)),
                            iv.attr(0x0950, nov), ts]))
        s, d, m = self.vit.nbp
        cmpd = iv.plist([iv.u16(ph) + iv.u16(0) + iv.u16(0x0F20) + iv.flt(x)
                         for ph, x in ((0x4A05, s), (0x4A06, d), (0x4A07, m))])
        obs.append((NBP_HANDLE, [iv.attr(0x0921, iv.u16(NBP_HANDLE)), iv.attr(0x0924, iv.u32(NBP_LABEL)),
                                 iv.attr(0x094B, cmpd), ts]))
        return obs

    def demographics(self):
        p, v = self.p, self.vit
        dob = dt.datetime.strptime(p["dob"], "%Y%m%d")
        attrs = [
            iv.attr(0x095D, iv.ustr(p["given"])),
            iv.attr(0x095C, iv.ustr(p["family"])),
            iv.attr(0x095A, iv.ustr(p["id"])),
            iv.attr(0x0958, iv.bcd_time(dob)),
            iv.attr(0x0961, iv.u16(2 if p["sex"] == "F" else 1)),
            iv.attr(0x09DC, iv.flt(v.height) + iv.u16(0x0511)),     # cm
            iv.attr(0x09DF, iv.flt(v.weight) + iv.u16(0x06C3)),     # kg
            iv.attr(0x0957, iv.u16(2)),                              # admitted
            iv.attr(0x0962, iv.u16(1)),                              # adult
        ]
        return [(0x0001, attrs)]

    # --- request handling -----------------------------------------------
    def on_data_export(self, payload):
        d = iv.parse_data_export(payload)
        if not d or "cmd" not in d:
            self.log("unparsed", payload)
            return
        if d["ro_type"] == iv.RORS and d["cmd"] == iv.CMD_CONF_EVENT:
            self.log("mds-create-confirmed")
            return
        if d["ro_type"] != iv.ROIV:
            self.log("ignored", ro_type=d["ro_type"], cmd=d["cmd"])
            return
        if d["cmd"] == iv.CMD_CONF_ACTION:
            a = iv.parse_action(d["body"])
            if not a or "obj_class" not in a:
                self.log("bad-action", payload)
                return
            oc, act = a["obj_class"], a["action"]
            if oc == iv.MOC_NU:
                obs, what = self.numerics(), "numerics"
            elif oc == iv.MOC_PT_DEMOG:
                obs, what = self.demographics(), "demographics"
            else:                                  # alarm monitor (keep-alive), MDS, others
                obs, what = [], f"empty(class {oc:#x})"
            self.send(iv.poll_result(d["invoke"], act, a["poll_no"], oc, a["group"], self.rel_ms(),
                                     iv.now(), obs, seq=0), f"poll-result {what}")
            self.log("poll", action=hex(act), obj_class=hex(oc), served=what,
                     patient=self.p["id"] if oc == iv.MOC_PT_DEMOG else None)
            if act == iv.ACT_POLL_EXT and oc == iv.MOC_NU and a.get("period_ms"):
                self.stream = {"invoke": d["invoke"], "poll_no": a["poll_no"], "group": a["group"],
                               "until": time.monotonic() + a["period_ms"] / 1000, "seq": 1,
                               "next": time.monotonic() + STREAM_EVERY}
        elif d["cmd"] in (iv.CMD_CONF_SET, iv.CMD_GET):
            # answer with the object and an empty attribute list
            self.send(iv.rors(d["invoke"], d["cmd"], d["body"][:6] + iv.plist([])), f"cmd{d['cmd']}-result")
        else:
            self.log("ignored", cmd=d["cmd"])

    def on_frame(self, payload, ok):
        if not ok:
            self.log("bad-fcs", payload)
            return
        self.last_rx = time.monotonic()
        first = payload[0] if payload else None
        if first == iv.AARQ:
            self.log("association-request")
            self.reset()
            self.last_rx = time.monotonic()
            self.send(iv.aare(), "aare")
            self.associated = True
            self.send(self.mds_create(), "mds-create")
        elif first == iv.FINISH:
            self.send(iv.disconnect(), "rlre")
            self.log("released")
            self.reset()
        elif first == iv.ABORT:
            self.log("aborted-by-client")
            self.reset()
        elif first == 0xE1:
            if self.associated:
                self.on_data_export(payload)
            else:
                self.log("data-export-without-association", payload)
        else:
            self.log("unknown-frame", payload)

    def tick(self):
        t = time.monotonic()
        if self.associated and t - self.last_rx > IDLE_TIMEOUT:
            self.send(iv.abort(), "abort")
            self.log("association-timeout")
            self.reset()
        st = self.stream
        if self.associated and st and t >= st["next"]:
            if t > st["until"]:
                self.stream = None
            else:
                self.send(iv.poll_result(st["invoke"], iv.ACT_POLL_EXT, st["poll_no"], iv.MOC_NU, st["group"],
                                         self.rel_ms(), iv.now(), self.numerics(), seq=st["seq"]),
                          "poll-result numerics (stream)")
                st["seq"] = (st["seq"] + 1) & 0xFFFF
                st["next"] += STREAM_EVERY

    def session(self):
        self.sock.settimeout(0.2)
        while True:
            try:
                got = self.sock.recv(4096)
                if not got:
                    raise ConnectionError("chardev closed")
                self.log("rx", got)
                for payload, ok in self.dfr.feed(got):
                    self.on_frame(payload, ok)
            except socket.timeout:
                pass
            self.tick()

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
                self.dfr = iv.Deframer()
                self.reset()
                time.sleep(2)


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--socket", required=True, help="QEMU chardev Unix socket")
    p.add_argument("--patients", required=True)
    p.add_argument("--bed", required=True, help="patient location, e.g. UCI^08")
    p.add_argument("--bed-label", default="UCI-B08")
    p.add_argument("--serial", default="DE00000000", help="monitor serial number")
    p.add_argument("--vendor", default="Philips Medical Systems")
    p.add_argument("--model", default="M8004A")          # IntelliVue MP50
    p.add_argument("--port-name", default="port4")
    p.add_argument("--baud", type=int, default=115200)
    p.add_argument("--seed", type=int, default=None)
    p.add_argument("--log", default=None)
    a = p.parse_args()
    with open(a.patients) as f:
        pts = [x for x in json.load(f) if x["location"] == a.bed]
    if not pts:
        sys.exit(f"no patient in bed {a.bed}")
    Monitor(a, pts[0], Log(a.log, a.port_name)).run()


if __name__ == "__main__":
    main()
