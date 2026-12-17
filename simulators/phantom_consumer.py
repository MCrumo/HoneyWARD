#!/usr/bin/env python3
"""Legitimate consumer of a serial port: the hospital system that reads the device.

In a working hospital the laboratory system (LIS) or the integration engine is
connected to the device server's TCP port all the time. This program plays it,
so that the site models a working installation rather than a port nobody
reads. With port sharing enabled on the Digi, a visitor who connects to the
same port receives a copy of this conversation.

  --mode astm   answers ENQ and every frame with ACK, as a LIS does
  --mode hl7    answers every HL7 message (MLLP framing) with ACK MSA|AA
  --mode intellivue
                associates with a Philips IntelliVue (Data Export over RS232), confirms
                its MDS create, keeps an extended numerics poll running, polls the
                patient demographics now and then and sends keep-alives, as an
                integration engine (e.g. Philips Capsule) does
  --mode read   only reads (integration engine collecting a data stream)

With --verbose it also prints what it receives, which makes it a test client.

It reconnects whenever the connection drops (Digi rebooting, QEMU restarting),
and logs its own activity as JSON lines, so that the analysis can tell the
legitimate consumer's bytes from a visitor's.
"""
import argparse
import datetime as dt
import json
import os
import socket
import sys
from struct import error as struct_error
import time

ENQ, ACK, NAK, EOT, STX, LF = 0x05, b"\x06", b"\x15", 0x04, 0x02, 0x0A


def checksum(body):
    return f"{sum(body) % 256:02X}".encode()


class Log:
    def __init__(self, path, port, mode, quiet=False):
        # with --verbose and no log file, the JSON log would clutter the screen
        self.f = open(path, "a", buffering=1) if path else open(os.devnull, "w") if quiet else sys.stdout
        self.base = {"port": port, "dev": f"consumer-{mode}"}

    def __call__(self, kind, data=b"", **extra):
        rec = {"ts": dt.datetime.now(dt.timezone.utc).isoformat(), **self.base, "ev": kind}
        if data:
            rec.update(len=len(data), hex=data.hex())
        rec.update(extra)
        self.f.write(json.dumps(rec) + "\n")


VERBOSE = False


def show(text):
    if VERBOSE:
        print(text, flush=True)


def astm_session(sock, log):
    buf, records = b"", 0
    while True:
        got = sock.recv(4096)
        if not got:
            raise ConnectionError("closed by peer")
        buf += got
        while buf:
            b = buf[0]
            if b == ENQ:
                buf = buf[1:]
                sock.sendall(ACK)
                log("tx", ACK, reason="enq")
                records = 0
            elif b == EOT:
                buf = buf[1:]
                log("transfer", records=records)
                show(f"<- EOT   transfer: {records} records")
            elif b == STX:
                if LF not in buf:
                    break
                e = buf.index(LF)
                fr, buf = buf[:e + 1], buf[e + 1:]
                body = fr[1:-4]
                reply = ACK if fr[-4:-2] == checksum(body) else NAK
                show("   " + body[1:-2].decode("latin-1", "replace"))
                sock.sendall(reply)
                log("tx", reply, reason="frame")
                records += 1
            else:
                buf = buf[1:]


def hl7_session(sock, log):
    buf = b""
    while True:
        got = sock.recv(4096)
        if not got:
            raise ConnectionError("closed by peer")
        buf += got
        while b"\x0b" in buf and b"\x1c" in buf[buf.index(b"\x0b"):]:
            s = buf.index(b"\x0b")
            e = buf.index(b"\x1c", s)
            msg, buf = buf[s + 1:e], buf[e + 1:].lstrip(b"\r")
            msh = msg.split(b"\r", 1)[0].split(b"|")
            ctl = msh[9].decode("latin-1", "replace") if len(msh) > 9 else ""
            ts = time.strftime("%Y%m%d%H%M%S")
            ack = (f"MSH|^~\\&|INTEGRATION|HOSP|||{ts}||ACK|A{ctl}|P|2.4\r"
                   f"MSA|AA|{ctl}\r").encode()
            sock.sendall(b"\x0b" + ack + b"\x1c\r")
            log("message", control=ctl, segments=msg.count(b"\r"))
            show(f"<- message {ctl}  -> ACK")
            for seg in msg.decode("latin-1", "replace").split("\r"):
                if seg:
                    show("   " + seg)


def intellivue_session(sock, log):
    import intellivue_proto as iv
    names = {0x4182: "HR", 0x4BB8: "SpO2", 0x4822: "PR", 0x500A: "RR", 0x4B48: "Temp",
             0x4A05: "NBPs", 0x4A06: "NBPd", 0x4A07: "NBPm"}
    dfr, inv = iv.Deframer(), [10]
    state, last_rx, last_aarq, backoff = "negotiating", time.monotonic(), 0.0, 2.0
    nxt = {"keepalive": 0.0, "numerics": 0.0, "demog": 0.0}

    def send(payload, what):
        sock.sendall(iv.frame(payload))
        log("tx", reason=what)

    def invoke():
        inv[0] = (inv[0] + 1) & 0xFFFF
        return inv[0]

    sock.settimeout(0.2)
    while True:
        t = time.monotonic()
        if state == "negotiating" and t - last_aarq > backoff:
            send(iv.aarq(), "aarq")
            last_aarq = t
            backoff = min(30.0, backoff * 2)      # do not flood a monitor that does not answer
        if state == "connected":
            if t - last_rx > 5.0:                       # monitor went silent: start again
                log("association-lost")
                state = "negotiating"
                continue
            if t >= nxt["numerics"]:
                send(iv.ext_poll_request(invoke(), 1, iv.MOC_NU, 0, 600000), "ext-poll numerics")
                nxt["numerics"] = t + 540
            if t >= nxt["demog"]:
                send(iv.single_poll_request(invoke(), 2, iv.MOC_PT_DEMOG, 0x0807), "poll demographics")
                nxt["demog"] = t + 300
            if t >= nxt["keepalive"]:
                send(iv.single_poll_request(invoke(), 3, iv.MOC_AL_MON, 0x0811), "keep-alive")
                nxt["keepalive"] = t + 4
        try:
            got = sock.recv(4096)
        except socket.timeout:
            continue
        if not got:
            raise ConnectionError("closed by peer")
        last_rx = time.monotonic()
        for payload, ok in dfr.feed(got):
            if not ok or not payload:
                continue
            if payload[0] == iv.AARE:
                state, backoff = "associated", 2.0
                log("associated")
                show("<- association accepted")
            elif payload[0] in (iv.DISCONNECT, iv.ABORT, iv.REFUSE):
                state = "negotiating"
                log("association-ended", spdu=payload[0])
                show("<- association ended by the monitor")
            elif payload[0] == 0xE1:
                d = iv.parse_data_export(payload)
                if not d or "cmd" not in d:
                    continue
                if d["ro_type"] == iv.ROIV and d["cmd"] in (iv.CMD_EVENT, iv.CMD_CONF_EVENT):
                    body = d["body"]
                    if len(body) >= 12 and iv.gu16(body, 10) == iv.NOTI_MDS_CREAT:
                        if d["cmd"] == iv.CMD_CONF_EVENT:
                            send(iv.mds_create_result(d["invoke"], body[:6]), "mds-create-result")
                        attrs = iv.parse_attr_list(body, 14 + 6)
                        m = attrs.get(0x0928, b"\0\0")
                        n1 = iv.gu16(m, 0)
                        vendor = m[2:2 + n1].decode("latin-1", "replace")
                        model = m[4 + n1:].decode("latin-1", "replace")
                        log("mds-create", vendor=vendor, model=model)
                        show(f"<- MDS create: {vendor} {model}")
                        state = "connected"
                        nxt = dict.fromkeys(nxt, 0.0)
                elif d["ro_type"] in (iv.RORS, iv.RORLS) and d["cmd"] == iv.CMD_CONF_ACTION:
                    try:
                        _, oc, obs = iv.parse_poll_result(d["body"])
                    except (IndexError, struct_error):
                        continue
                    if oc == iv.MOC_NU:
                        vals = []
                        for _, a in obs:
                            if 0x0950 in a:
                                vals.append((iv.gu16(a[0x0950], 0), iv.parse_flt(a[0x0950][6:10])))
                            if 0x094B in a:
                                lst = a[0x094B]
                                for k in range(iv.gu16(lst, 0)):
                                    e = lst[4 + 10 * k:14 + 10 * k]
                                    vals.append((iv.gu16(e, 0), iv.parse_flt(e[6:10])))
                        show("<- numerics: " + "  ".join(f"{names.get(ph, hex(ph))} {v:g}" for ph, v in vals))
                    elif oc == iv.MOC_PT_DEMOG and obs:
                        a = obs[0][1]
                        txt = lambda k: a.get(k, b"\0\0")[2:].decode("utf-16-be", "replace")
                        log("demographics", patient=txt(0x095A))
                        show(f"<- patient: {txt(0x095C)}^{txt(0x095D)}  id {txt(0x095A)}  "
                             f"dob {a.get(0x0958, b'').hex()[:8]}  sex {iv.gu16(a.get(0x0961, bytes(2)), 0)}")


def read_session(sock, log):
    total, last = 0, time.monotonic()
    while True:
        got = sock.recv(4096)
        if not got:
            raise ConnectionError("closed by peer")
        total += len(got)
        if VERBOSE:
            # HL7 separates segments with a bare CR, which a terminal would overprint;
            # show one segment per line and drop the MLLP framing bytes
            text = got.decode("latin-1", "replace").replace("\x0b", "\n").replace("\x1c", "")
            print(text.replace("\r\n", "\n").replace("\r", "\n"), end="", flush=True)
        if time.monotonic() - last > 600:          # a heartbeat, not every byte
            log("read", bytes=total)
            total, last = 0, time.monotonic()


class FirstData:
    """Socket wrapper that logs the first bytes received on a connection, so that a
    connection the Digi actually serves can be told from one QEMU merely holds open."""

    def __init__(self, sock, log):
        self.sock, self.log, self.seen = sock, log, False

    def recv(self, n):
        got = self.sock.recv(n)
        if got and not self.seen:
            self.seen = True
            self.log("data")
        return got

    def sendall(self, data):
        self.sock.sendall(data)

    def settimeout(self, t):
        self.sock.settimeout(t)


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--tcp", required=True, help="HOST:PORT of the Digi's serial TCP service")
    p.add_argument("--mode", choices=("astm", "hl7", "intellivue", "read"), required=True)
    p.add_argument("--port-name", default="port1")
    p.add_argument("--log", default=None)
    p.add_argument("--verbose", action="store_true", help="print what is received")
    a = p.parse_args()
    global VERBOSE
    VERBOSE = a.verbose
    host, port = a.tcp.rsplit(":", 1)
    log = Log(a.log, a.port_name, a.mode, quiet=a.verbose)
    session = {"astm": astm_session, "hl7": hl7_session, "intellivue": intellivue_session,
               "read": read_session}[a.mode]
    log("start", target=a.tcp)
    try:
        run(a, host, port, log, session)
    except KeyboardInterrupt:
        print("\nstopped by user")


def run(a, host, port, log, session):
    while True:
        try:
            s = socket.create_connection((host, int(port)), timeout=10)
            show(f"connected to {a.tcp}")
            s.settimeout(None)
            log("connect")
            session(FirstData(s, log), log)
        except (OSError, ConnectionError) as e:
            log("disconnect", reason=str(e))
            time.sleep(5)


if __name__ == "__main__":
    main()
