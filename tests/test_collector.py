#!/usr/bin/env python3
"""Tests of the collector's rules, without containers:  python3 framework/tests/test_collector.py"""
import gzip
import json
import os
import sqlite3
import sys
import tempfile
import types
import unittest

sys.modules.setdefault("maxminddb", types.ModuleType("maxminddb"))      # only needed by Geo
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docker", "collector"))
import mh_collector as mc      # noqa: E402
import mh_reclassify as rc     # noqa: E402


class Rules(unittest.TestCase):
    def test_http(self):
        c = mc.classify_http
        self.assertEqual(c("digi-icu", "admin", 302, "POST", "/apply.cgi"), (3, "login-attempt"))
        self.assertEqual(c("pacs", "orthanc", 401, "GET", "/"), (3, "login-attempt"))
        self.assertEqual(c("pacs", "orthanc", 307, "GET", "/"), (4, "login-success"))
        self.assertEqual(c("pacs", "orthanc", 200, "POST", "/tools/find"), (4, "login-success"))
        self.assertEqual(c("pacs", "orthanc", 200, "POST", "/instances"), (5, "http-write"))
        self.assertEqual(c("pacs", None, 200, "GET", "/"), (2, "http-request"))

    def test_serial(self):
        def c(sent, got, payload=b"", state="SF"):
            return mc.classify_conn("digi-icu", "serial", state, sent, got, None, payload)
        self.assertEqual(c(3, 0, b"\x05\x01\x00"), (2, "serial-probe"))              # SOCKS
        self.assertEqual(c(20, 1, b"\x16\x03\x01"), (2, "serial-probe"))             # TLS, one ACK back
        self.assertEqual(c(20, 135, b"\x16\x03\x01"), (4, "serial-read"))
        self.assertEqual(c(0, 1), (1, "connect"))
        self.assertEqual(c(0, 270), (4, "serial-read"))
        self.assertEqual(c(1, 1, b"\x05"), (5, "serial-write"))
        self.assertEqual(c(40, 2, b"\x021H|\\^&|||HOST"), (5, "serial-write"))
        self.assertEqual(c(40, 2, b"\x0bMSH|^~\\&|X"), (5, "serial-write"))
        self.assertEqual(c(40, 2, bytes.fromhex("c01101016400")), (5, "serial-write"))
        self.assertEqual(c(40, 2, b"MSH|", state="S0"), (0, "scan"))

    def test_other_connections(self):
        self.assertEqual(mc.classify_conn("pacs", "dicom", "SF", 10, 0, None), (2, "request"))
        self.assertEqual(mc.classify_conn(None, None, "REJ", 0, 0, None), (0, "closed-port"))

    def test_recover(self):
        self.assertEqual(rc.recover(([10.0], [b"abc"]), 10, 1, 3), (b"abc", "simulator"))
        self.assertEqual(rc.recover(([10.0], [b"abc"]), 100, 1, 3), (b"", "none"))
        ack = b"\x0bMSH|^~\\&|MIRTH||BSM|UCI|2026||ACK^R01"
        self.assertEqual(rc.recover(([10.0, 10.1], [ack, b"GET /"]), 10, 1, 5), (b"", "simulator-mixed"))
        self.assertEqual(rc.recover(([10.0], [ack]), 10, 1, len(ack)), (b"", "simulator-mixed"))
        poll = [b"\xc0", b"\x11\x01\x00\x30"]                      # our poll, cut in two pieces
        self.assertEqual(rc.recover(([10.0, 10.1], poll), 10, 1, 9), (b"", "simulator-mixed"))
        hl7 = b"\x0bMSH|^~\\&|VISITOR"
        self.assertEqual(rc.recover(([10.0, 10.1], [ack, hl7]), 10, 1, len(hl7)), (hl7, "simulator-mixed"))


class EngineReset(unittest.TestCase):
    """The nightly reset restores the engine's database: ids start again below the last read."""

    def ev(self, i, ms, name="Login", ip="203.0.113.5"):
        return {"id": i, "eventTime": {"time": ms}, "name": name, "outcome": "FAILURE", "ipAddress": ip}

    def test_ids_start_again(self):
        c = mc.Collector.__new__(mc.Collector)
        c.db = sqlite3.connect(":memory:")
        c.db.executescript(mc.SCHEMA)
        c.stats = {"engine": [0, 0, None]}
        c.geo = types.SimpleNamespace(lookup=lambda a: (None, None, None, None))
        c.site = types.SimpleNamespace(is_internal=lambda a: False)
        e = c.engine = mc.Engine.__new__(mc.Engine)
        e.next_try, e.logged_in, e.rescan = 0, False, True
        log = [self.ev(1, 1000, "Server startup"), self.ev(2, 2000), self.ev(3, 3000)]
        e._login = lambda: setattr(e, "logged_in", True)

        def get(path):
            q = dict(x.split("=") for x in path.split("?")[1].split("&"))
            hits = [x for x in log if x["id"] >= int(q["minEventId"])][int(q["offset"]):][:500]
            return {"list": {"event": hits}} if hits else {"list": None}
        e._get = get
        count = lambda: c.db.execute("SELECT count(*) FROM events").fetchone()[0]
        c.engine_events(); c.engine_events()
        self.assertEqual(count(), 3)
        log.append(self.ev(4, 4000)); c.engine_events()
        self.assertEqual(count(), 4)
        log[:] = [self.ev(1, 1000, "Server startup"), self.ev(2, 9000)]          # reset
        e.logged_in = False                                                      # its session is gone
        c.engine_events()
        self.assertEqual(count(), 5)                     # only the new one, the old one not repeated
        log.append(self.ev(3, 9500)); c.engine_events()
        self.assertEqual(count(), 6)
        log += [self.ev(i, 10000 + i) for i in range(4, 1204)]; c.engine_events()
        self.assertEqual(count(), 1206)                  # more than one page


class CatchUp(unittest.TestCase):
    """Zeek's files rotated and compressed while the collector was stopped."""

    def test_rotated_while_stopped(self):
        with tempfile.TemporaryDirectory() as d:
            c = mc.Collector.__new__(mc.Collector)
            c.db = sqlite3.connect(":memory:")
            c.db.executescript(mc.SCHEMA)
            http = os.path.join(d, "http.log")

            def store(source, line):
                r = json.loads(line)
                c.db.execute("INSERT INTO events (ts, direction, level, action, session_id, source) "
                             "VALUES (?, 'inbound', 2, 'http-request', ?, ?)", (r["ts"], r["uid"], source))
            c.sources = {"zeek-http": (http, store), "conntrack": (os.path.join(d, "nat"), store)}
            c.tails = {k: mc.Tail(c.db, v[0]) for k, v in c.sources.items()}
            c.stats = {k: [0, 0, None] for k in c.sources}

            def rows(*ids):
                return "".join(json.dumps({"uid": u, "ts": t}) + "\n" for u, t in ids).encode()
            with open(http, "wb") as f:
                f.write(rows(("A", 1.5)))
            for line in c.tails["zeek-http"].lines():
                store("zeek-http", line)
            os.remove(http)                    # its inode can be used again by any of the next files
            with gzip.open(os.path.join(d, "http.2026-12-30-10-00-00.log.gz"), "wb") as f:
                f.write(rows(("A", 1.5), ("B", 2.5), ("B", 2.5)))      # two requests, same time
            with open(os.path.join(d, "http.2026-12-30-11-00-00.log"), "wb") as f:
                f.write(rows(("C", 3.5)))
            with open(http, "wb") as f:
                f.write(rows(("D", 4.5)) + b'{"uid": "E"')             # last line half written
            uids = lambda: [r[0] for r in c.db.execute("SELECT session_id FROM events ORDER BY ts")]
            for _ in range(2):                                         # the second adds nothing
                c.catch_up(0)
                self.assertEqual(uids(), ["A", "B", "B", "C", "D"])
            with open(http, "ab") as f:
                f.write(b', "ts": 5.5}\n')
            for line in c.tails["zeek-http"].lines():
                store("zeek-http", line)
            self.assertEqual(uids(), ["A", "B", "B", "C", "D", "E"])


if __name__ == "__main__":
    unittest.main()
