#!/usr/bin/env python3
"""Apply the collector's current rules to the events already stored (after a rule changes).

Run it with the collector stopped, in the collector's image, from the site folder:
  docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD":/site \\
    --entrypoint python3 mh-collector:1 /opt/mh/mh_reclassify.py [--apply]
Without --apply it only counts. With --apply it first copies the database to
observer/events-before-reclassify-<time>.db, and does everything in one transaction.

  egress `unknown`  the tails of visitors' connections are removed (their connection already
                    has its own event, and Zeek's logs keep the originals)
  HTTP logins       classify_http
  serial ports      classify_conn. Connections recorded before Zeek stored the first bytes take
                    them from the simulator's log (same port and time). `payload_from` in the
                    detail says how: `simulator` (same length), `simulator-mixed` (other traffic
                    in the same seconds: only clear HL7 or ASTM that is not our own
                    consumer's counts) or `none`.
"""
import bisect
import collections
import datetime
import glob
import gzip
import json
import os
import re
import sqlite3
import sys
import time

import mh_collector as mc

OWN = re.compile(rb"\|ACK\^|\|MIRTH\||BSM-2301|\xc0\x11\x01")       # what our own consumers send to ports 3 and 4


def zeek_conn_lines():
    for f in glob.glob(os.path.join(mc.OBS, "zeek", "conn*.log*")):
        with (gzip.open if f.endswith(".gz") else open)(f, "rt", errors="replace") as h:
            for line in h:
                try:
                    yield json.loads(line)
                except ValueError:
                    pass


def simulator_bytes(digi, port):
    """Times and bytes the device simulator behind a serial port received."""
    times, data = [], []
    path = os.path.join(mc.SITE, digi, "logs", f"port{port % 1000}.jsonl")
    if os.path.exists(path):
        with open(path, errors="replace") as h:
            for line in h:
                if '"ev": "rx"' in line:
                    try:
                        r = json.loads(line)
                        times.append(datetime.datetime.fromisoformat(r["ts"]).timestamp())
                        data.append(bytes.fromhex(r["hex"]))
                    except (ValueError, KeyError):
                        pass
    return times, data


def recover(sim, ts, duration, sent):
    """(first bytes, payload_from) of a visitor's connection, from the simulator's log."""
    times, data = sim
    chunks = data[bisect.bisect_left(times, ts - 1):bisect.bisect_right(times, ts + (duration or 0) + 4)]
    joined = b"".join(chunks)
    if not joined:
        return b"", "none"
    if len(joined) == sent and not OWN.search(joined):
        return joined[:128], "simulator"
    foreign = b"".join(c for c in chunks if not OWN.search(c))
    proto = mc.clinical_protocol(foreign)
    # In mixed traffic a one-byte ENQ is too little to tell, and pieces of our own consumer's
    # IntelliVue polls look like a visitor's: neither counts.
    sure = proto == "hl7" or (proto == "astm" and foreign != b"\x05")
    return (foreign[:128] if sure else b""), "simulator-mixed"


def main():
    apply = "--apply" in sys.argv[1:]
    db = sqlite3.connect(mc.DB, timeout=30)
    if apply:
        copy = os.path.join(mc.OBS, time.strftime("events-before-reclassify-%Y%m%dT%H%M%SZ.db", time.gmtime()))
        with sqlite3.connect(copy) as out:
            db.backup(out)
        print("copy:", copy)
    site = mc.Site()
    changes = collections.Counter()

    unknown = {r[0] for r in db.execute(
        "SELECT session_id FROM events WHERE direction = 'egress' AND service = 'unknown'")}
    tails = {r["uid"] for r in zeek_conn_lines() if r.get("uid") in unknown
             and (r.get("proto") == "icmp" or r["id.orig_p"] in site.by_host)} if unknown else set()
    for uid in tails:
        n = db.execute("DELETE FROM events WHERE session_id = ? AND direction = 'egress' AND service = 'unknown'",
                       (uid,)).rowcount
        changes["egress unknown -> removed (reply)"] += n

    def update(eid, old, new, detail=None):
        if old != new:
            changes[f"L{old[0]} {old[1]} -> L{new[0]} {new[1]}"] += 1
        db.execute("UPDATE events SET level = ?, action = ?, detail = coalesce(?, detail) WHERE id = ?",
                   (*new, json.dumps(detail) if detail else None, eid))

    for eid, svc, user, level, action, token, detail in db.execute(
            "SELECT id, service, username, level, action, honeytoken, detail FROM events "
            "WHERE source = 'zeek-http' AND direction = 'inbound' AND username IS NOT NULL").fetchall():
        d = json.loads(detail or "{}")
        lv, ac = mc.classify_http(svc, user, d.get("status") or 0, d.get("method"), d.get("uri"))
        update(eid, (level, action), (max(lv, 4) if token else lv, ac))

    sims = {}
    for eid, ts, svc, port, level, action, detail in db.execute(
            "SELECT id, ts, service, dst_port, level, action, detail FROM events "
            "WHERE source = 'zeek-conn' AND direction = 'inbound' AND kind = 'serial'").fetchall():
        d = json.loads(detail or "{}")
        sent, got = d.get("bytes_in") or 0, d.get("bytes_out") or 0
        if d.get("payload"):
            payload = bytes.fromhex(d["payload"])
        elif sent and d.get("state") not in mc.NO_HANDSHAKE:
            if (svc, port) not in sims:
                sims[svc, port] = simulator_bytes(svc, port)
            payload, d["payload_from"] = recover(sims[svc, port], ts, d.get("duration"), sent)
            changes[f"serial payload from: {d['payload_from']}"] += 1
            if payload:
                d["payload"] = payload.hex()
        else:
            payload = b""
        proto = mc.clinical_protocol(payload)
        if proto:
            d["clinical"] = proto
        update(eid, (level, action), mc.classify_conn(svc, "serial", d.get("state"), sent, got,
                                                      d.get("zeek_service"), payload), d)

    for k, n in sorted(changes.items()):
        print(f"{n:7d}  {k}")
    if apply:
        db.commit()
        print("applied")
    else:
        db.rollback()
        print("nothing changed (add --apply)")


if __name__ == "__main__":
    main()
