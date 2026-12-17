#!/usr/bin/env python3
"""NAT log of the site: one JSON line per new connection that involves an exposed service.

The capture on the tunnel sees egress after Docker's masquerade (source = the tunnel
address) and visitors before Docker's DNAT (destination = the host's host port). Joining a
Zeek record with these events (same 5-tuple on the captured side) tells which service
made or received the connection. Reads `conntrack -E -e NEW` (host namespace).
Output: /site/observer/conntrack.jsonl; the edge subnets of this run in runtime.json.
"""
import ipaddress
import json
import os
import subprocess
import sys
import time

OUT = "/site/observer/conntrack.jsonl"
conf = json.load(open("/site/observer/observer.json"))


def subnet(bridge):
    for _ in range(60):
        out = subprocess.run(["ip", "-4", "-o", "addr", "show", "dev", bridge],
                             capture_output=True, text=True).stdout.split()
        if "inet" in out:
            return ipaddress.ip_interface(out[out.index("inet") + 1])
        time.sleep(1)
    sys.exit(f"bridge {bridge} not found")


ifs = {name: subnet(v["bridge"]) for name, v in conf["services"].items()}
gateways = {str(i.ip) for i in ifs.values()}     # the host's side of each edge bridge
# for the collector (no network of its own): the edge subnets as they are in this run
with open("/site/observer/.runtime.json", "w") as f:
    json.dump({"services": {n: {"subnet": str(i.network), "gateway": str(i.ip)} for n, i in ifs.items()}}, f)
os.replace("/site/observer/.runtime.json", "/site/observer/runtime.json")


def owner(addr):
    """Service whose edge network holds addr (the bridge's own address is the host)."""
    a = ipaddress.ip_address(addr)
    return next((n for n, i in ifs.items() if a in i.network and a != i.ip), None)


p = subprocess.Popen(["conntrack", "-E", "-e", "NEW", "-o", "timestamp"], stdout=subprocess.PIPE,
                     stderr=subprocess.DEVNULL, text=True, bufsize=1)
with open(OUT, "a", buffering=1) as f:
    for line in p.stdout:
        # [1796207658.917618]	    [NEW] tcp      6 120 SYN_SENT src=.. dst=.. sport=.. dport=.. [UNREPLIED] src=.. dst=.. sport=.. dport=..
        fields = line.split()
        kv = [x.split("=", 1) for x in fields if "=" in x]
        orig = {k: v for k, v in kv[:4]}
        reply = {k: v for k, v in kv[4:8]}
        if len(orig) < 2 or len(reply) < 2:
            continue
        svc_out = owner(orig["src"])            # the service started it (egress)
        svc_in = owner(reply["src"])            # someone reached it
        if not (svc_out or svc_in):
            continue
        # the host itself (docker-proxy on a loopback port, status checks): our own traffic
        direction = "egress" if svc_out else "host" if orig["src"] in gateways else "inbound"
        proto = fields[2] if fields[1] == "[NEW]" else fields[1]
        f.write(json.dumps({
            "ts": float(fields[0].strip("[]")), "proto": proto,
            "direction": direction, "service": svc_out or svc_in,
            "orig": [orig.get("src"), int(orig.get("sport", 0)), orig.get("dst"), int(orig.get("dport", 0))],
            "reply": [reply.get("src"), int(reply.get("sport", 0)), reply.get("dst"), int(reply.get("dport", 0))],
        }) + "\n")
