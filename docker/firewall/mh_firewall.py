#!/usr/bin/env python3
"""Egress firewall of a medical honeypot site (data control).

Runs in the `firewall` service of the site's compose project with network_mode: host and
NET_ADMIN, so the rules it writes are the host's. It reads the policy that mhgen wrote
(/site/firewall/policy.json), applies it and then watches the counters.

What it enforces, for every exposed service (each has its own edge bridge):
  - traffic towards the service (visitors) and its replies are left to Docker;
  - a connection the service starts itself (egress) is allowed only if the service is in
    `allow_from`, the protocol is allowed, the connection rate is under the limit and,
    in deployment, it leaves through the honeypot tunnel (`via`);
  - any connection to a private, loopback, link-local, CGN or multicast range is dropped,
    whatever the policy says;
  - allowed egress connections are marked (connmark) and their bandwidth is limited in
    both directions;
  - kill switch: when a service exceeds the daily egress volume or the hourly number of
    blocked attempts, all its egress is cut until the firewall is restarted.

Behind the VPS forwarder (`via` = the tunnel interface), it also routes every exposed
service's traffic (egress and replies to visitors) through the tunnel, and makes the
host answer like a normal one on the tunnel: a TCP reset (ICMP port unreachable for UDP)
for any port without a service, so nothing reaches the host's own services from there.

Fail-closed: the rules stay in the kernel when this program stops; the other services
start only after the rules are in place (healthcheck); with `via` set, an egress
connection that would not leave through the tunnel is dropped, and the routing tables
end in an `unreachable` route, so nothing falls back to the local uplink if the tunnel
is down.

Log: /site/firewall/egress.jsonl (one counter record per service per minute, plus kill
events); current state: /site/firewall/state.json.
"""
import datetime
import ipaddress
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import time

POLICY = os.environ.get("POLICY", "/site/firewall/policy.json")
OUTDIR = os.path.dirname(POLICY)
PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
           "169.254.0.0/16", "127.0.0.0/8", "224.0.0.0/4", "0.0.0.0/8", "240.0.0.0/4"]
PROTOCOLS = {"dns": [("udp", 53), ("tcp", 53)], "http": [("tcp", 80)],
             "https": [("tcp", 443)], "ftp": [("tcp", 21)]}
TABLE_BASE = 4200          # policy routing tables (one per service) when `via` is set
TABLE_HOST = 4299          # host's own replies on the tunnel (resets, ICMP)
INTERVAL = 15              # seconds between counter reads
RECORD_EVERY = 60          # seconds between counter records in egress.jsonl


def ipt(*args, check=True):
    r = subprocess.run(["iptables", *args], capture_output=True, text=True)
    if check and r.returncode:
        sys.exit(f"iptables {' '.join(args)}: {r.stderr.strip()}")
    return r


def ip(*args, check=False):
    return subprocess.run(["ip", *args], capture_output=True, text=True, check=check)


def now():
    return datetime.datetime.now(datetime.timezone.utc)


def log(rec):
    rec = {"ts": now().isoformat(timespec="seconds"), **rec}
    with open(os.path.join(OUTDIR, "egress.jsonl"), "a") as f:
        f.write(json.dumps(rec) + "\n")
    print(json.dumps(rec), flush=True)


def bridge_subnet(bridge, wait=60):
    """Subnet of a Docker bridge, waiting for compose to create it."""
    for _ in range(wait):
        out = ip("-4", "-o", "addr", "show", "dev", bridge).stdout.split()
        if "inet" in out:
            return str(ipaddress.ip_interface(out[out.index("inet") + 1]).network)
        time.sleep(1)
    sys.exit(f"bridge {bridge} not found (is the site's network created?)")


def cleanup(p):
    """Remove what a previous run of this site left (rules, chains, routing)."""
    chain = p["chain"]
    while ipt("-D", "DOCKER-USER", "-j", chain, check=False).returncode == 0:
        pass
    for builtin in ("DOCKER-USER", "INPUT"):
        for line in ipt("-S", builtin, check=False).stdout.splitlines():
            if re.search(rf"-j {re.escape(chain)}(-IN)?$", line):
                ipt("-D", *shlex.split(line)[1:], check=False)     # "-A INPUT ..." -> "-D INPUT ..."
    for line in ipt("-S", check=False).stdout.splitlines():
        m = re.match(r"-N (\S+)", line)
        if m and (m.group(1) == chain or m.group(1).startswith(chain + "-")):
            ipt("-F", m.group(1), check=False)
    for line in ipt("-S", check=False).stdout.splitlines():
        m = re.match(r"-N (\S+)", line)
        if m and (m.group(1) == chain or m.group(1).startswith(chain + "-")):
            ipt("-X", m.group(1), check=False)
    for t in [str(TABLE_BASE + s["index"]) for s in p["services"]] + [str(TABLE_HOST)]:
        while ip("rule", "del", "table", t).returncode == 0:
            pass
        ip("route", "flush", "table", t)


def guard(p, on):
    """While the rules are rebuilt (or if that fails), nothing crosses the site's edge
    bridges: fail-closed. Removed only after a complete apply."""
    rule = ["DOCKER-USER", "-i", f"mh{p['tag']}e+", "-m", "comment", "--comment", "mh:guard", "-j", "DROP"]
    if on:
        if ipt("-C", *rule, check=False).returncode:
            ipt("-I", rule[0], "1", *rule[1:])
    else:
        while ipt("-D", *rule, check=False).returncode == 0:
            pass


def apply(p):
    chain, via = p["chain"], p["via"]
    lim = p["limits"]
    guard(p, True)
    cleanup(p)
    ipt("-N", chain)
    rate = f"{max(1, lim['bandwidth_kbit'] // 8)}kb/s"
    burst = f"{max(16, lim['bandwidth_kbit'] // 2)}kb"
    for s in p["services"]:
        k, br, mark = s["index"], s["bridge"], s["mark"]
        s["subnet"] = bridge_subnet(br)
        tag = f"{p['tag']}{k}"
        c = lambda name: ["-m", "comment", "--comment", f"mh:{name}:{k}"]
        # counters of the marked (egress) connections; the watcher reads them
        ipt("-A", chain, "-i", br, "-m", "connmark", "--mark", mark, *c("vol-up"))
        ipt("-A", chain, "-o", br, "-m", "connmark", "--mark", mark, *c("vol-down"))
        # bandwidth of egress connections, both directions
        for d, flag in (("u", "-i"), ("d", "-o")):
            ipt("-A", chain, flag, br, "-m", "connmark", "--mark", mark, "-m", "hashlimit",
                "--hashlimit-above", rate, "--hashlimit-burst", burst, "--hashlimit-mode", "dstip" if d == "d" else "srcip",
                "--hashlimit-name", f"mh{tag}{d}", *c("bw-drop"), "-j", "DROP")
        # visitors' connections and replies: Docker decides
        ipt("-A", chain, "-i", br, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN")
        ipt("-A", chain, "-o", br, "-j", "RETURN")
        # new connections started by the service
        for net in PRIVATE:
            ipt("-A", chain, "-i", br, "-d", net, *c("private"), "-j", "DROP")
        if s["egress"]:
            ok = f"{chain}-OK{k}"
            ipt("-N", ok)
            if via != "direct":
                ipt("-A", ok, "!", "-o", via, *c("no-tunnel"), "-j", "DROP")
            ipt("-A", ok, "-j", "CONNMARK", "--set-mark", mark)
            ipt("-A", ok, *c("allowed"), "-j", "ACCEPT")
            for proto in p["protocols"]:
                ports = PROTOCOLS[proto]
                for pr in sorted({x for x, _ in ports}):
                    dports = ",".join(str(n) for x, n in ports if x == pr)
                    per_hour = lim["dns_per_hour"] if proto == "dns" else lim["new_connections_per_hour"]
                    ipt("-A", chain, "-i", br, "-p", pr, "-m", "multiport", "--dports", dports,
                        "-m", "conntrack", "--ctstate", "NEW", "-m", "hashlimit",
                        "--hashlimit-upto", f"{per_hour}/hour", "--hashlimit-burst", str(max(1, per_hour // 4)),
                        "--hashlimit-mode", "srcip", "--hashlimit-name", f"mh{tag}{proto}", "-j", ok)
        if via != "direct":
            # this service's traffic (egress and replies to visitors) uses the tunnel
            t = str(TABLE_BASE + k)
            ip("route", "add", s["subnet"], "dev", br, "table", t, check=True)
            tunnel_routes(t, via)
            ip("rule", "add", "from", s["subnet"], "table", t, "priority", t, check=True)
        ipt("-A", chain, "-i", br, *c("blocked"), "-j", "DROP")
    ipt("-I", "DOCKER-USER", "1", "-j", chain)
    if via != "direct":
        inbound(p)
    guard(p, False)


def tunnel_routes(table, via):
    """Default route of a table through the tunnel, and `unreachable` behind it."""
    ip("route", "add", "unreachable", "default", "metric", "4096", "table", table, check=True)
    r = ip("route", "add", "default", "dev", via, "table", table)
    if r.returncode:
        sys.exit(f"tunnel interface {via}: {r.stderr.strip()} (is the tunnel service up?)")


def inbound(p):
    """The host on the tunnel: services are reached by Docker's DNAT (FORWARD); whatever
    reaches INPUT from the tunnel is a port with no service and gets what a normal host
    sends. Its replies leave through the tunnel."""
    via, ch = p["via"], p["chain"] + "-IN"
    ipt("-N", ch)
    ipt("-A", ch, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")
    ipt("-A", ch, "-p", "icmp", "--icmp-type", "echo-request", "-j", "ACCEPT")
    ipt("-A", ch, "-p", "tcp", "-m", "comment", "--comment", "mh:closed-port:0",
        "-j", "REJECT", "--reject-with", "tcp-reset")
    ipt("-A", ch, "-p", "udp", "-m", "comment", "--comment", "mh:closed-port:0",
        "-j", "REJECT", "--reject-with", "icmp-port-unreachable")
    ipt("-A", ch, "-j", "DROP")
    ipt("-I", "INPUT", "1", "-i", via, "-j", ch)
    t = str(TABLE_HOST)
    for s in p["services"]:     # the host's own connections to the services (status checks)
        ip("route", "add", s["subnet"], "dev", s["bridge"], "table", t, check=True)
    tunnel_routes(t, via)
    ip("rule", "add", "from", p["tunnel_address"], "table", t, "priority", t, check=True)


def kill(p, s, reason):
    chain, k, br, mark = p["chain"], s["index"], s["bridge"], s["mark"]
    cm = ["-m", "comment", "--comment", f"mh:kill:{k}"]
    ipt("-I", chain, "1", "-i", br, "-m", "conntrack", "--ctstate", "NEW", *cm, "-j", "DROP")
    ipt("-I", chain, "1", "-m", "connmark", "--mark", mark, *cm, "-j", "DROP")
    s["killed"] = reason
    log({"event": "kill-switch", "service": s["name"], "reason": reason})


def counters(chain):
    """{(name, index): [packets, bytes]} summed over the rules with an mh: comment."""
    out = {}
    for c in [chain] + [l.split()[1] for l in ipt("-S", check=False).stdout.splitlines()
                        if l.startswith(f"-N {chain}-")]:
        for line in ipt("-nvxL", c, check=False).stdout.splitlines():
            m = re.search(r"/\* mh:([a-z-]+):(\d+) \*/", line)
            if m:
                f = line.split()
                key = (m.group(1), int(m.group(2)))
                v = out.setdefault(key, [0, 0])
                v[0] += int(f[0])
                v[1] += int(f[1])
    return out


def watch(p):
    lim = p["limits"]
    day, base = None, {}
    hist = []              # (time, {index: blocked packets}) for the hourly window
    last_rec = 0
    tables = [str(TABLE_BASE + s["index"]) for s in p["services"]] + [str(TABLE_HOST)]
    while True:
        if p["via"] != "direct":
            # the kernel deletes routes through an interface that disappears (tunnel service
            # restarted): put them back once it exists again; until then `unreachable` holds
            for t in tables:
                if "dev" not in ip("route", "show", "default", "dev", p["via"], "table", t).stdout:
                    ip("route", "add", "default", "dev", p["via"], "table", t)
        cn = counters(p["chain"])
        t = time.time()
        today = now().date().isoformat()
        if today != day:
            day, base = today, {k: v[1] for k, v in cn.items() if k[0] in ("vol-up", "vol-down")}
        blocked_now = {s["index"]: cn.get(("blocked", s["index"]), [0, 0])[0]
                       + cn.get(("private", s["index"]), [0, 0])[0] for s in p["services"]}
        hist = [(ht, hb) for ht, hb in hist if t - ht <= 3600] + [(t, blocked_now)]
        state = {"ts": now().isoformat(timespec="seconds"), "via": p["via"], "services": {}}
        for s in p["services"]:
            k = s["index"]
            vol = sum(cn.get((d, k), [0, 0])[1] - base.get((d, k), 0) for d in ("vol-up", "vol-down"))
            blocked_hour = blocked_now[k] - hist[0][1].get(k, 0)
            st = {"egress": s["egress"], "allowed_connections": cn.get(("allowed", k), [0, 0])[0],
                  "blocked_private": cn.get(("private", k), [0, 0])[0],
                  "blocked_other": cn.get(("blocked", k), [0, 0])[0],
                  "dropped_bandwidth": cn.get(("bw-drop", k), [0, 0])[0],
                  "dropped_no_tunnel": cn.get(("no-tunnel", k), [0, 0])[0],
                  "egress_bytes_today": vol, "blocked_last_hour": blocked_hour,
                  "killed": s.get("killed")}
            state["services"][s["name"]] = st
            if lim["kill_switch"] and not s.get("killed"):
                if vol > lim["daily_volume_mb"] * 1024 * 1024:
                    kill(p, s, f"daily egress volume above {lim['daily_volume_mb']} MB")
                elif blocked_hour > lim["blocked_attempts_per_hour"]:
                    kill(p, s, f"more than {lim['blocked_attempts_per_hour']} blocked attempts in one hour")
        tmp = os.path.join(OUTDIR, ".state.json")
        with open(tmp, "w") as f:
            json.dump(state, f, indent=2)
        os.replace(tmp, os.path.join(OUTDIR, "state.json"))
        if t - last_rec >= RECORD_EVERY:
            for name, st in state["services"].items():
                log({"event": "counters", "service": name, **st})
            last_rec = t
        time.sleep(INTERVAL)


def main():
    with open(POLICY) as f:
        p = json.load(f)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))   # rules stay: fail-closed
    apply(p)
    open("/tmp/ready", "w").close()
    log({"event": "applied", "via": p["via"], "protocols": p["protocols"], "limits": p["limits"],
         "services": {s["name"]: {"egress": s["egress"], "subnet": s["subnet"], "bridge": s["bridge"]}
                      for s in p["services"]}})
    watch(p)


if __name__ == "__main__":
    main()
