#!/usr/bin/env python3
"""Collector of a medical honeypot site: normalises what the observer and the services
record into one SQLite database (/site/observer/events.db), which Grafana reads.

Sources (tailed every few seconds; offsets are kept in the database, so a restart
neither loses nor repeats lines, and Zeek's hourly rotation is followed):
  observer/zeek/conn.log, http.log, ssh.log, dns.log   Zeek on the capture interface
  observer/conntrack.jsonl    NAT of each connection (which service made an egress one)
  firewall/egress.jsonl       counters and kill-switch events of the egress firewall
  <digi>/logs/dns.log         DNS queries of the emulated Digi (dnsmasq in its container)
  <digi>/logs/syslog.log      the Digi's remote syslog (eventd): logins, failed logins,
                              configuration changes
  pacs/logs/orthanc-events.jsonl   DICOM requests to Orthanc (Lua hooks): C-FIND, worklist,
                              C-STORE (HTTP is in Zeek's http.log)
  engine events API           logins and actions on the integration engine (polled over
                              the internal oie-admin network; HTTPS hides them from Zeek)
  observer/state.json         capture and disk usage

Every event gets an interaction level (the deepest is what counts per source):
  L0 scan                  no completed handshake (SYN only, reset, closed port)
  L1 connect / banner      handshake completed, nothing a service understands sent
  L2 protocol request      a request in the service's protocol (HTTP, TLS, SSH, DICOM), or a
                           generic probe sent to a serial port
  L3 authentication        a login attempt (HTTP Basic, SSH)
  L4 data access           a successful login, live device data read from a serial port,
                           or a honeytoken (patient ID, accession number, study UID) used
  L5 action                writes (HTTP POST/PUT/PATCH/DELETE after login, bytes sent to a
                           medical device in a clinical protocol) and any egress started by a service
plus the source's country and AS (offline DB-IP Lite, CC BY 4.0), a scanner tag (AS
organisation names in scanners.yaml; no reverse DNS, which would reveal the honeypot's
location to whoever controls the PTR zone) and an `internal` flag for our own traffic
(the host's own connections through Docker's proxy, observer.internal_sources, the Digi
firmware's own lookups).
"""
import functools
import glob
import gzip
import hashlib
import http.cookiejar
import ipaddress
import json
import os
import re
import sqlite3
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import maxminddb
import yaml

SITE = "/site"
OBS = os.path.join(SITE, "observer")
DB = os.path.join(OBS, "events.db")
GEO = "/opt/mh/geo"
POLL = 5
NO_HANDSHAKE = {"S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR", "OTH"}
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
OWN_NAMES = ("devicecloud.com", "digi.com")          # the Digi firmware calling home
RFC1918 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
# engine audit events that change something (anything else is a read)
ENGINE_WRITE = re.compile(r"update|remove|delete|deploy|undeploy|import|create|halt|stop|start|pause|"
                          r"resume|send|reprocess|clear|set|add|change|enable|disable|upload|restore", re.I)
# requests that are searches although they use POST
SEARCH_URI = re.compile(r"/tools/(find|lookup|count-resources)\b")
# more than this many bytes from a serial port is device data; less is an ACK/NAK
SERIAL_DATA = 32
LEVELS = {0: "scan", 1: "connect", 2: "request", 3: "login", 4: "data access", 5: "action"}   # short labels

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, direction TEXT NOT NULL,
  src_ip TEXT, src_port INTEGER, service TEXT, dst_ip TEXT, dst_port INTEGER, kind TEXT,
  proto TEXT, level INTEGER NOT NULL, action TEXT NOT NULL, username TEXT, password TEXT,
  honeytoken TEXT, session_id TEXT, internal INTEGER NOT NULL DEFAULT 0,
  country TEXT, asn INTEGER, asn_org TEXT, scanner TEXT, source TEXT NOT NULL, detail TEXT);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS events_src ON events(src_ip, ts);
CREATE INDEX IF NOT EXISTS events_level ON events(level, ts);
CREATE INDEX IF NOT EXISTS events_session ON events(session_id);
CREATE TABLE IF NOT EXISTS levels (level INTEGER PRIMARY KEY, name TEXT);
CREATE TABLE IF NOT EXISTS nat (ts REAL, proto TEXT, service TEXT, local_port INTEGER,
  remote_ip TEXT, remote_port INTEGER);
CREATE INDEX IF NOT EXISTS nat_key ON nat(proto, local_port, remote_ip, remote_port);
CREATE TABLE IF NOT EXISTS firewall (ts REAL, service TEXT, egress INTEGER, allowed INTEGER,
  blocked_private INTEGER, blocked_other INTEGER, dropped_bandwidth INTEGER,
  egress_bytes_today INTEGER, blocked_last_hour INTEGER, killed TEXT);
CREATE TABLE IF NOT EXISTS capture (ts REAL PRIMARY KEY, interface TEXT, pcap_bytes INTEGER,
  pcap_cap_bytes INTEGER, zeek_bytes INTEGER, disk_bytes INTEGER, disk_free_bytes INTEGER);
CREATE TABLE IF NOT EXISTS collector (ts REAL, source TEXT, lines INTEGER, events INTEGER,
  last_event_ts REAL);
CREATE TABLE IF NOT EXISTS offsets (path TEXT PRIMARY KEY, inode INTEGER, pos INTEGER);
"""


def clinical_protocol(payload):
    """Clinical protocol of the first bytes a visitor sent to a serial port, or None.
    Scanners send generic probes (TLS, HTTP, SMB, SOCKS...) to any open port."""
    if b"MSH|" in payload:
        return "hl7"
    if payload == b"\x05" or b"H|\\^&" in payload or re.match(rb"\x05?\x02[0-7][HPOQRCL]\|", payload):
        return "astm"
    if payload.startswith(b"\xc0\x11\x01"):
        return "intellivue"
    return None


def classify_conn(service, kind, state, sent, got, zeek_service, payload=b""):
    """(level, action) of an inbound connection."""
    if state in NO_HANDSHAKE:
        return 0, "scan" if service else "closed-port"
    if kind == "serial":
        if sent > 0 and clinical_protocol(payload):
            return 5, "serial-write"
        if got > SERIAL_DATA:
            return 4, "serial-read"
        return (2, "serial-probe") if sent > 0 else (1, "connect")
    if sent > 0 and (zeek_service or kind == "dicom"):
        return 2, "request"
    return 1, "connect"


def classify_http(service, user, status, method, uri):
    """(level, action) of an inbound HTTP request. Only the PACS uses HTTP Basic: there every
    page needs the login, so a redirect is also an accepted one. The Digi answers any request
    on port 80 with a redirect to HTTPS, whatever the credentials; its logins are in its syslog."""
    if not user:
        return 2, "http-request"
    if service != "pacs" or not 200 <= status < 400:
        return 3, "login-attempt"
    if method in WRITE_METHODS and status < 300 and not SEARCH_URI.search(uri or ""):
        return 5, "http-write"
    return 4, "login-success"


def load(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


class Site:
    """What the collector knows about the site: ports, networks, honeytokens."""

    def __init__(self):
        self.conf = load(os.path.join(OBS, "observer.json"))
        if not self.conf:
            sys.exit("observer/observer.json missing (generate the site with mhgen)")
        self.tunnel = self.conf.get("tunnel_address")
        self.by_host = {p["host"]: p for p in self.conf["ports"]}
        self.by_container = {(p["service"], p["container"]): p for p in self.conf["ports"]}
        self.internal = [ipaddress.ip_network(x, strict=False) for x in self.conf.get("internal_sources", [])]
        self.nets, self.gateways = {}, set()
        lock = load(os.path.join(SITE, "site.lock.json"), {})
        self.tokens = {}
        for h in lock.get("honeytokens", []):
            self.tokens[str(h["value"])] = f"patient-id:{h['value']}"
            # Orthanc's own identifier of the patient (SHA-1 of the PatientID, in 5 groups)
            d = hashlib.sha1(str(h["value"]).encode()).hexdigest()
            self.tokens["-".join(d[i:i + 8] for i in range(0, 40, 8))] = f"patient-id:{h['value']}"
            family, _, given = h.get("name", "").partition("^")
            if family:
                self.tokens[family.lower()] = f"patient-name:{h['name']}"
        studies = load(os.path.join(SITE, "pacs", "dcm", "studies.json"), [])
        for st in studies if isinstance(studies, list) else []:
            for k in ("accession", "AccessionNumber"):
                if st.get(k):
                    self.tokens[str(st[k])] = f"accession:{st[k]}"
            for k in ("study_uid", "StudyInstanceUID"):
                if st.get(k):
                    self.tokens[str(st[k])] = f"study-uid:{st[k]}"
        # patient IDs are digits: match them as whole numbers only
        self.token_re = re.compile("|".join(
            (rf"(?<!\d){re.escape(k)}(?!\d)" if k.isdigit() else re.escape(k))
            for k in sorted(self.tokens, key=len, reverse=True) if len(k) >= 4) or "(?!x)x", re.I)
        self.refresh()

    def refresh(self):
        rt = load(os.path.join(OBS, "runtime.json"), {}).get("services", {})
        self.nets = {n: ipaddress.ip_network(v["subnet"]) for n, v in rt.items()}
        self.gateways = {v["gateway"] for v in rt.values()}

    def owner(self, addr):
        try:
            a = ipaddress.ip_address(addr)
        except ValueError:
            return None
        if addr in self.gateways:
            return None
        return next((n for n, net in self.nets.items() if a in net), None)

    def is_internal(self, addr):
        """Our own traffic: the host (bridge gateways), internal_sources, and the site's
        private networks (loaders, consumers, the collector); in deployment visitors arrive
        through the tunnel with their public addresses."""
        if addr in self.gateways:
            return True
        try:
            a = ipaddress.ip_address(addr)
        except ValueError:
            return False
        return any(a in n for n in self.internal) or any(a in n for n in RFC1918)

    def target(self, ip, port):
        """(service, public port, kind) of a destination on the capture interface."""
        if self.tunnel:
            if ip == self.tunnel:
                p = self.by_host.get(port)
                return (p["service"], p["public"], p["kind"]) if p else (None, port, None)
            return (None, port, None)
        svc = self.owner(ip)
        p = self.by_container.get((svc, port))
        return (svc, p["public"], p["kind"]) if p else (svc, port, None)

    def honeytoken(self, *texts):
        for t in texts:
            if t:
                m = self.token_re.search(urllib.parse.unquote_plus(str(t)))
                if m:
                    return self.tokens.get(m.group(0)) or self.tokens.get(m.group(0).lower())
        return None


class Geo:
    def __init__(self):
        def open_db(prefix):
            for f in sorted(os.listdir(GEO)) if os.path.isdir(GEO) else []:
                if f.startswith(prefix) and f.endswith(".mmdb"):
                    return maxminddb.open_database(os.path.join(GEO, f))
            print(f"warning: no {prefix} database in {GEO}", file=sys.stderr)
            return None
        self.country_db, self.asn_db = open_db("dbip-country"), open_db("dbip-asn")
        sc = yaml.safe_load(open("/opt/mh/scanners.yaml"))["scanners"]
        self.scanners = [(name, [p.lower() for p in pats]) for name, pats in sc.items()]

    @functools.lru_cache(maxsize=65536)
    def lookup(self, addr):
        try:
            if not ipaddress.ip_address(addr).is_global:
                return None, None, None, None
        except ValueError:
            return None, None, None, None
        c = (self.country_db.get(addr) or {}) if self.country_db else {}
        a = (self.asn_db.get(addr) or {}) if self.asn_db else {}
        org = a.get("autonomous_system_organization")
        scanner = next((n for n, pats in self.scanners if org and any(p in org.lower() for p in pats)), None)
        return (c.get("country") or {}).get("iso_code"), a.get("autonomous_system_number"), org, scanner


def iso_ts(s):
    """Epoch seconds of an ISO 8601 UTC timestamp (with or without fraction)."""
    t = time.strptime(s[:19], "%Y-%m-%dT%H:%M:%S")
    frac = float("0" + s[19:].split("+")[0].split("Z")[0]) if s[19:20] == "." else 0.0
    return time.mktime(t) - time.timezone + frac


class Engine:
    """The integration engine's audit events, read through its REST API over the internal
    network, with one session kept open (no extra login events of ours)."""

    def __init__(self, ix):
        self.base = f"https://{ix.get('service', 'oie')}:{ix['local_https']}/api"
        self.user, self.password = ix.get("admin_user", "admin"), ix["admin_password"]
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE   # its own self-signed certificate
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                              urllib.request.HTTPSHandler(context=ctx))
        self.logged_in, self.next_try = False, 0
        self.rescan = True

    def _get(self, path):
        req = urllib.request.Request(self.base + path, headers={"X-Requested-With": "OpenAPI",
                                                                 "Accept": "application/json"})
        with self.op.open(req, timeout=20) as r:
            return json.loads(r.read() or b"null")

    def _login(self):
        data = urllib.parse.urlencode({"username": self.user, "password": self.password}).encode()
        req = urllib.request.Request(self.base + "/users/_login", data=data, method="POST",
                                     headers={"X-Requested-With": "OpenAPI"})
        with self.op.open(req, timeout=20) as r:
            self.logged_in = r.status == 200

    def events(self, after):
        """(events after an id, whether it is a full read). After every login it reads the whole
        log: the nightly reset restores the engine's database, and its ids start again."""
        if time.time() < self.next_try:
            return [], False
        try:
            if not self.logged_in:
                self.rescan = True
                self._login()
            full, out = self.rescan, []
            while True:
                d = self._get(f"/events?minEventId={1 if full else after + 1}&offset={len(out)}&limit=500")
                page = ((d or {}).get("list") or {}).get("event") or []
                page = page if isinstance(page, list) else [page]
                out += page
                if len(page) < 500:
                    break
            self.rescan = False
            return sorted(out, key=lambda e: e["id"]), full
        except urllib.error.HTTPError as e:
            if e.code == 401:
                self.logged_in = False
            self.next_try = time.time() + 30
            return [], False
        except (urllib.error.URLError, OSError):
            self.next_try = time.time() + 30          # engine still starting
            return [], False


class Tail:
    """Complete new lines of a file, following rotation (rename) by inode."""

    def __init__(self, db, path):
        self.db, self.path = db, path

    def lines(self):
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return []
        row = self.db.execute("SELECT inode, pos FROM offsets WHERE path = ?", (self.path,)).fetchone()
        inode, pos = row if row else (st.st_ino, 0)
        out = []
        if inode != st.st_ino:
            # rotated: finish the old file if it is still there under another name
            # (same name before the date: a deleted file's inode number is soon used by another)
            d, name = os.path.split(self.path)
            for f in os.listdir(d):
                if not f.startswith(os.path.splitext(name)[0] + ".") or f.endswith(".gz"):
                    continue
                p = os.path.join(d, f)
                try:
                    if os.stat(p).st_ino == inode and p != self.path:
                        out += self._read(p, pos)[0]
                        break
                except FileNotFoundError:
                    pass
            inode, pos = st.st_ino, 0
        if st.st_size < pos:
            pos = 0
        new, pos = self._read(self.path, pos)
        self.db.execute("INSERT OR REPLACE INTO offsets VALUES (?, ?, ?)", (self.path, inode, pos))
        return out + new

    @staticmethod
    def _read(path, pos):
        with open(path, "rb") as f:
            f.seek(pos)
            data = f.read()
        end = data.rfind(b"\n") + 1
        return [l.decode("utf-8", "replace") for l in data[:end].splitlines() if l.strip()], pos + end


class Collector:
    def __init__(self):
        self.db = sqlite3.connect(DB, timeout=30)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        self.db.executemany("INSERT OR REPLACE INTO levels VALUES (?, ?)", LEVELS.items())
        self.db.commit()
        self.site, self.geo = Site(), Geo()
        z = os.path.join(OBS, "zeek")
        self.sources = {
            "zeek-conn": (os.path.join(z, "conn.log"), self.zeek_conn),
            "zeek-http": (os.path.join(z, "http.log"), self.zeek_http),
            "zeek-ssh": (os.path.join(z, "ssh.log"), self.zeek_ssh),
            "zeek-dns": (os.path.join(z, "dns.log"), self.zeek_dns),
            "conntrack": (os.path.join(OBS, "conntrack.jsonl"), self.conntrack),
            "firewall": (os.path.join(SITE, "firewall", "egress.jsonl"), self.firewall),
        }
        lock = load(os.path.join(SITE, "site.lock.json"), {})
        for d in lock.get("digis", []):
            self.sources[f"digi-dns:{d['name']}"] = (os.path.join(SITE, d["name"], "logs", "dns.log"),
                                                     functools.partial(self.digi_dns, d["name"]))
            self.sources[f"digi-syslog:{d['name']}"] = (os.path.join(SITE, d["name"], "logs", "syslog.log"),
                                                        functools.partial(self.digi_syslog, d["name"]))
        if "pacs" in lock:
            self.sources["orthanc"] = (os.path.join(SITE, "pacs", "logs", "orthanc-events.jsonl"), self.orthanc)
        self.engine = Engine(lock["integration"]) if "integration" in lock else None

        self.tails = {k: Tail(self.db, p) for k, (p, _) in self.sources.items()}
        self.stats = {k: [0, 0, None] for k in self.sources}
        self.stats["engine"] = [0, 0, None]
        self.last_capture = None

    # ------------------------------------------------------------------ events
    def event(self, source, ts, direction, level, action, src_ip=None, src_port=None, service=None,
              dst_ip=None, dst_port=None, kind=None, proto=None, username=None, password=None,
              honeytoken=None, session_id=None, internal=False, **detail):
        country = asn = org = scanner = None
        if direction == "inbound" and src_ip:
            country, asn, org, scanner = self.geo.lookup(src_ip)
            internal = internal or self.site.is_internal(src_ip)
        elif direction == "egress" and dst_ip:
            country, asn, org, scanner = self.geo.lookup(dst_ip)
        if honeytoken:
            level = max(level, 4)
        self.db.execute(
            "INSERT INTO events (ts, direction, src_ip, src_port, service, dst_ip, dst_port, kind, proto, "
            "level, action, username, password, honeytoken, session_id, internal, country, asn, asn_org, "
            "scanner, source, detail) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (ts, direction, src_ip, src_port, service, dst_ip, dst_port, kind, proto, level, action,
             username, password, honeytoken, session_id, int(bool(internal)), country, asn, org, scanner,
             source.split(":")[0], json.dumps({k: v for k, v in detail.items() if v not in (None, "", [])}) or None))
        st = self.stats[source]
        st[1] += 1
        st[2] = max(st[2] or 0, ts)

    def egress_service(self, r, proto):
        """Service that started a connection seen on the capture interface, or None."""
        o = r["id.orig_h"]
        if self.site.tunnel:
            if o != self.site.tunnel:
                return None
            row = self.db.execute(
                "SELECT service FROM nat WHERE proto = ? AND local_port = ? AND remote_ip = ? AND remote_port = ? "
                "ORDER BY ts DESC LIMIT 1", (proto, r["id.orig_p"], r["id.resp_h"], r["id.resp_p"])).fetchone()
            return row[0] if row else "unknown"
        return self.site.owner(o)

    def is_reply(self, local_port, proto):
        """Traffic that leaves the tunnel address without being egress: the last packets of a
        visitor's connection that Zeek had already closed (they come from an exposed port), or
        the host's own ICMP errors. The connection itself already has its event."""
        return proto == "icmp" or local_port in self.site.by_host

    # ------------------------------------------------------------------ parsers
    def zeek_conn(self, source, line):
        r = json.loads(line)
        proto = r.get("proto")
        if r["id.resp_h"] in self.site.gateways or r["id.orig_h"] in self.site.gateways and proto == "icmp":
            return                          # between a service and the host (ICMP, Docker's proxy)
        svc = self.egress_service(r, proto)
        if svc == "unknown" and self.is_reply(r["id.orig_p"], proto):
            return
        if svc:
            if r["id.resp_p"] == 53:
                return                      # DNS egress comes from dns.log, with the name
            self.event(source, r["ts"], "egress", 5, "egress-connection", service=svc,
                       dst_ip=r["id.resp_h"], dst_port=r["id.resp_p"], proto=proto, session_id=r["uid"],
                       zeek_service=r.get("service"), state=r.get("conn_state"),
                       bytes_out=r.get("orig_bytes"), bytes_in=r.get("resp_bytes"), duration=r.get("duration"))
            return
        service, port, kind = self.site.target(r["id.resp_h"], r["id.resp_p"])
        state, sent, got = r.get("conn_state"), r.get("orig_bytes") or 0, r.get("resp_bytes") or 0
        payload = bytes.fromhex(r.get("mh_payload") or "")
        level, action = classify_conn(service, kind, state, sent, got, r.get("service"), payload)
        self.event(source, r["ts"], "inbound", level, action, src_ip=r["id.orig_h"], src_port=r["id.orig_p"],
                   service=service, dst_port=port, kind=kind, proto=proto, session_id=r["uid"],
                   zeek_service=r.get("service"), state=state, bytes_in=sent, bytes_out=got,
                   duration=r.get("duration"), history=r.get("history"), payload=r.get("mh_payload"),
                   clinical=clinical_protocol(payload))

    def zeek_http(self, source, line):
        r = json.loads(line)
        svc = self.egress_service(r, "tcp")
        if svc:
            self.event(source, r["ts"], "egress", 5, "egress-http", service=svc, dst_ip=r["id.resp_h"],
                       dst_port=r["id.resp_p"], proto="tcp", session_id=r["uid"], host=r.get("host"),
                       method=r.get("method"), uri=r.get("uri"), status=r.get("status_code"),
                       user_agent=r.get("user_agent"), mime=r.get("resp_mime_types"))
            return
        service, port, kind = self.site.target(r["id.resp_h"], r["id.resp_p"])
        user, status, method = r.get("username"), r.get("status_code") or 0, r.get("method")
        level, action = classify_http(service, user, status, method, r.get("uri"))
        token = self.site.honeytoken(r.get("uri"), r.get("referrer"))
        self.event(source, r["ts"], "inbound", level, action, src_ip=r["id.orig_h"], src_port=r["id.orig_p"],
                   service=service, dst_port=port, kind=kind, proto="tcp", username=user,
                   password=r.get("password"), honeytoken=token, session_id=r["uid"], method=method,
                   uri=r.get("uri"), host=r.get("host"), status=status, user_agent=r.get("user_agent"))

    def zeek_ssh(self, source, line):
        r = json.loads(line)
        if self.egress_service(r, "tcp"):
            return                          # outbound SSH is blocked by the firewall anyway
        attempts = r.get("auth_attempts") or 0
        if not attempts and r.get("auth_success") is None:
            return                          # no authentication: conn.log has the connection
        service, port, kind = self.site.target(r["id.resp_h"], r["id.resp_p"])
        level, action = (4, "ssh-login") if r.get("auth_success") else (3, "ssh-auth")
        self.event(source, r["ts"], "inbound", level, action, src_ip=r["id.orig_h"], src_port=r["id.orig_p"],
                   service=service, dst_port=port, kind=kind, proto="tcp", session_id=r["uid"],
                   attempts=attempts, client=r.get("client"), server=r.get("server"),
                   hassh=r.get("hassh"))

    def zeek_dns(self, source, line):
        r = json.loads(line)
        svc = self.egress_service(r, r.get("proto", "udp"))
        if not svc or svc in self.digi_names():
            return                          # the Digi's queries come from its own dnsmasq log
        q = r.get("query") or ""
        self.event(source, r["ts"], "egress", 5, "egress-dns", service=svc, dst_ip=r["id.resp_h"],
                   dst_port=53, proto=r.get("proto"), session_id=r["uid"],
                   internal=q.rstrip(".").endswith(OWN_NAMES), query=q, qtype=r.get("qtype_name"),
                   rcode=r.get("rcode_name"), answers=r.get("answers"))

    def digi_names(self):
        return {k.split(":", 1)[1] for k in self.sources if k.startswith("digi-dns:")}

    def digi_dns(self, name, source, line):
        # "Dec  2 10:35:56 dnsmasq[19]: query[A] time.devicecloud.com from 10.47.40.94"
        m = re.match(r"(\w{3}\s+\d+ \d\d:\d\d:\d\d) \S+: query\[(\w+)\] (\S+) from (\S+)", line)
        if not m:
            return
        t = time.strptime(f"{time.gmtime().tm_year} {m.group(1)}", "%Y %b %d %H:%M:%S")
        ts = time.mktime(t) - time.timezone            # the container logs in UTC
        q = m.group(3)
        self.event(source, ts, "egress", 5, "egress-dns", service=name, src_ip=m.group(4), proto="udp",
                   internal=q.rstrip(".").endswith(OWN_NAMES), query=q, qtype=m.group(2), resolver="dnsmasq")

    def digi_syslog(self, name, source, line):
        # "<received ISO ts>\t<guest ip>\t<133>Oct 08 00:03:25 002704e60d32 user name=admin~service=sshd~..."
        # The guest's own clock is not trusted (no NTP): the receiving time is used.
        recv, _, rest = line.split("\t", 2)
        ts = iso_ts(recv)
        m = re.match(r"<\d+>\w{3} +\d+ [\d:]+ \S+ (\S+) (.*)", rest)
        if not m:
            return
        cat, msg = m.groups()
        if cat == "user" and msg.startswith("name="):
            f = dict(x.split("=", 1) for x in msg.split("~") if "=" in x)
            if f.get("state") != "opened":
                return
            self.event(source, ts, "inbound", 4, "digi-login", src_ip=f.get("remote"), service=name,
                       kind={"sshd": "ssh"}.get(f.get("service"), f.get("service")), username=f.get("name"),
                       login_service=f.get("service"), tty=f.get("tty"))
        elif cat == "user" and ("password mismatch" in msg or "invalid" in msg):
            u = re.search(r"(?:for user|username) (\S+)", msg)
            # no address in the message: filled in later from the connection (fixup)
            self.event(source, ts, "inbound", 3, "digi-login-failed", service=name,
                       username=u.group(1) if u else None, message=msg)
        elif cat == "config":
            self.event(source, ts, "inbound", 5, "digi-config", service=name, message=msg)

    def orthanc(self, source, line):
        r = json.loads(line)
        ev, ip = r.get("event"), r.get("ip")
        if ev == "store" and r.get("origin") != "DicomProtocol":
            return                          # REST uploads are in Zeek's http.log
        level, action = {"c-find": (4, "dicom-find"), "worklist": (4, "dicom-worklist"),
                         "store": (5, "dicom-store")}.get(ev, (2, f"dicom-{ev}"))
        query = r.get("query") or {}
        token = self.site.honeytoken(*(str(v) for v in query.values()), r.get("patient_id"))
        self.event(source, float(r["ts"]), "inbound", level, action, src_ip=ip, service="pacs", kind="dicom",
                   proto="tcp", honeytoken=token, calling_aet=r.get("calling_aet"),
                   called_aet=r.get("called_aet"), query=query or None, patient_id=r.get("patient_id"),
                   patient_name=r.get("patient_name"), study_uid=r.get("study_uid"), modality=r.get("modality"))

    def engine_events(self):
        if not self.engine:
            return
        row = self.db.execute("SELECT pos FROM offsets WHERE path = 'engine:events'").fetchone()
        last = row[0] if row else 0
        events, full = self.engine.events(last)
        if full:
            last = 0
        for e in events:
            last = max(last, e["id"])
            name, outcome = e.get("name", ""), e.get("outcome")
            ts = (e.get("eventTime") or {}).get("time") or e.get("dateTime")
            if full and self.db.execute(
                    "SELECT 1 FROM events WHERE ts = ? AND source = 'engine' AND "
                    "json_extract(detail, '$.event') = ?", (ts / 1000, name)).fetchone():
                continue                    # already stored before the reset or the restart
            self.stats["engine"][0] += 1
            attrs = e.get("attributes", {}).get("entry") or []
            attrs = attrs if isinstance(attrs, list) else [attrs]
            kv = {}
            for a in attrs:
                vals = a.get("string") if isinstance(a, dict) else None
                if isinstance(vals, list) and len(vals) == 2:
                    kv[vals[0]] = vals[1]
            if not e.get("ipAddress"):
                level, action = 1, "engine-system"     # the engine itself (startup, deploy at boot)
            elif name == "Login":
                level, action = (4, "engine-login") if outcome == "SUCCESS" else (3, "engine-login-failed")
            elif name == "Logout":
                continue
            elif ENGINE_WRITE.search(name):
                level, action = 5, "engine-action"
            else:
                level, action = 4, "engine-access"
            self.event("engine", ts / 1000, "inbound", level, action, src_ip=e.get("ipAddress"),
                       service="oie", kind="https", username=kv.get("username"),
                       internal=not e.get("ipAddress"), event=name,
                       outcome=outcome, event_level=e.get("level"), attributes=kv or None)
        self.db.execute("INSERT OR REPLACE INTO offsets VALUES ('engine:events', 0, ?)", (last,))

    def fixup(self):
        """Give failed Digi logins (no address in the message) the source of the nearest
        connection to the Digi's SSH or web port (Zeek writes it when the connection ends)."""
        now = time.time()
        for eid, ts, svc in self.db.execute(
                "SELECT id, ts, service FROM events WHERE action = 'digi-login-failed' AND src_ip IS NULL "
                "AND ts BETWEEN ? AND ?", (now - 3600, now - 90)).fetchall():
            r = self.db.execute(
                "SELECT src_ip FROM events WHERE service = ? AND direction = 'inbound' AND source = 'zeek-conn' "
                "AND kind IN ('ssh', 'https', 'http') AND ts BETWEEN ? AND ? ORDER BY abs(ts - ?) LIMIT 1",
                (svc, ts - 60, ts + 5, ts)).fetchone()
            src = r[0] if r else "unknown"
            country, asn, org, scanner = self.geo.lookup(src) if r else (None, None, None, None)
            self.db.execute("UPDATE events SET src_ip = ?, internal = ?, country = ?, asn = ?, asn_org = ?, "
                            "scanner = ? WHERE id = ?", (src, int(bool(r) and self.site.is_internal(src)),
                                                         country, asn, org, scanner, eid))

    def conntrack(self, source, line):
        r = json.loads(line)
        if r["direction"] == "egress":
            rep = r["reply"]               # reply: remote -> (masqueraded) local
            self.db.execute("INSERT INTO nat VALUES (?, ?, ?, ?, ?, ?)",
                            (r["ts"], r["proto"], r["service"], rep[3], rep[0], rep[1]))

    def firewall(self, source, line):
        r = json.loads(line)
        ts = iso_ts(r["ts"])
        if r.get("event") == "counters":
            self.db.execute("INSERT INTO firewall VALUES (?,?,?,?,?,?,?,?,?,?)",
                            (ts, r["service"], int(r["egress"]), r["allowed_connections"], r["blocked_private"],
                             r["blocked_other"], r["dropped_bandwidth"], r["egress_bytes_today"],
                             r["blocked_last_hour"], r.get("killed")))
        elif r.get("event") == "kill-switch":
            self.event(source, ts, "egress", 5, "kill-switch", service=r["service"], reason=r["reason"])

    # ------------------------------------------------------------------ loop
    def capture_state(self):
        s = load(os.path.join(OBS, "state.json"))
        if s and s.get("ts") != self.last_capture:
            self.last_capture = s["ts"]
            ts = iso_ts(s["ts"])
            self.db.execute("INSERT OR REPLACE INTO capture VALUES (?,?,?,?,?,?,?)",
                            (ts, s["interface"], s["pcap_bytes"], s["pcap_cap_bytes"], s["zeek_bytes"],
                             s["disk_bytes"], s["disk_free_bytes"]))

    def parse(self, name, line):
        self.stats[name][0] += 1
        try:
            self.sources[name][1](name, line)
        except (ValueError, KeyError, TypeError) as e:
            print(f"{name}: skipped line ({type(e).__name__}: {e}): {line[:120]!r}", file=sys.stderr)

    def catch_up(self, since=None):
        """Read the Zeek logs written while the collector was stopped, and add what has no event
        yet. Zeek may have rotated and compressed several files meanwhile, which Tail cannot
        follow. since: time of the oldest file to read (default: the last sign of life)."""
        if since is None:
            since = (self.db.execute("SELECT max(ts) FROM collector").fetchone()[0] or 0) - 120
        for line in self.tails["conntrack"].lines():
            self.parse("conntrack", line)
        for name in [k for k in self.sources if k.startswith("zeek-")]:
            path = self.sources[name][0]
            old = [f for f in glob.glob(path[:-4] + ".*-*.log*") if os.path.getmtime(f) >= since]
            stored = {}
            for f in sorted(old) + [path]:
                try:
                    inode = os.stat(f).st_ino
                    with (gzip.open if f.endswith(".gz") else open)(f, "rb") as h:
                        data = h.read()
                except (OSError, EOFError):
                    continue
                end = data.rfind(b"\n") + 1
                for line in data[:end].decode("utf-8", "replace").split("\n"):
                    try:
                        r = json.loads(line)
                        key = r["uid"], r["ts"]
                    except (ValueError, KeyError, TypeError):
                        continue
                    if key not in stored:       # counted before adding any: requests can share both
                        stored[key] = self.db.execute(
                            "SELECT count(*) FROM events WHERE session_id = ? AND ts = ? AND source = ?",
                            (*key, name)).fetchone()[0]
                    if stored[key] > 0:
                        stored[key] -= 1
                    else:
                        self.parse(name, line)
                if f == path:
                    self.db.execute("INSERT OR REPLACE INTO offsets VALUES (?, ?, ?)", (path, inode, end))
        self.db.commit()
        print("catch-up: " + ", ".join(f"{k} {v[1]} events" for k, v in self.stats.items() if k.startswith("zeek-")), flush=True)

    def run(self):
        last_health = 0
        print(f"collector: {len(self.sources)} sources -> {DB}", flush=True)
        self.site.refresh()
        self.catch_up()
        while True:
            self.site.refresh()
            # NAT first: a Zeek record of an egress connection needs its conntrack entry
            for name in ["conntrack"] + [k for k in self.sources if k != "conntrack"]:
                for line in self.tails[name].lines():
                    self.parse(name, line)
            try:
                self.engine_events()
            except (OSError, ValueError, KeyError) as e:
                print(f"engine: {type(e).__name__}: {e}", file=sys.stderr)
            self.fixup()
            self.capture_state()
            now = time.time()
            if now - last_health >= 60:
                self.db.executemany("INSERT INTO collector VALUES (?,?,?,?,?)",
                                    [(now, k, v[0], v[1], v[2]) for k, v in self.stats.items()])
                self.db.execute("DELETE FROM nat WHERE ts < ?", (now - 86400,))
                last_health = now
            self.db.commit()
            time.sleep(POLL)


if __name__ == "__main__":
    c = Collector()
    if "--catch-up-all" in sys.argv[1:]:       # with the service stopped: every Zeek log kept
        c.site.refresh()
        c.catch_up(0)
    else:
        c.run()
