#!/usr/bin/env python3
"""mhgen: generate a medical honeypot site from a YAML description.

    mhgen.py generate site.yaml [-o OUTDIR]

It writes, under <out>/<site>/:

  docker-compose.yml           every service of the site (Digis, simulators, consumers, PACS, engine)
  <digi>/identity.env          unit identity for make-bootenv.sh
  <digi>/accns.json            Digi configuration, pre-loaded by make-sdimg.sh
  build.sh                     builds the images and, per Digi, bootflash.img and sd.img
  up.sh, down.sh               docker compose up / down
  status.sh                    Digi up, serial ports ready, PACS and engine state
  <out>/<site>/patients.json         synthetic patients shared by the devices and the PACS
  <out>/<site>/pacs/                 Orthanc configuration and synthetic DICOM studies
  <out>/<site>/site.lock.json        every resolved value (identities, serials, seeds, ports,
                                     honeytokens)

Values not given in the site file are derived from the site seed and the
object's name, so generating the same file twice gives the same site, and two
sites with different seeds do not share identities.

Devices so far: Masimo Radical-7 oximeter, ASTM blood gas analyser, Nihon
Kohden-class HL7 bedside monitor and Philips IntelliVue monitor (all but the
oximeter carry the site's synthetic patients, whose IDs are honeytokens). Serial
service: raw TCP, the only one verified on the emulator. The Digi scripts
(make-bootenv.sh, make-sdimg.sh, run-qemu.sh) do the actual work inside the mh-digi
container.
"""
import argparse
import hashlib
import ipaddress
import json
import os
import random
import re
import shlex
import shutil
import string
import sys
import unicodedata
import uuid

try:
    import yaml
except ImportError:
    sys.exit("mhgen needs PyYAML (apt install python3-yaml, or pip install pyyaml)")

# Configuration schema of Digi firmware 26.10.48.0, as written by "save".
DIGI_SCHEMA_VERSION = "1345"
DIGI_SKU = "EZ04-WS00"
DIGI_OUI = "00:27:04"            # Accelerated Concepts block, used by Digi DAL devices
SERIAL_TCP_BASE = 4001           # raw TCP port of serial port 1; port N uses 4000 + N
HOST_PORT_STEP = 100             # host-side forwards of instance i are shifted by i * 100

# Clinical devices that can sit behind a serial port. "args" adds device-specific
# simulator arguments from the generation context (patient list, ward) and the port's
# own settings (e.g. the bed of a bedside device).
DEVICES = {
    "masimo-radical7": {
        "sim": "masimo_sim.py",
        "line": "9600 8N1",
        "serial": lambda r: f"{r.randrange(10**9, 10**10):010d}",
        "args": lambda ctx, pc: [],
        "consumer": "read",      # integration engine collecting the stream
    },
    "astm-bloodgas": {           # Radiometer ABL800-class analyser, ASTM E1381/E1394
        "sim": "astm_sim.py",
        "line": "9600 8N1",
        "serial": lambda r: f"754R{r.randrange(10**4):04d}N0{r.randrange(100):02d}",   # format guessed
        "args": lambda ctx, pc: ["--patients", ctx["patients"], "--model", "ABL800",
                                 "--operator", ctx["ward"]],
        "consumer": "astm",      # the LIS acknowledging the results
    },
    "nk-bsm-hl7": {              # Nihon Kohden BSM-class bedside monitor pushing HL7 ORU^R01
        "sim": "hl7_monitor_sim.py",
        "line": "9600 8N1",
        "serial": lambda r: f"{r.randrange(10**5):05d}",                              # format guessed
        "args": lambda ctx, pc: ["--patients", ctx["patients"],
                                 "--bed", f"{ctx['ward']}^{int(pc['bed']):02d}",
                                 "--station", f"{ctx['ward']}-B{int(pc['bed']):02d}"],
        "needs_bed": True,
        "consumer": "hl7",       # the integration engine acknowledging each message
    },
    "philips-intellivue": {      # Philips IntelliVue MP50, Data Export over MIB/RS232
        "sim": "intellivue_sim.py",
        "line": "115200 8N1",
        "serial": lambda r: f"DE{r.randrange(10**8):08d}",                           # format guessed
        "args": lambda ctx, pc: ["--patients", ctx["patients"],
                                 "--bed", f"{ctx['ward']}^{int(pc['bed']):02d}",
                                 "--bed-label", f"{ctx['ward']}-B{int(pc['bed']):02d}"],
        "needs_bed": True,
        "consumer": "intellivue",  # an integration engine (e.g. Capsule) polling the monitor
    },
}

# Synthetic patients: names come from a per-country data file (data/locales/<cc>.yaml:
# given names by sex and generation, surnames, naming conventions), so a site can be
# deployed in another country by adding a file, without touching the code.
LOCALES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "locales")


def countries():
    return sorted(f[:-5].upper() for f in os.listdir(LOCALES_DIR) if f.endswith(".yaml"))


def load_locale(country, path=None):
    with open(path or os.path.join(LOCALES_DIR, f"{country.lower()}.yaml")) as f:
        loc = yaml.safe_load(f)
    dedup = lambda xs: list(dict.fromkeys(xs or []))
    for sex in ("female", "male"):
        for k in ("older", "younger", "compound_second"):
            loc["given"][sex][k] = dedup(loc["given"][sex].get(k))
    loc["surnames"] = dedup(loc["surnames"])
    return loc


def ascii_fold(s):
    return unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode()


def ranked_choice(r, items):
    """Pick from a list ordered by frequency: weight falls with the rank (Zipf-like)."""
    return r.choices(items, weights=[1 / (k + 5) for k in range(len(items))])[0]


SERVICES = ("tcp",)
# Controlled egress (data control): what a service an attacker can reach may start towards
# the Internet. Applied by the firewall service (docker/firewall/mh_firewall.py); private
# ranges are always blocked and are not configurable here.
EGRESS_PROTOCOLS = ("dns", "http", "https", "ftp")
# dns_servers: resolvers of the exposed services. Without them Docker's embedded resolver
# forwards external queries from the host's namespace to the host's (local)
# resolver, bypassing the firewall and the tunnel; with them the queries leave from the
# service's own namespace and follow the egress policy (and the tunnel).
EGRESS_DEFAULTS = {"allow_from": [], "dns_servers": ["9.9.9.9", "149.112.112.112"], "protocols": ["dns", "http", "https"],
                   "new_connections_per_hour": 20, "dns_per_hour": 120, "bandwidth_kbit": 256,
                   "daily_volume_mb": 50, "kill_switch": True, "blocked_attempts_per_hour": 200}
# Nightly reset of the deliberately vulnerable services to a clean "golden" snapshot (`reset:` block,
#). Before each reset the container's changes are saved on the host for analysis
# (the malware is kept); then the data is restored from golden/ and the service recreated. The schedule
# is a host cron line that up.sh prints (it does not touch the user's crontab).
RESET_DEFAULTS = {"enabled": False, "time": "04:00", "services": None,
                  "forensics": {"max_file_mb": 50, "max_total_mb": 500, "max_files": 200}}
# How the site is exposed (`exposure:` block):
#   local      ports published on host.bind (default 127.0.0.1); development and tests
#   wireguard  behind the VPS forwarder: a `tunnel` service brings up a WireGuard interface
#              to the VPS, the services publish their ports only on the tunnel address, the
#              VPS forwards every public port to it, and all egress leaves through it
EXPOSURE_MODES = ("local", "wireguard")
# Observation (`observer:` block): capture of all the site's traffic on one interface (the
# tunnel, or a mirror of the edge bridges in local mode): size-capped pcap ring + Zeek.
# Dashboard (`grafana:` block): Grafana on the collector's database, listening only on a
# management address (loopback for now; the management VPN address in deployment).
GRAFANA_DEFAULTS = {"listen": "127.0.0.1", "port": 3000}
# internal_sources: our own addresses (tests, monitoring), tagged internal by the collector.
# zeek_retention_days default covers an exposure of several months with a margin, so Zeek keeps
# every log until the campaign is pulled off the host; the pcap ring is bounded by size.
OBSERVER_DEFAULTS = {"pcap_ring_mb": 10240, "pcap_file_mb": 64, "zeek_retention_days": 365,
                     "internal_sources": []}
WG_KEY_RE = r"[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]="     # a WireGuard public key (base64, 32 bytes)
# Who else is connected to a serial port's TCP service, besides a visitor:
#   none    nobody (a port whose LIS is disconnected or forgotten)
#   shared  a simulated legitimate consumer holds the port, with port sharing enabled,
#           so a visitor receives a copy of the live conversation
#   integration  the site's real integration engine (Open Integration Engine, `integration`
#           block) collects the port, with port sharing enabled; HL7 devices only
CONSUMERS = ("none", "shared", "integration")
OIE_IMAGE = "mh-oie:4.7.0"         # built from the release tarball by docker/oie/build-oie-image.sh

def harden(mem, drop_caps=True):
    """Containment for the deliberately vulnerable services: forbid gaining
    privileges, cap memory and process count, and (where the image allows it) drop all Linux
    capabilities, so a successful exploit cannot escalate inside the container or escape to the host
    as easily, and a fork bomb or memory exhaustion cannot take the host down. Combined with the nightly
    reset and the network segmentation already in place. The official Orthanc image needs root
    capabilities at start-up (it writes /etc/hostid and installs plugins), so for the PACS only the
    capabilities are kept (drop_caps=False); the rest still applies."""
    h = {"security_opt": ["no-new-privileges:true"], "mem_limit": mem, "pids_limit": 256}
    if drop_caps:
        h["cap_drop"] = ["ALL"]
    return h

# Integration engines selectable with integration.software. Mirth Connect 4.4.0 is
# the last release vulnerable to CVE-2023-43208 (unauthenticated RCE, CISA KEV): the real vulnerable
# software is exposed on purpose, contained by the firewall and the periodic reset. OIE 4.7.0 is the
# patched alternative. Same code base and REST API, so the channels and the loader work on both.
ENGINES = {
    "mirth-4.4.0": {"name": "Mirth Connect 4.4.0", "home": "/opt/connect", "build": None,
                    "image": "nextgenhealthcare/connect:4.4.0@sha256:"
                             "712638b2627e6dc78c6fba2fc0991a9a6ad03400e77fcf9b7dafb81345b626f0",
                    "initial_password": "admin",        # 4.4.0 has no server.initialadminpassword
                    # the official entrypoint edits mirth.properties in place (sed -i), which fails on our
                    # bind-mounted file; it only sets environment overrides we do not use
                    "entrypoint": ["./mcserver"],
                    # its usage statistics go to the vendor at start-up: resolved locally so nothing leaves
                    # (the loader also disables them); same idea as the Digi's cloud
                    "extra_hosts": ["connect.mirthcorp.com:127.0.0.1"]},
    "oie-4.7.0": {"name": "Open Integration Engine 4.7.0", "home": "/opt/oie", "image": OIE_IMAGE,
                  "build": "docker/oie/build-oie-image.sh", "initial_password": None},
}

# PACS: real Orthanc in Docker, pinned by digest (Orthanc 1.13.1, arm64 and amd64).
ORTHANC_IMAGE = "orthancteam/orthanc@sha256:25738bcd515926ac8d33cacf09729a410a32c0a65d6cb8e61bd86fce81a4cd30"              # telnet and ssh follow once verified on the emulator


def rng_for(seed, *parts):
    """Deterministic random source for one value of one object."""
    h = hashlib.sha256("/".join([str(seed), *map(str, parts)]).encode()).digest()
    return random.Random(int.from_bytes(h, "big"))


def digi_identity(seed, name, given):
    r = rng_for(seed, name, "identity")
    ident = {
        "SERIAL": f"EZ04-{r.randrange(10**6):06d}",
        "MAC": DIGI_OUI + "".join(f":{r.randrange(256):02x}" for _ in range(3)),
        "PASSWORD": "".join(r.choice(string.ascii_uppercase + string.digits) for _ in range(10)),
        "SKU": DIGI_SKU,
        "HWVER": "1",
    }
    for k, v in (given or {}).items():
        ident[k.upper()] = str(v)
    return ident


def make_patients(seed, cfg, loc):
    """ICU census (one patient per bed) and PACS archive (patients discharged or from
    other departments); deterministic for a given seed, IDs unique across both.
    Names follow the conventions of the locale `loc` (see data/locales/)."""
    ward, count = cfg.get("ward", loc.get("ward", "UCI")), int(cfg.get("count", 10))
    r = rng_for(seed, "patients")
    digits = int(loc.get("patient_id_digits", 8))
    year = 2026
    ids = set()

    def person(age_lo, age_mode, location):
        sex = r.choice("FM")
        pid = f"{r.randrange(10**(digits - 1), 10**digits)}"
        while pid in ids:
            pid = f"{r.randrange(10**(digits - 1), 10**digits)}"
        ids.add(pid)
        age = int(r.triangular(age_lo, 95, age_mode))
        dob = f"{year - age}{r.randrange(1, 13):02d}{r.randrange(1, 29):02d}"
        family, given = person_name(rng_for(seed, "name", pid), loc, sex, year - age)
        return {"id": pid, "family": family, "given": given,
                "dob": dob, "sex": sex, "location": location}

    census = [person(25, 70, f"{ward}^{bed:02d}") for bed in range(1, count + 1)]
    archive = [person(1, 60, "") for _ in range(int(cfg.get("archive", 0)))]
    return ward, census, archive


def person_name(r, loc, sex, birth_year):
    """(family, given) for one patient. Its own random source (seeded by the patient ID),
    so changing the name lists never changes IDs or dates of birth."""
    g = loc["given"]["female" if sex == "F" else "male"]
    older = birth_year < int(loc.get("cohort_split_year", 1970))
    given = ranked_choice(r, g["older"] if older else g["younger"])
    p = float(loc.get("compound_given_probability", 0)) * (1.0 if older else 0.4)
    if g["compound_second"] and r.random() < p:
        second = ranked_choice(r, [x for x in g["compound_second"] if x != given] or g["compound_second"])
        given = f"{given} {second}"
    surnames = [ranked_choice(r, loc["surnames"])]
    for _ in range(int(loc.get("surnames_per_patient", 1)) - 1):
        surnames.append(ranked_choice(r, [x for x in loc["surnames"] if x != surnames[0]]))
    family = " ".join(surnames)
    if sex == "F" and r.random() < float(loc.get("partner_name_probability", 0)) * (1.0 if older else 0.4):
        partner = ranked_choice(r, [x for x in loc["surnames"] if x != family])
        family = f"{partner}-{family}"      # "Jansen-de Vries"
    # ASCII only: avoids character-set mismatches between ASTM, HL7 and DICOM
    family, given = ascii_fold(family), ascii_fold(given)
    if loc.get("name_case", "upper") == "upper":
        family, given = family.upper(), given.upper()
    return family, given


def validate(site):
    errs = []
    pc = site.get("patients") or {}
    if str(site.get("country", "ES")).upper() not in countries() and not pc.get("names_file"):
        errs.append(f"country: one of {', '.join(countries())} (data/locales/), or set patients.names_file")
    if pc.get("names_file") and not os.path.isfile(os.path.expanduser(str(pc["names_file"]))):
        errs.append(f"patients.names_file: {pc['names_file']} not found")
    if not isinstance(pc.get("count", 10), int) or not 1 <= pc.get("count", 10) <= 200:
        errs.append("patients.count: integer between 1 and 200")
    if not isinstance(pc.get("archive", 0), int) or not 0 <= pc.get("archive", 0) <= 5000:
        errs.append("patients.archive: integer between 0 and 5000")
    if not re.fullmatch(r"[A-Za-z0-9-]{1,16}", str(pc.get("ward", "UCI"))):
        errs.append("patients.ward: up to 16 letters, digits or '-'")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", str(site.get("site", ""))):
        errs.append("site: name required (lowercase letters, digits, '-')")
    names = set()
    for i, d in enumerate(site.get("digis") or []):
        where = f"digis[{i}]"
        n = d.get("name", "")
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", str(n)):
            errs.append(f"{where}: name required (lowercase letters, digits, '-')")
        if n in names:
            errs.append(f"{where}: duplicate name {n}")
        names.add(n)
        for p, cfg in (d.get("ports") or {}).items():
            pw = f"{where}.ports.{p}"
            if p not in (1, 2, 3, 4):
                errs.append(f"{pw}: the EZ 4 WS has serial ports 1-4")
                continue
            cfg = cfg or {}
            if cfg.get("device") and cfg["device"] not in DEVICES:
                errs.append(f"{pw}: unknown device {cfg['device']} (known: {', '.join(DEVICES)})")
            svc = cfg.get("service", "none")
            if svc != "none" and svc not in SERVICES:
                errs.append(f"{pw}: service {svc} not supported yet (supported: {', '.join(SERVICES)}, none)")
            if cfg.get("device") in DEVICES and DEVICES[cfg["device"]].get("needs_bed"):
                bed = cfg.get("bed")
                if not isinstance(bed, int) or not 1 <= bed <= pc.get("count", 10):
                    errs.append(f"{pw}: {cfg['device']} needs bed: <1..{pc.get('count', 10)}>")
            cons = cfg.get("consumer", "none")
            if cons not in CONSUMERS:
                errs.append(f"{pw}: consumer {cons} unknown (known: {', '.join(CONSUMERS)})")
            elif cons in ("shared", "integration") and (svc != "tcp" or not cfg.get("device")):
                errs.append(f"{pw}: consumer {cons} needs service tcp and a device")
            elif cons == "integration" and (site.get("integration") is None
                                            or DEVICES.get(cfg.get("device"), {}).get("consumer") != "hl7"):
                errs.append(f"{pw}: consumer integration needs the integration block and an HL7 device")
            if len(str(cfg.get("label", ""))) > 64:
                errs.append(f"{pw}: label longer than 64 characters")
    if not names:
        errs.append("digis: at least one Digi required")
    ixs = site.get("integration")
    if ixs is not None and (ixs or {}).get("software", "mirth-4.4.0") not in ENGINES:
        errs.append(f"integration.software: one of {', '.join(ENGINES)}")
    eg = site.get("egress") or {}
    exposed = names | ({"pacs"} if site.get("pacs") is not None else set()) \
        | ({"oie"} if site.get("integration") is not None else set())
    for k in eg:
        if k == "via":
            errs.append("egress.via: removed; egress leaves through the tunnel when exposure.mode is "
                        "wireguard, directly otherwise")
        elif k not in EGRESS_DEFAULTS:
            errs.append(f"egress.{k}: unknown key (known: {', '.join(EGRESS_DEFAULTS)})")
    rs = site.get("reset") or {}
    resettable = names | ({"pacs"} if site.get("pacs") is not None else set()) \
        | ({"oie"} if site.get("integration") is not None else set())
    for k in rs:
        if k not in RESET_DEFAULTS:
            errs.append(f"reset.{k}: unknown key (known: {', '.join(RESET_DEFAULTS)})")
    if rs.get("time") is not None and not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", str(rs["time"])):
        errs.append("reset.time: HH:MM (24-hour)")
    for svc in (rs.get("services") or []):
        if svc not in resettable:
            errs.append(f"reset.services: {svc} not a resettable service (one of {', '.join(sorted(resettable))})")
    errs += validate_exposure(site)
    ob = site.get("observer") or {}
    for k in ob:
        if k not in OBSERVER_DEFAULTS:
            errs.append(f"observer.{k}: unknown key (known: {', '.join(OBSERVER_DEFAULTS)})")
    try:
        for x in ob.get("internal_sources") or []:
            ipaddress.ip_network(str(x), strict=False)
    except ValueError:
        errs.append("observer.internal_sources: list of IPv4 addresses or CIDR ranges")
    for k, lo, hi in (("pcap_ring_mb", 128, 1000000), ("pcap_file_mb", 8, 1024), ("zeek_retention_days", 1, 3650)):
        v = ob.get(k, OBSERVER_DEFAULTS[k])
        if not isinstance(v, int) or not lo <= v <= hi:
            errs.append(f"observer.{k}: integer between {lo} and {hi}")
    gf = site.get("grafana") or {}
    for k in gf:
        if k not in GRAFANA_DEFAULTS:
            errs.append(f"grafana.{k}: unknown key (known: {', '.join(GRAFANA_DEFAULTS)})")
    try:
        ipaddress.ip_address(str(gf.get("listen", "127.0.0.1")))
    except ValueError:
        errs.append("grafana.listen: an IP address of this machine (loopback, or the management VPN address)")
    if not isinstance(gf.get("port", 3000), int) or not 1024 <= gf.get("port", 3000) <= 65535:
        errs.append("grafana.port: 1024-65535")
    if ob.get("pcap_ring_mb", 10240) < 2 * ob.get("pcap_file_mb", 64):
        errs.append("observer.pcap_ring_mb: at least two pcap files (2 x pcap_file_mb)")
    for n in eg.get("allow_from") or []:
        if n not in exposed:
            errs.append(f"egress.allow_from: {n} is not an exposed service ({', '.join(sorted(exposed))})")
    ds = eg.get("dns_servers", EGRESS_DEFAULTS["dns_servers"])
    try:
        if not (isinstance(ds, list) and 1 <= len(ds) <= 3
                and all(ipaddress.ip_address(str(x)).is_global for x in ds)):
            raise ValueError
    except ValueError:
        errs.append("egress.dns_servers: 1-3 public IPv4 resolvers (private ones are always blocked)")
    for pr in eg.get("protocols", EGRESS_DEFAULTS["protocols"]) or []:
        if pr not in EGRESS_PROTOCOLS:
            errs.append(f"egress.protocols: {pr} unknown (known: {', '.join(EGRESS_PROTOCOLS)})")
    for k in ("new_connections_per_hour", "dns_per_hour", "bandwidth_kbit", "daily_volume_mb",
              "blocked_attempts_per_hour"):
        v = eg.get(k, EGRESS_DEFAULTS[k])
        if not isinstance(v, int) or not 1 <= v <= 100000:
            errs.append(f"egress.{k}: integer between 1 and 100000")
    px = site.get("pacs")
    if px is not None:
        ports = px.get("dicom_ports", [104, 11112])
        if not (isinstance(ports, list) and 1 <= len(ports) <= 3
                and all(isinstance(x, int) and 0 < x < 65536 for x in ports)):
            errs.append("pacs.dicom_ports: list of 1-3 TCP ports (more than 3 DICOM ports is a "
                        "known honeypot signal, Yaben et al.)")
        if not re.fullmatch(r"[A-Z0-9_ ]{1,16}", str(px.get("aet", "PACS"))):
            errs.append("pacs.aet: 1-16 characters, uppercase letters, digits, '_' or space")
    return errs


def validate_exposure(site):
    errs = []
    ex = site.get("exposure") or {}
    mode = ex.get("mode", "local")
    if mode not in EXPOSURE_MODES:
        return [f"exposure.mode: one of {', '.join(EXPOSURE_MODES)}"]
    for k in ex:
        if k not in ("mode", "wireguard"):
            errs.append(f"exposure.{k}: unknown key (known: mode, wireguard)")
    if mode != "wireguard":
        return errs
    if (site.get("host") or {}).get("bind"):
        errs.append("host.bind: not used with exposure.mode wireguard (ports are published on the "
                    "tunnel address); remove it")
    wg = ex.get("wireguard") or {}
    peer = wg.get("peer") or {}
    try:
        a = ipaddress.ip_interface(str(wg.get("address", "")))
        if a.version != 4 or not a.ip.is_private:
            raise ValueError
    except ValueError:
        errs.append("exposure.wireguard.address: the host's private IPv4 address in the tunnel, e.g. 10.66.0.2/32")
    kf = os.path.expanduser(str(wg.get("private_key_file", "")))
    if not wg.get("private_key_file"):
        errs.append("exposure.wireguard.private_key_file: path of the private key (outside the repository; "
                    "the key itself never goes in the site file)")
    elif not os.path.isfile(kf):
        errs.append(f"exposure.wireguard.private_key_file: {kf} not found on this machine")
    elif os.stat(kf).st_mode & 0o077:
        errs.append(f"exposure.wireguard.private_key_file: {kf} is readable by others (chmod 600)")
    if not re.fullmatch(WG_KEY_RE, str(peer.get("public_key", ""))):
        errs.append("exposure.wireguard.peer.public_key: the VPS's WireGuard public key (44 characters, base64)")
    if not re.fullmatch(r"[A-Za-z0-9.-]+:\d{1,5}", str(peer.get("endpoint", ""))):
        errs.append("exposure.wireguard.peer.endpoint: host:port of the VPS, e.g. vps.example.net:51820")
    ka = peer.get("keepalive", 25)
    if not isinstance(ka, int) or not 0 <= ka <= 300:
        errs.append("exposure.wireguard.peer.keepalive: seconds, 0-300 (25 behind NAT)")
    mtu = wg.get("mtu", 1420)
    if not isinstance(mtu, int) or not 1280 <= mtu <= 1500:
        errs.append("exposure.wireguard.mtu: 1280-1500")
    return errs


def accns_for(d, syslog=None):
    """Only the settings that differ from the firmware defaults, as "save" writes them.
    syslog: remote syslog server (the unit's gateway, where the container records the
    guest's log for the observer), as a hospital's central log server would be."""
    cfg = {"schema": {"version": DIGI_SCHEMA_VERSION}}
    if syslog:
        cfg["system"] = {"log": {"remote": [{"server": syslog}]}}
    if d.get("admin_shell"):
        cfg["auth"] = {"group": {"admin": {"acl": {"shell": {"enable": True}}}}}
    serial = {}
    for p, pc in sorted((d.get("ports") or {}).items()):
        pc = pc or {}
        entry = {}
        if pc.get("label"):
            entry["label"] = str(pc["label"])
        if pc.get("service") == "tcp":
            entry["service"] = {"tcp": {"conn_type": "tcp", "enable": True}}
        if pc.get("consumer") in ("shared", "integration"):
            entry["port_sharing"] = True
        if pc.get("device") in DEVICES:
            # the Digi port must match the device's line speed (factory default 9600)
            baud = int(DEVICES[pc["device"]]["line"].split()[0])
            if baud != 9600:
                entry["baudrate"] = str(baud)        # the firmware stores it as a string
        if entry:
            serial[f"port{p}"] = entry
    if serial:
        cfg["serial"] = serial
    return cfg


def q(s):
    return shlex.quote(str(s))


def generate(site, outdir):
    """Write the site directory: docker-compose.yml, per-unit files and the wrapper scripts.

    Services of the generated compose project (name mh-<site>):
      <name>                 one emulated Digi (image mh-digi): QEMU with a tap interface,
                             DHCP and DNAT inside the container; no outbound traffic
      <name>-portN           the clinical-device simulator on serial port N (image mh-sims),
                             attached to QEMU through a Unix socket in <name>/sim
      <name>-portN-consumer  the simulated legitimate consumer of that port
      pacs, pacs-load        Orthanc and a one-shot job loading the synthetic studies
      oie, oie-load          Open Integration Engine and a one-shot job loading its channels
      tunnel                 (exposure.mode wireguard) the WireGuard interface to the VPS
      firewall               egress policy and, with the tunnel, its routing and inbound rules
    Host ports are published on host.bind (default 127.0.0.1) or, behind the VPS forwarder,
    on the tunnel address; the VPS maps the public ports onto them (tunnel/forward.json).
    """
    seed = site.get("seed", site["site"])
    paths = {k: os.path.expanduser(v) for k, v in (site.get("paths") or {}).items()}
    for k in ("scripts", "simulators", "squashfs", "kernel"):
        if k not in paths:
            sys.exit(f"paths.{k} missing in the site file")
    ex = site.get("exposure") or {}
    exposure = ex.get("mode", "local")
    wgc = ex.get("wireguard") or {}
    if exposure == "wireguard":
        bind = str(ipaddress.ip_interface(wgc["address"]).ip)
    else:
        bind = (site.get("host") or {}).get("bind", "127.0.0.1")
    forward = []               # (public port, host port, service) the VPS forwards to the host
    root = os.path.abspath(os.path.join(outdir, site["site"]))
    here = os.path.dirname(os.path.abspath(__file__))
    os.makedirs(root, exist_ok=True)
    uid, gid = os.getuid(), os.getgid()
    project = f"mh-{site['site']}"
    lock = {"site": site["site"], "seed": seed, "compose_project": project, "digis": []}
    services, volumes, networks = {}, {}, {}
    oie_channels = []          # (name, digi service, guest tcp port) collected by the integration engine
    build, up, down, status = [], [], [], []
    sims_user = f"{uid}:{gid}"

    country = str(site.get("country", "ES")).upper()
    pcfg = site.get("patients") or {}
    loc = load_locale(country, os.path.expanduser(pcfg["names_file"]) if pcfg.get("names_file") else None)
    lock["country"] = country
    ward, patients, archive = make_patients(seed, pcfg, loc)
    for fname, data in (("patients.json", patients), ("archive.json", archive)):
        with open(os.path.join(root, fname), "w") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
    # Every patient ID is a honeytoken: it exists nowhere but in this site.
    lock["honeytokens"] = [{"type": "patient-id", "value": p["id"],
                            "name": f"{p['family']}^{p['given']}",
                            "group": "icu" if p["location"] else "archive",
                            "location": p["location"] or None}
                           for p in patients + archive]
    # paths as seen inside the mh-sims containers (the site directory is mounted at /site)
    ctx = {"patients": "/site/patients.json", "ward": ward}

    # The emulated units' own LAN, visible from outside in a few places (e.g. the HTTP
    # redirect): a plausible hospital subnet per site, not a fixed default.
    r = rng_for(seed, "lan")
    lan = f"10.{r.randrange(16, 250)}.{r.randrange(0, 250)}"
    lan_hosts = r.sample(range(11, 250), len(site["digis"]))
    lock["lan"] = {"subnet": f"{lan}.0/24", "gateway": f"{lan}.1"}

    eg = {**EGRESS_DEFAULTS, **(site.get("egress") or {})}
    egress_allow = set(eg["allow_from"] or [])
    tag = hashlib.sha256(project.encode()).hexdigest()[:4]
    via = f"mh{tag}wg" if exposure == "wireguard" else "direct"
    edge = []                  # (service, bridge) of every exposed service, for the firewall

    def edge_net(svc):
        bridge = f"mh{tag}e{len(edge)}"
        edge.append((svc, bridge))
        networks[f"{svc}-edge"] = {"driver_opts": {"com.docker.network.bridge.name": bridge}}
        return f"{svc}-edge"

    def after_fw():
        # exposed services start only once the egress rules are in place and the capture runs
        return {"firewall": {"condition": "service_healthy"}, "observer": {"condition": "service_healthy"}}

    build += [
        "echo '== images'",
        f"sh {q(here)}/docker/firewall/build-firewall-image.sh",
        f"sh {q(here)}/docker/observer/build-observer-image.sh",
        f"sh {q(here)}/docker/digi/build-digi-image.sh {q(paths['scripts'])}",
        f"sh {q(here)}/docker/sims/build-sims-image.sh {q(paths['simulators'])} {q(here)}",
    ]

    px = site.get("pacs")
    if px is not None:
        r = rng_for(seed, "pacs")
        user = px.get("web_user", "admin")
        pw = str(px.get("web_password") or "".join(r.choice(string.ascii_letters + string.digits)
                                                      for _ in range(12)))
        dports = px.get("dicom_ports", [104, 11112])
        web = int(px.get("web_port", 8042))
        volume = f"{project}-pacs-db"
        allow = px.get("allow_anyone", True)
        viewer = px.get("viewer", "stone")       # web viewer, as most real installations have
        os.makedirs(os.path.join(root, "pacs"), exist_ok=True)
        conf = {
            "Name": px.get("name", "PACS"),
            "DicomAet": px.get("aet", "PACS"),
            "DicomPort": 4242, "HttpPort": 8042,
            "RemoteAccessAllowed": True,
            "AuthenticationEnabled": True,
            "RegisteredUsers": {user: pw},
            # the usual misconfiguration of exposed PACS: any AE may query, retrieve and store
            "DicomCheckCalledAet": False,
            "DicomAlwaysAllowEcho": True,
            "DicomAlwaysAllowFind": bool(allow), "DicomAlwaysAllowGet": bool(allow),
            "DicomAlwaysAllowStore": bool(allow),
            "MaximumStorageSize": 2000,          # MB; visitors may upload
            # records DICOM requests (C-FIND, worklist, C-STORE) for the collector
            "LuaScripts": ["/etc/orthanc/mh-events.lua"],
        }
        # CVE-2023-33466 (authenticated arbitrary file overwrite -> RCE). Orthanc disabled this REST route
        # by default in 1.12.0; the Debian/Ubuntu package still ships it enabled, so an up-to-date but
        # package-installed Orthanc is a realistic vulnerable host. Exposed on purpose,
        # contained by the egress firewall and the periodic reset.
        if px.get("vulnerable", True):
            conf["RestApiWriteToFileSystemEnabled"] = True
        shutil.copy(os.path.join(here, "templates", "orthanc_events.lua"), os.path.join(root, "pacs", "mh-events.lua"))
        os.makedirs(os.path.join(root, "pacs", "logs"), exist_ok=True)
        with open(os.path.join(root, "pacs", "orthanc.json"), "w") as f:
            json.dump(conf, f, indent=2)
            f.write("\n")
        lock["pacs"] = {"software": "Orthanc 1.13.1", "image": ORTHANC_IMAGE, "aet": conf["DicomAet"],
                        "name": conf["Name"], "dicom_ports": dports, "web_port": web,
                        "web_user": user, "web_password": pw, "service": "pacs",
                        "vulnerable": ["CVE-2023-33466"] if px.get("vulnerable", True) else [],
                        "studies": "pacs/dcm/studies.json (accession numbers and study UIDs, "
                                   "also honeytokens; written by build.sh)"}
        env = {}
        if viewer == "stone":
            env = {"DICOM_WEB_PLUGIN_ENABLED": "true", "STONE_WEB_VIEWER_PLUGIN_ENABLED": "true"}
        # Orthanc runs as root: the official image's entrypoint installs the plugins (Stone viewer,
        # DICOMweb, ...) into a root-owned directory at start-up, so a non-root user cannot boot it.
        # Containment comes from dropping all capabilities and the nightly reset, not from the uid.
        services["pacs"] = {
            "image": ORTHANC_IMAGE, "restart": "unless-stopped", "environment": env,
            "volumes": [f"{volume}:/var/lib/orthanc/db", "./pacs/orthanc.json:/etc/orthanc/orthanc.json:ro",
                        "./pacs/mh-events.lua:/etc/orthanc/mh-events.lua:ro", "./pacs/logs:/var/log/mh"],
            "ports": [f"{bind}:{dp}:4242" for dp in dports] + [f"{bind}:{web}:8042"],
            "networks": [edge_net("pacs"), "pacs-admin"], "depends_on": after_fw(),
            **harden("768m", drop_caps=False),
        }
        forward += [(dp, dp, 4242, "pacs", "dicom") for dp in dports] + [(web, web, 8042, "pacs", "http")]
        networks["pacs-admin"] = {"internal": True}
        services["pacs-load"] = {
            "image": "mh-sims:1", "restart": "no", "user": sims_user, "depends_on": ["pacs"],
            "volumes": ["./pacs/dcm:/dcm:ro"], "networks": ["pacs-admin"],
            "command": ["python", "pacs_load.py", "--url", "http://pacs:8042", "--user", user,
                        "--password", pw, "/dcm"],
        }
        volumes[volume] = {"name": volume}
        build += [
            "echo '== PACS: synthetic studies'",
            "rm -rf pacs/dcm",
            f"docker run --rm --user {sims_user} -v \"$PWD\":/site mh-sims:1 python dicom_studies.py "
            f"/site/patients.json /site/pacs/dcm --seed {q(seed)} "
            + ("--archive /site/archive.json " if archive else "") +
            f"--institution {q(px.get('institution', 'HOSPITAL'))} --issuer {q(px.get('issuer', 'HOSP'))}",
            f"docker volume rm {volume} >/dev/null 2>&1 || true      # fresh PACS database",
        ]
        status += [
            "echo '== PACS'",
            f"if curl -sf -u {q(user + ':' + pw)} http://{loopback(bind)}:{web}/statistics -o /tmp/.mh-pacs-stat 2>/dev/null; then",
            "  echo \"  Orthanc up: $(python3 -c 'import json; d=json.load(open(\"/tmp/.mh-pacs-stat\")); "
            "print(d[\"CountPatients\"], \"patients,\", d[\"CountStudies\"], \"studies\")')\"",
            "else echo '  Orthanc not answering'; fi",
        ]

    for i, d in enumerate(site["digis"]):
        name = d["name"]
        svc = name                  # compose service = the unit name in the site file
        ddir = os.path.join(root, name)
        os.makedirs(ddir, exist_ok=True)
        ident = digi_identity(seed, name, d.get("identity"))
        with open(os.path.join(ddir, "identity.env"), "w") as f:
            f.writelines(f"{k}={q(v)}\n" for k, v in ident.items())
        accns = accns_for(d, syslog=f"{lan}.1")
        with open(os.path.join(ddir, "accns.json"), "w") as f:
            json.dump(accns, f, indent=4, sort_keys=True)
            f.write("\n")

        off = i * HOST_PORT_STEP
        host = {"console": 4440 + off, "http": 8080 + off, "https": 8443 + off, "ssh": 8022 + off}
        ports, sims = [], []
        for p, pc in sorted((d.get("ports") or {}).items()):
            pc = pc or {}
            entry = {"port": p, "label": pc.get("label"), "service": pc.get("service", "none"),
                     "consumer": pc.get("consumer", "none")}
            if entry["service"] == "tcp":
                entry["guest_tcp"] = SERIAL_TCP_BASE + p - 1
                entry["host_tcp"] = entry["guest_tcp"] + off
            if pc.get("device"):
                dev = DEVICES[pc["device"]]
                r = rng_for(seed, name, f"port{p}", "device")
                entry["device"] = {
                    "type": pc["device"],
                    "serial": str(pc.get("device_serial") or dev["serial"](r)),
                    "seed": r.randrange(2**31),
                    "line": dev["line"],
                }
                if pc.get("bed"):
                    entry["device"]["bed"] = f"{ward}^{int(pc['bed']):02d}"
                sims.append((p, dev, entry["device"]))
            ports.append(entry)
        guest_ip = f"{lan}.{lan_hosts[i]}"
        tcp_guest = [22, 80, 443] + [e["guest_tcp"] for e in ports if "guest_tcp" in e]
        lock["digis"].append({"name": name, "service": svc, "identity": ident, "lan_ip": guest_ip,
                              "host_ports": host, "ports": ports, "accns": accns})

        services[svc] = {
            "image": "mh-digi:1", "restart": "unless-stopped", "command": ["run"],
            "cap_add": ["NET_ADMIN"], "devices": ["/dev/net/tun:/dev/net/tun"],
            "sysctls": {"net.ipv4.ip_forward": "1"},
            "environment": {"HOST_UID": str(uid), "HOST_GID": str(gid),
                            "GUEST_IP": guest_ip, "GUEST_GW": f"{lan}.1", "GUEST_MASK": "255.255.255.0",
                            "GUEST_TCP_PORTS": ",".join(map(str, tcp_guest)),
                            "GUEST_EGRESS": "1" if name in egress_allow else "0"},
            "volumes": [f"./{name}:/unit", f"{paths['kernel']}:/fw/Image:ro"],
            # the QEMU console is for us only: always loopback, never forwarded
            "ports": [f"{bind}:{host['ssh']}:22", f"{bind}:{host['http']}:80",
                      f"{bind}:{host['https']}:443", f"127.0.0.1:{host['console']}:4440"]
                     + [f"{bind}:{e['host_tcp']}:{e['guest_tcp']}" for e in ports if "host_tcp" in e],
            "stop_grace_period": "5s",
            "networks": [edge_net(svc), f"{svc}-serial"], "depends_on": after_fw(),
        }
        forward += [(22, host["ssh"], 22, svc, "ssh"), (80, host["http"], 80, svc, "http"),
                    (443, host["https"], 443, svc, "https")] \
            + [(e["guest_tcp"], e["host_tcp"], e["guest_tcp"], svc, "serial") for e in ports if "host_tcp" in e]
        networks[f"{svc}-serial"] = {"internal": True}
        sims_mounts = [".:/site:ro", f"./{name}/sim:/sim", f"./{name}/logs:/logs"]
        for p, dev, dv in sims:
            services[f"{svc}-port{p}"] = {
                "image": "mh-sims:1", "restart": "unless-stopped", "user": sims_user,
                "depends_on": [svc], "volumes": sims_mounts, "network_mode": "none",
                "command": ["python", f"simulators/{dev['sim']}", "--socket", f"/sim/port{p}.sock",
                            "--serial", dv["serial"], "--seed", str(dv["seed"]), "--port-name", f"port{p}",
                            "--log", f"/logs/port{p}.jsonl"]
                           + [str(a) for a in dev["args"](ctx, (d.get("ports") or {})[p] or {})],
            }
        for e in ports:
            if e["consumer"] == "integration":
                oie_channels.append((f"{e.get('label') or 'port' + str(e['port'])} HL7", svc, e["guest_tcp"]))
            elif e["consumer"] == "shared":
                mode = DEVICES[e["device"]["type"]]["consumer"]
                services[f"{svc}-port{e['port']}-consumer"] = {
                    "image": "mh-sims:1", "restart": "unless-stopped", "user": sims_user,
                    "depends_on": [svc], "volumes": sims_mounts, "networks": [f"{svc}-serial"],
                    "command": ["python", "simulators/phantom_consumer.py", "--tcp", f"{svc}:{e['guest_tcp']}",
                                "--mode", mode, "--port-name", f"port{e['port']}",
                                "--log", f"/logs/port{e['port']}.consumer.jsonl"],
                }

        build += [
            f"echo '== {name}: identity flash and eMMC with configuration'",
            f"docker run --rm -e HOST_UID={uid} -e HOST_GID={gid} -v \"$PWD\"/{name}:/unit "
            f"-v {q(paths['squashfs'])}:/fw/rootfs.squashfs:ro mh-digi:1 build",
        ]
        up += [
            # every run starts with fresh logs; earlier ones are kept with their start time
            f"if [ -d {name}/logs ] && [ -n \"$(ls -A {name}/logs)\" ]; then "
            f"mv {name}/logs {name}/logs-$(date -r {name}/logs +%Y%m%d-%H%M%S); fi",
            f"mkdir -p {name}/sim {name}/logs",
            f"[ -f {name}/sd.img ] || {{ echo 'run build.sh first'; exit 1; }}",
        ]
        target = loopback(bind)
        status += [
            f"echo '== {name}'",
            f"if [ \"$(docker compose ps -q {svc} 2>/dev/null)\" ]; then",
            f"  echo \"  container up since $(docker inspect -f '{{{{.State.StartedAt}}}}' $(docker compose ps -q {svc}) | cut -c1-19)\"",
            f"  digi {target} {host['ssh']}",
            "else",
            "  DIGI_UP=0; echo '  container not running'",
            "fi",
        ]
        for e in ports:
            if "host_tcp" in e:
                if e["consumer"] == "integration":
                    status.append(f"echo '  port{e['port']} {e.get('label') or ''} (tcp {e['host_tcp']}): "
                                  f"collected by the integration engine (see its channel below)'")
                    continue
                clog = f"{name}/logs/port{e['port']}.consumer.jsonl" if e["consumer"] == "shared" else ""
                status.append(f"port 'port{e['port']} {e.get('label') or ''}' {e['host_tcp']} {q(clog) if clog else chr(39)*2}")

    ix = site.get("integration")
    if ix is not None:
        os.makedirs(os.path.join(root, "oie"), exist_ok=True)
        r = rng_for(seed, "integration")
        oie_pw = str(ix.get("admin_password") or "".join(r.choice(string.ascii_letters + string.digits)
                                                         for _ in range(16)))   # policy: >= 15 characters
        lhttps = int(ix.get("local_https", 9443))
        eng = ENGINES[ix.get("software", "mirth-4.4.0")]
        home, image = eng["home"], eng["image"]
        volume = f"{project}-oie-appdata"
        sys.path.insert(0, here)
        import oie_channel
        files = []
        for k, (cname, host, port) in enumerate(oie_channels):
            cid = str(uuid.UUID(int=rng_for(seed, "oie-channel", cname).getrandbits(128), version=4))
            fname = f"channel{k + 1}.xml"
            with open(os.path.join(root, "oie", fname), "w") as f:
                f.write(oie_channel.build(cname, host, port, cid))
            files.append(f"/oie/{fname}")
        lock["integration"] = {"software": eng["name"], "image": image,
                               "public_https": int(ix.get("web_port", 8443)), "local_https": lhttps,
                               "admin_user": "admin", "admin_password": oie_pw, "service": "oie",
                               "channels": [{"name": n, "connects_to": f"{h}:{p}"} for n, h, p in oie_channels]}
        services["oie"] = {
            "image": image, "restart": "unless-stopped",
            **({"entrypoint": eng["entrypoint"]} if eng.get("entrypoint") else {}),
            **({"extra_hosts": eng["extra_hosts"]} if eng.get("extra_hosts") else {}),
            "volumes": [f"./oie/mirth.properties:{home}/conf/mirth.properties", f"{volume}:{home}/appdata"],
            "ports": [f"{bind}:{lhttps}:{lhttps}"],
            "networks": [edge_net("oie"), "oie-admin"] + sorted({f"{h}-serial" for _, h, _ in oie_channels}),
            "depends_on": after_fw(),
            **harden("768m"),
        }
        forward.append((int(ix.get("web_port", 8443)), lhttps, lhttps, "oie", "https"))
        networks["oie-admin"] = {"internal": True}
        services["oie-load"] = {
            "image": "mh-sims:1", "restart": "no", "user": sims_user, "depends_on": ["oie"],
            "volumes": ["./oie:/oie:ro"], "networks": ["oie-admin"],
            "command": ["python", "oie_admin.py", "load", "--url", f"https://oie:{lhttps}",
                        "--password", oie_pw]
                       + (["--initial-password", eng["initial_password"]] if eng["initial_password"] else [])
                       + files,
        }
        volumes[volume] = {"name": volume}
        props = "oie/mirth.properties"
        build += [
            "echo '== integration engine: image and configuration'",
        ] + ([f"sh {q(here)}/{eng['build']}"] if eng["build"] else [f"docker pull -q {image} >/dev/null"]) + [
            f"docker run --rm --entrypoint cat {image} {home}/conf/mirth.properties > {props}",
            f"sed -i -e 's/^server.initialadminpassword = .*/server.initialadminpassword = {oie_pw}/' "
            f"-e 's/^https.port = .*/https.port = {lhttps}/' "
            f"-e 's/^http.host = .*/http.host = 0.0.0.0/' -e 's/^https.host = .*/https.host = 0.0.0.0/' {props}",
            f"chmod 666 {props}   # the engine runs as its own uid and rewrites this file at startup",
            f"docker volume rm {volume} >/dev/null 2>&1 || true      # fresh engine database",
        ]
        status += ["echo '== integration engine'",
                   f"docker compose run --rm --no-deps oie-load python oie_admin.py status "
                   f"--url https://oie:{lhttps} --password {q(oie_pw)} 2>/dev/null || echo '  engine not answering'"]

    # Egress firewall: writes the host's rules for the edge bridges before any exposed
    # service starts (they depend on its healthcheck) and then watches the counters.
    os.makedirs(os.path.join(root, "firewall"), exist_ok=True)
    policy = {"site": site["site"], "chain": f"MH-{tag}", "tag": tag, "via": via,
              "tunnel_address": bind if exposure == "wireguard" else None,
              "protocols": list(eg["protocols"] or []),
              "limits": {k: eg[k] for k in ("new_connections_per_hour", "dns_per_hour", "bandwidth_kbit",
                                            "daily_volume_mb", "kill_switch", "blocked_attempts_per_hour")},
              "services": [{"name": n, "index": i, "bridge": b, "mark": f"0x4d{i + 1:02x}", "egress": n in egress_allow}
                           for i, (n, b) in enumerate(edge)]}
    with open(os.path.join(root, "firewall", "policy.json"), "w") as f:
        json.dump(policy, f, indent=2)
        f.write("\n")
    lock["egress"] = {"via": via, "dns_servers": [str(x) for x in eg["dns_servers"]], "allow_from": sorted(egress_allow), "protocols": policy["protocols"],
                      "limits": policy["limits"], "chain": policy["chain"],
                      "bridges": {n: b for n, b in edge},
                      "always_blocked": "private, loopback, link-local, CGN and multicast ranges"}
    fw = {"image": "mh-fw:1", "restart": "unless-stopped", "network_mode": "host",
          "cap_add": ["NET_ADMIN", "NET_RAW"], "volumes": ["./firewall:/site/firewall"],
          "stop_grace_period": "2s"}
    front = {"firewall": fw}

    # Exposure. Public port -> host port map for the VPS forwarder (one public port per
    # service; a second Digi keeps its host ports as public ports).
    used, fwd = set(), []
    for pub, hp, cp, svc, kind in forward:
        pub = pub if pub not in used else hp
        used.add(pub)
        fwd.append({"public": pub, "host": hp, "container": cp, "service": svc, "kind": kind})
    lock["exposure"] = {"mode": exposure, "bind": bind, "forward": fwd}
    if exposure == "wireguard":
        peer = wgc["peer"]
        os.makedirs(os.path.join(root, "tunnel"), exist_ok=True)
        with open(os.path.join(root, "tunnel", "forward.json"), "w") as f:
            json.dump({"pi_address": bind, "ports": fwd}, f, indent=2)
            f.write("\n")
        lock["exposure"].update({"interface": via, "address": str(wgc["address"]),
                                 "peer_public_key": peer["public_key"], "endpoint": peer["endpoint"],
                                 "private_key_file": os.path.expanduser(str(wgc["private_key_file"]))})
        # WireGuard interface in the host namespace; no routes of its own (only the honeypot
        # subnets use it, through the firewall's policy routing), so the host itself keeps
        # using its local uplink. The key file is mounted read-only, never copied.
        front = {"tunnel": {
            "image": "mh-fw:1", "restart": "unless-stopped", "network_mode": "host",
            "cap_add": ["NET_ADMIN"], "entrypoint": ["sh", "/opt/mh/mh_tunnel.sh"],
            "environment": {"WG_IF": via, "WG_ADDRESS": str(wgc["address"]),
                            "WG_PEER_KEY": peer["public_key"], "WG_ENDPOINT": peer["endpoint"],
                            "WG_KEEPALIVE": str(peer.get("keepalive", 25)), "WG_MTU": str(wgc.get("mtu", 1420))},
            "volumes": [f"{lock['exposure']['private_key_file']}:/run/mh/wg.key:ro", "./tunnel:/site/tunnel"],
            "stop_grace_period": "2s"}, **front}
        fw["depends_on"] = {"tunnel": {"condition": "service_healthy"}}
        status += ["echo '== tunnel to the VPS forwarder'",
                   "python3 - <<'PY' 2>/dev/null || echo '  tunnel state not available (is the tunnel service running?)'\n"
                   "import json, time\n"
                   "s = json.load(open('tunnel/state.json'))\n"
                   "hs = s['latest_handshake']\n"
                   "age = f'{int(time.time()) - hs} s ago' if hs else 'never'\n"
                   "print(f\"  {s['interface']} {s['address']} -> {s['endpoint']}: last handshake {age}, \"\n"
                   "      f\"rx {s['rx_bytes'] // 1024} KiB, tx {s['tx_bytes'] // 1024} KiB (state of {s['ts']})\")\n"
                   "PY"]
    # Observer: one capture interface for the whole site (see docker/observer/mh_capture.sh).
    ob = {**OBSERVER_DEFAULTS, **(site.get("observer") or {})}
    os.makedirs(os.path.join(root, "observer"), exist_ok=True)
    obs = {"site": site["site"], "mode": "tunnel" if exposure == "wireguard" else "mirror",
           "interface": via if exposure == "wireguard" else f"mh{tag}mon",
           "mirror_bridges": [] if exposure == "wireguard" else [b for _, b in edge],
           "pcap_file_mb": ob["pcap_file_mb"], "pcap_files": max(2, ob["pcap_ring_mb"] // ob["pcap_file_mb"]),
           "zeek_retention_days": ob["zeek_retention_days"],
           "internal_sources": [str(x) for x in ob["internal_sources"] or []],
           "services": {n: {"bridge": b} for n, b in edge}, "ports": fwd,
           "tunnel_address": bind if exposure == "wireguard" else None}
    with open(os.path.join(root, "observer", "observer.json"), "w") as f:
        json.dump(obs, f, indent=2)
        f.write("\n")
    lock["observer"] = {"capture_interface": obs["interface"], "mode": obs["mode"],
                        "pcap_ring_mb": ob["pcap_ring_mb"], "pcap_file_mb": ob["pcap_file_mb"],
                        "zeek_retention_days": ob["zeek_retention_days"]}
    front["observer"] = {
        "image": "mh-observer:1", "restart": "unless-stopped", "network_mode": "host",
        "cap_add": ["NET_ADMIN", "NET_RAW"], "environment": {"HOST_UID": str(uid), "HOST_GID": str(gid)},
        "volumes": ["./observer:/site/observer"], "stop_grace_period": "5s",
        "depends_on": {"firewall": {"condition": "service_healthy"}}}
    # Collector: normalises the observer's logs into observer/events.db (SQLite), read by
    # Grafana. It reads files (the site, read-only) and writes the database; its only network
    # is the engine's internal one, to read the engine's audit events (none without engine).
    front["collector"] = {
        "image": "mh-collector:1", "restart": "unless-stopped",
        "user": sims_user, "volumes": [".:/site:ro", "./observer:/site/observer"],
        "stop_grace_period": "5s", "depends_on": {"observer": {"condition": "service_healthy"}}}
    if "integration" in lock:
        front["collector"]["networks"] = ["oie-admin"]
    else:
        front["collector"]["network_mode"] = "none"
    build.append(f"sh {q(here)}/docker/collector/build-collector-image.sh {q(here)}")

    # Grafana: host network, bound only to the management address (never the tunnel or the
    # edge networks); login required; no outbound calls (updates, news, gravatar, analytics).
    gf = {**GRAFANA_DEFAULTS, **(site.get("grafana") or {})}
    rg = rng_for(seed, "grafana")
    gpw = "".join(rg.choice(string.ascii_letters + string.digits) for _ in range(16))
    gdir = os.path.join(root, "grafana")
    for sub in ("data", "provisioning/datasources", "provisioning/dashboards/mh", "provisioning/plugins",
                "provisioning/alerting"):
        os.makedirs(os.path.join(gdir, sub), exist_ok=True)
    with open(os.path.join(gdir, "provisioning", "datasources", "events.yaml"), "w") as f:
        yaml.safe_dump({"apiVersion": 1, "datasources": [{
            "name": "events", "uid": "mh-events", "type": "frser-sqlite-datasource", "access": "proxy",
            "isDefault": True, "editable": False, "jsonData": {"path": "/site/observer/events.db"}}]}, f, sort_keys=False)
    with open(os.path.join(gdir, "provisioning", "dashboards", "mh.yaml"), "w") as f:
        yaml.safe_dump({"apiVersion": 1, "providers": [{
            "name": "medical-honeypot", "folder": "Medical honeypot", "type": "file", "allowUiUpdates": False,
            "options": {"path": "/etc/grafana/provisioning/dashboards/mh"}}]}, f, sort_keys=False)
    sys.path.insert(0, here)
    import grafana_dashboards
    grafana_dashboards.write(os.path.join(gdir, "provisioning", "dashboards", "mh"), [n for n, _ in edge])
    lock["grafana"] = {"url": f"http://{gf['listen']}:{gf['port']}/", "user": "admin", "password": gpw}
    front["grafana"] = {
        "image": "mh-grafana:1", "restart": "unless-stopped", "network_mode": "host", "user": sims_user,
        "environment": {
            "GF_SERVER_HTTP_ADDR": str(gf["listen"]), "GF_SERVER_HTTP_PORT": str(gf["port"]),
            "GF_SECURITY_ADMIN_USER": "admin", "GF_SECURITY_ADMIN_PASSWORD": gpw,
            "GF_USERS_ALLOW_SIGN_UP": "false", "GF_AUTH_ANONYMOUS_ENABLED": "false",
            "GF_ANALYTICS_REPORTING_ENABLED": "false", "GF_ANALYTICS_CHECK_FOR_UPDATES": "false",
            "GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES": "false", "GF_NEWS_NEWS_FEED_ENABLED": "false",
            "GF_SECURITY_DISABLE_GRAVATAR": "true", "GF_PLUGINS_PLUGIN_ADMIN_ENABLED": "false",
            "GF_PLUGINS_PREINSTALL_DISABLED": "true",
            "GF_DASHBOARDS_DEFAULT_HOME_DASHBOARD_PATH": "/etc/grafana/provisioning/dashboards/mh/overview.json",
            "GF_LOG_MODE": "console", "GF_LOG_LEVEL": "warn"},
        "volumes": ["./grafana/data:/var/lib/grafana", "./grafana/provisioning:/etc/grafana/provisioning:ro",
                    "./observer:/site/observer"],
        "stop_grace_period": "5s", "depends_on": ["collector"]}
    build.append(f"sh {q(here)}/docker/grafana/build-grafana-image.sh")
    status += ["echo '== observer (capture)'",
               "python3 - <<'PY' 2>/dev/null || echo '  observer state not available yet (written every 10 min)'\n"
               "import json\n"
               "s = json.load(open('observer/state.json'))\n"
               "print(f\"  capture on {s['interface']} ({s['mode']}): pcap {s['pcap_bytes'] // 2**20} of \"\n"
               "      f\"{s['pcap_cap_bytes'] // 10**6} MB, Zeek logs {s['zeek_bytes'] // 2**20} MB, \"\n"
               "      f\"disk free {s['disk_free_bytes'] // 2**30} of {s['disk_bytes'] // 2**30} GB (state of {s['ts']})\")\n"
               "PY"]
    services = {**front, **services}
    status += ["echo '== egress firewall'",
               "python3 - <<'PY' 2>/dev/null || echo '  firewall state not available (is the firewall service running?)'\n"
               "import json\n"
               "s = json.load(open('firewall/state.json'))\n"
               "print(f\"  state of {s['ts']}, egress via {s['via']}\")\n"
               "for n, v in s['services'].items():\n"
               "    pol = 'egress allowed (limited)' if v['egress'] else 'no egress'\n"
               "    k = f\", KILLED: {v['killed']}\" if v['killed'] else ''\n"
               "    print(f\"  {n}: {pol}; allowed {v['allowed_connections']}, blocked {v['blocked_other']} \"\n"
               "          f\"+ {v['blocked_private']} private, {v['egress_bytes_today'] // 1024} KiB today{k}\")\n"
               "PY"]

    for n, _ in edge:           # see EGRESS_DEFAULTS: DNS through the firewall, not the host
        services[n]["dns"] = [str(x) for x in eg["dns_servers"]]
        # no search domain: Docker would copy the host's (its organisation), visible from inside the
        # container and sent to the resolvers, which gives the real location away
        services[n]["dns_search"] = ["."]
    compose = {"name": project, "services": services}
    if volumes:
        compose["volumes"] = volumes
    # Segmentation: each exposed service has its own edge network (the only one with published
    # ports and a route out); internal flows use internal networks (no route out); the serial
    # simulators have no network at all. Nothing else connects the services.
    compose["networks"] = networks
    with open(os.path.join(root, "docker-compose.yml"), "w") as f:
        f.write("# Generated by mhgen from the site file; do not edit, regenerate instead.\n")
        yaml.safe_dump(compose, f, sort_keys=False, default_flow_style=False, width=200)

    up += ["docker compose up -d --remove-orphans"]     # e.g. the tunnel after switching to local
    down += ["docker compose down --remove-orphans"]
    if exposure == "wireguard":
        # the tunnel service leaves its interface on stop (the firewall's routes use it while
        # the site runs); once the site is down it goes too. The firewall rules stay.
        down += [f"docker run --rm --network host --cap-add NET_ADMIN --entrypoint ip mh-fw:1 link del {via} 2>/dev/null || true"]

    # ----- nightly reset to a clean golden snapshot (reset: block) -----------------------------
    rs = {**RESET_DEFAULTS, **(site.get("reset") or {})}
    fx = {**RESET_DEFAULTS["forensics"], **(rs.get("forensics") or {})}
    # service -> how to snapshot/restore its clean state
    golden = {}
    if "pacs" in lock:
        golden["pacs"] = ("volume", f"{project}-pacs-db")
    if "integration" in lock:
        golden["oie"] = ("volume", f"{project}-oie-appdata")
    for d in lock["digis"]:
        golden[d["service"]] = ("dir", d["name"])
    reset_services = rs["services"] or list(golden)
    lock["reset"] = {"enabled": bool(rs["enabled"]), "time": rs["time"],
                     "services": reset_services, "forensics": fx}

    snap_lines, reset_cases = [], []
    for svc in reset_services:
        kind, ref = golden[svc]
        if kind == "volume":
            snap_lines.append(f"echo '  {svc}: volume {ref}'")
            snap_lines.append(
                f"docker run --rm -u 0:0 -v {ref}:/v:ro -v \"$PWD/golden\":/out --entrypoint tar "
                f"mh-sims:1 czf /out/{svc}.tar.gz -C /v .")
            reset_cases.append(
                f"    {svc}) docker compose stop {svc} >/dev/null 2>&1 || true; "
                f"docker run --rm -u 0:0 -v {ref}:/v -v \"$PWD/golden\":/in --entrypoint sh mh-sims:1 "
                f"-c 'find /v -mindepth 1 -delete; tar xzf /in/{svc}.tar.gz -C /v'; "
                f"docker compose up -d --force-recreate {svc} >/dev/null ;;")
        else:  # digi directory: snapshot the eMMC and boot flash images
            snap_lines.append(f"echo '  {svc}: {ref}/sd.img, bootflash.img'")
            snap_lines.append(f"mkdir -p golden/{ref}")
            snap_lines.append(f"cp -a {ref}/sd.img golden/{ref}/sd.img")
            snap_lines.append(f"[ -f {ref}/bootflash.img ] && cp -a {ref}/bootflash.img golden/{ref}/bootflash.img || true")
            reset_cases.append(
                f"    {svc}) docker compose stop {svc} >/dev/null 2>&1 || true; "
                # keep the infected eMMC (compressed) only when it differs from golden
                f"if ! cmp -s {ref}/sd.img golden/{ref}/sd.img; then gzip -c {ref}/sd.img > \"$out/sd.img.gz\"; "
                f"echo '    {svc}: eMMC changed, kept sd.img.gz'; fi; "
                f"cp -a golden/{ref}/sd.img {ref}/sd.img; "
                f"[ -f golden/{ref}/bootflash.img ] && cp -a golden/{ref}/bootflash.img {ref}/bootflash.img || true; "
                f"docker compose up -d --force-recreate {svc} >/dev/null ;;")

    # Clean docker-diff baseline per service: every start adds the same churn (Orthanc moves its
    # plugins into place, the kernel image, log and pid files, ...). reset.sh skips these paths so
    # the forensics copy keeps only the genuinely new files; the full diff.txt is always saved.
    baseline_lines = ["echo '  baselines (clean docker diff)'"]
    for svc in reset_services:
        baseline_lines.append(
            f"cid=$(docker compose ps -q {svc} 2>/dev/null || true); "
            f"[ -n \"$cid\" ] && docker diff \"$cid\" > golden/{svc}.baseline || "
            f"echo '    {svc}: not running, no baseline'")
    snapshot_body = [
        "# Save the current (clean) state of the vulnerable services as the golden snapshot.",
        "# Run this once, after build.sh/up.sh, with the site verified clean and loaded.",
        "mkdir -p golden",
        "echo '== golden snapshot'",
    ] + snap_lines + baseline_lines + ["echo 'golden snapshot written to ./golden'"]

    # reset.sh: forensics first (kept on the host), then restore golden and recreate.
    reset_body = [
        'PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"',
        'SERVICES="${*:-' + " ".join(reset_services) + '}"',
        'if [ ! -d golden ]; then echo "no golden/ snapshot; run ./snapshot.sh once on a clean site" >&2; exit 1; fi',
        'TS="forensics/$(date -u +%Y%m%dT%H%M%SZ)"',
        'mkdir -p "$TS"',
        f'MAXFILE={fx["max_file_mb"]}; MAXTOTAL={fx["max_total_mb"]}; MAXFILES={fx["max_files"]}',
        'echo "== reset $SERVICES  (forensics -> $TS)"',
        'for svc in $SERVICES; do',
        '  cid=$(docker compose ps -q "$svc" 2>/dev/null || true)',
        '  out="$TS/$svc"; mkdir -p "$out"',
        '  if [ -n "$cid" ]; then',
        '    docker diff "$cid" > "$out/diff.txt" 2>/dev/null || true',
        '    docker inspect "$cid" > "$out/inspect.json" 2>/dev/null || true',
        '    docker top "$cid" > "$out/top.txt" 2>/dev/null || true',
        '    docker logs --tail 2000 "$cid" > "$out/logs.txt" 2>&1 || true',
        '    MAXFILE="$MAXFILE" MAXTOTAL="$MAXTOTAL" MAXFILES="$MAXFILES" \\',
        '      python3 - "$cid" "$out" "golden/$svc.baseline" <<\'PY\' || true',
        'import os, subprocess, sys',
        'cid, out = sys.argv[1], sys.argv[2]',
        'baseline = set()',
        'if len(sys.argv) > 3 and os.path.isfile(sys.argv[3]):',
        '    baseline = {l[2:] for l in open(sys.argv[3]).read().splitlines() if l[:2] in ("A ","C ","D ")}',
        'maxf = int(os.environ["MAXFILE"])*1024*1024',
        'maxt = int(os.environ["MAXTOTAL"])*1024*1024',
        'maxn = int(os.environ["MAXFILES"])',
        'total = n = skipped = 0; trunc = False',
        'diff = subprocess.run(["docker","diff",cid],capture_output=True,text=True).stdout.splitlines()',
        'for line in diff:',
        '    if not line[:2] in ("A ","C "): continue',
        '    path = line[2:]',
        '    if path in baseline: skipped += 1; continue',
        '    if subprocess.run(["docker","exec",cid,"test","-f",path]).returncode != 0: continue',
        '    sz = subprocess.run(["docker","exec",cid,"sh","-c",f\'wc -c < "{path}" 2>/dev/null\'],capture_output=True,text=True).stdout.strip()',
        '    sz = int(sz) if sz.isdigit() else 0',
        '    if sz > maxf: continue',
        '    if n >= maxn or total + sz > maxt: trunc = True; break',
        '    dst = out + "/files/" + path.lstrip("/")',
        '    os.makedirs(os.path.dirname(dst), exist_ok=True)',
        '    if subprocess.run(["docker","cp",f"{cid}:{path}",dst]).returncode == 0: total += sz; n += 1',
        'print(f"    saved {n} new files ({total//1024} KiB), skipped {skipped} baseline" + (" (truncated at limit)" if trunc else ""))',
        'PY',
        '  else',
        '    echo "    $svc: no container running"',
        '  fi',
        '  case "$svc" in',
    ] + reset_cases + [
        '    *) echo "    $svc: not resettable, skipped" ;;',
        '  esac',
        '  echo "  $svc: reset to golden"',
        'done',
        'echo "reset done; forensics in $TS"',
    ]
    if rs["enabled"]:
        hh, mm = rs["time"].split(":")
        cron = f"{int(mm)} {int(hh)} * * *"
        y, z = "\\033[33m", "\\033[0m"
        up += [
            f'printf "{y}%s{z}\\n" "Nightly reset is enabled for: {" ".join(reset_services)}"',
            'if [ ! -d golden ]; then printf "%b\\n" "' + y + 'Run ./snapshot.sh once now (site is clean) to create the golden snapshot.' + z + '"; fi',
            'printf "%b\\n" "' + y + 'Add this line to your crontab (crontab -e); it is not installed automatically:' + z + '"',
            f'printf "%b\\n" "{y}{cron} cd \'$(pwd)\' && ./reset.sh >> reset.log 2>&1{z}"',
        ]
    header = ("#!/bin/sh\n# Generated by mhgen from the site file; do not edit, regenerate instead.\n"
              "set -eu\ncd \"$(dirname \"$0\")\"\n")
    # The Digi is up once its own SSH server sends a banner (about 145 s after start).
    # A TCP connect alone proves nothing: Docker's proxy accepts connections on published
    # loopback ports even while the guest is not listening. A serial port counts as ready
    # when the Digi is up and the port's simulated consumer has received data on its
    # current connection (its log tells); a slow device (the analyser) may stay at
    # "connected, no data yet" for a while.
    check = """digi() {
  if timeout 12 python3 -c 'import socket,sys; s=socket.create_connection((sys.argv[1],int(sys.argv[2])),timeout=5); s.settimeout(10); sys.exit(0 if s.recv(8).startswith(b"SSH-") else 1)' "$1" "$2" 2>/dev/null
  then DIGI_UP=1; echo "  Digi: up (SSH answers)"; else DIGI_UP=0; echo "  Digi: booting (SSH not answering yet)"; fi
}
DIGI_UP=0
port() {
  if [ "$DIGI_UP" != 1 ]; then echo "  $1 (tcp $2): not ready (Digi not up)"; return; fi
  if [ -z "$3" ]; then echo "  $1 (tcp $2): no consumer, state not checked"; return; fi
  last=$(tail -n 1 "$3" 2>/dev/null | python3 -c 'import json,sys; print(json.loads(sys.stdin.read() or "{}").get("ev",""))' 2>/dev/null)
  case "$last" in
    ""|start|disconnect) echo "  $1 (tcp $2): not ready (consumer not connected)";;
    connect) echo "  $1 (tcp $2): connected, no data yet";;
    *) echo "  $1 (tcp $2): ready (data received)";;
  esac
}
"""
    status = [check] + status
    for fname, body in (("build.sh", build), ("up.sh", up), ("down.sh", down), ("status.sh", status),
                        ("snapshot.sh", snapshot_body), ("reset.sh", reset_body)):
        path = os.path.join(root, fname)
        with open(path, "w") as f:
            f.write(header + "\n".join(body) + "\n")
        os.chmod(path, 0o755)
    with open(os.path.join(root, "site.lock.json"), "w") as f:
        json.dump(lock, f, indent=2)
        f.write("\n")
    return root, lock


def loopback(bind):
    """Address the host's own tools use to reach a published port."""
    return "127.0.0.1" if bind in ("0.0.0.0", "") else bind


def summary(root, lock):
    print(f"site {lock['site']} -> {root}")
    groups = [h["group"] for h in lock["honeytokens"]]
    print(f"  {len(groups)} synthetic patients ({groups.count('icu')} ICU, {groups.count('archive')} "
          f"archive), all honeytokens, e.g. "
          f"{lock['honeytokens'][0]['value']} {lock['honeytokens'][0]['name']} {lock['honeytokens'][0]['location']}")
    if "pacs" in lock:
        px = lock["pacs"]
        print(f"  PACS {px['name']} (AE {px['aet']}): DICOM {', '.join(map(str, px['dicom_ports']))}, "
              f"web {px['web_port']} user {px['web_user']} password {px['web_password']}")
    if "integration" in lock:
        ix = lock["integration"]
        print(f"  integration engine {ix['software']}: web {ix['public_https']} (local {ix['local_https']}) "
              f"user admin password {ix['admin_password']}, {len(ix['channels'])} channel(s)")
    for d in lock["digis"]:
        idn, hp = d["identity"], d["host_ports"]
        print(f"  {d['name']}: {idn['SERIAL']}  MAC {idn['MAC']}  password {idn['PASSWORD']}")
        print(f"    web {hp['http']}/{hp['https']}  ssh {hp['ssh']}  console {hp['console']}")
        for e in d["ports"]:
            dev = e.get("device")
            what = f"{dev['type']} SN={dev['serial']}" if dev else "no device"
            tcp = f"tcp {e['host_tcp']}" if "host_tcp" in e else "not exposed"
            cons = {"shared": " + consumer (shared)", "integration": " + engine (shared)"}.get(e["consumer"], "")
            print(f"    port{e['port']} {e.get('label') or '':16} {what:32} {tcp}{cons}")


def main():
    ap = argparse.ArgumentParser(description="Generate a medical honeypot site.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate", help="write images recipe, configuration and scripts")
    g.add_argument("site")
    g.add_argument("-o", "--out", default="out")
    args = ap.parse_args()
    with open(args.site) as f:
        site = yaml.safe_load(f) or {}
    errs = validate(site)
    if errs:
        print("site file errors:", *errs, sep="\n  ", file=sys.stderr)
        sys.exit(1)
    summary(*generate(site, args.out))


if __name__ == "__main__":
    main()
