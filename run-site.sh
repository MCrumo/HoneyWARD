#!/usr/bin/env bash
# run-site.sh: generate, build, start and check a medical honeypot site in one command.
#
#   run-site.sh SITE.yaml [-o OUTDIR] [--rebuild] [--restart]
#
# Steps: 1 generate (mhgen.py) -> 2 build (skipped when nothing changed) -> 3 up ->
#        4 wait until the Digi has booted and run status.sh -> 5 access and how to stop.
# Detailed output of build and up goes to <site>/run-logs/, the screen shows a summary.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${MH_SITES:-$HOME/honeyward/sites}
REBUILD=0
RESTART=0
YAML=""
BOOT_TIMEOUT=420          # seconds to wait for the Digi's SSH banner
PORT_WAIT=120             # extra seconds for the serial consumers to receive data

usage() {
  cat <<EOF
Usage: $(basename "$0") SITE.yaml [-o OUTDIR] [--rebuild] [--restart]

Generates the site described in SITE.yaml, builds it (only if needed), starts it
with docker compose, waits until it is ready and prints how to reach and stop it.

  SITE.yaml     site description, e.g. $HERE/examples/example-clinic.yaml
  -o OUTDIR     where sites are written (default: $OUT, or \$MH_SITES)
  --rebuild     build again even if nothing changed (fresh factory state, fresh PACS
                and engine databases)
  --restart     stop the site first if it is already running

Example:
  $(basename "$0") $HERE/examples/example-clinic.yaml
EOF
  exit "${1:-1}"
}

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage 0 ;;
    -o) [ $# -ge 2 ] || usage; OUT=$2; shift 2 ;;
    --rebuild) REBUILD=1; shift ;;
    --restart) RESTART=1; shift ;;
    -*) echo "unknown option: $1" >&2; usage ;;
    *) [ -z "$YAML" ] || { echo "only one site file, got '$YAML' and '$1'" >&2; usage; }; YAML=$1; shift ;;
  esac
done
[ -n "$YAML" ] || usage
[ -f "$YAML" ] || { echo "site file not found: $YAML" >&2; usage; }
YAML=$(cd "$(dirname "$YAML")" && pwd)/$(basename "$YAML")

T0=$(date +%s)
log()  { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
step() { printf '\n[%s] ==== %s ====\n' "$(date +%H:%M:%S)" "$*"; }
info() { printf '           %s\n' "$*"; }
die()  { printf '[%s] ERROR: %s\n' "$(date +%H:%M:%S)" "$*" >&2; exit 1; }
# read a value from site.lock.json:  lock '<python expression on d>'
lock() { python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print($1)" "$SITE/site.lock.json"; }

# ---------------------------------------------------------------- checks
command -v docker >/dev/null || die "docker not found"
docker compose version >/dev/null 2>&1 || die "docker compose plugin not found (apt install docker-compose-v2)"
python3 -c 'import yaml' 2>/dev/null || die "python3 with PyYAML needed (apt install python3-yaml)"
docker info >/dev/null 2>&1 || die "cannot talk to the Docker daemon (is your user in the docker group?)"

# ---------------------------------------------------------------- 1 generate
step "1/5 Generating the site from $(basename "$YAML")"
mkdir -p "$OUT"
GEN=$(python3 "$HERE/mhgen.py" generate "$YAML" -o "$OUT") || die "mhgen failed (see the errors above)"
SITE=$(printf '%s\n' "$GEN" | sed -n '1s/^site .* -> //p')
[ -d "$SITE" ] || die "mhgen did not report the site directory"
NAME=$(basename "$SITE")
log "site '$NAME' written to $SITE"
log "patients: $(lock 'sum(h["group"]=="icu" for h in d["honeytokens"])') in the ICU, $(lock 'sum(h["group"]=="archive" for h in d["honeytokens"])') in the PACS archive (every patient ID is a honeytoken)"
log "unit LAN: $(lock 'd["lan"]["subnet"]') (gateway $(lock 'd["lan"]["gateway"]'))"
for i in $(seq 0 $(( $(lock 'len(d["digis"])') - 1 ))); do
  log "Digi '$(lock "d['digis'][$i]['name']")': identity $(lock "d['digis'][$i]['identity']['SERIAL']"), MAC $(lock "d['digis'][$i]['identity']['MAC']"), LAN $(lock "d['digis'][$i]['lan_ip']")"
  info "configuration (accns.json): $(lock "', '.join(f\"port{e['port']} '{e.get('label') or '-'}' -> {e['device']['type'] if e.get('device') else 'no device'} ({e['service']}{', '+e['consumer'] if e['consumer']!='none' else ''})\" for e in d['digis'][$i]['ports'])")"
done
if [ "$(lock '"pacs" in d')" = True ]; then
  log "PACS: Orthanc, AE $(lock 'd["pacs"]["aet"]'), DICOM $(lock '", ".join(map(str,d["pacs"]["dicom_ports"]))'), web $(lock 'd["pacs"]["web_port"]')"
fi
if [ "$(lock '"integration" in d')" = True ]; then
  log "integration engine: OIE 4.7.0, $(lock 'len(d["integration"]["channels"])') channel(s): $(lock '", ".join(c["name"]+" <- "+c["connects_to"] for c in d["integration"]["channels"])')"
fi
log "egress: $(lock '"allowed from "+", ".join(d["egress"]["allow_from"])+" ("+", ".join(d["egress"]["protocols"])+"), "+str(d["egress"]["limits"]["new_connections_per_hour"])+" new connections/h, "+str(d["egress"]["limits"]["bandwidth_kbit"])+" kbit/s, "+str(d["egress"]["limits"]["daily_volume_mb"])+" MB/day, via "+d["egress"]["via"] if d["egress"]["allow_from"] else "none (no service may go out)"'); private ranges always blocked"
log "credentials created: Digi admin (per-unit label password), PACS web user, engine admin (all in site.lock.json)"

cd "$SITE"
mkdir -p run-logs
STAMP=$(date +%Y%m%d-%H%M%S)

# ---------------------------------------------------------------- stop if asked / check running
RUNNING=$(docker compose ps -q 2>/dev/null | wc -l)
if [ "$RUNNING" -gt 0 ]; then
  if [ $RESTART = 1 ]; then
    log "site is running ($RUNNING containers): stopping it first (--restart)"
    ./down.sh >"run-logs/down-$STAMP.log" 2>&1
    RUNNING=0
  fi
fi

# ---------------------------------------------------------------- 2 build
step "2/5 Build"
# The inputs of build.sh, hashed: if they are unchanged since the last successful build,
# the disk images, studies and databases are still valid and the build is skipped.
# (site inputs, the framework code, the emulation scripts and simulators that go into the
# images, and the image IDs)
SRC_DIRS=$(python3 -c 'import os, sys, yaml; p = yaml.safe_load(open(sys.argv[1])).get("paths") or {}; print(" ".join(os.path.expanduser(p[k]) for k in ("scripts", "simulators") if k in p))' "$YAML")
build_hash() {
  (cat ./*/identity.env ./*/accns.json patients.json archive.json pacs/orthanc.json oie/channel*.xml 2>/dev/null
   find "$HERE/docker" "$HERE"/*.py "$HERE/data" $SRC_DIRS -type f ! -name '*.pyc' 2>/dev/null | sort | xargs cat
   docker image inspect -f '{{.Id}}' mh-fw:1 mh-observer:1 mh-collector:1 mh-grafana:1 mh-digi:1 mh-sims:1 mh-oie:4.7.0 2>/dev/null || true) | sha256sum | cut -c1-16
}
HASH=$(build_hash)
MISSING=""
for img in mh-fw:1 mh-observer:1 mh-collector:1 mh-grafana:1 mh-digi:1 mh-sims:1 mh-oie:4.7.0; do docker image inspect "$img" >/dev/null 2>&1 || MISSING="$MISSING $img"; done
for f in */identity.env; do [ -f "$(dirname "$f")/sd.img" ] || MISSING="$MISSING $(dirname "$f")/sd.img"; done
if [ $REBUILD = 0 ] && [ -z "$MISSING" ] && [ "$(cat .build-stamp 2>/dev/null)" = "$HASH" ]; then
  log "nothing changed since the last build: skipped (use --rebuild for a fresh factory state)"
else
  if [ "$RUNNING" -gt 0 ]; then
    die "the site is running and needs a build; run again with --restart (or stop it: $SITE/down.sh)"
  fi
  if [ $REBUILD = 1 ]; then log "rebuild requested"
  elif [ -n "$MISSING" ]; then log "first build (missing:${MISSING})"
  elif [ ! -f .build-stamp ]; then log "no record of a previous build by this script: building"
  else log "site file or framework code changed since the last build"; fi
  log "building images, Digi disk images, DICOM studies and engine configuration (about 1-2 min)"
  B0=$(date +%s)
  ./build.sh 2>&1 | tee "run-logs/build-$STAMP.log" | while IFS= read -r line; do
    case "$line" in "== "*) info "${line#== }";; esac
  done || die "build failed: see $SITE/run-logs/build-$STAMP.log"
  # the build changes image IDs: hash again before stamping
  build_hash > .build-stamp
  log "build done in $(( $(date +%s) - B0 )) s (full output: run-logs/build-$STAMP.log)"
fi

# ---------------------------------------------------------------- 3 up
step "3/5 Starting the site"
if [ "$RUNNING" -gt 0 ]; then
  log "already running ($RUNNING containers): not restarted (use --restart to start it again)"
else
  ./up.sh >"run-logs/up-$STAMP.log" 2>&1 || die "start failed: see $SITE/run-logs/up-$STAMP.log"
  log "$(docker compose ps -q | wc -l) containers started: $(docker compose ps --format '{{.Service}}' | tr '\n' ' ')"
  log "logs of this run: $SITE/<digi>/logs/ (one JSONL per serial port)"
fi

# ---------------------------------------------------------------- 4 wait + status
step "4/5 Waiting for the site to be ready"
log "the Digi boots in about 2.5 minutes; checking its SSH banner every 10 s"
NDIGI=$(lock 'len(d["digis"])')
all_up() { [ "$(./status.sh 2>/dev/null | grep -c 'Digi: up')" -ge "$NDIGI" ]; }
W0=$(date +%s); NEXT=30
until all_up; do
  EL=$(( $(date +%s) - W0 ))
  if [ $EL -ge $BOOT_TIMEOUT ]; then
    log "Digi still not up after ${BOOT_TIMEOUT} s; current state:"; ./status.sh || true
    die "timeout waiting for the Digi (its console: cd $SITE && docker compose logs $(lock 'd["digis"][0]["service"]'))"
  fi
  [ $EL -ge $NEXT ] && { log "still booting (${EL} s)"; NEXT=$(( NEXT + 30 )); }
  sleep 10
done
log "Digi up after $(( $(date +%s) - W0 )) s; waiting for the serial consumers (up to ${PORT_WAIT} s)"
P0=$(date +%s)
while ./status.sh 2>/dev/null | grep -q "not ready (consumer not connected)"; do
  [ $(( $(date +%s) - P0 )) -ge $PORT_WAIT ] && break
  sleep 10
done
echo
./status.sh | sed 's/^/           /'
echo
info "'connected, no data yet' on the analyser port is normal: it sends one patient every 15-45 min"

# ---------------------------------------------------------------- 5 access and stop
step "5/5 Site ready ($(( $(date +%s) - T0 )) s in total)"
H=$(lock 'd["exposure"]["bind"] if d["exposure"]["bind"] not in ("0.0.0.0", "") else "127.0.0.1"')
[ "$(lock 'd["exposure"]["mode"]')" = wireguard ] && info "behind the VPS forwarder: services on the tunnel address $H; public port map in $SITE/tunnel/forward.json"
for i in $(seq 0 $(( $(lock 'len(d["digis"])') - 1 ))); do
  info "Digi $(lock "d['digis'][$i]['name']"): web https://$H:$(lock "d['digis'][$i]['host_ports']['https']")  ssh -p $(lock "d['digis'][$i]['host_ports']['ssh']") admin@$H  password $(lock "d['digis'][$i]['identity']['PASSWORD']")"
  info "          serial ports: $(lock "' '.join(f\"port{e['port']}=tcp {e['host_tcp']}\" for e in d['digis'][$i]['ports'] if 'host_tcp' in e)")   console: telnet 127.0.0.1 $(lock "d['digis'][$i]['host_ports']['console']")"
done
[ "$(lock '"pacs" in d')" = True ] && info "PACS: http://$H:$(lock 'd["pacs"]["web_port"]')/ui/app/  user $(lock 'd["pacs"]["web_user"]')  password $(lock 'd["pacs"]["web_password"]')  DICOM AE $(lock 'd["pacs"]["aet"]') on $(lock '", ".join(map(str,d["pacs"]["dicom_ports"]))')"
[ "$(lock '"integration" in d')" = True ] && info "engine (HL7): https://$H:$(lock 'd["integration"]["local_https"]')/api/  user admin  password $(lock 'd["integration"]["admin_password"]')  (REST API and login; the root page is only the 'Service Available' landing page)"
info "egress firewall: state in $SITE/firewall/state.json, log in $SITE/firewall/egress.jsonl"
info "dashboard: $(lock 'd["grafana"]["url"]')  user admin  password $(lock 'd["grafana"]["password"]')"
info "capture: pcap ring in $SITE/observer/pcap, Zeek logs in $SITE/observer/zeek (interface $(lock 'd["observer"]["capture_interface"]'))"
info "every generated value: $SITE/site.lock.json"
info "state again:   $SITE/status.sh"
echo
log "To stop the site:   $SITE/down.sh"
