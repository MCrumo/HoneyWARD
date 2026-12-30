#!/bin/bash
# Traffic capture of a medical honeypot site (observer service, network_mode: host).
#
# One capture interface for everything (from /site/observer/observer.json, written by mhgen):
#   wireguard mode: the tunnel interface, which carries every visitor (scans of ports
#                   without a service included) and every egress connection;
#   local mode:     a dummy interface that receives a copy (tc mirred, both directions)
#                   of every edge bridge, so one capture sees all exposed services once.
# On it run a size-capped pcap ring (tcpdump, rotated files gzip-compressed) and Zeek
# (JSON logs, hourly rotation). Every 10 minutes: old Zeek logs are compressed and
# expired, files are given to the host user, and disk usage goes to state.json.
# Alongside, conntrack.jsonl records the NAT of every connection of an exposed service.
set -euo pipefail
OUT=/site/observer
eval "$(python3 - "$OUT/observer.json" <<'PY'
import json, shlex, sys
c = json.load(open(sys.argv[1]))
print(f"IFACE={shlex.quote(c['interface'])} MODE={c['mode']} BRIDGES={shlex.quote(' '.join(c['mirror_bridges']))}")
print(f"FILE_MB={c['pcap_file_mb']} FILES={c['pcap_files']} RETENTION_DAYS={c['zeek_retention_days']}")
serial = sorted({p[k] for p in c.get("ports", []) if p["kind"] == "serial" for k in ("host", "container")})
with open("/tmp/mh-ports.zeek", "w") as f:       # see mh.zeek
    f.write("redef MH::serial_ports += { %s };\n" % ", ".join(f"{p}/tcp" for p in serial) if serial else "")
PY
)"
mkdir -p "$OUT/pcap" "$OUT/zeek"

if [ "$MODE" = mirror ]; then
  ip link del "$IFACE" 2>/dev/null || true
  ip link add "$IFACE" type dummy
  ip link set "$IFACE" mtu 65535 up
  for br in $BRIDGES; do
    tc qdisc del dev "$br" clsact 2>/dev/null || true
    tc qdisc add dev "$br" clsact
    tc filter add dev "$br" ingress matchall action mirred egress mirror dev "$IFACE"
    tc filter add dev "$br" egress matchall action mirred egress mirror dev "$IFACE"
  done
  echo "capture: mirror of $BRIDGES on $IFACE"
else
  for _ in $(seq 60); do ip link show "$IFACE" >/dev/null 2>&1 && break; sleep 1; done
  echo "capture: tunnel interface $IFACE"
fi

# IPv4 only (the tunnel and the site's networks are IPv4) and no multicast: drops the
# host's own mDNS and IPv6 neighbour discovery on the bridges.
FILTER="ip and not ip multicast"
umask 022
# tcpdump must have no child process other than its own compressor: tcpdump 4.99.5 waits in
# `while (waitpid(-1, NULL, WNOHANG) >= 0);` when a compressor ends, which never returns
# while another child is alive (a filter on its stderr was enough to stop the capture).
# The start time in the name keeps a restart from overwriting the files of earlier runs.
RUN=$(date -u +%Y%m%dT%H%M%SZ)
tcpdump -i "$IFACE" -n -s 0 -U -Z root -C "$FILE_MB" -W "$FILES" -z /opt/mh/mh_compress.sh \
  -w "$OUT/pcap/ring-$RUN.pcap" "$FILTER" &
TCPDUMP=$!
(cd "$OUT/zeek" && exec zeek -C -i "$IFACE" -f "$FILTER" local /opt/mh/mh.zeek /tmp/mh-ports.zeek) &
python3 -u /opt/mh/mh_conntrack.py &       # NAT log: which service made or received each connection

# Size cap over all the runs: oldest closed files first, never the one being written.
prune_pcap() {
  local cap=$((FILE_MB * FILES * 1000000)) f
  while [ "$(du -sb "$OUT/pcap" | cut -f1)" -gt "$cap" ]; do
    f=$(ls -1tr "$OUT"/pcap/*.gz 2>/dev/null | head -1 || true)
    [ -n "$f" ] || break
    rm -f "$f"
  done
}

# Stalled capture: Zeek has written connections in the last 10 minutes and tcpdump nothing
# in 20. Killing tcpdump ends the script (wait -n), and Docker restarts the observer.
check_capture() {
  [ "$SECONDS" -gt 1200 ] || return 0      # not in the first 20 minutes of a run
  [ -n "$(find "$OUT/zeek" -maxdepth 1 -name conn.log -mmin -10)" ] || return 0
  [ -z "$(find "$OUT/pcap" -maxdepth 1 -name "ring-$RUN.pcap*" -mmin -20)" ] || return 0
  echo "capture: tcpdump stalled, restarting" >&2
  kill -9 "$TCPDUMP"
}

housekeeping() {
  while :; do
    find "$OUT/zeek" -maxdepth 1 -name '*.*-*.log' -mmin +5 -exec gzip -q {} \; 2>/dev/null || true
    find "$OUT/zeek" -maxdepth 1 -name '*.log.gz' -mtime +"$RETENTION_DAYS" -delete 2>/dev/null || true
    [ -n "${HOST_UID:-}" ] && chown -R "$HOST_UID:${HOST_GID:-$HOST_UID}" "$OUT/pcap" "$OUT/zeek" "$OUT/conntrack.jsonl" 2>/dev/null || true
    prune_pcap
    check_capture
    pcap=$(du -sb "$OUT/pcap" | cut -f1); zeek=$(du -sb "$OUT/zeek" | cut -f1)
    read -r total avail <<<"$(df -B1 --output=size,avail "$OUT" | tail -1)"
    cat > "$OUT/.state.json" <<JSON
{"ts": "$(date -u +%Y-%m-%dT%H:%M:%S+00:00)", "interface": "$IFACE", "mode": "$MODE",
 "pcap_bytes": $pcap, "pcap_cap_bytes": $((FILE_MB * FILES * 1000000)), "zeek_bytes": $zeek,
 "disk_bytes": $total, "disk_free_bytes": $avail}
JSON
    mv "$OUT/.state.json" "$OUT/state.json"
    sleep 600
  done
}
housekeeping &
sleep 3
touch /tmp/ready
trap 'kill 0; exit 0' TERM INT
wait -n            # tcpdump or Zeek died: exit, so Docker restarts the observer
echo "capture process exited" >&2
exit 1
