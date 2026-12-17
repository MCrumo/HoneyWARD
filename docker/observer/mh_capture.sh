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
tcpdump -i "$IFACE" -n -s 0 -U -Z root -C "$FILE_MB" -W "$FILES" -z gzip \
  -w "$OUT/pcap/ring.pcap" "$FILTER" 2> >(grep -v "^tcpdump: listening" >&2) &
(cd "$OUT/zeek" && exec zeek -C -i "$IFACE" -f "$FILTER" local /opt/mh/mh.zeek) &
python3 -u /opt/mh/mh_conntrack.py &       # NAT log: which service made or received each connection

housekeeping() {
  while :; do
    find "$OUT/zeek" -maxdepth 1 -name '*.*-*.log' -mmin +5 -exec gzip -q {} \; 2>/dev/null || true
    find "$OUT/zeek" -maxdepth 1 -name '*.log.gz' -mtime +"$RETENTION_DAYS" -delete 2>/dev/null || true
    [ -n "${HOST_UID:-}" ] && chown -R "$HOST_UID:${HOST_GID:-$HOST_UID}" "$OUT/pcap" "$OUT/zeek" "$OUT/conntrack.jsonl" 2>/dev/null || true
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
