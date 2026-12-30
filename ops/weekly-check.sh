#!/bin/bash
# Weekly check of a deployed site. Read-only: it changes nothing on the host.
# From the laptop:  ssh <host> 'bash -s' < framework/ops/weekly-check.sh
# Another site folder:  ssh <host> 'bash -s -- <folder>' < framework/ops/weekly-check.sh
set -u
cd "${1:-$HOME/honeyward/sites/example-clinic}" || exit 1
ok()   { echo "  ok    $*"; }
warn() { echo "  WARN  $*"; WARNS=$((WARNS + 1)); }
WARNS=0
fresh() {  # label, max age in minutes, files...
  local label=$1 max=$2 f age; shift 2
  f=$(ls -1t "$@" 2>/dev/null | head -1)
  [ -n "$f" ] || { warn "$label: no file"; return; }
  age=$(( ($(date +%s) - $(stat -c %Y "$f")) / 60 ))
  if [ "$age" -le "$max" ]; then ok "$label: $age min ago ($(basename "$f"))"; else warn "$label: last written $age min ago ($(basename "$f"))"; fi
}
echo "== $(date -u +%FT%TZ)  $(hostname)  $(uptime -p)"

echo "== Containers"
down=$(docker compose ps -a --format '{{.Service}} {{.State}} {{.Health}}' | grep -vE '^[a-z0-9-]+-load ' | grep -vE ' running (healthy)?$')
if [ -z "$down" ]; then ok "all running"; else warn "not running or unhealthy: $down"; fi

echo "== Capture"
fresh "packets (tcpdump)" 30 observer/pcap/ring-*
fresh "Zeek connections" 30 observer/zeek/conn.log
fresh "firewall counters" 10 firewall/egress.jsonl
fresh "database" 10 observer/events.db observer/events.db-wal
state=$(docker compose top observer 2>/dev/null | grep -c '[t]cpdump -i')
if [ "$state" -ge 1 ]; then ok "tcpdump process present"; else warn "no tcpdump process"; fi
echo "  packet files: $(ls observer/pcap | wc -l), compressed: $(ls observer/pcap/ring-*.gz 2>/dev/null | wc -l)"

echo "== Nightly reset"
last=$(ls -1 forensics | tail -1)
if [ -n "$(find "forensics/$last" -maxdepth 0 -mmin -1560)" ]; then ok "last one: $last"; else warn "last one: $last (more than 26 h ago)"; fi
new=$(grep -oE 'saved [1-9][0-9]* new files' reset.log | wc -l)
if [ "$new" -eq 0 ]; then ok "no new files left in the services"; else warn "$new resets saved new files: review forensics/"; fi

echo "== Location leak"
for c in pacs oie digi-icu; do
  s=$(docker compose exec -T "$c" cat /etc/resolv.conf </dev/null 2>/dev/null | grep -E '^(search|domain) +[^. ]')
  if [ -z "$s" ]; then ok "$c: no search domain"; else warn "$c: $s"; fi
done

echo "== Space"
use=$(df --output=pcent . | tail -1 | tr -dc 0-9)
if [ "$use" -lt 80 ]; then ok "disk $use% used, $(df -h --output=avail . | tail -1 | xargs) free"; else warn "disk $use% used"; fi
du -sh observer/pcap observer/zeek observer/events.db digi-icu/logs forensics 2>/dev/null | sed 's/^/  /'

echo "== Activity, last 8 days (our own traffic excluded)"
timeout 50 python3 -I - <<'PY'
import sqlite3
d = sqlite3.connect("file:observer/events.db?mode=ro", uri=True, timeout=10)
W = "ts > strftime('%s','now') - 8*86400"
I = f"direction='inbound' AND internal=0 AND {W}"
def show(title, sql):
    rows = d.execute(sql).fetchall()
    print(f"  {title}:" + (" none" if not rows else ""))
    for r in rows:
        print("    " + " | ".join(str(x)[:110] for x in r))
show("day | events | sources", f"SELECT date(ts,'unixepoch'), count(*), count(DISTINCT src_ip) FROM events WHERE {I} GROUP BY 1")
show("sources per service", f"SELECT service, count(DISTINCT src_ip) FROM events WHERE {I} AND level>=1 GROUP BY 1")
show("REVIEW successful logins", f"SELECT datetime(ts,'unixepoch'), src_ip, country, service, action, username FROM events WHERE {I} AND "
     "(action IN ('digi-login','ssh-login','engine-login','digi-config','engine-action') OR (action IN ('login-success','http-write') "
     "AND json_extract(detail,'$.status') < 300)) ORDER BY ts DESC LIMIT 20")
show("DICOM searches and stores", f"SELECT src_ip, asn_org, action, count(*), datetime(max(ts),'unixepoch') FROM events WHERE {I} "
     "AND action IN ('dicom-find','dicom-worklist','dicom-store') GROUP BY 1,3 ORDER BY 5 DESC LIMIT 15")
show("engine login failures", f"SELECT src_ip, asn_org, count(*) FROM events WHERE {I} AND action='engine-login-failed' GROUP BY 1 ORDER BY 3 DESC LIMIT 10")
show("REVIEW egress of a known service", f"SELECT service, action, dst_ip, dst_port, json_extract(detail,'$.query'), count(*) FROM events "
     f"WHERE direction='egress' AND internal=0 AND service!='unknown' AND {W} GROUP BY 1,2,3,4,5 ORDER BY 6 DESC LIMIT 15")
show("REVIEW kill switch", f"SELECT service, killed, count(*) FROM firewall WHERE killed IS NOT NULL AND {W} GROUP BY 1,2")
PY
echo "== $WARNS warnings"
