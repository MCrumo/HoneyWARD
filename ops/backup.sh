#!/bin/bash
# Copy the observation data of a deployed site to this computer. Run it once a week.
#   framework/ops/backup.sh <ssh-host> <local-folder> [site folder on the host]
# It only adds and updates, it never deletes local files. The data hold visitors' IP
# addresses: keep the folder out of repositories and cloud storage.
# Not copied: the simulators' own logs (portN.jsonl, about 145 MB a day of our own traffic),
# and packet and Zeek files that are still open (they come once compressed, next time).
set -euo pipefail
HOST=${1:?ssh host}; DEST=${2:?local folder}; SITE=${3:-honeyward/sites/example-clinic}
umask 077
mkdir -p "$DEST"/{pcap,zeek,firewall,digi-logs,pacs-logs,forensics,config}

echo "== database"      # a consistent copy, although the collector keeps writing
ssh "$HOST" "cd '$SITE' && t=\$(mktemp /tmp/mh-backup.XXXXXX) && trap 'rm -f \$t' EXIT && python3 -c \"
import sqlite3, sys
sqlite3.connect('file:observer/events.db?mode=ro', uri=True).backup(sqlite3.connect(sys.argv[1]))\" \$t && gzip -c \$t" > "$DEST/.events.db.gz"
gzip -t "$DEST/.events.db.gz"
mv "$DEST/.events.db.gz" "$DEST/events-$(date -u +%Y%m%d).db.gz"

echo "== files"
get() { rsync -rtz "$@"; }
get --include='*.gz' --include='ring.pcap0*' --exclude='*' "$HOST:$SITE/observer/pcap/" "$DEST/pcap/"
get --include='*.gz' --exclude='*' "$HOST:$SITE/observer/zeek/" "$DEST/zeek/"
get "$HOST:$SITE/observer/conntrack.jsonl" "$HOST:$SITE/firewall/egress.jsonl" "$DEST/firewall/"
get --exclude='port*.jsonl' "$HOST:$SITE/digi-icu/logs/" "$DEST/digi-logs/"
get "$HOST:$SITE/pacs/logs/" "$DEST/pacs-logs/"
get "$HOST:$SITE/forensics/" "$DEST/forensics/"
get "$HOST:$SITE/observer/observer.json" "$HOST:$SITE/site.lock.json" "$HOST:$SITE/docker-compose.yml" "$HOST:$SITE/reset.log" "$DEST/config/"
date -u +%FT%TZ > "$DEST/last-backup.txt"
du -sh "$DEST"
