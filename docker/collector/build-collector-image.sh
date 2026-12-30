#!/bin/sh
# Build the mh-collector image. Usage: build-collector-image.sh FRAMEWORK_DIR
# The DB-IP Lite databases of the current month are downloaded once per month (falls back
# to the previous month early in a month, before the new release).
set -eu
TAG=mh-collector:1
HERE=$(cd "$(dirname "$0")" && pwd)
FW=${1:-$(cd "$HERE/../.." && pwd)}
CTX=$(mktemp -d); trap 'rm -rf "$CTX"' EXIT
cp "$HERE/Dockerfile" "$HERE/mh_collector.py" "$HERE/mh_reclassify.py" "$FW/data/scanners.yaml" "$CTX/"
for m in "$(date -u +%Y-%m)" "$(date -u -d "$(date -u +%Y-%m-01) -1 month" +%Y-%m)"; do
  if docker build -q --build-arg DBIP_MONTH="$m" -t "$TAG" "$CTX" >/dev/null 2>&1; then
    echo "$TAG built (DB-IP Lite $m)"; exit 0
  fi
done
echo "mh-collector build failed (DB-IP download?)" >&2; exit 1
