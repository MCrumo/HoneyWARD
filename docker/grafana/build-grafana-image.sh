#!/bin/sh
# Build the mh-grafana image (Grafana + SQLite data source plugin frser-sqlite-datasource,
# pinned version, downloaded here once and cached next to this script's build context).
set -eu
TAG=mh-grafana:1
PLUGIN=frser-sqlite-datasource
VERSION=4.0.6
HERE=$(cd "$(dirname "$0")" && pwd)
CACHE=${XDG_CACHE_HOME:-$HOME/.cache}/mh
ZIP="$CACHE/$PLUGIN-$VERSION.zip"
mkdir -p "$CACHE"
[ -s "$ZIP" ] || curl -fsSL -o "$ZIP" "https://grafana.com/api/plugins/$PLUGIN/versions/$VERSION/download"
CTX=$(mktemp -d); trap 'rm -rf "$CTX"' EXIT
cp "$HERE/Dockerfile" "$CTX/"
mkdir -p "$CTX/plugins"
python3 -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$ZIP" "$CTX/plugins"
chmod -R a+rX "$CTX/plugins"
chmod a+x "$CTX"/plugins/*/gpx_*          # the backend binaries (zip extraction drops the mode)
docker build -q -t "$TAG" "$CTX" >/dev/null
echo "$TAG built ($PLUGIN $VERSION)"
