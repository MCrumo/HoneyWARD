#!/bin/sh
# Build the mh-oie image from the official OIE release tarball (checksum verified).
#   build-oie-image.sh [WORKDIR]
set -eu
VER=4.7.0
TAG=mh-oie:$VER
docker image inspect "$TAG" >/dev/null 2>&1 && { echo "$TAG already built"; exit 0; }
HERE=$(cd "$(dirname "$0")" && pwd)
W=${1:-$HOME/.cache/mh-oie}
mkdir -p "$W" && cd "$W"
F=oie_unix_$(echo $VER | tr . _).tar.gz
URL=https://github.com/OpenIntegrationEngine/engine/releases/download/v$VER
[ -f "$F" ] || curl -sSLO "$URL/$F"
curl -sSL -o sha256sums "$URL/sha256sums"
grep " $F\$\| \*$F\$\|  $F\$" sha256sums | sha256sum -c -
rm -rf oie && tar xzf "$F"
cp "$HERE/Dockerfile" .
docker build -q -t "$TAG" .
