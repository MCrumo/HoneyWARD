#!/bin/sh
# Build the mh-observer image (pcap ring + Zeek).
set -eu
TAG=mh-observer:1
HERE=$(cd "$(dirname "$0")" && pwd)
docker build -q -t "$TAG" "$HERE" >/dev/null
echo "$TAG built"
