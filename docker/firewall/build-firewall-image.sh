#!/bin/sh
# Build the mh-fw image (egress firewall of a site).
set -eu
TAG=mh-fw:1
HERE=$(cd "$(dirname "$0")" && pwd)
docker build -q -t "$TAG" "$HERE" >/dev/null
echo "$TAG built"
