#!/bin/sh
# Build the mh-digi image (QEMU + the Digi scripts; no firmware or kernel inside).
#   build-digi-image.sh SCRIPTS_DIR      (the digi-scripts directory: run-qemu.sh, make-*.sh)
# Rebuilds whenever the scripts or this directory change (Docker's layer cache keeps it fast).
set -eu
TAG=mh-digi:1
HERE=$(cd "$(dirname "$0")" && pwd)
SCRIPTS=${1:?usage: build-digi-image.sh SCRIPTS_DIR}
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
mkdir "$W/scripts"
cp "$SCRIPTS"/run-qemu.sh "$SCRIPTS"/make-bootenv.sh "$SCRIPTS"/make-sdimg.sh "$W/scripts/"
cp "$HERE/Dockerfile" "$HERE/entrypoint.sh" "$W/"
docker build -q -t "$TAG" "$W" >/dev/null
echo "$TAG built"
