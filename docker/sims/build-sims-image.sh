#!/bin/sh
# Build the mh-sims image (simulators, consumers and the framework's Python helpers).
#   build-sims-image.sh SIMULATORS_DIR FRAMEWORK_DIR
set -eu
TAG=mh-sims:1
HERE=$(cd "$(dirname "$0")" && pwd)
SIMS=${1:?usage: build-sims-image.sh SIMULATORS_DIR FRAMEWORK_DIR}
FW=${2:?usage: build-sims-image.sh SIMULATORS_DIR FRAMEWORK_DIR}
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
mkdir "$W/simulators" "$W/framework"
cp "$SIMS"/*.py "$W/simulators/"
cp "$FW"/dicom_studies.py "$FW"/oie_admin.py "$FW"/pacs_load.py "$W/framework/"
cp "$HERE/Dockerfile" "$W/"
docker build -q -t "$TAG" "$W" >/dev/null
echo "$TAG built"
