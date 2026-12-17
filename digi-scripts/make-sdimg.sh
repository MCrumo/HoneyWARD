#!/bin/sh
# Build the emulated eMMC for the Digi Connect EZ 4 WS.
# Layout reproduces the real board (from /lib/udev/devices):
#   mmcblk0p1 = /dev/flash/image   (firmware slot A: original squashfs)
#   mmcblk0p2 = /dev/flash/image1  (firmware slot B: same squashfs)
#   mmcblk0p3 = /dev/flash/opt     (pre-formatted ext4: letting /etc/rc run mkfs on the emulated
#                                   SD triggers a full-card erase that locks up the guest)
#
# Per-instance configuration (optional): ACCNS=<file.json> pre-loads /etc/config before the
# first boot. The file uses the firmware's own format, i.e. only the settings that differ
# from the schema defaults, exactly as "save" writes /etc/config/accns.json (keep the
# "schema" version key). The rest of /etc/config is seeded from the firmware's own
# /etc/default, as the first boot would do. Keys and certificates are not copied: the
# firmware generates them on first boot, so every instance gets its own.
# Files must be owned by root inside the image, so this path needs fakeroot.
set -eu
SQFS=${1:-$HOME/honeyward/firmware/digi-connect-ez4ws-26.10.48.0/extracted/0.squashfs}
OUT=${2:-./sd.img}
ACCNS=${ACCNS:-}

unsquashfs -s "$SQFS" | head -5          # sanity check: valid squashfs 4.0, xz

# QEMU's sd-card needs a power-of-two size; the file is sparse.
rm -f "$OUT"
truncate -s 1G "$OUT"

# 1 MiB alignment, 128 MiB per firmware slot, rest for /opt
sfdisk "$OUT" <<PART
label: dos
start=2048,   size=262144, type=83
start=264192, size=262144, type=83
start=526336,              type=83
PART

dd if="$SQFS" of="$OUT" bs=512 seek=2048   conv=notrunc status=none
dd if="$SQFS" of="$OUT" bs=512 seek=264192 conv=notrunc status=none
if [ -z "$ACCNS" ]; then
  mkfs.ext4 -q -F -L opt -E offset=$((526336*512)),nodiscard "$OUT" 767M
else
  python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$ACCNS"   # must be valid JSON
  T=$(mktemp -d)
  trap 'rm -rf "$T"' EXIT
  unsquashfs -q -n -d "$T/sq" "$SQFS" etc/default >/dev/null
  mkdir -p "$T/opt/config"
  cp -a "$T/sq/etc/default/." "$T/opt/config/"
  cp "$ACCNS" "$T/opt/config/accns.json"
  chmod 644 "$T/opt/config/accns.json"
  fakeroot sh -c "chown -R 0:0 '$T/opt' && mkfs.ext4 -q -F -L opt -d '$T/opt' -E offset=$((526336*512)),nodiscard '$OUT' 767M"
fi
sfdisk -l "$OUT"
