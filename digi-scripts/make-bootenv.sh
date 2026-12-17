#!/bin/sh
# Build the emulated SPI NOR flash that holds the per-unit U-Boot environment.
# The guest sees it as a virtio disk turned into MTD by block2mtd and split by
# mtdparts so that the environment is mtd3 (= /dev/flash/bootenv, char 90:6) and
# the boot loader slot is mtd1 (= /dev/flash/boot, char 90:2), as on the real board.
# Partition layout (must match MTDPARTS in run-qemu.sh):
#   mtd0 rcw 256k | mtd1 boot 1024k | mtd2 misc 512k | mtd3 bootenv 128k (2 x 64k, redundant)
# The names and sizes of mtd0-mtd2 are guesses; only mtd1/mtd3 are known from the firmware.
set -eu
OUT=${OUT:-./bootflash.img}
SERIAL=${SERIAL:-EZ04-$(od -An -N3 -tu4 /dev/urandom | awk '{printf "%06d", $1 % 1000000}')}
SKU=${SKU:-EZ04-WS00}
HWVER=${HWVER:-1}
MAC=${MAC:-00:27:04:$(od -An -N3 -tx1 /dev/urandom | awk '{print $1":"$2":"$3}')}
PASSWORD=${PASSWORD:-$(tr -dc 'A-Z0-9' </dev/urandom | head -c 10)}
BOOTPART=${BOOTPART:-a}
# Second interface: the firmware sets eth2's MAC from eth1addr and falls back to the fixed
# 00:27:04:03:02:02 when it is missing, the same on every unit. Default: base MAC + 1.
if [ -z "${ETH1ADDR:-}" ]; then
  _n=$(( 0x$(echo "$MAC" | cut -d: -f4-6 | tr -d :) + 1 ))
  ETH1ADDR=$(printf '%s:%02x:%02x:%02x' "$(echo "$MAC" | cut -d: -f1-3)" $(( (_n >> 16) & 255 )) $(( (_n >> 8) & 255 )) $(( _n & 255 )))
fi

TMP=$(mktemp -d)
cat > "$TMP/env.txt" <<ENV
serial=$SERIAL
sku=$SKU
hardware_version=$HWVER
ethaddr=$MAC
eth1addr=$ETH1ADDR
upasswd=$PASSWORD
password=$PASSWORD
bootpart=$BOOTPART
ENV
# -r: redundant format (flag byte), 64 KiB per copy as in /etc/fw_env.config
mkenvimage -r -s 0x10000 -o "$TMP/env.bin" "$TMP/env.txt"

# 2 MiB of erased flash (0xFF), environment copy 1 at the start of mtd3;
# copy 2 stays erased (invalid CRC), so fw_printenv uses copy 1.
head -c 2097152 /dev/zero | tr '\000' '\377' > "$OUT"
dd if="$TMP/env.bin" of="$OUT" bs=1024 seek=1792 conv=notrunc status=none

echo "Unit identity written to $OUT:"
cat "$TMP/env.txt"
rm -rf "$TMP"
