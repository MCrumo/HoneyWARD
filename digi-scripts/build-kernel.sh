#!/bin/sh
# Build the emulation kernel for the Digi Connect EZ 4 WS on QEMU virt.
# Mainline Linux 6.18.32 + Digi's own .config (extracted from the firmware by binwalk)
# + the drivers QEMU virt needs, everything built in, and only modules signed with
# our build key accepted (Digi's .ko files would load and crash otherwise).
set -eu
DIGI_CONFIG=${DIGI_CONFIG:-$HOME/honeyward/firmware/digi-connect-ez4ws-26.10.48.0/extracted/_kernel.bin.extracted/8FE5F8}
PATCHDIR=${PATCHDIR:-$(cd "$(dirname "$0")" && pwd)}
WORK=${WORK:-$HOME/honeyward/kernel}
VER=6.18.32

mkdir -p "$WORK" && cd "$WORK"
[ -f linux-$VER.tar.xz ] || wget https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-$VER.tar.xz
[ -d linux-$VER ] || tar xf linux-$VER.tar.xz
cd linux-$VER

# block2mtd must present its device as NOR flash, or U-Boot's fw_printenv refuses it
grep -q 'mtd.type = MTD_NORFLASH' drivers/mtd/devices/block2mtd.c || patch -p0 < "$PATCHDIR/block2mtd-norflash.patch"
# PCI 16550 ports get the generic software RS-485 (em485), so Digi's seriald can set
# RS-485 / RTS-toggle mode instead of getting "not supported" (ports showed baud 0)
grep -q 'rs485_config = serial8250_em485_config' drivers/tty/serial/8250/8250_pci.c || patch -p0 < "$PATCHDIR/8250pci-em485.patch"
# Accept Digi's private RTS-toggle ioctl (seriald logged "failed to change portN for RTS toggle")
grep -q 'DIGI_TIOCSRTSTOGGLE' drivers/tty/serial/8250/8250_port.c || patch -p0 -l < "$PATCHDIR/8250-digi-rtstoggle.patch"
# Print line settings (is: os: cs: par: stp:) in /proc/tty/driver/serial as Digi's kernels do;
# the firmware's /etc/runt/update.d/serial parses them (ports showed "0 0N0" without)
grep -q 'uart_line_termios' drivers/tty/serial/serial_core.c || patch -p0 -l < "$PATCHDIR/serial-core-digi-lineinfo.patch"
# Emulated NCT1008 board temperature sensor (hwmon0, as lm90 shows it on the real board);
# read by the firmware for the "Temperature" line of "show system"
cp "$PATCHDIR/nct1008-emu.c" drivers/hwmon/
grep -q 'nct1008-emu.o' drivers/hwmon/Makefile || echo 'obj-y += nct1008-emu.o' >> drivers/hwmon/Makefile

cp "$DIGI_CONFIG" .config
./scripts/config --set-str LOCALVERSION "-ac0" \
  -e VIRTIO_MENU -e VIRTIO -e VIRTIO_PCI -e VIRTIO_PCI_LEGACY \
  -e VIRTIO_NET -e VIRTIO_BLK -e VIRTIO_CONSOLE \
  -e SERIAL_AMBA_PL011 -e SERIAL_AMBA_PL011_CONSOLE \
  -e MMC_SDHCI_PCI -e SERIAL_8250 -e SERIAL_8250_CONSOLE -e SERIAL_8250_PCI \
  -e MTD -e MTD_BLOCK2MTD -e MTD_CMDLINE_PARTS \
  -e RTC_DRV_PL031
# RTC_DRV_PL031: QEMU virt's real-time clock. Without it the guest has no /dev/rtc and every
# boot starts at the firmware build date (8 Oct 2026 00:00); Digi's .config already has
# RTC_HCTOSYS, so with the driver the clock is set from the host at boot, as a real unit's
# battery-backed RTC does(syslog and "date" showed October in December)
make olddefconfig
make mod2yesconfig
./scripts/config -e MODULE_SIG -e MODULE_SIG_FORCE -e MODULE_SIG_ALL \
  --set-str MODULE_SIG_KEY "certs/signing_key.pem"
make olddefconfig
# Build user and host as in Digi's kernel image ("jenkins@hpk-vln-daljk08")
export KBUILD_BUILD_USER=${KBUILD_BUILD_USER:-jenkins} KBUILD_BUILD_HOST=${KBUILD_BUILD_HOST:-hpk-vln-daljk08}
make -j"$(nproc)" Image
make kernelrelease
ls -lh arch/arm64/boot/Image
