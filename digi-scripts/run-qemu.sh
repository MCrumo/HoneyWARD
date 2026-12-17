#!/bin/sh
# First boot of the Digi Connect EZ 4 WS on QEMU virt (development run).
#   ttyAMA0 (stdio)        kernel console
#   ttyS0, ttyS1           pci-serial-2x  (SoC UARTs on the real board; getty runs on ttyS0)
#   ttyS2..ttyS5           pci-serial-4x  (= /dev/serial/port1..4, the external ports)
#   eth0, eth1             virtio-net; /etc/rc renames eth0 -> eth2, giving eth1/eth2 as on the device
#                          eth2 (WAN) = n0 (tap in the container, or user-mode with hostfwd);
#                          eth1 (LAN) = n1, user-mode with restrict=on: present, as the firmware
#                          expects, but it cannot reach the host or the outside (an unrestricted
#                          user-mode NIC lets the guest out through QEMU's own sockets,
#                          bypassing every rule on the tap side)
# Exit QEMU with Ctrl-A then X.
set -eu
K=${K:-$HOME/honeyward/kernel/linux-6.18.32/arch/arm64/boot/Image}
SD=${SD:-./sd.img}
BF=${BF:-./bootflash.img}
MTDPARTS="spi0:256k(rcw),1024k(boot),512k(misc),128k(bootenv)"
# Bootloader version shown by "show system"; read by the firmware from boot_ver= on the
# kernel command line (no spaces). Digi's format is dotted numeric, optionally -<git hash>
# (e.g. 19.7.23.0-15f936e0ed on a TX40, 24.12.153.0 on a Connect EZ Mini). The real value
# for the EZ 4 WS is unknown: this default is a placeholder in the right format.
BOOT_VER=${BOOT_VER:-24.12.153.0}
# External serial ports. Without SIM_DIR they are left unconnected (null). With SIM_DIR,
# each port is a Unix socket $SIM_DIR/portN.sock on which QEMU listens; a device
# simulator connects to it and plays the clinical device on that port.
SIM_DIR=${SIM_DIR:-}
# TCP services the Digi opens for its serial ports (raw TCP 4001+ by default),
# forwarded from host port (guest port + SERIAL_HOST_OFFSET) on HOST_ADDR.
SERIAL_TCP_PORTS=${SERIAL_TCP_PORTS-4001 4002 4003 4004}   # may be set empty
SERIAL_HOST_OFFSET=${SERIAL_HOST_OFFSET:-0}
# Host side of the forwards, so that several instances can run on one host.
HOST_ADDR=${HOST_ADDR:-127.0.0.1}
CONSOLE_ADDR=${CONSOLE_ADDR:-127.0.0.1}   # 0.0.0.0 inside a container, so the console can be published
CONSOLE_PORT=${CONSOLE_PORT:-4440}
# WAN network (eth2 in the guest):
#   user  QEMU user-mode NAT with host port forwards (development). A connection to a port
#         the guest does not serve is accepted and then closed: a fingerprint.
#   tap   an existing tap interface ($TAP_IF), set up by the caller (the mh-digi container
#         entrypoint: DHCP for the guest and DNAT from the container's address). The guest
#         has its own TCP stack on the wire and sees the visitors' real source addresses.
NET_MODE=${NET_MODE:-user}
TAP_IF=${TAP_IF:-tap0}
HTTP_PORT=${HTTP_PORT:-8080}
HTTPS_PORT=${HTTPS_PORT:-8443}
SSH_PORT=${SSH_PORT:-8022}

PORTS=""
for n in 1 2 3 4; do
  if [ -n "$SIM_DIR" ]; then
    PORTS="$PORTS -chardev socket,id=p$n,path=$SIM_DIR/port$n.sock,server=on,wait=off"
  else
    PORTS="$PORTS -chardev null,id=p$n"
  fi
done
FWD=""
for p in $SERIAL_TCP_PORTS; do
  FWD="$FWD,hostfwd=tcp:$HOST_ADDR:$((p + SERIAL_HOST_OFFSET))-:$p"
done
[ -n "$SIM_DIR" ] && mkdir -p "$SIM_DIR"
if [ "$NET_MODE" = tap ]; then
  WAN="-netdev tap,id=n0,ifname=$TAP_IF,script=no,downscript=no"
else
  WAN="-netdev user,id=n0,hostfwd=tcp:$HOST_ADDR:$HTTP_PORT-:80,hostfwd=tcp:$HOST_ADDR:$HTTPS_PORT-:443,hostfwd=tcp:$HOST_ADDR:$SSH_PORT-:22$FWD"
fi

exec qemu-system-aarch64 \
  -M virt -cpu cortex-a53 -smp 1 -m 1024 -nographic -no-reboot \
  -kernel "$K" \
  -append "console=ttyAMA0 root=/dev/mmcblk0p1 rootfstype=squashfs ro rootwait init=/bin/init bootpart=a boot_ver=$BOOT_VER block2mtd.block2mtd=/dev/vda,64KiB,spi0 mtdparts=$MTDPARTS" \
  -device sdhci-pci,addr=0x3 \
  -drive if=none,id=emmc0,file="$SD",format=raw \
  -device sd-card,drive=emmc0 \
  -drive if=none,id=spinor,file="$BF",format=raw \
  -device virtio-blk-pci,addr=0x8,drive=spinor \
  -chardev socket,id=u0,host=$CONSOLE_ADDR,port=$CONSOLE_PORT,server=on,wait=off,telnet=on \
  -chardev null,id=u1 \
  -device pci-serial-2x,addr=0x4,chardev1=u0,chardev2=u1 \
  $PORTS \
  -device pci-serial-4x,addr=0x5,chardev1=p1,chardev2=p2,chardev3=p3,chardev4=p4 \
  $WAN \
  -device virtio-net-pci,addr=0x6,netdev=n0 \
  -netdev user,id=n1,net=10.0.3.0/24,restrict=on \
  -device virtio-net-pci,addr=0x7,netdev=n1
