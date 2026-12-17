# mh-digi: one emulated Digi Connect EZ 4 WS per container (QEMU aarch64 'virt' + our kernel +
# Digi's original squashfs). The kernel and the firmware squashfs are not in the image: they
# are mounted read-only at /fw, so the image holds no Digi code and can be rebuilt freely.
# Per-unit files (identity.env, accns.json, sd.img, bootflash.img, sim/, logs/) are at /unit.
#   build  make bootflash.img and sd.img from identity.env and accns.json
#   run    tap0 + DHCP + DNAT from the container address to the guest, then QEMU
FROM ubuntu:24.04
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      qemu-system-arm ipxe-qemu iproute2 iptables dnsmasq-base \
      u-boot-tools fdisk squashfs-tools fakeroot e2fsprogs python3 \
 && rm -rf /var/lib/apt/lists/*
COPY scripts/ /opt/digi/
COPY entrypoint.sh /opt/digi/entrypoint.sh
ENTRYPOINT ["/bin/sh", "/opt/digi/entrypoint.sh"]
CMD ["run"]
