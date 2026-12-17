#!/bin/sh
# Entrypoint of the mh-digi container.
#
#   build   bootflash.img (U-Boot environment from /unit/identity.env) and sd.img (firmware
#           squashfs + /unit/accns.json) in /unit, owned by HOST_UID:HOST_GID afterwards
#   run     network plumbing, then QEMU in the foreground (its console is the container log)
#
# Network in "run" (the container needs NET_ADMIN, /dev/net/tun and net.ipv4.ip_forward=1):
#
#   visitor ──► container interface (edge or serial network) ──DNAT──► tap0 $GUEST_GW ──► guest eth2 $GUEST_IP
#
# The guest's WAN interface asks for DHCP, as on a real unit; dnsmasq hands it GUEST_IP on
# a hospital-like LAN (GUEST_MASK) with the container as router. The
# address is visible from outside (e.g. in the HTTP redirect), so the generator picks a
# plausible one per site instead of a fixed default. Inbound connections to
# GUEST_TCP_PORTS (and ICMP echo) are forwarded with DNAT only, so the guest sees the
# visitor's real source address and answers through the container.
#
# Connections the guest opens itself (an attacker's downloads, callbacks):
#   GUEST_EGRESS=0  all dropped, and no DNS server is offered;
#   GUEST_EGRESS=1  masqueraded out of the edge interface (the one with the default route),
#                   where the site's firewall service applies the egress policy (protocols,
#                   rates, volume, private ranges, tunnel); never towards the internal serial
#                   network. dnsmasq then also offers DNS: every query is logged to
#                   /unit/logs/dns.log, names without a dot are not resolved (no internal
#                   compose names) and Digi's cloud domains (Remote Manager, firmware and time
#                   servers: devicecloud.com, digi.com) get NXDOMAIN, so the unit never calls home.
set -eu
U=/unit
HOST_UID=${HOST_UID:-0}
HOST_GID=${HOST_GID:-0}

case "${1:-run}" in
build)
  [ -f $U/identity.env ] && [ -f $U/accns.json ] || { echo "missing $U/identity.env or $U/accns.json"; exit 1; }
  ( set -a; . $U/identity.env; set +a; OUT=$U/bootflash.img sh /opt/digi/make-bootenv.sh )
  ACCNS=$U/accns.json sh /opt/digi/make-sdimg.sh /fw/rootfs.squashfs $U/sd.img
  chown "$HOST_UID:$HOST_GID" $U/bootflash.img $U/sd.img
  ;;
run)
  [ -f $U/sd.img ] && [ -f $U/bootflash.img ] || { echo "missing images: run the build step first"; exit 1; }
  GW=${GUEST_GW:-10.40.12.1}
  GUEST=${GUEST_IP:-10.40.12.21}
  MASK=${GUEST_MASK:-255.255.255.0}
  PREFIX=$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_network("0.0.0.0/"+sys.argv[1]).prefixlen)' "$MASK")
  GUEST_TCP_PORTS=${GUEST_TCP_PORTS:-22,80,443}

  mkdir -p $U/sim $U/logs
  chown "$HOST_UID:$HOST_GID" $U/sim $U/logs
  ip tuntap add dev tap0 mode tap
  ip addr add $GW/$PREFIX dev tap0
  ip link set tap0 up

  GUEST_EGRESS=${GUEST_EGRESS:-0}
  WAN=$(ip route show default | awk '{print $5; exit}')
  # one fixed DHCP lease for the guest; DNS only when the guest may go out
  if [ "$GUEST_EGRESS" = 1 ]; then
    # dnsmasq runs as nobody and keeps its log at mode 660: group = the host user's group
    : > $U/logs/dns.log && chown "nobody:$HOST_GID" $U/logs/dns.log
    DNS="--dhcp-option=option:dns-server,$GW --domain-needed --bogus-priv --no-hosts
         --local=/devicecloud.com/ --local=/digi.com/ --log-queries --log-facility=$U/logs/dns.log"
  else
    DNS="--port=0"
  fi
  # shellcheck disable=SC2086
  dnsmasq $DNS --interface=tap0 --bind-interfaces --except-interface=lo \
          --dhcp-range=$GUEST,$GUEST,$MASK,12h \
          --dhcp-option=option:router,$GW --dhcp-leasefile=/tmp/dnsmasq.leases

  # DNAT from every container interface except tap0: the edge network (published ports)
  # and the internal serial network (consumers, integration engine)
  iptables -t nat -A PREROUTING ! -i tap0 -p tcp -m multiport --dports "$GUEST_TCP_PORTS" \
           -j DNAT --to-destination $GUEST
  iptables -t nat -A PREROUTING ! -i tap0 -p icmp --icmp-type echo-request -j DNAT --to-destination $GUEST
  iptables -P FORWARD DROP
  iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  iptables -A FORWARD ! -i tap0 -o tap0 -d $GUEST -m conntrack --ctstate NEW,DNAT -j ACCEPT
  if [ "$GUEST_EGRESS" = 1 ] && [ -n "$WAN" ]; then
    # Digi's call-home never leaves, whatever the site policy allows. Besides the cloud names
    # (NXDOMAIN above), the firmware falls back to fixed addresses, seen in a capture on
    # Remote Manager over EDP (tcp 3199, 52.73.118.175) and Digi's time server
    # (NTP, 35.164.164.69). Counted under the comment digi-call-home.
    for rule in "-p tcp --dport 3199" "-p udp --dport 123" "-d 52.73.118.175" "-d 35.164.164.69"; do
      # shellcheck disable=SC2086
      iptables -A FORWARD -i tap0 $rule -m comment --comment digi-call-home -j DROP
    done
    iptables -A FORWARD -i tap0 -o "$WAN" -m conntrack --ctstate NEW -j ACCEPT
    iptables -t nat -A POSTROUTING -s $GUEST -o "$WAN" -j MASQUERADE
  fi
  # everything else the guest starts itself is dropped (counted: iptables -vnL FORWARD)
  iptables -A FORWARD -i tap0 -j DROP

  echo "mh-digi: guest $GUEST behind $(ip -4 -o addr show | awk '$2!="lo" && $2!="tap0" {printf "%s ", $4}'), forwarding tcp $GUEST_TCP_PORTS, guest egress $([ "$GUEST_EGRESS" = 1 ] && echo "via $WAN (site firewall policy)" || echo dropped)"
  # Remote syslog of the guest (its configuration sends system.log to the gateway, as a
  # hospital's central log server): one line per message in logs/syslog.log, read by the
  # site's collector (logins, configuration changes, the firmware's own events).
  : > $U/logs/syslog.log && chown "$HOST_UID:$HOST_GID" $U/logs/syslog.log
  python3 -u -c '
import datetime, socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], 514))
with open(sys.argv[2], "a", buffering=1) as f:
    while True:
        data, src = s.recvfrom(8192)
        msg = data.decode("utf-8", "replace").strip().replace("\n", " ")
        f.write(datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")
                + "\t" + src[0] + "\t" + msg + "\n")
' "$GW" $U/logs/syslog.log &

  # the serial-port sockets QEMU creates in /unit/sim must be writable by the simulators,
  # which run as the host user
  umask 000
  exec env K=/fw/Image SD=$U/sd.img BF=$U/bootflash.img SIM_DIR=$U/sim \
       NET_MODE=tap TAP_IF=tap0 CONSOLE_ADDR=0.0.0.0 CONSOLE_PORT=4440 \
       sh /opt/digi/run-qemu.sh </dev/null
  ;;
*)
  exec "$@"
  ;;
esac
