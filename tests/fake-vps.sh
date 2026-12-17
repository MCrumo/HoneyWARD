#!/bin/sh
# Test harness for exposure.mode: wireguard without a real VPS.
#
# A container plays the VPS forwarder on a Docker network with a documentation range
# (198.51.100.0/24, TEST-NET-2), which the firewall treats as public addresses: WireGuard
# server, DNAT of every public port of the site to the host's tunnel address (no SNAT, so
# the services see the visitor's real address) and masquerade of the honeypot's egress.
# The attacker is an address of another documentation range (203.0.113.66, TEST-NET-3)
# inside the fake VPS, connecting to the VPS's public address: like a real attacker, it is
# not a Docker network of the host (Docker would otherwise protect, rewrite or forget a
# container address on the same host).
#
#   fake-vps.sh keys DIR              keys for the host and the fake VPS (DIR outside the repo)
#   fake-vps.sh site SITE.yaml DIR    site file with exposure.mode wireguard -> DIR/tunnel-site.yaml
#   fake-vps.sh up SITE_DIR DIR       start the fake VPS for a generated site
#   fake-vps.sh attacker CMD...       run CMD in the fake VPS as the attacker (connect to $VPS_IP,
#                                     bind the source to $ATTACKER_IP, e.g. with python3)
#   fake-vps.sh down                  remove the fake VPS and its network
set -eu
NET=mh-fakevps
SUBNET=198.51.100.0/24
VPS_IP=198.51.100.2
ATTACKER_IP=203.0.113.66
IMG=mh-fw:1

case "${1:-}" in
keys)
  d=$2; mkdir -p "$d"; umask 077
  for n in pi vps; do
    [ -f "$d/$n.key" ] || docker run --rm --entrypoint wg $IMG genkey > "$d/$n.key"
    docker run --rm -i --entrypoint wg $IMG pubkey < "$d/$n.key" > "$d/$n.pub"
  done
  chmod 600 "$d"/*.key
  echo "keys in $d: pi $(cat "$d/pi.pub"), vps $(cat "$d/vps.pub")";;
site)
  python3 - "$2" "$3" "$VPS_IP" <<'PY'
import sys, yaml, os
src, d, vps = sys.argv[1:]
s = yaml.safe_load(open(src))
s.pop("host", None)
s["exposure"] = {"mode": "wireguard", "wireguard": {
    "address": "10.66.0.2/32", "private_key_file": os.path.join(d, "pi.key"),
    "peer": {"public_key": open(os.path.join(d, "vps.pub")).read().strip(),
             "endpoint": f"{vps}:51820", "keepalive": 25}}}
out = os.path.join(d, "tunnel-site.yaml")
yaml.safe_dump(s, open(out, "w"), sort_keys=False)
print(out)
PY
  ;;
up)
  site=$2; d=$3
  # no masquerade on the attacker network: on the same host, Docker would otherwise rewrite
  # the attacker's address (a test artefact; real attackers are not Docker subnets of the host).
  # The fake VPS reaches the Internet through a second interface on Docker's default bridge.
  docker network inspect $NET >/dev/null 2>&1 || docker network create --subnet $SUBNET \
    -o com.docker.network.bridge.enable_ip_masquerade=false $NET >/dev/null
  docker rm -f mh-fakevps >/dev/null 2>&1 || true
  rules=$(python3 - "$site/tunnel/forward.json" <<'PY'
import json, sys
f = json.load(open(sys.argv[1]))
for p in f["ports"]:
    for chain in ("PREROUTING -i $PUB", "OUTPUT -s $ATTACKER_IP"):
        print("iptables -t nat -A %s -p tcp --dport %d -j DNAT --to-destination %s:%d"
              % (chain, p["public"], f["pi_address"], p["host"]))
PY
)
  docker create --name mh-fakevps --network $NET --ip $VPS_IP --cap-add NET_ADMIN \
    --sysctl net.ipv4.ip_forward=1 -v "$d/vps.key:/run/vps.key:ro" --entrypoint sh $IMG -c "
set -e
PUB=\$(ip -o -4 addr | awk '/ $VPS_IP\\//{print \$2}')
WAN=\$(ip -o -4 addr | awk '/ 172\\.17\\./{print \$2}')
ip route replace default via 172.17.0.1 dev \$WAN
ip link add wg0 type wireguard
wg set wg0 private-key /run/vps.key listen-port 51820 peer $(cat "$d/pi.pub") allowed-ips 10.66.0.2/32
ip addr add 10.66.0.1/24 dev wg0
ip link set wg0 mtu 1420 up
ip addr add $ATTACKER_IP/32 dev lo
ATTACKER_IP=$ATTACKER_IP
$rules
# as the real VPS: every other port too (except its WireGuard port), same number
iptables -t nat -A PREROUTING -i \$PUB -p tcp -j DNAT --to-destination 10.66.0.2
iptables -t nat -A PREROUTING -i \$PUB -p udp ! --dport 51820 -j DNAT --to-destination 10.66.0.2
iptables -t nat -A OUTPUT -s $ATTACKER_IP -p tcp -j DNAT --to-destination 10.66.0.2
iptables -A FORWARD -j ACCEPT
iptables -t nat -A POSTROUTING -s 10.66.0.2 -o \$WAN -j MASQUERADE
echo fake VPS up: public \$PUB, Internet \$WAN; exec sleep infinity" >/dev/null
  docker network connect bridge mh-fakevps
  docker start mh-fakevps >/dev/null
  sleep 2; docker logs mh-fakevps;;
attacker)
  shift
  docker exec mh-fakevps "$@";;
down)
  docker rm -f mh-fakevps >/dev/null 2>&1 || true
  docker network rm $NET >/dev/null 2>&1 || true
  echo "fake VPS removed";;
*) sed -n 2,16p "$0"; exit 1;;
esac
