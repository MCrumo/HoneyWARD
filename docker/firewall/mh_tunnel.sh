#!/bin/sh
# Honeypot WireGuard tunnel to the VPS forwarder (exposure.mode: wireguard).
#
# Runs in the `tunnel` service (network_mode: host, NET_ADMIN) and creates the WireGuard
# interface in the host namespace. It adds the address but no routes: only the honeypot
# subnets use the tunnel, through the firewall's policy routing, so the host's own traffic
# (updates, management) keeps its local uplink. The peer accepts any source address
# (AllowedIPs 0.0.0.0/0) because the VPS forwards visitors with their real addresses.
# The private key is a read-only mount of a file kept outside the repository.
# On stop the interface stays (the firewall's rules and routes refer to it); the next
# start recreates it. State: /site/tunnel/state.json, every 30 s.
set -eu
: "${WG_IF:?}" "${WG_ADDRESS:?}" "${WG_PEER_KEY:?}" "${WG_ENDPOINT:?}"
KEY=/run/mh/wg.key
OUT=/site/tunnel

ip link del "$WG_IF" 2>/dev/null || true
ip link add "$WG_IF" type wireguard
wg set "$WG_IF" private-key "$KEY" \
  peer "$WG_PEER_KEY" endpoint "$WG_ENDPOINT" allowed-ips 0.0.0.0/0 \
  persistent-keepalive "${WG_KEEPALIVE:-25}"
ip addr add "$WG_ADDRESS" dev "$WG_IF"
ip link set "$WG_IF" mtu "${WG_MTU:-1420}" up
echo "tunnel $WG_IF $WG_ADDRESS -> $WG_ENDPOINT up (public key $(wg show "$WG_IF" public-key))"

# Strict reverse-path filtering would drop visitors arriving on the tunnel (their source
# routes via the local uplink). Loose (2) or off (0) is needed; /proc/sys is read-only
# here, so only warn.
rp=$(cat /proc/sys/net/ipv4/conf/all/rp_filter)
rpi=$(cat "/proc/sys/net/ipv4/conf/$WG_IF/rp_filter")
[ "$rp" = 1 ] || [ "$rpi" = 1 ] && echo "WARNING: rp_filter is strict (1); set net.ipv4.conf.all.rp_filter=2 on the host"

touch /tmp/ready
trap 'exit 0' TERM INT
while :; do
  hs=$(wg show "$WG_IF" latest-handshakes | awk '{print $2}')
  set -- $(wg show "$WG_IF" transfer | awk '{print $2, $3}')
  cat > "$OUT/.state.json" <<EOF
{"ts": "$(date -u +%Y-%m-%dT%H:%M:%S+00:00)", "interface": "$WG_IF", "address": "$WG_ADDRESS",
 "endpoint": "$WG_ENDPOINT", "latest_handshake": ${hs:-0}, "rx_bytes": ${1:-0}, "tx_bytes": ${2:-0}}
EOF
  mv "$OUT/.state.json" "$OUT/state.json"
  sleep 30 & wait $!
done
