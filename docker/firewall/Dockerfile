# mh-fw: egress firewall of a site and, behind the VPS forwarder, its WireGuard tunnel
# (both run with network_mode: host and NET_ADMIN).
# Same base and iptables backend (nf_tables) as the host and the mh-digi image.
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends iptables iproute2 python3 wireguard-tools \
    && rm -rf /var/lib/apt/lists/*
COPY mh_firewall.py mh_tunnel.sh /opt/mh/
HEALTHCHECK --interval=2s --timeout=2s --retries=60 CMD test -f /tmp/ready
ENTRYPOINT ["python3", "-u", "/opt/mh/mh_firewall.py"]
