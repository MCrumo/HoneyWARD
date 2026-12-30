# mh-observer: capture of a site's traffic (pcap ring + Zeek). Runs with network_mode: host,
# NET_ADMIN and NET_RAW. Zeek 9.0.1 LTS (official image, arm64 and amd64), pinned by digest.
FROM zeek/zeek:9.0.1@sha256:524cb0ce29f26a6a954fb9c357a8f92b95812476d8240f0ece26617ace249dd0
RUN apt-get update && apt-get install -y --no-install-recommends tcpdump iproute2 gzip conntrack \
    && rm -rf /var/lib/apt/lists/*
COPY mh_capture.sh mh_compress.sh mh.zeek mh_conntrack.py /opt/mh/
RUN chmod 755 /opt/mh/mh_compress.sh
HEALTHCHECK --interval=2s --timeout=2s --retries=60 CMD test -f /tmp/ready
ENTRYPOINT ["bash", "/opt/mh/mh_capture.sh"]
