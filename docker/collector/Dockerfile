# mh-collector: normalises a site's observation logs into SQLite (events.db) for Grafana.
# GeoIP: DB-IP Lite country and ASN databases (CC BY 4.0, https://db-ip.com), downloaded at
# build time (month given by DBIP_MONTH; no lookup ever leaves the honeypot at run time).
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-maxminddb \
    python3-yaml ca-certificates curl && rm -rf /var/lib/apt/lists/*
ARG DBIP_MONTH
RUN mkdir -p /opt/mh/geo && cd /opt/mh/geo && for db in country asn; do \
      curl -fsSL "https://download.db-ip.com/free/dbip-$db-lite-$DBIP_MONTH.mmdb.gz" | gunzip > "dbip-$db-lite-$DBIP_MONTH.mmdb"; \
    done && apt-get purge -y curl && apt-get autoremove -y
COPY mh_collector.py mh_reclassify.py scanners.yaml /opt/mh/
ENTRYPOINT ["python3", "-u", "/opt/mh/mh_collector.py"]
