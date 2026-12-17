#!/usr/bin/env python3
"""Grafana dashboards of a medical honeypot site, generated from compact definitions.

Four dashboards over the collector's SQLite database (observer/events.db). Each panel
serves the depth of interaction,
movement between services, the honeytokens, or safe operation.
  mh-overview   tiles, events over time per service, level funnel, ports, top sources,
                live feed of L3+ events
  mh-service    one service: events by action, credentials, clients, actions by level
  mh-attacker   one source: identity, level over time per service, every event
  mh-health     egress and kill switch, blocked attempts, capture and disk, collector,
                own traffic

Colours: the categorical slots of the validated reference palette (dark mode, Grafana's
default theme) in fixed order per service; a single-hue blue ramp for levels; status
colours only for state (kill switch, staleness), always with a text value.
Usage: write(directory, services) -> one JSON file per dashboard.
"""
import json
import os
import re

DS = {"type": "frser-sqlite-datasource", "uid": "mh-events"}
SERIES = ["#3987e5", "#d95926", "#199e70", "#c98500", "#d55181", "#0ca30c", "#9085e9", "#e66767"]
LEVEL_COLOURS = ["#184f95", "#256abf", "#3987e5", "#6da7ec", "#9ec5f4", "#cde2fb"]
GOOD, WARNING, CRITICAL = "#0ca30c", "#fab219", "#d03b3b"
# Grafana's global time range in milliseconds ($__from/$__to; the plugin's only macro is
# $__unixEpochGroupSeconds, and it opens the database read-only, query_only)
WINDOW = "ts BETWEEN $__from / 1000.0 AND $__to / 1000.0"
INBOUND = f"direction = 'inbound' AND internal <= $internal AND {WINDOW}"
BUCKET = "CAST(ts / ($__interval_ms / 1000.0) AS INTEGER) * ($__interval_ms / 1000)"


def target(sql, kind="table", ref="A"):
    sql = " ".join(sql.split())
    t = {"refId": ref, "datasource": DS, "queryText": sql, "rawQueryText": sql,
         "queryType": "time series" if kind == "ts" else "table"}
    if kind == "ts":
        t["timeColumns"] = ["time"]
    return t


class Board:
    def __init__(self, uid, title, description):
        self.d = {"uid": uid, "title": title, "description": description, "tags": ["medical-honeypot"],
                  "timezone": "utc", "refresh": "30s", "schemaVersion": 39, "editable": False,
                  "time": {"from": "now-24h", "to": "now"}, "templating": {"list": [internal_var()]},
                  "links": [{"title": "Dashboards", "type": "dashboards", "tags": ["medical-honeypot"],
                             "asDropdown": True}],
                  "panels": []}
        self.y = 0
        self.x = 0
        self.row_h = 0

    def add(self, panel, w, h):
        if self.x + w > 24:
            self.x, self.y, self.row_h = 0, self.y + self.row_h, 0
        panel["id"] = len(self.d["panels"]) + 1
        panel["gridPos"] = {"x": self.x, "y": self.y, "w": w, "h": h}
        panel.setdefault("datasource", DS)
        self.d["panels"].append(panel)
        self.x += w
        self.row_h = max(self.row_h, h)
        return panel

    def newline(self):
        if self.x:
            self.x, self.y, self.row_h = 0, self.y + self.row_h, 0


def internal_var():
    return {"type": "custom", "name": "internal", "label": "Traffic",
            "query": "external only : 0,including our own : 1",
            "current": {"text": "external only", "value": "0"},
            "options": [{"text": "external only", "value": "0", "selected": True},
                        {"text": "including our own", "value": "1", "selected": False}]}


def query_var(name, label, sql):
    sql = " ".join(sql.split())
    return {"type": "query", "name": name, "label": label, "datasource": DS, "refresh": 2,
            "query": sql, "definition": sql, "sort": 0, "includeAll": False}


def stat(title, sql, unit="none", desc="", colour=SERIES[0], mappings=None, thresholds=None, decimals=0):
    return {"type": "stat", "title": title, "description": desc, "targets": [target(sql)],
            "options": {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                        "colorMode": "value" if (mappings or thresholds) else "none", "graphMode": "none",
                        "textMode": "value", "justifyMode": "center"},
            "fieldConfig": {"defaults": {"unit": unit, "decimals": decimals, "mappings": mappings or [],
                                         "color": {"mode": "thresholds" if thresholds else "fixed",
                                                   "fixedColor": colour},
                                         "thresholds": {"mode": "absolute",
                                                        "steps": thresholds or [{"color": colour, "value": None}]}},
                            "overrides": []}}


def series_overrides(names):
    # series are named after a label of the long-format query (displayName below); match
    # loosely so the colour follows the entity whatever prefix Grafana adds
    return [{"matcher": {"id": "byRegexp", "options": f"^(.* )?{re.escape(n)}$"},
             "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": SERIES[i % len(SERIES)]}}]}
            for i, n in enumerate(names)]


def timeseries(title, sql, desc="", stacked=True, bars=True, unit="short", names=(), points=False, ymax=None,
               label="service"):
    """label: the string column of the long-format query that names each series."""
    style = "points" if points else ("bars" if bars else "line")
    return {"type": "timeseries", "title": title, "description": desc, "interval": "1m",
            "maxDataPoints": 100 if bars else 1000,      # bars of ~1/100 of the range, not 1 minute
            "targets": [target(sql, "ts")],
            "options": {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
                        "tooltip": {"mode": "multi", "sort": "desc"}},
            "fieldConfig": {"defaults": {"unit": unit, "min": 0, "max": ymax,
                                         "displayName": "${__field.labels.%s}" % label,
                                         "custom": {"drawStyle": style, "lineWidth": 2, "fillOpacity": 80 if bars else 0,
                                                    "pointSize": 9, "barAlignment": 0, "spanNulls": False,
                                                    "stacking": {"mode": "normal" if stacked else "none"},
                                                    "axisSoftMin": 0, "gradientMode": "none",
                                                    "showPoints": "always" if points else "never"},
                                         "color": {"mode": "palette-classic"}},
                            "overrides": series_overrides(names)}}


def bars(title, sql, desc="", colour=SERIES[0], level_colours=False):
    p = {"type": "bargauge", "title": title, "description": desc, "targets": [target(sql)],
         "options": {"orientation": "horizontal", "displayMode": "basic", "showUnfilled": True,
                     "valueMode": "text", "namePlacement": "left", "sizing": "manual",
                     "minVizHeight": 16, "maxVizHeight": 26, "text": {"titleSize": 13, "valueSize": 15},
                     "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": True}},
         "fieldConfig": {"defaults": {"min": 0, "unit": "short", "decimals": 0,
                                      "color": {"mode": "fixed", "fixedColor": colour},
                                      "thresholds": {"mode": "absolute", "steps": [{"color": colour, "value": None}]}},
                         "overrides": []}}
    if level_colours:
        p["fieldConfig"]["overrides"] = []
        p["fieldConfig"]["defaults"]["color"] = {"mode": "fixed", "fixedColor": LEVEL_COLOURS[3]}
    return p


def table(title, sql, desc="", links=None, widths=None, level_col=None):
    overrides = []
    for col, url in (links or {}).items():
        overrides.append({"matcher": {"id": "byName", "options": col},
                          "properties": [{"id": "links", "value": [{"title": "Open", "url": url}]}]})
    for col, w in (widths or {}).items():
        overrides.append({"matcher": {"id": "byName", "options": col},
                          "properties": [{"id": "custom.width", "value": w}]})
    if level_col:
        overrides.append({"matcher": {"id": "byName", "options": level_col},
                          "properties": [{"id": "custom.cellOptions", "value": {"type": "color-text"}},
                                         {"id": "color", "value": {"mode": "thresholds"}},
                                         {"id": "thresholds", "value": {"mode": "absolute", "steps": [
                                             {"color": LEVEL_COLOURS[i], "value": None if i == 0 else i}
                                             for i in range(6)]}}]})
    return {"type": "table", "title": title, "description": desc, "targets": [target(sql)],
            "options": {"showHeader": True, "cellHeight": "sm", "footer": {"show": False}},
            "fieldConfig": {"defaults": {"custom": {"align": "auto", "filterable": True, "inspect": True}},
                            "overrides": overrides}}


def text(title, content):
    return {"type": "text", "title": title, "options": {"mode": "markdown", "content": content}}


TIME = "datetime(ts, 'unixepoch') AS time_utc"


def overview(services):
    b = Board("mh-overview", "Overview", "Who reaches the site, how deep, and what they touch.")
    b.add(stat("Sources", f"SELECT count(DISTINCT src_ip) FROM events WHERE {INBOUND}",
               desc="Distinct source addresses with at least one inbound event."), 4, 4)
    b.add(stat("Connections", f"SELECT count(*) FROM events WHERE source = 'zeek-conn' AND {INBOUND}",
               desc="Inbound connections seen by Zeek (any state)."), 4, 4)
    b.add(stat("Login attempts (L3)", f"SELECT count(*) FROM events WHERE level = 3 AND {INBOUND}",
               desc="Failed or unconfirmed authentication attempts: HTTP Basic, SSH, engine, Digi."), 4, 4)
    b.add(stat("Access and actions (L4+)", f"SELECT count(*) FROM events WHERE level >= 4 AND {INBOUND}",
               desc="Successful logins, serial data read, honeytokens, writes."), 4, 4)
    b.add(stat("Kill switch", "SELECT count(*) FROM firewall f WHERE ts = (SELECT max(ts) FROM firewall) AND killed IS NOT NULL",
               desc="Services whose egress the firewall has cut (latest counters).",
               mappings=[{"type": "value", "options": {"0": {"text": "not triggered", "color": GOOD}}},
                         {"type": "range", "options": {"from": 1, "to": 1000, "result": {"text": "TRIGGERED", "color": CRITICAL}}}]),
          4, 4)
    b.add(stat("Disk free", "SELECT disk_free_bytes * 100.0 / disk_bytes FROM capture ORDER BY ts DESC LIMIT 1",
               unit="percent", desc="Free space on the capture disk.",
               thresholds=[{"color": CRITICAL, "value": None}, {"color": WARNING, "value": 10}, {"color": GOOD, "value": 25}]),
          4, 4)
    b.add(timeseries("Inbound events per service",
                     f"SELECT {BUCKET} AS time, coalesce(service, '(no service)') AS service, count(*) AS events "
                     f"FROM events WHERE {INBOUND} GROUP BY 1, 2 ORDER BY 1",
                     desc="Every inbound event (connections, requests, logins…) per interval.",
                     names=services + ["(no service)"]), 24, 8)
    b.add(bars("Sources by deepest level reached",
               f"WITH per AS (SELECT src_ip, max(level) AS lvl FROM events WHERE {INBOUND} GROUP BY src_ip) "
               "SELECT 'L' || level || ' ' || name AS stage, (SELECT count(*) FROM per WHERE lvl >= levels.level) AS sources "
               "FROM levels ORDER BY level",
               desc="Funnel: how many sources reached at least each interaction level "
                    "(L0 scan, L1 connect, L2 protocol request, L3 authentication, L4 data access, L5 action).",
               level_colours=True), 12, 8)
    b.add(bars("Most targeted ports (sources)",
               f"SELECT coalesce(service, 'closed') || ' ' || dst_port AS port, count(DISTINCT src_ip) AS sources "
               f"FROM events WHERE source = 'zeek-conn' AND {INBOUND} GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 10",
               desc="Public ports by number of distinct sources (top 10); 'closed' = ports the site does not serve."),
          12, 8)
    b.add(table("Top sources",
                f"SELECT src_ip AS source, country, asn_org AS network, scanner, max(level) AS max_level, "
                f"count(*) AS events, group_concat(DISTINCT service) AS services, "
                f"datetime(min(ts), 'unixepoch') AS first_seen, datetime(max(ts), 'unixepoch') AS last_seen "
                f"FROM events WHERE {INBOUND} GROUP BY src_ip ORDER BY max_level DESC, events DESC LIMIT 100",
                desc="Click a source to open its timeline.",
                links={"source": "/d/mh-attacker?var-src=${__value.raw}&var-internal=${internal}&${__url_time_range}"},
                level_col="max_level"), 24, 9)
    b.add(table("Latest events at L3 and above",
                f"SELECT {TIME}, src_ip AS source, country, service, level, action, username, password, honeytoken, "
                f"detail FROM events WHERE level >= 3 AND {INBOUND} ORDER BY ts DESC LIMIT 200",
                links={"source": "/d/mh-attacker?var-src=${__value.raw}&var-internal=${internal}&${__url_time_range}"},
                widths={"time_utc": 160, "source": 130, "country": 70, "level": 60}, level_col="level"), 24, 10)
    return b.d


def service_board(services):
    b = Board("mh-service", "Per service", "What visitors do on one service.")
    b.d["templating"]["list"].append(query_var("service", "Service",
                                               "SELECT DISTINCT service FROM events WHERE service IS NOT NULL ORDER BY 1"))
    w = f"service = '$service' AND {INBOUND}"
    b.add(timeseries("Events by action", f"SELECT {BUCKET} AS time, action, count(*) AS events FROM events "
                     f"WHERE {w} GROUP BY 1, 2 ORDER BY 1", label="action"), 24, 8)
    b.add(table("Credentials tried",
                f"SELECT username, password, count(*) AS attempts, count(DISTINCT src_ip) AS sources, "
                f"max(level) AS max_level, datetime(max(ts), 'unixepoch') AS last_seen FROM events "
                f"WHERE {w} AND username IS NOT NULL GROUP BY 1, 2 ORDER BY attempts DESC LIMIT 200",
                desc="Usernames and passwords (HTTP Basic carries the password; SSH, engine and Digi logs only the user). "
                     "max_level 4 = the login succeeded.", level_col="max_level"), 12, 9)
    b.add(table("Clients",
                f"SELECT coalesce(json_extract(detail, '$.calling_aet'), json_extract(detail, '$.user_agent'), "
                f"json_extract(detail, '$.client'), json_extract(detail, '$.login_service')) AS client, "
                f"count(*) AS events, count(DISTINCT src_ip) AS sources FROM events WHERE {w} "
                f"GROUP BY 1 HAVING client IS NOT NULL ORDER BY events DESC LIMIT 100",
                desc="DICOM calling AE titles, HTTP user agents, SSH client versions."), 12, 9)
    b.add(table("Actions by level",
                f"SELECT level, action, coalesce(kind, '') AS port_kind, count(*) AS events, count(DISTINCT src_ip) AS sources, "
                f"count(honeytoken) AS honeytokens FROM events WHERE {w} GROUP BY 1, 2, 3 ORDER BY level DESC, events DESC",
                level_col="level"), 12, 9)
    b.add(table("Honeytokens used",
                f"SELECT honeytoken, count(*) AS events, group_concat(DISTINCT src_ip) AS sources, "
                f"datetime(max(ts), 'unixepoch') AS last_seen FROM events WHERE {w} AND honeytoken IS NOT NULL "
                f"GROUP BY 1 ORDER BY events DESC", desc="Synthetic patients, accession numbers and study UIDs "
                "that exist only in this site."), 12, 9)
    b.add(table("Events", f"SELECT {TIME}, src_ip AS source, country, level, action, dst_port, username, honeytoken, detail "
                f"FROM events WHERE {w} AND level >= 1 ORDER BY ts DESC LIMIT 300",
                links={"source": "/d/mh-attacker?var-src=${__value.raw}&var-internal=${internal}&${__url_time_range}"},
                widths={"time_utc": 160, "source": 130, "country": 70, "level": 60}, level_col="level"), 24, 12)
    return b.d


def attacker(services):
    b = Board("mh-attacker", "Attacker", "Everything one source did, across services.")
    b.d["templating"]["list"].append(query_var(
        "src", "Source", "SELECT src_ip FROM events WHERE direction = 'inbound' AND src_ip IS NOT NULL "
        "GROUP BY src_ip ORDER BY max(level) DESC, count(*) DESC LIMIT 500"))
    w = f"src_ip = '$src' AND direction = 'inbound' AND {WINDOW}"
    one = f"FROM events WHERE src_ip = '$src' AND country IS NOT NULL ORDER BY ts DESC LIMIT 1"
    b.add(stat("Country", f"SELECT country {one}", colour=SERIES[0]), 3, 4)
    b.add(stat("Network", f"SELECT asn_org {one}"), 7, 4)
    b.add(stat("Known scanner", f"SELECT coalesce((SELECT scanner {one}), 'no')"), 4, 4)
    b.add(stat("Deepest level", f"SELECT max(level) FROM events WHERE {w}",
               thresholds=[{"color": LEVEL_COLOURS[i], "value": None if i == 0 else i} for i in range(6)]), 3, 4)
    b.add(stat("Events", f"SELECT count(*) FROM events WHERE {w}"), 3, 4)
    b.add(stat("Services touched", f"SELECT count(DISTINCT service) FROM events WHERE {w}"), 4, 4)
    b.add(timeseries("Level over time per service",
                     f"SELECT ts AS time, coalesce(service, '(no service)') AS service, level FROM events WHERE {w} ORDER BY ts",
                     desc="Each point is one event: its interaction level (0-5) on the service it targeted. "
                          "Points on several services show movement through the site.",
                     points=True, stacked=False, bars=False, names=services + ["(no service)"], ymax=5), 24, 9)
    b.add(table("Events", f"SELECT {TIME}, service, dst_port, kind, level, action, username, password, honeytoken, detail "
                f"FROM events WHERE {w} ORDER BY ts LIMIT 2000",
                widths={"time_utc": 160, "level": 60}, level_col="level"), 24, 14)
    return b.d


def health(services):
    b = Board("mh-health", "Health and data control", "Is the containment and the observation working?")
    age = "CAST(strftime('%s', 'now') - max(ts) AS INTEGER)"
    stale = [{"color": GOOD, "value": None}, {"color": WARNING, "value": 180}, {"color": CRITICAL, "value": 900}]
    b.add(stat("Firewall counters age", f"SELECT {age} FROM firewall", unit="s", thresholds=stale,
               desc="Seconds since the firewall last wrote its counters (every minute)."), 4, 4)
    b.add(stat("Collector age", f"SELECT {age} FROM collector", unit="s", thresholds=stale,
               desc="Seconds since the collector's last health record (every minute)."), 4, 4)
    b.add(stat("Capture state age", f"SELECT {age} FROM capture", unit="s",
               thresholds=[{"color": GOOD, "value": None}, {"color": WARNING, "value": 900}, {"color": CRITICAL, "value": 1800}],
               desc="Seconds since the observer last reported disk usage (every 10 minutes)."), 4, 4)
    b.add(stat("pcap ring used", "SELECT pcap_bytes * 100.0 / pcap_cap_bytes FROM capture ORDER BY ts DESC LIMIT 1",
               unit="percent", desc="Share of the pcap ring in use (oldest files are overwritten when full)."), 4, 4)
    b.add(stat("Disk free", "SELECT disk_free_bytes FROM capture ORDER BY ts DESC LIMIT 1", unit="bytes", decimals=1,
               thresholds=[{"color": CRITICAL, "value": None}, {"color": WARNING, "value": 2e9}, {"color": GOOD, "value": 5e9}]),
          4, 4)
    b.add(stat("Egress events", f"SELECT count(*) FROM events WHERE direction = 'egress' AND internal = 0 AND {WINDOW}",
               desc="Connections, HTTP requests and DNS queries started by the services (not our own)."), 4, 4)
    b.add(timeseries("Egress volume today per service",
                     f"SELECT ts AS time, service, egress_bytes_today AS bytes FROM firewall WHERE {WINDOW} ORDER BY ts",
                     unit="bytes", stacked=False, bars=False, names=services,
                     desc="Bytes of allowed egress since midnight UTC; the kill switch fires above the daily limit."), 12, 8)
    b.add(timeseries("Blocked attempts in the last hour per service",
                     f"SELECT ts AS time, service, blocked_last_hour AS blocked FROM firewall WHERE {WINDOW} ORDER BY ts",
                     stacked=False, bars=False, names=services,
                     desc="Connections the firewall refused (protocol not allowed, private ranges, over the rate)."), 12, 8)
    b.add(table("Firewall state per service",
                "SELECT service, CASE egress WHEN 1 THEN 'allowed (limited)' ELSE 'none' END AS egress, allowed, "
                "blocked_other, blocked_private, dropped_bandwidth, egress_bytes_today, coalesce(killed, '') AS kill_switch "
                "FROM firewall WHERE ts = (SELECT max(ts) FROM firewall) ORDER BY service"), 12, 7)
    b.add(table("Collector sources",
                "SELECT source, lines, events, CASE WHEN last_event_ts IS NULL THEN '' "
                "ELSE datetime(last_event_ts, 'unixepoch') END AS last_event FROM collector "
                "WHERE ts = (SELECT max(ts) FROM collector) ORDER BY source",
                desc="Lines read and events written per source since the collector started."), 12, 7)
    b.add(table("Egress started by the services",
                f"SELECT {TIME}, service, action, dst_ip, dst_port, country, asn_org AS network, "
                f"coalesce(json_extract(detail, '$.query'), json_extract(detail, '$.host') || json_extract(detail, '$.uri'), "
                f"json_extract(detail, '$.reason'), '') AS what FROM events WHERE direction = 'egress' AND internal <= $internal "
                f"AND {WINDOW} ORDER BY ts DESC LIMIT 300",
                desc="What a compromised service tried to reach: downloads (URL), lookups (name), connections.",
                widths={"time_utc": 160}), 24, 9)
    b.add(timeseries("Own and external events",
                     f"SELECT {BUCKET} AS time, CASE internal WHEN 1 THEN 'own (internal)' ELSE 'external' END AS traffic, "
                     f"count(*) AS events FROM events WHERE {WINDOW} GROUP BY 1, 2 ORDER BY 1",
                     names=["external", "own (internal)"], label="traffic",
                     desc="Our own traffic (status checks, loaders, the Digi firmware's lookups) is kept out of the "
                          "other panels when Traffic = external only."), 24, 7)
    return b.d


def write(directory, services):
    os.makedirs(directory, exist_ok=True)
    for fn, board in (("overview", overview), ("service", service_board), ("attacker", attacker), ("health", health)):
        with open(os.path.join(directory, f"{fn}.json"), "w") as f:
            json.dump(board(list(services)), f, indent=1)
            f.write("\n")


if __name__ == "__main__":
    import sys
    write(sys.argv[1] if len(sys.argv) > 1 else "dashboards", sys.argv[2:] or ["digi-icu", "pacs", "oie"])
