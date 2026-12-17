#!/usr/bin/env python3
"""Load channels into an Open Integration Engine and report their state (REST API, stdlib only).

    oie_admin.py load   --url https://127.0.0.1:9443 --user admin --password PW CHANNEL.xml...
    oie_admin.py status --url https://127.0.0.1:9443 --user admin --password PW

With --initial-password (Mirth Connect 4.4.0, which starts with admin/admin and has no
server.initialadminpassword), `load` first sets the site password if it is not set yet.

`load` waits for the engine, logs in, creates or updates every channel and deploys it.
`status` prints each channel's state and message counts.
"""
import argparse
import http.cookiejar
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE           # the engine's own self-signed certificate


class Api:
    def __init__(self, url, user, password):
        self.base = url.rstrip("/") + "/api"
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                              urllib.request.HTTPSHandler(context=CTX))
        self.user, self.password = user, password

    def call(self, method, path, data=None, ctype=None):
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"X-Requested-With": "OpenAPI"})
        if ctype:
            req.add_header("Content-Type", ctype)
        try:
            with self.op.open(req, timeout=30) as r:
                return r.status, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace")

    def login(self, wait=240, password=None, refused_ok=False):
        end = time.time() + wait
        while True:
            try:
                st, body = self.call("POST", "/users/_login",
                                     urllib.parse.urlencode({"username": self.user,
                                                             "password": password or self.password}).encode(),
                                     "application/x-www-form-urlencoded")
                if st == 200 and "SUCCESS" in body:
                    return True
                refused = st == 401 or st == 200          # Mirth 4.4.0 answers 401, OIE 200 with FAIL
                if refused and refused_ok:
                    return False
                if refused:
                    sys.exit(f"login refused: {re.sub(r'<[^>]+>', ' ', body).strip()[:200]}")
            except (urllib.error.URLError, ConnectionError, OSError):
                pass
            if time.time() > end:
                sys.exit("engine not reachable")
            time.sleep(5)


def set_password(api, initial):
    """Log in with the factory password and replace it with the site password (first start only)."""
    if api.login(refused_ok=True):
        return                                                       # already set
    api.login(wait=5, password=initial)
    st, body = api.call("GET", "/users/current")
    uid = re.search(r"<id>(\d+)</id>", body).group(1)
    st, body = api.call("PUT", f"/users/{uid}/password", api.password.encode(), "text/plain")
    if st not in (200, 204):
        sys.exit(f"password change refused: HTTP {st} {body[:200]}")
    print(f"admin password set (user {uid})")
    api.login(wait=5)


def no_stats(api):
    """Stop the engine's usage statistics to the vendor (Mirth 4.4.0 sends them to connect.mirthcorp.com)."""
    st, body = api.call("GET", "/server/updateSettings")
    if st == 200 and "<statsEnabled>true</statsEnabled>" in body:
        body = body.replace("<statsEnabled>true</statsEnabled>", "<statsEnabled>false</statsEnabled>")
        st, _ = api.call("PUT", "/server/updateSettings", body.encode(), "application/xml")
        print(f"usage statistics disabled: HTTP {st}")


def load(api, files):
    no_stats(api)
    for path in files:
        xml = open(path, "rb").read()
        cid = re.search(rb"<id>([^<]+)</id>", xml).group(1).decode()
        st, body = api.call("POST", "/channels", xml, "application/xml")
        if not (st == 200 and "true" in body):                       # exists already: update it
            st, body = api.call("PUT", f"/channels/{cid}?override=true", xml, "application/xml")
        st2, _ = api.call("POST", f"/channels/{cid}/_deploy")
        print(f"channel {cid}: saved HTTP {st}, deployed HTTP {st2}")


def status(api):
    st, body = api.call("GET", "/channels/statuses")
    if st != 200:
        print(f"  status unavailable (HTTP {st})")
        return
    for block in re.findall(r"<dashboardStatus>(.*?)</dashboardStatus>", body, re.S):
        name = re.search(r"<name>([^<]*)</name>", block)
        state = re.search(r"<state>([^<]*)</state>", block)
        counts = dict(re.findall(r"<com\.mirth\.connect\.donkey\.model\.message\.Status>(\w+)"
                                 r"</com\.mirth\.connect\.donkey\.model\.message\.Status>\s*<long>(\d+)</long>",
                                 block))
        print(f"  channel {name.group(1) if name else '?'}: {state.group(1) if state else '?'}, "
              f"received {counts.get('RECEIVED', '?')}, sent {counts.get('SENT', '?')}, "
              f"errors {counts.get('ERROR', '?')}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("cmd", choices=("load", "status"))
    ap.add_argument("files", nargs="*")
    ap.add_argument("--url", required=True)
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", required=True)
    ap.add_argument("--initial-password", help="factory password to replace on first start")
    a = ap.parse_intermixed_args()          # channel files may follow the options
    api = Api(a.url, a.user, a.password)
    if a.cmd == "load" and a.initial_password:
        set_password(api, a.initial_password)
    else:
        api.login(wait=240 if a.cmd == "load" else 5)
    load(api, a.files) if a.cmd == "load" else status(api)


if __name__ == "__main__":
    main()
