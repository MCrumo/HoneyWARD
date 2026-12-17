#!/usr/bin/env python3
"""Load the site's synthetic DICOM studies into Orthanc once (one-shot compose service).

    pacs_load.py --url http://pacs:8042 --user admin --password ... DCM_DIR

Waits for the REST API, and uploads every .dcm file only if the PACS holds no study yet,
so restarting the site does not duplicate anything and studies stored by visitors stay.
"""
import argparse
import base64
import glob
import json
import os
import sys
import time
import urllib.error
import urllib.request


def call(url, auth, path, data=None, ctype=None):
    req = urllib.request.Request(url + path, data=data, method="POST" if data is not None else "GET")
    req.add_header("Authorization", "Basic " + auth)
    if ctype:
        req.add_header("Content-Type", ctype)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read() or b"{}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--wait", type=int, default=180, help="seconds to wait for the API")
    ap.add_argument("dcm_dir")
    a = ap.parse_args()
    auth = base64.b64encode(f"{a.user}:{a.password}".encode()).decode()
    deadline = time.time() + a.wait
    while True:
        try:
            stats = call(a.url, auth, "/statistics")
            break
        except (urllib.error.URLError, OSError):
            if time.time() > deadline:
                sys.exit(f"Orthanc not answering at {a.url}")
            time.sleep(2)
    if stats.get("CountStudies", 0):
        print(f"PACS already holds {stats['CountStudies']} studies; nothing loaded")
        return
    files = sorted(glob.glob(os.path.join(a.dcm_dir, "*.dcm")))
    for f in files:
        with open(f, "rb") as fh:
            call(a.url, auth, "/instances", fh.read(), "application/dicom")
    stats = call(a.url, auth, "/statistics")
    print(f"loaded {len(files)} images: {stats['CountPatients']} patients, {stats['CountStudies']} studies")


if __name__ == "__main__":
    main()
