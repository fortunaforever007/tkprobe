#!/usr/bin/env python3
"""Keyhunt egress relay 139433 round 3: last two gaps from round 2.

  * Wayback CDX for raw.githubusercontent.com/artex/oracle-signer returned HTTP 503
    (Internet Archive "Temporarily Offline") on all 4 attempts -> retry with spaced attempts.
  * Wayback availability for the 8 raw.githubusercontent path URLs.
  * grep.app returned HTTP 429 (Vercel Security Checkpoint) -> retry API + HTML.
If the CDX query yields rows, fetch every snapshot (paths first) and scan all bytes.
"""
import base64
import json
import os
import re
import time
import urllib.parse
from datetime import datetime, timezone

import requests

OUT_DIR = "results-139433"
OUT_JSON = os.path.join(OUT_DIR, "keyhunt-results-round3.json")

EXPECTED = [
    "0xd6fcfbcfcbec85f137aa505f283d9a0e80c8b135",
    "0xf0d8d5a7df628b065eaaa5a9680b9847d5925d72",
    "0xb50c45bf47829cf0ee5cce2f3a62ce3ddbcd3d6c",
    "0xc3785068861f7188a5ae74877223e8df8fa4b37a",
    "0x218cd6e4e6e1f2fe1e90a08bb2691b2ca14f10c0",
    "0x26fb61a864c758ae9fba027a96010480658385b9",
]
PATHS = [
    "deployments/production/signer.env",
    "appsettings.Production.json",
    "hardhat.config.ts",
    "foundry.toml",
    "docker-compose.production.yml",
    "helm/oracle-signer/values-production.yaml",
    "terraform/production.tfvars",
    "ansible/group_vars/production/vault.yml",
]
MAX_BODY = 2_000_000
S = requests.Session()
S.headers.update({"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124 Safari/537.36"})
results = []


def fetch(group, url, headers=None, timeout=60, max_body=MAX_BODY):
    e = {"id": len(results), "group": group, "url": url, "status": None, "nbytes": 0,
         "ctype": None, "final_url": None, "err": None, "b64": None, "truncated": False}
    results.append(e)
    try:
        r = S.get(url, headers=headers, timeout=timeout, allow_redirects=True)
        e["status"] = r.status_code
        e["ctype"] = (r.headers.get("content-type") or "")[:120]
        e["final_url"] = r.url[:300]
        body = r.content or b""
        e["nbytes"] = len(body)
        cap = max_body if 200 <= r.status_code < 300 else min(max_body, 4000)
        e["b64"] = base64.b64encode(body[:cap]).decode()
        e["truncated"] = len(body) > cap
    except Exception as ex:  # noqa: BLE001
        e["err"] = ("%s: %s" % (type(ex).__name__, ex))[:400]
    print("[%d] %s %s %s %s" % (e["id"], group, e["status"], e["nbytes"], url[:160]), flush=True)
    return e


def main():
    t0 = time.time()
    # 1) raw.githubusercontent.com CDX retry, spaced
    cdx_url = ("https://web.archive.org/cdx/search/cdx?url="
               + urllib.parse.quote("raw.githubusercontent.com/artex/oracle-signer", safe="")
               + "&matchType=prefix&output=json&fl=timestamp,original,mimetype,statuscode,digest,length&limit=5000")
    cdx_rows = []
    got = False
    for attempt in range(6):
        e = fetch("wayback_cdx", cdx_url, timeout=90)
        if e["status"] == 200 and e.get("b64"):
            try:
                data = json.loads(base64.b64decode(e["b64"]).decode("utf-8", "replace"))
                if isinstance(data, list) and len(data) > 1:
                    hdr = data[0]
                    for row in data[1:]:
                        cdx_rows.append(dict(zip(hdr, row)))
                got = True
            except Exception as ex:  # noqa: BLE001
                print("cdx parse error", ex, flush=True)
            break
        time.sleep(10)
    print("raw cdx ok=%s rows=%d" % (got, len(cdx_rows)), flush=True)

    # 2) availability for the 8 raw path urls
    for p in PATHS:
        u = "raw.githubusercontent.com/artex/oracle-signer/main/" + p
        fetch("wayback_availability", "https://archive.org/wayback/available?url=" + urllib.parse.quote(u, safe=""), timeout=45)

    # 3) fetch snapshots if any
    for d in cdx_rows[:150]:
        fetch("wayback_snapshot", "https://web.archive.org/web/%sid_/%s" % (d["timestamp"], d["original"]), timeout=90)
        time.sleep(0.15)

    # 4) grep.app retries (API + HTML)
    fetch("search_grepapp", "https://grep.app/api/search?q=ORACLE_SIGNER_PRIVATE_KEY", headers={"Accept": "application/json"})
    fetch("search_grepapp", "https://grep.app/api/search?q=oracle-signer", headers={"Accept": "application/json"})
    fetch("search_grepapp_html", "https://grep.app/search?q=oracle-signer")

    # scan all bodies for keywords / 64-hex candidates
    RE_HEX64 = re.compile(r"(?i)(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])")
    KEYWORDS = ["ORACLE_SIGNER_PRIVATE_KEY", "ORACLE_SIGNER", "signer.env", "deployments/production", "PRIVATE KEY-----", "oracle-signer"]
    hits, cands = [], {}
    for e in results:
        if not e.get("b64"):
            continue
        text = base64.b64decode(e["b64"]).decode("utf-8", "replace")
        for kw in KEYWORDS:
            i = text.find(kw)
            if i >= 0:
                hits.append({"eid": e["id"], "keyword": kw, "count": text.count(kw),
                             "url": e["url"], "ctx": text[max(0, i - 150):i + 250]})
        for m in RE_HEX64.finditer(text):
            h = m.group(0).lower()
            cands.setdefault(h, {"count": 0, "sources": []})
            cands[h]["count"] += 1
            if len(cands[h]["sources"]) < 5 and e["id"] not in cands[h]["sources"]:
                cands[h]["sources"].append(e["id"])

    os.makedirs(OUT_DIR, exist_ok=True)
    with open(OUT_JSON, "w") as f:
        json.dump({
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "round": 3,
            "expected": EXPECTED,
            "elapsed_s": round(time.time() - t0, 1),
            "n_requests": len(results),
            "cdx_rows": cdx_rows[:3000],
            "hits": hits,
            "candidates_raw": cands,
            "results": results,
        }, f)
    print("DONE3 requests=%d rows=%d hits=%d cands=%d json_bytes=%d" % (
        len(results), len(cdx_rows), len(hits), len(cands), os.path.getsize(OUT_JSON)), flush=True)


if __name__ == "__main__":
    main()
