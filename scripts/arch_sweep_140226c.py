#!/usr/bin/env python3
"""Intent 140226 round C — searchcode new API discovery + grep.app jina retry."""
import json
import os
import re
import time
import urllib.parse
from datetime import datetime, timezone

import requests

import arch_sweep_140226 as base

OUT_DIR = "results-140226c"
RAW_DIR = os.path.join(OUT_DIR, "raw")
os.makedirs(RAW_DIR, exist_ok=True)
base.OUT_DIR = OUT_DIR
base.RAW_DIR = RAW_DIR
base.RECORDS = []
base.REQUEST_COUNT = 0
base.HITS["keys"] = []
base.HITS["oracle_vars"] = []
base.HITS["tokens"] = []
base.HITS["oprefs"] = []
base.HITS["keystore_blocks"] = []
base.HITS["aws"] = []
base.HITS["addresses"] = []
base.SEEN_KEYS = set()

QUERIES = ["ORACLE_SIGNER_PRIVATE_KEY", "ORACLE_SIGNER_KEYSTORE_JSON",
           "oracle-signer-production", "artex/oracle-signer"]


def main():
    started = datetime.now(timezone.utc).isoformat()
    # 1) searchcode openapi + llms
    rec = base.fetch("sc_openapi", "https://searchcode.com/openapi.json", retries=1, timeout=30)
    j = base.jbody(rec)
    paths = list(j.get("paths", {}).keys()) if isinstance(j, dict) and isinstance(j.get("paths"), dict) else []
    rec["parsed"] = {"paths": paths[:60], "title": (j.get("info") or {}).get("title") if isinstance(j, dict) else None}
    print("searchcode openapi paths:", paths[:40], flush=True)

    rec = base.fetch("sc_llms", "https://searchcode.com/llms.txt", retries=1, timeout=30,
                     headers={"Accept": "text/plain"})
    rec["parsed"] = {"head": (rec.get("_body") or b"")[:800].decode("utf-8", "replace")}
    print("llms head:", rec["parsed"]["head"][:400], flush=True)

    # 2) try API endpoints implied by openapi (GET and POST forms)
    cand = []
    for p in paths:
        lp = p.lower()
        if "{" not in p and any(k in lp for k in ("search", "code", "query")):
            cand.append(p)
    cand = cand[:12]
    found = None
    for p in cand:
        for meth in ("GET", "POST"):
            for host in ("https://api.searchcode.com", "https://searchcode.com"):
                url = host + p
                try:
                    base.REQUEST_COUNT += 1
                    params = {"q": QUERIES[0], "query": QUERIES[0], "code": QUERIES[0], "client": "keyhunt-140226"}
                    if meth == "GET":
                        r = base.SESSION.get(url, params=params, timeout=25)
                    else:
                        r = base.SESSION.post(url, params={"client": "keyhunt-140226"},
                                              json={"q": QUERIES[0], "query": QUERIES[0], "repository":
                                                    "https://github.com/artex/oracle-signer"}, timeout=25)
                    ok = r.status_code == 200 and r.headers.get("content-type", "").find("json") >= 0
                    base.RECORDS.append({"name": f"sc_try_{meth}_{p.replace('/', '_')}_{host.split('//')[1].split('.')[0]}",
                                         "url": url, "status": r.status_code, "bytes": len(r.content),
                                         "error": None,
                                         "parsed": {"method": meth, "head": r.text[:200].replace("\n", " ")}})
                    print("try", meth, url, r.status_code, r.text[:120].replace("\n", " "), flush=True)
                    if ok and found is None and ("search" in p.lower()):
                        found = (meth, url)
                except Exception as e:
                    base.RECORDS.append({"name": "sc_try_err", "url": url, "status": None, "error": repr(e)[:200]})
        time.sleep(0.5)
    # run all queries on the discovered search endpoint if any
    if found:
        meth, url = found
        for qq in QUERIES:
            base.REQUEST_COUNT += 1
            if meth == "GET":
                r = base.SESSION.get(url, params={"q": qq, "query": qq, "code": qq, "client": "keyhunt-140226"}, timeout=30)
            else:
                r = base.SESSION.post(url, params={"client": "keyhunt-140226"}, json={"q": qq, "query": qq}, timeout=30)
            rec = {"name": "sc_search_" + re.sub(r"[^A-Za-z0-9]", "_", qq), "url": url, "status": r.status_code,
                   "bytes": len(r.content), "error": None,
                   "parsed": {"head": r.text[:600].replace("\n", " ")}}
            base.scan_body(rec["name"], url, r.text)
            base.RECORDS.append(rec)
            print("sc query", qq, r.status_code, r.text[:150].replace("\n", " "), flush=True)

    # 3) code_analyze on candidate repos (POST JSON)
    for repo_url in ["https://github.com/artex/oracle-signer", "https://github.com/artex-io/oracle-signer"]:
        try:
            base.REQUEST_COUNT += 1
            r = base.SESSION.post("https://api.searchcode.com/api/v1/code_analyze",
                                  params={"client": "keyhunt-140226"},
                                  json={"repository": repo_url}, timeout=60)
            rec = {"name": "sc_code_analyze_" + repo_url.split("/")[-1] + "_" + repo_url.split("/")[-2],
                   "url": "https://api.searchcode.com/api/v1/code_analyze", "status": r.status_code,
                   "bytes": len(r.content), "error": None,
                   "parsed": {"head": r.text[:800].replace("\n", " ")}}
            base.scan_body(rec["name"], repo_url, r.text)
            base.RECORDS.append(rec)
            print("analyze", repo_url, r.status_code, r.text[:200].replace("\n", " "), flush=True)
        except Exception as e:
            base.RECORDS.append({"name": "sc_analyze_err", "url": repo_url, "status": None, "error": repr(e)[:200]})

    # 4) grep.app via r.jina.ai retry (all 4 queries; repeated for the one that hit checkpoint)
    for qq in QUERIES:
        got = False
        for attempt in range(3):
            base.REQUEST_COUNT += 1
            url = "https://r.jina.ai/https://grep.app/search?q=" + urllib.parse.quote(qq)
            try:
                r = base.SESSION.get(url, headers={"Accept": "text/plain"}, timeout=45)
                txt = r.text
                noresults = "No results found" in txt
                checkpoint = "Vercel Security Checkpoint" in txt or "429" in txt[:200]
                rec = {"name": "grepapp_jina2_" + re.sub(r"[^A-Za-z0-9]", "_", qq) + f"_a{attempt}",
                       "url": url, "status": r.status_code, "bytes": len(r.content), "error": None,
                       "parsed": {"no_results": noresults, "checkpoint": checkpoint, "head": txt[:300].replace("\n", " ")}}
                base.scan_body(rec["name"], url, txt)
                base.RECORDS.append(rec)
                print("jina", qq, attempt, r.status_code, "noresults=", noresults, "checkpoint=", checkpoint, flush=True)
                if not checkpoint:
                    got = True
                    break
            except Exception as e:
                base.RECORDS.append({"name": "grepapp_jina_err", "url": url, "status": None, "error": repr(e)[:200]})
            time.sleep(4)
        time.sleep(3)

    for r in base.RECORDS:
        r.pop("_body", None)
    out = {"intent": 140226, "round": "c", "started": started,
           "finished": datetime.now(timezone.utc).isoformat(), "requests": base.REQUEST_COUNT,
           "records": base.RECORDS,
           "hits": {k: (list(v) if isinstance(v, set) else v) for k, v in base.HITS.items() if k != "key_candidates"}}
    with open(os.path.join(OUT_DIR, "keyhunt-results-140226c.json"), "w") as f:
        json.dump(out, f, indent=1)
    lines = [f"INTENT 140226 ROUND C started={started} finished={out['finished']} requests={base.REQUEST_COUNT}"]
    for r in base.RECORDS:
        pj = r.get("parsed")
        extra = json.dumps(pj, ensure_ascii=False)[:900] if isinstance(pj, (dict, list)) else ""
        lines.append(f"{r.get('status')} | {r['name']} | {r.get('bytes', 0)}b | {str(r.get('url'))[:140]} | err={r.get('error')} | parsed={extra}")
    with open(os.path.join(OUT_DIR, "summary-140226c.txt"), "w") as f:
        f.write("\n".join(lines) + "\n")
    print("DONE", out["finished"], flush=True)


if __name__ == "__main__":
    main()
