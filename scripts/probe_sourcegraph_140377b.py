#!/usr/bin/env python3
"""Intent 140377 round B: re-run ONLY the two Cloudflare-403-challenged Sourcegraph queries
(signer.env, deployments/production/signer.env) slowly (spaced, 2 attempts each), plus a
control re-query of ORACLE_SIGNER_PRIVATE_KEY fork:yes archived:yes to show whether
Cloudflare is still challenging the runner. Imports round A module for the scan/derive logic."""
import importlib.util
import json
import os
import sys
import time

sys.path.insert(0, "scripts")
spec = importlib.util.spec_from_file_location("p140377", "scripts/probe_sourcegraph_140377.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

m.OUT_DIR = "results-140377b"
m.OUT_JSON = os.path.join(m.OUT_DIR, "keyhunt-results-140377b.json")
m.QUERIES = [
    ("sg_signer_env_retry", "context:global signer.env count:100"),
    ("sg_deployments_production_signer_env_retry", "context:global deployments/production/signer.env count:100"),
    ("sg_ORACLE_SIGNER_PRIVATE_KEY_control",
     "context:global ORACLE_SIGNER_PRIVATE_KEY fork:yes archived:yes count:all"),
]
m.VIEW_URLS = []


def main():
    t0 = time.time()
    for label, q in m.QUERIES:
        for attempt in range(2):
            url = ("https://sourcegraph.com/.api/search/stream?q=" + m.urllib.parse.quote(q, safe="")
                   + "&v=V3&t=literal")
            e = m.fetch("b_" + label + "_a%d" % (attempt + 1), url,
                        headers={"Accept": "text/event-stream"}, timeout=120)
            sse = e.get("sse") or {}
            print("RETRY %s a%d -> status=%s matchCount=%s n=%s done=%s skipped=%s" % (
                label, attempt + 1, e["status"], sse.get("matchCount"), sse.get("n_matches"),
                sse.get("done"), [s.get("reason") for s in (sse.get("skipped") or [])]), flush=True)
            if e["status"] == 200 and sse.get("done"):
                break
            time.sleep(20)
        time.sleep(12)

    expected_low = [a.lower() for a in m.EXPECTED]
    candidates, keyhits, keyfound_lines = [], [], []
    for h, rec in m.cands.items():
        addr = m.derive_address(h)
        is_exp = bool(addr and addr.lower() in expected_low)
        candidates.append({"hex": h, "derived": addr, "is_expected": is_exp,
                           "count": rec["count"], "sources": rec["sources"]})
        if is_exp:
            src_urls = [m.results[sid]["url"] for sid in rec["sources"] if 0 <= sid < len(m.results)]
            keyfound_lines.append("KEY-FOUND | 0x%s | SOURCE=%s | DERIVED=%s" % (h, " ; ".join(src_urls), addr))
    os.makedirs(m.OUT_DIR, exist_ok=True)
    verdicts = []
    for e in m.results:
        v = {"group": e["group"], "url": e["url"][:260], "status": e["status"], "nbytes": e["nbytes"],
             "err": e["err"]}
        if e.get("sse"):
            s = e["sse"]
            v.update({"matchCount": s.get("matchCount"), "n_matches": s.get("n_matches"),
                      "done": s.get("done"),
                      "skipped_reasons": [x.get("reason") for x in (s.get("skipped") or [])],
                      "matches": s.get("matches", [])[:20]})
        verdicts.append(v)
    payload = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "intent": 140377,
               "round": "B", "elapsed_s": round(time.time() - t0, 1), "n_requests": len(m.results),
               "verdicts": verdicts, "hits": m.hits, "pem_hits": m.pem_hits,
               "addr_mentions": m.addr_mentions, "candidates": candidates, "keyhits": keyhits,
               "keyfound_lines": keyfound_lines, "results": m.results}
    with open(m.OUT_JSON, "w") as f:
        json.dump(payload, f)
    with open(os.path.join(m.OUT_DIR, "summary-140377b.txt"), "w") as f:
        for v in verdicts:
            f.write("V %s status=%s nbytes=%s matchCount=%s n_matches=%s done=%s skipped=%s err=%s\n" % (
                v["group"], v["status"], v["nbytes"], v.get("matchCount"), v.get("n_matches"),
                v.get("done"), v.get("skipped_reasons"), v["err"]))
            for mm in v.get("matches", [])[:20]:
                f.write("   M %s %s %s\n" % (mm.get("repository"), mm.get("path"),
                                             (mm.get("lineMatches", [{}])[0].get("line", "") if mm.get("lineMatches") else "")[:160]))
        f.write("hits=%d pem=%d addr=%d cands=%d keyhits=%d\n" % (
            len(m.hits), len(m.pem_hits), len(m.addr_mentions), len(candidates), len(keyhits)))
        for l in keyfound_lines:
            f.write(l + "\n")
    print("DONEB requests=%d hits=%d cands=%d keyhits=%d" % (
        len(m.results), len(m.hits), len(candidates), len(keyhits)))


if __name__ == "__main__":
    main()
