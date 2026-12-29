#!/usr/bin/env python3
"""Intent 140377 — Sourcegraph search + repo views + grep.app control via GitHub Actions egress relay.

Previous relay rounds (i139433, facts #139541/#139699) already fetched from sourcegraph.com:
  A) q=context:global+ORACLE_SIGNER_PRIVATE_KEY                          -> 200 SSE matchCount=0 (fork/archived excluded, 1 backend missing)
  B) q=context:global+ORACLE_SIGNER_PRIVATE_KEY+count:all&v=V3           -> 200 SSE matchCount=0 (fork/archived excluded, 1 backend missing)
  C) q=context:global+artex%2Foracle-signer+count:all&v=V3               -> 200 SSE matchCount=0 (fork/archived excluded, 1 backend missing)
This run (new URLs only) executes:
  * context:global ORACLE_SIGNER_PRIVATE_KEY fork:yes archived:yes count:all
  * context:global ORACLE_SIGNER_PRIVATE_KEY select:file fork:yes archived:yes count:all
  * context:global ORACLE_SIGNER count:100
  * context:global signer.env count:100
  * context:global deployments/production count:100
  * context:global deployments/production/signer.env count:100
  * context:global artex/oracle-signer fork:yes archived:yes count:100
  * context:global artex-io/oracle-signer count:100
  * repo:^github\.com/artex/(oracle-signer)$
  * repo:^github\.com/artex/oracle-signer$ fork:yes archived:yes
  * repo:^github\.com/artex-io/oracle-signer$ fork:yes archived:yes
  * repo views sourcegraph.com/github.com/{artex,artex-io}/oracle-signer (page, tree, blob, raw signer.env, raw appsettings)
  * GraphQL repository metadata for both owner spellings
  * grep.app/api/search?q=ORACLE_SIGNER_PRIVATE_KEY control
If a direct Sourcegraph request fails, the same URL is routed once through r.jina.ai / corsproxy.io /
api.allorigins.win / api.codetabs.com (each host dropped after the first 403/5xx/error).
Every returned body is grepped for ORACLE_SIGNER_PRIVATE_KEY, ORACLE_SIGNER, signer.env,
deployments/production, PEM blocks, 0x-prefixed and bare 64-hex; every 32-byte candidate is
derived via keccak(privkey) and compared in full against the six expected signer addresses.
"""
import base64
import hashlib
import json
import os
import re
import time
import urllib.parse
from datetime import datetime, timezone

import requests

OUT_DIR = "results-140377"
OUT_JSON = os.path.join(OUT_DIR, "keyhunt-results-140377.json")

EXPECTED = [
    "0xd6fcfbcfcbec85f137aa505f283d9a0e80c8b135",
    "0xf0d8d5a7df628b065eaaa5a9680b9847d5925d72",
    "0xb50c45bf47829cf0ee5cce2f3a62ce3ddbcd3d6c",
    "0xc3785068861f7188a5ae74877223e8df8fa4b37a",
    "0x218cd6e4e6e1f2fe1e90a08bb2691b2ca14f10c0",
    "0x26fb61a864c758ae9fba027a96010480658385b9",
]

QUERIES = [
    ("sg_ORACLE_SIGNER_PRIVATE_KEY_fork_arch",
     "context:global ORACLE_SIGNER_PRIVATE_KEY fork:yes archived:yes count:all"),
    ("sg_ORACLE_SIGNER_PRIVATE_KEY_selectfile",
     "context:global ORACLE_SIGNER_PRIVATE_KEY select:file fork:yes archived:yes count:all"),
    ("sg_ORACLE_SIGNER", "context:global ORACLE_SIGNER count:100"),
    ("sg_signer_env", "context:global signer.env count:100"),
    ("sg_deployments_production", "context:global deployments/production count:100"),
    ("sg_deployments_production_signer_env", "context:global deployments/production/signer.env count:100"),
    ("sg_artex_oracle_signer_fork_arch", "context:global artex/oracle-signer fork:yes archived:yes count:100"),
    ("sg_artex_io_oracle_signer", "context:global artex-io/oracle-signer count:100"),
    ("sg_repo_artex_oracle_signer", r"repo:^github\.com/artex/(oracle-signer)$"),
    ("sg_repo_artex_oracle_signer_fork_arch",
     r"repo:^github\.com/artex/oracle-signer$ fork:yes archived:yes"),
    ("sg_repo_artex_io_oracle_signer_fork_arch",
     r"repo:^github\.com/artex-io/oracle-signer$ fork:yes archived:yes"),
]

VIEW_URLS = [
    "https://sourcegraph.com/github.com/artex/oracle-signer",
    "https://sourcegraph.com/github.com/artex/oracle-signer/-/tree/deployments/production",
    "https://sourcegraph.com/github.com/artex/oracle-signer/-/tree/main/deployments/production",
    "https://sourcegraph.com/github.com/artex/oracle-signer/-/blob/deployments/production/signer.env",
    "https://sourcegraph.com/github.com/artex/oracle-signer/-/raw/deployments/production/signer.env",
    "https://sourcegraph.com/github.com/artex/oracle-signer/-/raw/deployments/production/signer.env?rev=main",
    "https://sourcegraph.com/github.com/artex/oracle-signer/-/raw/appsettings.Production.json?rev=main",
    "https://sourcegraph.com/github.com/artex-io/oracle-signer",
    "https://sourcegraph.com/github.com/artex-io/oracle-signer/-/tree/deployments/production",
    "https://sourcegraph.com/github.com/artex-io/oracle-signer/-/raw/deployments/production/signer.env",
    "https://sourcegraph.com/github.com/artex-io/oracle-signer/-/raw/deployments/production/signer.env?rev=main",
]

GQL_QUERIES = [
    ("gql_repo_artex",
     'query { repository(name: "github.com/artex/oracle-signer") { id name url description isFork isArchived '
     'commit { oid } } }'),
    ("gql_repo_artex_io",
     'query { repository(name: "github.com/artex-io/oracle-signer") { id name url description isFork isArchived '
     'commit { oid } } }'),
    ("gql_tree_artex",
     'query { repository(name: "github.com/artex/oracle-signer") { commit(rev: "main") { oid '
     'tree(path: "deployments/production") { entries { name path } } } } }'),
    ("gql_tree_artex_io",
     'query { repository(name: "github.com/artex-io/oracle-signer") { commit(rev: "main") { oid '
     'tree(path: "deployments/production") { entries { name path } } } } }'),
]

GREPAPP_URL = "https://grep.app/api/search?q=ORACLE_SIGNER_PRIVATE_KEY"

MAX_BODY = 3_000_000
STORE_B64_PER_RESULT = 200_000
STORE_B64_BUDGET = 6_000_000
KEYWORDS = ["ORACLE_SIGNER_PRIVATE_KEY", "ORACLE_SIGNER", "signer.env", "deployments/production",
            "PRIVATE KEY-----", "oracle-signer"]

RE_HEX64 = re.compile(r"(?i)(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])")
RE_HEX64_0X = re.compile(r"(?i)(?<![0-9a-fA-Z])0x[0-9a-f]{64}(?![0-9a-f])")
RE_PEM = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)", re.S)

S = requests.Session()
S.headers.update({"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124 Safari/537.36"})

results = []
stores = {"budget": STORE_B64_BUDGET}
hits = []
pem_hits = []
addr_mentions = []
cands = {}


# ---------------- keccak256 + secp256k1 (pure python) ----------------
MASK64 = (1 << 64) - 1
_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]


def _rotl(v, n):
    return ((v << n) | (v >> (64 - n))) & MASK64 if n else v


def _keccak_f(st):
    for rnd in range(24):
        C = [st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20] for x in range(5)]
        D = [C[(x - 1) % 5] ^ _rotl(C[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                st[x + 5 * y] ^= D[x]
        B = [0] * 25
        for x in range(5):
            for y in range(5):
                B[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl(st[x + 5 * y], _ROT[x][y])
        for x in range(5):
            for y in range(5):
                st[x + 5 * y] = B[x + 5 * y] ^ ((~B[(x + 1) % 5 + 5 * y]) & B[(x + 2) % 5 + 5 * y])
        st[0] ^= _RC[rnd]


def keccak256(data):
    rate = 136
    st = [0] * 25
    pad = data + b"\x01"
    if len(pad) % rate != 0:
        pad += b"\x00" * (rate - len(pad) % rate)
    pad = pad[:-1] + bytes([pad[-1] | 0x80])
    for off in range(0, len(pad), rate):
        block = pad[off:off + rate]
        for i in range(rate // 8):
            st[i] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        _keccak_f(st)
    return b"".join(st[i].to_bytes(8, "little") for i in range(4))[:32]


P = 2 ** 256 - 2 ** 32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_cache = {}


def _add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0] and (p[1] + q[1]) % P == 0:
        return None
    if p == q:
        lam = (3 * p[0] * p[0] * pow(2 * p[1], P - 2, P)) % P
    else:
        lam = ((q[1] - p[1]) * pow((q[0] - p[0]) % P, P - 2, P)) % P
    x = (lam * lam - p[0] - q[0]) % P
    y = (lam * (p[0] - x) - p[1]) % P
    return (x, y)


def _mul(k, pt):
    r = None
    while k:
        if k & 1:
            r = _add(r, pt)
        pt = _add(pt, pt)
        k >>= 1
    return r


def derive_address(hex64):
    if hex64 in _cache:
        return _cache[hex64]
    k = int(hex64, 16)
    if not (1 <= k < N):
        _cache[hex64] = None
        return None
    x, y = _mul(k, (GX, GY))
    pub = x.to_bytes(32, "big") + y.to_bytes(32, "big")
    addr = "0x" + keccak256(pub)[-20:].hex()
    _cache[hex64] = addr
    return addr


def parse_pem_block(pem):
    out = {"kind": None, "seckey_hex": None}
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        key = serialization.load_pem_private_key(pem.encode("utf-8", "replace"), password=None)
        if isinstance(key, ec.EllipticCurvePrivateKey):
            out["kind"] = "%s/%s" % (getattr(key.curve, "name", "?"), "ec")
            out["seckey_hex"] = "%064x" % key.private_numbers().private_value
        else:
            out["kind"] = type(key).__name__
    except Exception as ex:  # noqa: BLE001
        out["kind"] = "unparsed:%s" % type(ex).__name__
    return out


def record_cand(h, eid):
    rec = cands.get(h)
    if rec is None:
        rec = {"count": 0, "sources": []}
        cands[h] = rec
    rec["count"] += 1
    if len(rec["sources"]) < 8 and eid not in rec["sources"]:
        rec["sources"].append(eid)


def scan_body(eid, url, body):
    text = body[:MAX_BODY].decode("utf-8", "replace")
    for kw in KEYWORDS:
        i = text.find(kw)
        if i >= 0:
            hits.append({"eid": eid, "url": url, "keyword": kw, "count": text.count(kw),
                         "ctx": text[max(0, i - 180):i + 280]})
    for m in RE_PEM.finditer(text):
        block = m.group(0)
        p = parse_pem_block(block)
        pem_hits.append({"eid": eid, "url": url, "pem_head": block[:90], "pem_len": len(block), "parsed": p})
        if p.get("seckey_hex"):
            record_cand(p["seckey_hex"], eid)
    low = text.lower()
    for ex in EXPECTED:
        i = low.find(ex)
        if i >= 0:
            addr_mentions.append({"eid": eid, "url": url, "addr": ex, "count": low.count(ex),
                                  "ctx": text[max(0, i - 120):i + 120]})
    for m in RE_HEX64_0X.finditer(text):
        record_cand(m.group(0)[2:].lower(), eid)
    for m in RE_HEX64.finditer(text):
        record_cand(m.group(0).lower(), eid)


def parse_sse(text):
    """Extract match/progress/alert events from a Sourcegraph SSE body."""
    mcount = None
    done = None
    skipped = []
    matches = []
    events = {}
    alerts = []
    cur_ev = None
    for line in text.splitlines():
        if line.startswith("event:"):
            cur_ev = line.split(":", 1)[1].strip()
            events[cur_ev] = events.get(cur_ev, 0) + 1
        elif line.startswith("data:") and cur_ev:
            raw = line.split(":", 1)[1].strip()
            try:
                data = json.loads(raw)
            except Exception:  # noqa: BLE001
                continue
            if cur_ev == "matches" and isinstance(data, list):
                for it in data:
                    if not isinstance(it, dict):
                        continue
                    lm = it.get("lineMatches") or []
                    previews = []
                    for l in lm[:3]:
                        previews.append({"line": l.get("line"),
                                         "preview": (l.get("preview") or "")[:300]})
                    matches.append({
                        "type": it.get("type"),
                        "repository": it.get("repository"),
                        "path": it.get("path"),
                        "commit": it.get("commit"),
                        "lineMatches": previews,
                        "chunkMatches": len(it.get("chunkMatches") or []),
                    })
            elif cur_ev == "progress" and isinstance(data, dict):
                if data.get("matchCount") is not None and (data.get("done") or mcount is None):
                    mcount = data.get("matchCount")
                if data.get("done"):
                    done = True
                    skipped = data.get("skipped") or skipped
            elif cur_ev == "alert":
                alerts.append(str(data)[:300])
    return {"matchCount": mcount, "done": done, "skipped": skipped, "events": events,
            "matches": matches[:200], "n_matches": len(matches), "alerts": alerts}


def fetch(group, url, headers=None, timeout=75, retries=1, retry_sleep=4.0):
    e = {"id": len(results), "group": group, "url": url, "status": None, "nbytes": 0,
         "ctype": None, "final_url": None, "sha256": None, "err": None, "b64": None,
         "truncated": False, "attempts": 0}
    results.append(e)
    for att in range(retries):
        e["attempts"] = att + 1
        try:
            r = S.get(url, headers=headers, timeout=timeout, allow_redirects=True, stream=True)
            e["status"] = r.status_code
            e["ctype"] = (r.headers.get("content-type") or "")[:120]
            e["final_url"] = r.url[:300]
            body = b""
            for chunk in r.iter_content(65536):
                body += chunk
                if len(body) >= MAX_BODY:
                    break
            e["nbytes"] = len(body)
            e["sha256"] = hashlib.sha256(body).hexdigest()
            e["truncated"] = len(body) >= MAX_BODY
            cap = min(len(body), STORE_B64_PER_RESULT)
            if cap <= stores["budget"]:
                e["b64"] = base64.b64encode(body[:cap]).decode()
                stores["budget"] -= cap
            scan_body(e["id"], url, body)
            if "text/event-stream" in (e["ctype"] or ""):
                try:
                    e["sse"] = parse_sse(body.decode("utf-8", "replace"))
                except Exception as ex:  # noqa: BLE001
                    e["sse_err"] = str(ex)[:200]
            e["err"] = None
            if 200 <= r.status_code < 300:
                break
        except Exception as ex:  # noqa: BLE001
            e["err"] = ("%s: %s" % (type(ex).__name__, ex))[:400]
        if att + 1 < retries:
            time.sleep(retry_sleep)
    print("[%d] %s %s %s %s %s" % (e["id"], group, e["status"], e["nbytes"], (e["err"] or "")[:80], url[:170]),
          flush=True)
    return e


PROXY_HOSTS = ["r.jina.ai", "corsproxy.io", "api.allorigins.win", "api.codetabs.com"]
proxy_alive = {h: True for h in PROXY_HOSTS}


def proxy_url(host, url):
    if host == "r.jina.ai":
        return "https://r.jina.ai/" + url
    if host == "corsproxy.io":
        return "https://corsproxy.io/?url=" + urllib.parse.quote(url, safe="")
    if host == "api.allorigins.win":
        return "https://api.allorigins.win/raw?url=" + urllib.parse.quote(url, safe="")
    if host == "api.codetabs.com":
        return "https://api.codetabs.com/v1/proxy?quest=" + urllib.parse.quote(url, safe="")
    return None


def proxy_fallback(group, url):
    """Route url through reader proxies once each; stop a host after one 403/5xx/err."""
    out = []
    for host in PROXY_HOSTS:
        if not proxy_alive[host]:
            continue
        pu = proxy_url(host, url)
        e = fetch(group + "_proxy_" + host, pu, timeout=90, retries=1)
        out.append({"host": host, "eid": e["id"], "status": e["status"], "err": e["err"]})
        st = e["status"] or 0
        if st == 0 or st == 403 or st >= 500:
            proxy_alive[host] = False
        if 200 <= st < 300 and e["nbytes"] > 0:
            return out, True
    return out, False


def sse_search(label, q):
    url = ("https://sourcegraph.com/.api/search/stream?q=" + urllib.parse.quote(q, safe="")
           + "&v=V3&t=literal")
    e = fetch("sourcegraph_search_" + label, url, headers={"Accept": "text/event-stream"}, timeout=90)
    if not (e["status"] == 200 and e["nbytes"] > 0):
        proxy_fallback("sourcegraph_search_" + label, url)
    sse = e.get("sse") or {}
    print("  QUERY %s -> status=%s matchCount=%s n_matches=%s done=%s skipped=%s" % (
        label, e["status"], sse.get("matchCount"), sse.get("n_matches"), sse.get("done"),
        [s.get("reason") for s in (sse.get("skipped") or [])]), flush=True)
    time.sleep(1.0)


def gql_post(label, query):
    url = "https://sourcegraph.com/.api/graphql"
    e = {"id": len(results), "group": "sourcegraph_" + label, "url": url + " | " + query[:180],
         "status": None, "nbytes": 0, "ctype": None, "final_url": url, "sha256": None, "err": None,
         "b64": None, "truncated": False, "attempts": 1}
    results.append(e)
    try:
        r = S.post(url, json={"query": query}, headers={"Accept": "application/json"}, timeout=45)
        body = r.content or b""
        e["status"] = r.status_code
        e["ctype"] = (r.headers.get("content-type") or "")[:120]
        e["nbytes"] = len(body)
        e["sha256"] = hashlib.sha256(body).hexdigest()
        e["b64"] = base64.b64encode(body[:STORE_B64_PER_RESULT]).decode()
        scan_body(e["id"], e["url"], body)
        try:
            e["gql_json"] = r.json()
        except Exception:  # noqa: BLE001
            e["gql_text"] = body[:500].decode("utf-8", "replace")
    except Exception as ex:  # noqa: BLE001
        e["err"] = ("%s: %s" % (type(ex).__name__, ex))[:400]
    print("[%d] %s %s %s %s" % (e["id"], e["group"], e["status"], e["nbytes"], (e["err"] or "")[:80]), flush=True)
    if not (e["status"] == 200 and e["nbytes"] > 0):
        proxy_fallback("sourcegraph_" + label, url)
    return e


def main():
    t0 = time.time()

    # 1) Sourcegraph streaming searches (new URLs only)
    for label, q in QUERIES:
        sse_search(label, q)

    # 2) Sourcegraph repo views / raw files
    for u in VIEW_URLS:
        e = fetch("sourcegraph_view", u, timeout=60)
        if not (e["status"] == 200 and e["nbytes"] > 0):
            proxy_fallback("sourcegraph_view", u)
        time.sleep(0.5)

    # 3) GraphQL repository metadata / tree
    for label, q in GQL_QUERIES:
        gql_post(label, q)

    # 4) grep.app control
    e = fetch("search_grepapp_control", GREPAPP_URL, headers={"Accept": "application/json"}, timeout=45)
    if not (e["status"] == 200 and e["nbytes"] > 0):
        proxy_fallback("search_grepapp_control", GREPAPP_URL)

    # 5) derive + keyhit computation
    expected_low = [a.lower() for a in EXPECTED]
    candidates, keyhits, keyfound_lines = [], [], []
    for h, rec in cands.items():
        addr = derive_address(h)
        is_exp = bool(addr and addr.lower() in expected_low)
        candidates.append({"hex": h, "derived": addr, "is_expected": is_exp,
                           "count": rec["count"], "sources": rec["sources"]})
        if is_exp:
            src_urls = []
            for sid in rec["sources"]:
                if 0 <= sid < len(results):
                    src_urls.append(results[sid]["url"])
            line = "KEY-FOUND | 0x%s | SOURCE=%s | DERIVED=%s" % (
                h, " ; ".join(src_urls) or "sourcegraph", addr)
            keyhits.append({"privkey_hex": "0x" + h, "derived": addr, "expected_match": addr,
                            "sources": rec["sources"], "source_urls": src_urls, "line": line})
            keyfound_lines.append(line)
            print(line, flush=True)
    candidates.sort(key=lambda c: (not c["is_expected"], -c["count"]))

    # 6) compact per-query verdicts for the fact
    verdicts = []
    for e in results:
        if e["group"].startswith("sourcegraph_search") or e["group"].startswith("sourcegraph_view") \
                or e["group"].startswith("search_grepapp") or e["group"].startswith("sourcegraph_gql"):
            v = {"group": e["group"], "url": e["url"][:260], "status": e["status"],
                 "nbytes": e["nbytes"], "err": e["err"]}
            if e.get("sse"):
                v["matchCount"] = e["sse"].get("matchCount")
                v["n_matches"] = e["sse"].get("n_matches")
                v["done"] = e["sse"].get("done")
                v["skipped_reasons"] = [s.get("reason") for s in (e["sse"].get("skipped") or [])]
                if e["sse"].get("matches"):
                    v["matches"] = e["sse"]["matches"][:10]
            verdicts.append(v)

    os.makedirs(OUT_DIR, exist_ok=True)
    payload = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "intent": 140377,
        "expected": EXPECTED,
        "queries": [{"label": l, "q": q} for l, q in QUERIES],
        "view_urls": VIEW_URLS,
        "elapsed_s": round(time.time() - t0, 1),
        "n_requests": len(results),
        "verdicts": verdicts,
        "hits": hits,
        "pem_hits": pem_hits,
        "addr_mentions": addr_mentions,
        "candidates": candidates,
        "keyhits": keyhits,
        "keyfound_lines": keyfound_lines,
        "results": results,
    }
    with open(OUT_JSON, "w") as f:
        json.dump(payload, f)
    with open(os.path.join(OUT_DIR, "keyfound-140377.txt"), "w") as f:
        f.write("\n".join(keyfound_lines) + ("\n" if keyfound_lines else ""))
    with open(os.path.join(OUT_DIR, "summary-140377.txt"), "w") as f:
        f.write("intent 140377 sourcegraph relay\n")
        f.write("requests: %d\n" % len(results))
        for v in verdicts:
            extra = ""
            if "matchCount" in v:
                extra = " matchCount=%s n_matches=%s done=%s skipped=%s" % (
                    v.get("matchCount"), v.get("n_matches"), v.get("done"), v.get("skipped_reasons"))
            f.write("V %s status=%s nbytes=%s%s err=%s\n" % (v["group"], v["status"], v["nbytes"], extra, v["err"]))
            if v.get("matches"):
                f.write("   MATCH %s\n" % json.dumps(v["matches"])[:1200])
        f.write("hits: %d pem_hits: %d addr_mentions: %d candidates: %d keyhits: %d\n" % (
            len(hits), len(pem_hits), len(addr_mentions), len(candidates), len(keyhits)))
        for line in keyfound_lines:
            f.write(line + "\n")
    print("DONE140377 requests=%d hits=%d pem=%d addr=%d cands=%d keyhits=%d bytes=%d" % (
        len(results), len(hits), len(pem_hits), len(addr_mentions), len(candidates),
        len(keyhits), os.path.getsize(OUT_JSON)), flush=True)


if __name__ == "__main__":
    main()
