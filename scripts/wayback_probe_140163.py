#!/usr/bin/env python3
"""Intent 140163 — Wayback Machine surface keyhunt relay (GitHub Actions egress).

Continues intent 139433 (fact #139699) specifically for web.archive.org.
Round 1-3 (139433) had already queried via web.archive.org / archive.org:
  * CDX prefix github.com/artex/oracle-signer        -> 200 []
  * CDX prefix codeload.github.com/artex/oracle-signer -> 200 []
  * CDX prefix raw.githubusercontent.com/artex/oracle-signer -> 200 [] (after 503 retries)
  * availability API: github.com/artex/oracle-signer (repo/tree/blob/main 8 paths),
    raw.githubusercontent.com/artex/oracle-signer/main/<8 paths>,
    raw.githubusercontent.com/artex/oracle-signer (prefix-ish), codeload... -> all {} (no snapshots)
This run adds the missing artex-io namespace prefixes and re-runs the full list from
GitHub's network (fresh confirmation), queries availability for the artex-io shapes and
raw hardhat/etc paths, fetches every returned snapshot with the id_ raw variant, greps
every byte for ORACLE_SIGNER_PRIVATE_KEY / signer.env / deployments/production /
64-hex / PEM, derives the EVM address of every 32-byte candidate via keccak(privkey)
and compares in full against the six expected signer addresses.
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

OUT_DIR = "results-140163"
OUT_JSON = os.path.join(OUT_DIR, "keyhunt-results-140163.json")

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
OWNERS = ["artex", "artex-io"]
CDX_PREFIXES = [
    "github.com/artex/oracle-signer",
    "raw.githubusercontent.com/artex/oracle-signer",
    "raw.githubusercontent.com/artex-io/oracle-signer",
    "codeload.github.com/artex/oracle-signer",
    "github.com/artex-io/oracle-signer",
    "codeload.github.com/artex-io/oracle-signer",
]
MAX_BODY = 2_000_000            # full-body scan cap
STORE_B64_PER_SNAPSHOT = 300_000
STORE_B64_BUDGET = 18_000_000
MAX_SNAPSHOTS = 140
ALIVE = 0.35                    # polite pause between archive.org calls

S = requests.Session()
S.headers.update({"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124 Safari/537.36"})

results = []
stores = {"budget": STORE_B64_BUDGET}
hits = []
pem_hits = []
addr_mentions = []
cands = {}

RE_HEX64 = re.compile(r"(?i)(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])")
RE_HEX64_0X = re.compile(r"(?i)(?<![0-9a-fA-Z])0x[0-9a-f]{64}(?![0-9a-f])")
RE_PEM = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)", re.S)
KEYWORDS = ["ORACLE_SIGNER_PRIVATE_KEY", "ORACLE_SIGNER", "signer.env", "deployments/production",
            "PRIVATE KEY-----", "oracle-signer"]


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
    """Return (kind, hex_privkey_or_None, detail)."""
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
        pem_hits.append({"eid": eid, "url": url, "pem_head": block[:90], "pem_len": len(block),
                         "parsed": p})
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


def fetch(group, url, headers=None, timeout=60, max_body=MAX_BODY, store_b64=True, retries=1,
          retry_sleep=5.0):
    e = {"id": len(results), "group": group, "url": url, "status": None, "nbytes": 0,
         "ctype": None, "final_url": None, "sha256": None, "err": None, "b64": None,
         "truncated": False, "attempts": 0}
    results.append(e)
    for att in range(retries):
        e["attempts"] = att + 1
        try:
            r = S.get(url, headers=headers, timeout=timeout, allow_redirects=True)
            e["status"] = r.status_code
            e["ctype"] = (r.headers.get("content-type") or "")[:120]
            e["final_url"] = r.url[:300]
            body = r.content or b""
            e["nbytes"] = len(body)
            e["sha256"] = hashlib.sha256(body).hexdigest()
            e["truncated"] = len(body) > max_body
            if store_b64:
                cap = min(len(body), max_body)
                if e["group"] == "wayback_snapshot":
                    cap = min(cap, STORE_B64_PER_SNAPSHOT)
                if cap <= stores["budget"]:
                    e["b64"] = base64.b64encode(body[:cap]).decode()
                    stores["budget"] -= cap
                else:
                    e["b64_stored"] = False
            scan_body(e["id"], url, body)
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


def cdx_queries():
    rows = []
    summary = []
    for prefix in CDX_PREFIXES:
        qurl = ("https://web.archive.org/cdx/search/cdx?url=" + urllib.parse.quote(prefix, safe="")
                + "&matchType=prefix&output=json&fl=timestamp,original,mimetype,statuscode,digest,length"
                + "&limit=5000")
        got_ok = False
        for attempt in range(6):
            e = fetch("wayback_cdx", qurl, timeout=80, retries=1)
            rowcount = 0
            if e["status"] == 200 and e.get("b64"):
                try:
                    data = json.loads(base64.b64decode(e["b64"]).decode("utf-8", "replace"))
                    if isinstance(data, list):
                        got_ok = True
                        if len(data) > 1:
                            hdr = data[0]
                            for r in data[1:]:
                                d = dict(zip(hdr, r))
                                d["_prefix"] = prefix
                                rows.append(d)
                            rowcount = len(data) - 1
                except Exception as ex:  # noqa: BLE001
                    print("cdx parse error", prefix, ex, flush=True)
            summary.append({"prefix": prefix, "qurl": qurl, "attempt": attempt + 1,
                            "eid": e["id"], "status": e["status"], "rows": rowcount,
                            "ok": got_ok, "err": e["err"]})
            if got_ok:
                break
            time.sleep(10)
        print("CDX %s ok=%s rows_total=%d" % (prefix, got_ok, len(rows)), flush=True)
        time.sleep(ALIVE)
    return rows, summary


def availability_urls():
    urls = []
    for o in OWNERS:
        urls += [
            "github.com/%s/oracle-signer" % o,
            "github.com/%s/oracle-signer/tree/main" % o,
            "github.com/%s/oracle-signer/tree/master" % o,
            "github.com/%s/oracle-signer/blob/main/deployments/production/signer.env" % o,
            "codeload.github.com/%s/oracle-signer/tar.gz/refs/heads/main" % o,
        ]
        for p in PATHS:
            for br in ("main", "master"):
                urls.append("github.com/%s/oracle-signer/blob/%s/%s" % (o, br, p))
                urls.append("raw.githubusercontent.com/%s/oracle-signer/%s/%s" % (o, br, p))
    seen, out = set(), []
    for u in urls:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def availability():
    snaps = []
    summary = []
    for u in availability_urls():
        aurl = "https://archive.org/wayback/available?url=" + urllib.parse.quote(u, safe="")
        e = fetch("wayback_availability", aurl, timeout=45, retries=3, retry_sleep=4)
        snap = None
        if e["status"] == 200 and e.get("b64"):
            try:
                j = json.loads(base64.b64decode(e["b64"]).decode("utf-8", "replace"))
                snap = (j or {}).get("archived_snapshots") or {}
            except Exception:  # noqa: BLE001
                snap = None
        summary.append({"url": u, "eid": e["id"], "status": e["status"], "snapshots": snap})

        def walk(node):
            if isinstance(node, dict):
                for k, v in node.items():
                    if k == "url" and isinstance(v, str) and isinstance(node.get("timestamp"), str):
                        snaps.append({"timestamp": node.get("timestamp"),
                                      "original": node.get("url"),
                                      "source": "availability:%s" % u})
                    else:
                        walk(v)
        if snap:
            walk(snap)
        time.sleep(ALIVE)
    return snaps, summary


def fetch_snapshots(cdx_rows, avail_snaps):
    picked = []
    seen = set()
    for s in avail_snaps:
        ts, orig = s.get("timestamp"), s.get("original")
        if ts and orig and (ts, orig) not in seen:
            seen.add((ts, orig))
            picked.append((ts, orig, s.get("source")))
    path_rows, other_rows = [], []
    for d in cdx_rows:
        ts, orig = d.get("timestamp"), d.get("original")
        if not ts or not orig or (ts, orig) in seen:
            continue
        seen.add((ts, orig))
        if any(p in orig for p in PATHS):
            path_rows.append((ts, orig, "cdx:%s" % d.get("_prefix")))
        else:
            other_rows.append((ts, orig, "cdx:%s" % d.get("_prefix")))
    path_rows.sort(key=lambda x: x[0], reverse=True)
    other_rows.sort(key=lambda x: x[0], reverse=True)
    picked = path_rows[:100] + other_rows[:40] + picked
    final, seen2 = [], set()
    for ts, orig, src in picked:
        if (ts, orig) in seen2:
            continue
        seen2.add((ts, orig))
        final.append((ts, orig, src))
    final = final[:MAX_SNAPSHOTS]
    print("snapshots to fetch:", len(final), flush=True)
    for ts, orig, src in final:
        if not orig.startswith("http://") and not orig.startswith("https://"):
            orig = "http://" + orig
        surl = "https://web.archive.org/web/%sid_/%s" % (ts, orig)
        fetch("wayback_snapshot", surl, timeout=90, retries=3, retry_sleep=6)
        time.sleep(0.3)
    return [{"timestamp": ts, "original": orig, "source": src} for ts, orig, src in final]


def main():
    t0 = time.time()
    cdx_rows, cdx_summary = cdx_queries()
    avail_snaps, avail_summary = availability()
    snap_list = fetch_snapshots(cdx_rows, avail_snaps)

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
                h, " ; ".join(src_urls) or "wayback", addr)
            keyhits.append({"privkey_hex": "0x" + h, "derived": addr, "expected_match": addr,
                            "sources": rec["sources"], "source_urls": src_urls,
                            "line": line})
            keyfound_lines.append(line)
            print(line, flush=True)
    candidates.sort(key=lambda c: (not c["is_expected"], -c["count"]))
    os.makedirs(OUT_DIR, exist_ok=True)
    payload = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "intent": 140163,
        "expected": EXPECTED,
        "paths": PATHS,
        "cdx_prefixes": CDX_PREFIXES,
        "elapsed_s": round(time.time() - t0, 1),
        "n_requests": len(results),
        "cdx_summary": cdx_summary,
        "cdx_rows": cdx_rows[:3000],
        "availability_summary": avail_summary,
        "snapshot_urls_fetched": snap_list,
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
    with open(os.path.join(OUT_DIR, "keyfound-140163.txt"), "w") as f:
        f.write("\n".join(keyfound_lines) + ("\n" if keyfound_lines else ""))
    with open(os.path.join(OUT_DIR, "summary-140163.txt"), "w") as f:
        f.write("intent 140163 wayback relay\n")
        f.write("cdx queries: %d, rows: %d\n" % (len(CDX_PREFIXES), len(cdx_rows)))
        for s in cdx_summary:
            f.write("CDX %s -> status=%s rows=%s ok=%s\n" % (s["prefix"], s["status"], s["rows"], s["ok"]))
        f.write("availability urls: %d\n" % len(avail_summary))
        for s in avail_summary:
            if s.get("snapshots"):
                f.write("AVAIL %s -> %s\n" % (s["url"], json.dumps(s["snapshots"])[:300]))
        f.write("snapshots fetched: %d\n" % len(snap_list))
        for s in snap_list:
            f.write("SNAP %s %s (%s)\n" % (s["timestamp"], s["original"], s["source"]))
        f.write("hits: %d pem_hits: %d addr_mentions: %d candidates: %d keyhits: %d\n" % (
            len(hits), len(pem_hits), len(addr_mentions), len(candidates), len(keyhits)))
        for line in keyfound_lines:
            f.write(line + "\n")
    print("DONE140163 requests=%d cdx_rows=%d snaps=%d hits=%d pem=%d cands=%d keyhits=%d bytes=%d" % (
        len(results), len(cdx_rows), len(snap_list), len(hits), len(pem_hits), len(candidates),
        len(keyhits), os.path.getsize(OUT_JSON)), flush=True)


if __name__ == "__main__":
    main()
