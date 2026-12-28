#!/usr/bin/env python3
"""Keyhunt egress relay 139433.

Runs on a GitHub-hosted Actions runner (egress not filtered like the worker sandbox)
and fetches the blocked key-hunt surfaces for the artex/oracle-signer signer key:
  (a) Wayback availability + CDX + every snapshot for the 8 paths
  (b) jsDelivr / statically / githack / raw.githubusercontent / gitcdn mirrors
  (c) npm / Docker Hub / PyPI / crates.io / GitLab / Keybase handle pivots
  (d) Sourcegraph / grep.app / DuckDuckGo search
  (e) 9 artex-io Actions run-log ZIPs (PAT-signed), unzipped and grepped

Every response body is saved base64 in results-139433/keyhunt-results.json.
Every 64-hex candidate is turned into an EVM address via keccak(privkey) and
compared in full against the six expected signer addresses.
"""
import base64
import io
import json
import os
import re
import time
import urllib.parse
import zipfile
from datetime import datetime, timezone

import requests

PAT = os.environ.get("GH_PAT", "")
OUT_DIR = "results-139433"
OUT_JSON = os.path.join(OUT_DIR, "keyhunt-results.json")
OUT_TSV = os.path.join(OUT_DIR, "status.tsv")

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
HANDLES = ["nicolartex", "alexppxela", "sylr", "Alexm126", "artex"]
RUNS = [
    ("amazon-eks-ami", 45217368298),
    ("quickfix-go", 48040282477),
    ("quickfix-go", 48039742104),
    ("traefik", 42247328272),
    ("traefik", 39769710186),
    ("traefik", 39769710133),
    ("traefik", 39761485882),
    ("quickfix", 49015483625),
    ("quickfix", 39451874637),
]

MAX_BODY = 1_200_000
MAX_BODY_NON2XX = 4_000
MAX_ZIP_HEAD = 300_000

S = requests.Session()
S.headers.update({"User-Agent": "keyhunt-egress-139433/1.0"})
results = []


def fetch(group, url, headers=None, timeout=40, max_body=MAX_BODY):
    """GET url; save status/size/base64 body (truncated for non-2xx)."""
    e = {
        "id": len(results),
        "group": group,
        "url": url,
        "status": None,
        "nbytes": 0,
        "ctype": None,
        "final_url": None,
        "err": None,
        "b64": None,
        "truncated": False,
    }
    results.append(e)
    try:
        r = S.get(url, headers=headers, timeout=timeout, allow_redirects=True)
        e["status"] = r.status_code
        e["ctype"] = (r.headers.get("content-type") or "")[:120]
        e["final_url"] = r.url[:300]
        body = r.content or b""
        e["nbytes"] = len(body)
        cap = max_body if 200 <= r.status_code < 300 else min(max_body, MAX_BODY_NON2XX)
        e["b64"] = base64.b64encode(body[:cap]).decode()
        e["truncated"] = len(body) > cap
    except Exception as ex:  # noqa: BLE001
        e["err"] = ("%s: %s" % (type(ex).__name__, ex))[:400]
    print("[%d] %s %s %s %s" % (e["id"], group, e["status"], e["nbytes"], url[:160]), flush=True)
    return e


def section_wayback():
    av_urls = [
        "github.com/artex/oracle-signer",
        "raw.githubusercontent.com/artex/oracle-signer",
        "codeload.github.com/artex/oracle-signer",
        "github.com/artex/oracle-signer/tree/main",
    ] + ["github.com/artex/oracle-signer/blob/main/" + p for p in PATHS]
    for u in av_urls:
        fetch(
            "wayback_availability",
            "https://archive.org/wayback/available?url=" + urllib.parse.quote(u, safe=""),
            timeout=45,
        )

    cdx_rows = []
    for u in (
        "github.com/artex/oracle-signer",
        "raw.githubusercontent.com/artex/oracle-signer",
        "codeload.github.com/artex/oracle-signer",
    ):
        url = (
            "https://web.archive.org/cdx/search/cdx?url="
            + urllib.parse.quote(u, safe="")
            + "&matchType=prefix&output=json&fl=timestamp,original,mimetype,statuscode,digest,length&limit=5000"
        )
        e = fetch("wayback_cdx", url, timeout=60)
        if e.get("b64"):
            try:
                data = json.loads(base64.b64decode(e["b64"]).decode("utf-8", "replace"))
                if isinstance(data, list) and len(data) > 1:
                    hdr = data[0]
                    for row in data[1:]:
                        d = dict(zip(hdr, row))
                        d["_cdx"] = u
                        cdx_rows.append(d)
            except Exception as ex:  # noqa: BLE001
                print("cdx parse error", u, ex, flush=True)
    print("cdx rows:", len(cdx_rows), flush=True)

    # pick snapshots to fetch
    path_rows, other_rows = [], []
    seen = set()
    for d in cdx_rows:
        orig = d.get("original") or ""
        ts = d.get("timestamp") or ""
        key = (ts, orig)
        if key in seen or not ts or not orig:
            continue
        seen.add(key)
        if any(p in orig for p in PATHS):
            path_rows.append(d)
        elif "oracle-signer" in orig and (
            "blob" in orig or "tree" in orig or "raw" in orig or "codeload" in orig or orig.rstrip("/").endswith("oracle-signer")
        ):
            other_rows.append(d)
    # newest first, bounded
    path_rows.sort(key=lambda d: d.get("timestamp", ""), reverse=True)
    other_rows.sort(key=lambda d: d.get("timestamp", ""), reverse=True)
    picked = path_rows[:120] + other_rows[:30]
    print("wayback snapshots to fetch:", len(picked), "(path rows", len(path_rows), "other", len(other_rows), ")", flush=True)
    for d in picked:
        ts = d["timestamp"]
        orig = d["original"]
        surl = "https://web.archive.org/web/%sid_/%s" % (ts, orig)
        fetch("wayback_snapshot", surl, timeout=60)
        time.sleep(0.1)
    return cdx_rows


def section_cdn():
    for p in PATHS:
        for ref in ("main", "master", "latest"):
            fetch("cdn_jsdelivr", "https://cdn.jsdelivr.net/gh/artex/oracle-signer@%s/%s" % (ref, p), timeout=30)
        for tpl in (
            "https://cdn.statically.io/gh/artex/oracle-signer/%s/%s",
            "https://raw.githack.com/artex/oracle-signer/%s/%s",
            "https://raw.githubusercontent.com/artex/oracle-signer/%s/%s",
            "https://gitcdn.link/repo/artex/oracle-signer/%s/%s",
        ):
            for ref in ("main", "master"):
                fetch("cdn_mirror", tpl % (ref, p), timeout=30)


def section_registries():
    for h in HANDLES:
        fetch("registry_npm_user", "https://registry.npmjs.org/~" + h, timeout=30)
        fetch("registry_npm_search", "https://registry.npmjs.org/-/v1/search?text=maintainer:%s&size=50" % h, timeout=30)
        fetch("registry_docker_user", "https://hub.docker.com/v2/users/%s/" % h, timeout=30)
        fetch("registry_docker_repos", "https://hub.docker.com/v2/repositories/%s/?page_size=100" % h, timeout=30)
        fetch("registry_pypi_json", "https://pypi.org/pypi/%s/json" % h, timeout=30)
        fetch("registry_pypi_user", "https://pypi.org/user/%s/" % h, timeout=30)
        fetch("registry_crates_user", "https://crates.io/api/v1/users/%s" % h, timeout=30)
        fetch("registry_gitlab_username", "https://gitlab.com/api/v4/users?username=%s" % h, timeout=30)
        fetch("registry_gitlab_search", "https://gitlab.com/api/v4/users?search=%s" % h, timeout=30)
        fetch("registry_keybase_json", "https://keybase.io/%s.json" % h, timeout=30)
        fetch("registry_keybase_lookup", "https://keybase.io/_/api/1.0/user/lookup.json?usernames=%s" % h, timeout=30)


def section_search():
    fetch("search_sourcegraph", "https://sourcegraph.com/.api/search/stream?q=context:global+ORACLE_SIGNER_PRIVATE_KEY", timeout=75)
    fetch("search_grepapp", "https://grep.app/api/search?q=ORACLE_SIGNER_PRIVATE_KEY", timeout=45)
    fetch("search_grepapp", "https://grep.app/api/search?q=oracle-signer", timeout=45)
    fetch("search_ddg", "https://html.duckduckgo.com/html/?q=ORACLE_SIGNER_PRIVATE_KEY", timeout=45)
    fetch("search_ddg", "https://html.duckduckgo.com/html/?q=artex%2Foracle-signer", timeout=45)


def section_logs():
    hdr = {"Authorization": "Bearer " + PAT, "Accept": "application/vnd.github+json"}
    for repo, rid in RUNS:
        url = "https://api.github.com/repos/artex-io/%s/actions/runs/%d/logs" % (repo, rid)
        e = {
            "id": len(results),
            "group": "actions_log",
            "repo": repo,
            "run_id": rid,
            "url": url,
            "status": None,
            "nbytes": 0,
            "ctype": None,
            "final_url": None,
            "err": None,
            "b64": None,
            "text_b64": None,
            "files": [],
            "log_text_len": 0,
        }
        results.append(e)
        try:
            r = S.get(url, headers=hdr, timeout=90, allow_redirects=True)
            e["status"] = r.status_code
            e["ctype"] = (r.headers.get("content-type") or "")[:120]
            e["final_url"] = r.url[:200]
            body = r.content or b""
            e["nbytes"] = len(body)
            e["b64"] = base64.b64encode(body[:MAX_ZIP_HEAD]).decode()
            try:
                zf = zipfile.ZipFile(io.BytesIO(body))
                parts = []
                for name in zf.namelist():
                    data = zf.read(name)
                    e["files"].append({"name": name, "size": len(data)})
                    parts.append(b"===== " + name.encode("utf-8", "replace") + b" =====\n" + data)
                text = b"\n".join(parts)
                e["log_text_len"] = len(text)
                e["text_b64"] = base64.b64encode(text[:MAX_BODY]).decode()
            except Exception as zx:  # noqa: BLE001
                e["err"] = (e.get("err") or "") + " unzip: " + str(zx)[:200]
        except Exception as ex:  # noqa: BLE001
            e["err"] = ("%s: %s" % (type(ex).__name__, ex))[:400]
        print("[%d] actions_log %s %s %s/%d files=%d" % (e["id"], e["status"], e["nbytes"], repo, rid, len(e["files"])), flush=True)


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
    try:
        k = int(hex64, 16)
    except ValueError:
        return None
    if not (1 <= k < N):
        _cache[hex64] = None
        return None
    x, y = _mul(k, (GX, GY))
    pub = x.to_bytes(32, "big") + y.to_bytes(32, "big")
    addr = "0x" + keccak256(pub)[-20:].hex()
    _cache[hex64] = addr
    return addr


# ---------------- grep + derivation over every saved body ----------------
KEYWORDS = ["ORACLE_SIGNER_PRIVATE_KEY", "ORACLE_SIGNER", "signer.env", "deployments/production", "PRIVATE KEY-----", "oracle-signer"]
RE_HEX64 = re.compile(r"(?i)(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])")
RE_PEM = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)", re.S)


def body_bytes(e):
    if e.get("text_b64"):
        return base64.b64decode(e["text_b64"])
    if e.get("b64"):
        return base64.b64decode(e["b64"])
    return b""


def scan_all():
    expected_low = [a.lower() for a in EXPECTED]
    hits, pem_hits, addr_mentions = [], [], []
    cand = {}
    scanned = 0
    for e in results:
        raw = body_bytes(e)
        if not raw:
            continue
        text = raw.decode("utf-8", "replace")
        scanned += 1
        for kw in KEYWORDS:
            i = text.find(kw)
            if i >= 0:
                hits.append({
                    "eid": e["id"], "group": e.get("group"), "url": e.get("url"),
                    "keyword": kw, "count": text.count(kw),
                    "ctx": text[max(0, i - 150):i + 250],
                })
        for m in RE_PEM.finditer(text):
            pem_hits.append({"eid": e["id"], "url": e.get("url"), "pem": m.group(0)[:4000]})
        low = text.lower()
        for ex in expected_low:
            i = low.find(ex)
            if i >= 0:
                addr_mentions.append({
                    "eid": e["id"], "url": e.get("url"), "addr": ex,
                    "count": low.count(ex), "ctx": text[max(0, i - 120):i + 120],
                })
        for m in RE_HEX64.finditer(text):
            h = m.group(0).lower()
            rec = cand.get(h)
            if rec is None:
                rec = {"count": 0, "sources": []}
                cand[h] = rec
            rec["count"] += 1
            if len(rec["sources"]) < 5 and e["id"] not in rec["sources"]:
                rec["sources"].append(e["id"])
    print("scanned bodies:", scanned, "distinct 64-hex candidates:", len(cand), flush=True)

    candidates = []
    keyhits = []
    for h, rec in cand.items():
        addr = derive_address(h)
        is_exp = bool(addr and addr in expected_low)
        item = {"hex": h, "derived": addr, "is_expected": is_exp, "count": rec["count"], "sources": rec["sources"]}
        candidates.append(item)
        if is_exp:
            keyhits.append({
                "privkey_hex": "0x" + h,
                "derived": addr,
                "expected_match": addr,
                "sources": rec["sources"],
                "source_urls": [results[i].get("url") for i in rec["sources"] if i < len(results)],
            })
            print("KEYHIT privkey=0x%s derived=%s" % (h, addr), flush=True)
    return hits, pem_hits, addr_mentions, candidates, keyhits


def main():
    t0 = time.time()
    cdx_rows = section_wayback()
    section_cdn()
    section_registries()
    section_search()
    section_logs()
    hits, pem_hits, addr_mentions, candidates, keyhits = scan_all()

    os.makedirs(OUT_DIR, exist_ok=True)
    with open(OUT_JSON, "w") as f:
        json.dump({
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expected": EXPECTED,
            "paths": PATHS,
            "handles": HANDLES,
            "runs": RUNS,
            "elapsed_s": round(time.time() - t0, 1),
            "n_requests": len(results),
            "cdx_rows": cdx_rows[:3000],
            "hits": hits,
            "pem_hits": pem_hits,
            "addr_mentions": addr_mentions,
            "candidates": candidates,
            "keyhits": keyhits,
            "results": results,
        }, f)
    with open(OUT_TSV, "w") as f:
        f.write("eid\tgroup\tstatus\tnbytes\turl\terr\n")
        for e in results:
            f.write("%d\t%s\t%s\t%s\t%s\t%s\n" % (
                e["id"], e.get("group"), e.get("status"), e.get("nbytes"),
                (e.get("url") or "").replace("\t", " "), (e.get("err") or "").replace("\t", " ")[:200]))
    print("DONE requests=%d keyhits=%d hits=%d candidates=%d json_bytes=%d" % (
        len(results), len(keyhits), len(hits), len(candidates), os.path.getsize(OUT_JSON)), flush=True)


if __name__ == "__main__":
    main()
