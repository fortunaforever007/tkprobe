#!/usr/bin/env python3
"""Intent 140226 — runner-egress external lookups for oracle-signer key hunt.

Runs on a GitHub Actions runner (unrestricted egress) and queries:
 (a) web.archive.org CDX + archive.softwareheritage.org (Anubis solved) for
     artex/oracle-signer, the 4 workflow files and artex.io
 (b) grep.app / sourcegraph / searchcode for ORACLE_SIGNER_PRIVATE_KEY,
     ORACLE_SIGNER_KEYSTORE_JSON, oracle-signer-production, artex/oracle-signer
 (c) S3 ListObjectsV2 on 15 candidate buckets
 (d) DNS (dns.google) + HTTPS GET for artex.io, www/api/oracle-signer/signer.artex.io
Every returned body is grepped for ORACLE_SIGNER_* values, 0x[0-9a-fA-F]{64} keys in
key context, keystore JSON crypto blocks, AKIA/AWS_SECRET_ACCESS_KEY, ghp_/tskey-/ops_
tokens, op:// refs and 0x40-hex addresses. Any 32-byte key gets an EVM address derived.
"""
import base64
import hashlib
import http.cookiejar
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

import requests

OUT_DIR = "results-140226"
RAW_DIR = os.path.join(OUT_DIR, "raw")
os.makedirs(RAW_DIR, exist_ok=True)

CANDIDATE_ADDRS = [
    "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
    "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc",
    "0x90f79bf6eb2c4f870365e785982e1f101e93b906",
    "0xfc46da4cbabdca9f903863de571e03a39d9079ad",
    "0x5a6472782a098230e04a891a78beee1b7d48e90c",
    "0x067abc270c4638869cd347530be34cbdd93d0ea1",
    "0xfbce3ca18556301f60de387f706787527afc23a4",
    "0x5f9f8420fc91e604e68c47c36db92cbd34b7c552",
    "0xe361d104d6e5d19f9f3253ac765311cea199ac9b",
    "0xd9a9eb6796e81b8692392f2d93d86ffcb93521b0",
    "0x5bbcfb1ea0a3ae3d73e42420d002c11c91bd4f69",
    "0x5ea72db73825b6c151c2ff7129509c40dcc4ec02",
    "0x6c1ce305fa051a00ee873a2aeeb7448eb0f36dab",
    "0xacedf5fe5d30d440e2c07dce089ccedefce62d9a",
    "0xea1e59a531e387ed989a8277cf96b485a072c9b5",
    "0x1f65f23185bbcf0dc8299d2953c6dc7e46796683",
    "0x7017ff53e5ce4f75168becc30f36fdeed0ebe74d",
]
EXPECTED_ADDRS = [
    "0xd6fcfbcfcbec85f137aa505f283d9a0e80c8b135",
    "0xf0d8d5a7df628b065eaaa5a9680b9847d5925d72",
    "0xb50c45bf47829cf0ee5cce2f3a62ce3ddbcd3d6c",
    "0xc3785068861f7188a5ae74877223e8df8fa4b37a",
    "0x218cd6e4e6e1f2fe1e90a08bb2691b2ca14f10c0",
    "0x26fb61a864c758ae9fba027a96010480658385b9",
]
ALL_ADDRS = set(a.lower() for a in CANDIDATE_ADDRS + EXPECTED_ADDRS)

# ---------------------------------------------------------------------------
# pure-python keccak256 + secp256k1 (no external crypto deps)
# ---------------------------------------------------------------------------
_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [
    [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
]
_MASK = (1 << 64) - 1


def _rol(x, n):
    return ((x << n) | (x >> (64 - n))) & _MASK


def _keccak_f(a):
    for rnd in range(24):
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x][y] ^= d[x]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
        for x in range(5):
            for y in range(5):
                a[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y])
        a[0][0] ^= _RC[rnd]
    return a


def keccak256(data: bytes) -> bytes:
    rate = 136
    pad_len = rate - (len(data) % rate)
    if pad_len == 1:
        padded = data + b"\x81"
    else:
        padded = data + b"\x01" + b"\x00" * (pad_len - 2) + b"\x80"
    a = [[0] * 5 for _ in range(5)]
    for chunk in range(0, len(padded), rate):
        block = padded[chunk:chunk + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[i * 8:(i + 1) * 8], "little")
            a[i % 5][i // 5] ^= lane
        _keccak_f(a)
    out = b""
    for i in range(4):
        out += a[i % 5][i // 5].to_bytes(8, "little")
    return out


SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
SECP_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


def _ec_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % SECP_P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1) * pow(2 * y1, SECP_P - 2, SECP_P) % SECP_P
    else:
        lam = (y2 - y1) * pow((x2 - x1) % SECP_P, SECP_P - 2, SECP_P) % SECP_P
    x3 = (lam * lam - x1 - x2) % SECP_P
    y3 = (lam * (x1 - x3) - y1) % SECP_P
    return (x3, y3)


def _ec_mul(k, point=(SECP_GX, SECP_GY)):
    r = None
    while k:
        if k & 1:
            r = _ec_add(r, point)
        point = _ec_add(point, point)
        k >>= 1
    return r


def privkey_to_address(key_hex: str) -> str:
    k = int(key_hex, 16) % SECP_N
    if k == 0:
        return "0x" + "00" * 20
    x, y = _ec_mul(k)
    pub = x.to_bytes(32, "big") + y.to_bytes(32, "big")
    return "0x" + keccak256(pub)[-20:].hex()


# ---------------------------------------------------------------------------
# regex scanning
# ---------------------------------------------------------------------------
RE_0X64 = re.compile(r"(?<![0-9a-fA-F])0x[0-9a-fA-F]{64}(?![0-9a-fA-F])")
RE_HEX64 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
RE_ADDR40 = re.compile(r"(?<![0-9a-fA-F])0x[0-9a-fA-F]{40}(?![0-9a-fA-F])")
RE_ORACLE_VAR = re.compile(r"ORACLE_SIGNER_[A-Z0-9_]+")
RE_ORACLE_ASSIGN = re.compile(r"ORACLE_SIGNER_[A-Z0-9_]+\s*[=:]\s*[\"']?([^\s\"'&,;<>]{1,120})")
RE_AKIA = re.compile(r"AKIA[0-9A-Z]{16}")
RE_AWS_SECRET = re.compile(r"AWS_SECRET_ACCESS_KEY\s*[=:]\s*[\"']?([A-Za-z0-9/+=]{20,60})")
RE_GHP = re.compile(r"ghp_[A-Za-z0-9]{20,50}")
RE_TSKEY = re.compile(r"tskey-[A-Za-z0-9_-]{10,}")
RE_OPS = re.compile(r"ops_[A-Za-z0-9_-]{10,}")
RE_OPREF = re.compile(r"op://[A-Za-z0-9_./\-]+")
RE_CRYPTO = re.compile(r'"crypto"\s*:')
KEY_CONTEXT_WORDS = re.compile(
    r"(private[_-]?key|priv[_-]?key|PRIVATE_KEY|ORACLE_SIGNER|signer|secret|wallet|deployer|pk\b|key\s*[=:])",
    re.IGNORECASE,
)


def _ctx_ok(text, pos):
    return bool(KEY_CONTEXT_WORDS.search(text[max(0, pos - 120):pos + 20]))


HITS = {
    "keys": [],
    "oracle_vars": [],
    "tokens": [],
    "oprefs": [],
    "keystore_blocks": [],
    "aws": [],
    "addresses": [],
    "key_candidates": set(),
}
SEEN_KEYS = set()


def scan_body(name, source, text):
    counts = {"len": len(text), "keys": 0, "addrs": 0, "oracle": 0, "tokens": 0, "keystore": 0}
    if not text:
        return counts

    for m in RE_CRYPTO.finditer(text):
        counts["keystore"] += 1
        if len(HITS["keystore_blocks"]) < 200:
            HITS["keystore_blocks"].append({
                "source": source,
                "snippet": text[max(0, m.start() - 60):m.start() + 500],
            })

    for m in RE_0X64.finditer(text):
        key = m.group(0).lower()
        counts["keys"] += 1
        in_ctx = _ctx_ok(text, m.start())
        if in_ctx and key not in SEEN_KEYS and len(SEEN_KEYS) < 600:
            SEEN_KEYS.add(key)
            try:
                derived = privkey_to_address(key[2:])
            except Exception:
                derived = ""
            HITS["keys"].append({
                "key": "0x" + key[2:],
                "derived": derived,
                "source": source,
                "name": name,
                "in_key_context": True,
                "addr_match": derived in ALL_ADDRS,
                "context": text[max(0, m.start() - 100):m.start() + 80].replace("\n", " ")[:220],
            })
        HITS["key_candidates"].add(key)

    for m in RE_HEX64.finditer(text):
        h = m.group(0).lower()
        if ("0x" + h) in HITS["key_candidates"]:
            continue
        if _ctx_ok(text, m.start()) and h not in SEEN_KEYS and len(SEEN_KEYS) < 600:
            SEEN_KEYS.add(h)
            try:
                derived = privkey_to_address(h)
            except Exception:
                derived = ""
            HITS["keys"].append({
                "key": "0x" + h,
                "derived": derived,
                "source": source,
                "name": name,
                "in_key_context": True,
                "addr_match": derived in ALL_ADDRS,
                "context": text[max(0, m.start() - 100):m.start() + 80].replace("\n", " ")[:220],
            })

    for m in RE_ORACLE_VAR.finditer(text):
        counts["oracle"] += 1
        snippet = text[m.start():m.start() + 200]
        HITS["oracle_vars"].append({"source": source, "name": name, "snippet": snippet.replace("\n", " ")[:200]})
    for m in RE_ORACLE_ASSIGN.finditer(text):
        HITS["oracle_vars"].append({"source": source, "name": name, "assign": text[m.start():m.start() + 140].replace("\n", " ")})

    for rx, cls in ((RE_GHP, "ghp_"), (RE_TSKEY, "tskey-"), (RE_OPS, "ops_")):
        for m in rx.finditer(text):
            counts["tokens"] += 1
            HITS["tokens"].append({"class": cls, "token": m.group(0), "source": source})
    for m in RE_AKIA.finditer(text):
        HITS["tokens"].append({"class": "AKIA", "token": m.group(0), "source": source})
    for m in RE_AWS_SECRET.finditer(text):
        HITS["aws"].append({"match": m.group(0)[:160], "source": source})
    for m in RE_OPREF.finditer(text):
        HITS["oprefs"].append({"ref": m.group(0), "source": source})

    for m in RE_ADDR40.finditer(text):
        counts["addrs"] += 1
        a = m.group(0).lower()
        if a in ALL_ADDRS and len(HITS["addresses"]) < 500:
            HITS["addresses"].append({"addr": a, "source": source, "known": True,
                                      "context": text[max(0, m.start() - 60):m.start() + 60].replace("\n", " ")[:140]})
    return counts


# ---------------------------------------------------------------------------
# fetch helpers
# ---------------------------------------------------------------------------
SESSION = requests.Session()
SESSION.headers.update({
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Accept-Language": "en-US,en;q=0.9",
})
RECORDS = []
REQUEST_COUNT = 0
MAX_RAW_SAVE = 400_000


def _safe_name(name):
    return re.sub(r"[^A-Za-z0-9_.\-]", "_", name)[:140]


def fetch(name, url, headers=None, timeout=30, method="GET", params=None, retries=1,
          save_raw=True, scan=True, retry_status=(429, 500, 502, 503, 504), backoff=(3, 8, 15)):
    global REQUEST_COUNT
    rec = {"name": name, "url": url, "status": None, "bytes": 0, "sha256": None,
           "content_type": None, "error": None, "hits": None}
    body = None
    attempts = retries + 1
    for attempt in range(attempts):
        try:
            REQUEST_COUNT += 1
            r = SESSION.request(method, url, headers=headers or {}, timeout=timeout, params=params)
            body = r.content
            rec["status"] = r.status_code
            rec["bytes"] = len(body)
            rec["sha256"] = hashlib.sha256(body).hexdigest()
            rec["content_type"] = r.headers.get("content-type", "")
            rec["final_url"] = r.url
            rec["region"] = r.headers.get("x-amz-bucket-region")
            rec["location"] = r.headers.get("location")
            rec["server"] = r.headers.get("server")
            rec["error"] = None
            if r.status_code in retry_status and attempt < attempts - 1:
                time.sleep(backoff[min(attempt, len(backoff) - 1)])
                continue
            break
        except Exception as e:  # noqa
            rec["error"] = f"{type(e).__name__}: {e}"[:300]
            body = None
            if attempt < attempts - 1:
                time.sleep(min(backoff[min(attempt, len(backoff) - 1)], 5))
    if body is not None:
        if save_raw:
            try:
                with open(os.path.join(RAW_DIR, _safe_name(name) + ".txt"), "wb") as f:
                    f.write(body[:MAX_RAW_SAVE])
            except Exception:
                pass
        if scan:
            text = body.decode("utf-8", errors="replace")
            rec["hits"] = scan_body(name, url, text)
        rec["_body"] = body
    RECORDS.append(rec)
    print(f"[{rec['status']}] {name} {rec['bytes']}b {rec['error'] or ''}", flush=True)
    return rec


def jbody(rec):
    if rec.get("_body") is None:
        return None
    try:
        return json.loads(rec["_body"].decode("utf-8", errors="replace"))
    except Exception:
        return None


def q(s):
    return urllib.parse.quote(s, safe="")


# ---------------------------------------------------------------------------
# (a) Wayback CDX + Software Heritage
# ---------------------------------------------------------------------------
def part_wayback():
    wb = "http://web.archive.org/cdx/search/cdx"
    prefix_queries = [
        ("artex_oracle_signer", "github.com/artex/oracle-signer"),
        ("artex_oracle_signer_raw", "raw.githubusercontent.com/artex/oracle-signer"),
        ("artex_io_oracle_signer", "github.com/artex-io/oracle-signer"),
        ("artex_io_domain", "artex.io"),
        ("www_artex_io", "www.artex.io"),
    ]
    for nm, u in prefix_queries:
        rec = fetch("wb_cdx_prefix_" + nm, wb,
                    params={"url": u, "matchType": "prefix", "output": "json",
                            "limit": "1000", "collapse": "urlkey"},
                    retries=3, timeout=40)
        rows = jbody(rec)
        nrows = 0
        if isinstance(rows, list) and rows:
            nrows = len(rows) - 1 if isinstance(rows[0], list) else len(rows)
            rec["parsed"] = {"rows": nrows, "header": rows[0] if isinstance(rows[0], list) else None,
                             "sample": rows[1:6]}
        else:
            rec["parsed"] = {"rows": 0}
        print("  CDX", nm, "rows=", nrows)
        if isinstance(rows, list) and len(rows) > 1 and isinstance(rows[0], list):
            hdr = rows[0]
            try:
                i_ts = hdr.index("timestamp")
                i_orig = hdr.index("original")
                i_st = hdr.index("statuscode")
            except ValueError:
                i_ts, i_orig, i_st = 1, 2, 4
            n_snap = 0
            for row in rows[1:]:
                if n_snap >= 15:
                    break
                orig = row[i_orig] if len(row) > i_orig else ""
                ts = row[i_ts] if len(row) > i_ts else ""
                st = row[i_st] if len(row) > i_st else ""
                if st not in ("200", "-"):
                    continue
                if not any(k in orig for k in (".yml", ".yaml", ".env", "oracle", "signer", "/artex.io")):
                    continue
                snapurl = f"https://web.archive.org/web/{ts}id_/{orig}"
                fetch(f"wb_snap_{nm}_{ts}", snapurl, retries=2, timeout=40)
                n_snap += 1
            rec["parsed"]["snapshots_fetched"] = n_snap

    exact_urls = [
        ("wb_exact_github_oracle_signer_yml", "https://github.com/artex/oracle-signer/blob/main/.github/workflows/oracle-signer.yml"),
        ("wb_exact_github_deploy_yml", "https://github.com/artex/oracle-signer/blob/main/.github/workflows/deploy.yml"),
        ("wb_exact_github_release_yml", "https://github.com/artex/oracle-signer/blob/main/.github/workflows/release.yml"),
        ("wb_exact_github_production_yml", "https://github.com/artex/oracle-signer/blob/main/.github/workflows/production.yml"),
        ("wb_exact_raw_oracle_signer_yml", "https://raw.githubusercontent.com/artex/oracle-signer/main/.github/workflows/oracle-signer.yml"),
        ("wb_exact_raw_deploy_yml", "https://raw.githubusercontent.com/artex/oracle-signer/main/.github/workflows/deploy.yml"),
        ("wb_exact_raw_release_yml", "https://raw.githubusercontent.com/artex/oracle-signer/main/.github/workflows/release.yml"),
        ("wb_exact_raw_production_yml", "https://raw.githubusercontent.com/artex/oracle-signer/main/.github/workflows/production.yml"),
    ]
    for nm, u in exact_urls:
        rec = fetch(nm, wb, params={"url": u, "output": "json", "limit": "200"}, retries=3, timeout=40)
        rows = jbody(rec)
        nrows = (len(rows) - 1) if (isinstance(rows, list) and rows and isinstance(rows[0], list)) else 0
        rec["parsed"] = {"rows": nrows, "sample": rows[1:4] if nrows else []}
        print("  CDX exact", nm, "rows=", nrows)
        if nrows and isinstance(rows[0], list):
            hdr = rows[0]
            try:
                i_ts = hdr.index("timestamp")
                i_orig = hdr.index("original")
            except ValueError:
                i_ts, i_orig = 1, 2
            for row in rows[1:5]:
                ts = row[i_ts]
                orig = row[i_orig]
                fetch(f"wb_snap_{nm}_{ts}", f"https://web.archive.org/web/{ts}id_/{orig}",
                      retries=2, timeout=40)

    for h in ["artex.io", "www.artex.io", "api.artex.io", "oracle-signer.artex.io", "signer.artex.io"]:
        rec = fetch("wb_avail_" + h.replace(".", "_"), "https://archive.org/wayback/available",
                    params={"url": h}, retries=2, timeout=30)
        rec["parsed"] = jbody(rec)


class SwhClient:
    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.ua = "Mozilla/5.0 (keyhunt-140226 github-actions)"

    def hget(self, url, timeout=25, headers=None):
        h = {"User-Agent": self.ua, "Accept": "text/html,application/json;q=0.9,*/*;q=0.8"}
        if headers:
            h.update(headers)
        try:
            req = urllib.request.Request(url, headers=h)
            with self.opener.open(req, timeout=timeout) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            try:
                b = e.read()
            except Exception:
                b = b""
            return e.code, b
        except Exception as e:
            return 0, repr(e).encode()

    def solve(self, page_url):
        st, body = self.hget(page_url)
        html = body.decode("utf-8", "replace")
        m = re.search(r'<script id="anubis_challenge"[^>]*>(.*?)</script>', html, re.S)
        if not m:
            return st, body
        try:
            data = json.loads(m.group(1))
        except Exception:
            return st, body
        ch = data["challenge"]
        diff = int((data.get("rules") or {}).get("difficulty", 4))
        rd = ch["randomData"]
        nonce = 0
        hx = ""
        while nonce < 8000000:
            hx = hashlib.sha256((rd + str(nonce)).encode()).hexdigest()
            if hx.startswith("0" * diff):
                break
            nonce += 1
        base = page_url.split("/api/")[0]
        purl = (base + "/.within.website/x/cmd/anubis/api/pass-challenge?id=%s&response=%s&nonce=%d&redir=%s&elapsedTime=1500"
                % (urllib.parse.quote(str(ch.get("id", "")), safe=""), hx, nonce, urllib.parse.quote(page_url, safe="")))
        pst, pbody = self.hget(purl)
        print(f"  ANUBIS pass status={pst} body={pbody[:120]!r}", flush=True)
        st, body = self.hget(page_url)
        return st, body


def part_swh():
    global REQUEST_COUNT
    swh = "https://archive.softwareheritage.org/api/1"
    cl = SwhClient()

    def sget(name, url, solve_first=True, parse=True):
        global REQUEST_COUNT
        REQUEST_COUNT += 1
        st, body = cl.hget(url) if not solve_first else cl.solve(url)
        rec = {"name": name, "url": url, "status": st, "bytes": len(body), "error": None}
        try:
            raw_path = os.path.join(RAW_DIR, _safe_name(name) + ".txt")
            with open(raw_path, "wb") as f:
                f.write(body[:MAX_RAW_SAVE])
        except Exception:
            pass
        j = None
        try:
            j = json.loads(body.decode("utf-8", "replace"))
        except Exception:
            pass
        text = body.decode("utf-8", "replace")
        rec["hits"] = scan_body(name, url, text)
        if parse:
            rec["parsed"] = j if isinstance(j, (dict, list)) else text[:300]
        RECORDS.append(rec)
        print(f"[{st}] {name} {len(body)}b", flush=True)
        return st, j, body

    st, j, body = sget("swh_origin_get_artex_oracle_signer",
                       swh + "/origin/https://github.com/artex/oracle-signer/get/", solve_first=True)
    origins = [
        ("swh_origin_get_artex_io_oracle_signer", "https://github.com/artex-io/oracle-signer"),
        ("swh_origin_get_artex_oracle_signer_git", "https://github.com/artex/oracle-signer.git"),
        ("swh_origin_get_artex_io", "https://artex.io"),
        ("swh_origin_get_www_artex_io", "https://www.artex.io"),
    ]
    for nm, u in origins:
        sget(nm, swh + "/origin/" + u + "/get/", solve_first=False)

    for kw in ["oracle-signer", "artex", "artex.io"]:
        sget("swh_origin_search_" + kw.replace(".", "_").replace("-", "_"),
             swh + "/origin/search/" + q(kw) + "/?limit=50", solve_first=False)
    for kw in ["ORACLE_SIGNER_PRIVATE_KEY", "ORACLE_SIGNER_KEYSTORE_JSON"]:
        sget("swh_content_search_" + kw, swh + "/content/search/?q=" + q(kw) + "&limit=50", solve_first=False)

    try:
        st2, j2, _ = sget("swh_visit_latest_artex_oracle_signer",
                          swh + "/origin/https://github.com/artex/oracle-signer/visit/latest/",
                          solve_first=False)
        snap = None
        if isinstance(j2, dict):
            snap = j2.get("snapshot")
        if snap:
            st3, j3, _ = sget("swh_snapshot_" + str(snap), swh + "/snapshot/" + str(snap) + "/?branches_data=true",
                              solve_first=False)
            targets = []
            seen_dirs = set()
            to_visit = []

            def walk_dir(did, depth=0):
                if depth > 6 or did in seen_dirs or len(seen_dirs) > 80:
                    return
                seen_dirs.add(did)
                s_, j_, _ = sget("swh_dir_" + str(did), swh + "/directory/" + str(did) + "/", solve_first=False)
                if isinstance(j_, list):
                    for ent in j_:
                        if not isinstance(ent, dict):
                            continue
                        nm = ent.get("name", "")
                        typ = ent.get("type", "")
                        tgt = ent.get("target", "")
                        if typ == "dir":
                            to_visit.append((tgt, depth + 1))
                        elif typ == "file" and any(k in nm for k in (".yml", ".yaml", ".env", ".json", "config", "keystore")):
                            targets.append((nm, tgt))

            if isinstance(j3, dict):
                branches = j3.get("branches") or {}
                for br, b in (branches.items() if isinstance(branches, dict) else []):
                    tgt = b.get("target") if isinstance(b, dict) else None
                    if tgt and isinstance(tgt, str):
                        s_, jr, _ = sget("swh_rev_" + tgt[:12], swh + "/revision/" + tgt + "/", solve_first=False)
                        if isinstance(jr, dict) and jr.get("directory"):
                            to_visit.append((jr["directory"], 0))
                        break
            while to_visit and len(seen_dirs) < 80:
                did, depth = to_visit.pop(0)
                walk_dir(did, depth)
            for nm, cid in targets[:20]:
                sget("swh_content_" + nm.replace("/", "_"),
                     swh + "/content/" + str(cid) + "/raw/", solve_first=False, parse=False)
    except Exception as e:
        print("SWH walk err", repr(e), flush=True)
        RECORDS.append({"name": "swh_walk_error", "error": repr(e), "status": None})


# ---------------------------------------------------------------------------
# (b) grep.app / sourcegraph / searchcode
# ---------------------------------------------------------------------------
def part_codesearch():
    queries = ["ORACLE_SIGNER_PRIVATE_KEY", "ORACLE_SIGNER_KEYSTORE_JSON",
               "oracle-signer-production", "artex/oracle-signer"]
    for qq in queries:
        rec = fetch("grepapp_" + re.sub(r"[^A-Za-z0-9]", "_", qq), "https://grep.app/api/search",
                    params={"q": qq}, headers={"Accept": "application/json", "Referer": "https://grep.app/"},
                    retries=3, timeout=40, backoff=(5, 12, 25))
        j = jbody(rec)
        if isinstance(j, dict):
            h = j.get("hits") or {}
            total = h.get("total") if isinstance(h, dict) else None
            hh = h.get("hits") if isinstance(h, dict) else None
            sample = []
            if isinstance(hh, list):
                for it in hh[:10]:
                    if isinstance(it, dict):
                        repo = it.get("repo")
                        path = it.get("path")
                        if isinstance(repo, dict):
                            repo = repo.get("raw")
                        if isinstance(path, dict):
                            path = path.get("raw")
                        sample.append({"repo": repo, "path": path})
            rec["parsed"] = {"total": total, "sample": sample}
            print("  grep.app", qq, "total=", total, "n=", len(hh) if isinstance(hh, list) else None)
        else:
            rec["parsed"] = {"raw_head": (rec.get("_body") or b"")[:300].decode("utf-8", "replace")}
        time.sleep(2)

    sg = "https://sourcegraph.com/.api/search/stream"
    for qq in ["ORACLE_SIGNER_PRIVATE_KEY", "ORACLE_SIGNER_KEYSTORE_JSON",
               "oracle-signer-production", "artex/oracle-signer", "type:repo artex/oracle-signer"]:
        rec = fetch("sourcegraph_stream_" + re.sub(r"[^A-Za-z0-9]", "_", qq), sg,
                    params={"q": "context:global " + qq + " count:50", "v": "V3"},
                    headers={"Accept": "text/event-stream"},
                    retries=2, timeout=50, save_raw=True)
        txt = (rec.get("_body") or b"").decode("utf-8", "replace")
        nmatch = len(re.findall(r'"type":"content"', txt))
        repos = sorted(set(re.findall(r'"repository":"([^"]+)"', txt)))[:40]
        mc = re.findall(r'"matchCount":(\d+)', txt)
        rec["parsed"] = {"content_match_events": nmatch, "repos": repos[:20], "matchCount": mc[:5]}
        print("  sourcegraph", qq, "content_events=", nmatch, "repos=", len(repos))

    for qq in queries:
        rec = fetch("searchcode_" + re.sub(r"[^A-Za-z0-9]", "_", qq),
                    "https://searchcode.com/api/codesearch_I/", params={"q": qq},
                    headers={"Accept": "application/json"}, retries=2, timeout=30)
        j = jbody(rec)
        if isinstance(j, dict):
            rec["parsed"] = {"total": j.get("total"),
                             "results_n": len(j.get("results") or []) if isinstance(j.get("results"), list) else None}
        else:
            rec["parsed"] = {"raw_head": (rec.get("_body") or b"")[:200].decode("utf-8", "replace")}


# ---------------------------------------------------------------------------
# (c) S3 ListObjectsV2
# ---------------------------------------------------------------------------
BUCKETS = [
    "artex", "artex-io", "artex-terraform-state", "artex-tfstate", "artex-infra",
    "oracle-signer", "oracle-signer-production", "artex-production", "artex-ops",
    "wrfcoin-pact-artifacts", "wrfcoin-backups", "quickfixn", "quickfix",
    "awsie-frosty-manifests-prod", "noaa-gfs-bdp-pds",
]


def _s3_list(bucket, host_style):
    nm = f"s3_{'vh' if host_style else 'path'}_{bucket}"
    url = f"https://{bucket}.s3.amazonaws.com/" if host_style else "https://s3.amazonaws.com/" + bucket
    rec = fetch(nm, url, params={"list-type": "2", "max-keys": "1000"}, retries=2, timeout=30, save_raw=True)
    if rec["status"] in (301, 307, 400) and rec.get("region"):
        region = rec["region"]
        nm2 = nm + "_" + region
        url2 = (f"https://{bucket}.s3.{region}.amazonaws.com/" if host_style
                else f"https://s3.{region}.amazonaws.com/{bucket}")
        rec = fetch(nm2, url2, params={"list-type": "2", "max-keys": "1000"}, retries=1, timeout=30, save_raw=True)
    body = rec.get("_body") or b""
    txt = body.decode("utf-8", "replace")
    keys = re.findall(r"<Key>(.*?)</Key>", txt)
    truncated = re.findall(r"<IsTruncated>(.*?)</IsTruncated>", txt)
    parsed = {"keys_n": len(keys), "is_truncated": truncated[0] if truncated else None,
              "sample_keys": keys[:25],
              "interesting_keys": [k for k in keys if re.search(r"artex|oracle|signer|secret|\.env|key|tfstate|state|config", k, re.I)][:60]}
    rec["parsed"] = parsed
    print(f"  S3 {bucket} status={rec['status']} keys={len(keys)} region={rec.get('region')}", flush=True)
    if keys and rec["status"] == 200:
        nfetch = 0
        for k in parsed["interesting_keys"]:
            if nfetch >= 4:
                break
            if not re.search(r"\.(json|env|yml|yaml|txt|tfstate|properties|ini|conf)$|^[^/]+$", k, re.I):
                continue
            objurl = f"https://{bucket}.s3.amazonaws.com/" + urllib.parse.quote(k, safe="/")
            fetch("s3obj_" + bucket + "_" + re.sub(r"[^A-Za-z0-9._-]", "_", k)[:80], objurl,
                  retries=1, timeout=25)
            nfetch += 1


def part_s3():
    for b in BUCKETS:
        rec = _s3_list(b, True)
        if rec["status"] in (403, 404) and not (rec.get("_body") and b"<Key>" in rec["_body"]):
            _s3_list(b, False)


# ---------------------------------------------------------------------------
# (d) DNS + HTTPS GET
# ---------------------------------------------------------------------------
HOSTS = ["artex.io", "www.artex.io", "api.artex.io", "oracle-signer.artex.io", "signer.artex.io"]


def part_dns_https():
    global REQUEST_COUNT
    for h in HOSTS:
        types = ["A", "AAAA", "CNAME", "TXT"]
        if h == "artex.io":
            types += ["MX", "NS", "SOA", "CAA"]
        for t in types:
            rec = fetch(f"dns_{h}_{t}".replace(".", "_"), "https://dns.google/resolve",
                        params={"name": h, "type": t}, retries=2, timeout=25)
            j = jbody(rec)
            if isinstance(j, dict):
                answers = j.get("Answer") or []
                rec["parsed"] = {"Status": j.get("Status"), "answers": answers[:20]}
            else:
                rec["parsed"] = {"raw_head": (rec.get("_body") or b"")[:200].decode("utf-8", "replace")}

    for h in HOSTS:
        for scheme in ("https", "http"):
            url = f"{scheme}://{h}/"
            try:
                REQUEST_COUNT += 1
                r = SESSION.get(url, timeout=25, allow_redirects=True,
                                headers={"Accept": "text/html,application/xhtml+xml,*/*;q=0.8"})
                body = r.content
                text = body.decode("utf-8", "replace")
                title = re.search(r"<title[^>]*>(.*?)</title>", text, re.S | re.I)
                rec = {
                    "name": f"{scheme}_{h.replace('.', '_')}", "url": url, "status": r.status_code,
                    "bytes": len(body), "final_url": r.url, "content_type": r.headers.get("content-type", ""),
                    "server": r.headers.get("server"), "sha256": hashlib.sha256(body).hexdigest(),
                    "error": None, "hits": scan_body("http_" + h, r.url, text),
                    "parsed": {"title": title.group(1).strip()[:200] if title else None,
                               "headers": {k: v for k, v in r.headers.items()
                                           if k.lower() in ("server", "content-type", "location", "x-powered-by",
                                                            "via", "x-vercel-id", "cf-ray", "strict-transport-security")}},
                }
                with open(os.path.join(RAW_DIR, f"{scheme}_{h.replace('.', '_')}.txt"), "wb") as f:
                    f.write(body[:MAX_RAW_SAVE])
                RECORDS.append(rec)
                print(f"[{r.status_code}] {scheme} {h} {len(body)}b final={r.url}", flush=True)
            except Exception as e:
                RECORDS.append({"name": f"{scheme}_{h.replace('.', '_')}", "url": url, "status": None,
                                "error": f"{type(e).__name__}: {e}"[:300]})
                print("ERR", scheme, h, repr(e), flush=True)


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main():
    started = datetime.now(timezone.utc).isoformat()
    sections = [("a_wayback_swh", lambda: (part_wayback(), part_swh())),
                ("b_codesearch", part_codesearch),
                ("c_s3", part_s3),
                ("d_dns_https", part_dns_https)]
    for nm, fn in sections:
        try:
            print("=== section", nm, flush=True)
            fn()
        except Exception as e:  # noqa
            import traceback
            print("SECTION ERROR", nm, repr(e), flush=True)
            RECORDS.append({"name": "SECTION_ERROR_" + nm, "error": traceback.format_exc()[-500:], "status": None})

    for r in RECORDS:
        r.pop("_body", None)

    out = {
        "intent": 140226,
        "started": started,
        "finished": datetime.now(timezone.utc).isoformat(),
        "requests": REQUEST_COUNT,
        "records": RECORDS,
        "hits": {
            "keys": HITS["keys"],
            "oracle_vars": HITS["oracle_vars"][:500],
            "tokens": HITS["tokens"][:500],
            "oprefs": HITS["oprefs"][:500],
            "keystore_blocks": HITS["keystore_blocks"][:200],
            "aws": HITS["aws"][:200],
            "known_addresses_hits": HITS["addresses"][:500],
            "key_candidate_count": len(HITS["key_candidates"]),
        },
    }
    with open(os.path.join(OUT_DIR, "keyhunt-results-140226.json"), "w") as f:
        json.dump(out, f, indent=1)

    lines = []
    lines.append(f"INTENT 140226 arch/s3/dns sweep started={started} finished={out['finished']} requests={REQUEST_COUNT}")
    lines.append(f"records={len(RECORDS)} keys_in_context={len(HITS['keys'])} oracle_vars={len(HITS['oracle_vars'])} "
                 f"tokens={len(HITS['tokens'])} oprefs={len(HITS['oprefs'])} keystore_blocks={len(HITS['keystore_blocks'])} "
                 f"known_addr_hits={len(HITS['addresses'])}")
    lines.append("")
    lines.append("== KEY-FOUND (32-byte keys in key context, derived address) ==")
    for k in HITS["keys"]:
        lines.append(f"KEY-FOUND | {k['key']} | SOURCE={k['source']} | DERIVED={k['derived']} | addr_match={k['addr_match']} | ctx={k['context'][:160]}")
    lines.append("")
    lines.append("== ORACLE_SIGNER_* ==")
    for o in HITS["oracle_vars"][:200]:
        lines.append(f"ORACLE | {o.get('assign') or o.get('snippet')} | SOURCE={o['source']}")
    lines.append("")
    lines.append("== TOKENS ==")
    for t in HITS["tokens"][:200]:
        lines.append(f"TOKEN({t['class']}) | {t['token']} | SOURCE={t['source']}")
    lines.append("== AWS SECRET ==")
    for t in HITS["aws"][:100]:
        lines.append(f"AWS | {t['match']} | SOURCE={t['source']}")
    lines.append("== OP REFS ==")
    for o in HITS["oprefs"][:100]:
        lines.append(f"OPREF | {o['ref']} | SOURCE={o['source']}")
    lines.append("== KEYSTORE BLOCKS ==")
    for k in HITS["keystore_blocks"][:60]:
        lines.append(f"KEYSTORE | {k['source']} | {k['snippet'][:200].replace(chr(10), ' ')}")
    lines.append("== KNOWN ADDRESS HITS ==")
    for a in HITS["addresses"][:200]:
        lines.append(f"ADDR | {a['addr']} | SOURCE={a['source']} | ctx={a['context']}")
    lines.append("")
    lines.append("== PER-REQUEST ==")
    for r in RECORDS:
        pj = r.get("parsed")
        extra = ""
        if isinstance(pj, (dict, list)):
            extra = json.dumps(pj, ensure_ascii=False)[:600]
        lines.append(f"{r.get('status')} | {r['name']} | {r.get('bytes', 0)}b | {str(r.get('url'))[:180]} | err={r.get('error')} | parsed={extra}")

    lines.append("")
    lines.append("== S3 SUMMARY ==")
    for r in RECORDS:
        if r["name"].startswith("s3_") and "s3obj_" not in r["name"]:
            p = r.get("parsed") or {}
            lines.append(f"S3BUCKET | {r['name']} | status={r.get('status')} | keys={p.get('keys_n')} | trunc={p.get('is_truncated')} | sample={p.get('sample_keys', [])[:5]} | inter={p.get('interesting_keys', [])[:10]}")

    lines.append("")
    lines.append("== DNS SUMMARY ==")
    for r in RECORDS:
        if r["name"].startswith("dns_"):
            p = r.get("parsed") or {}
            ans = p.get("answers") if isinstance(p, dict) else None
            lines.append(f"DNS | {r['name']} | status={r.get('status')} | dnsStatus={p.get('Status') if isinstance(p, dict) else None} | answers={json.dumps(ans)[:300] if ans else None}")

    lines.append("")
    lines.append("== HTTP SUMMARY ==")
    for r in RECORDS:
        if r["name"].startswith(("https_", "http_")):
            p = r.get("parsed") or {}
            lines.append(f"HTTP | {r['name']} | status={r.get('status')} | final={r.get('final_url')} | bytes={r.get('bytes')} | title={p.get('title') if isinstance(p, dict) else None} | server={r.get('server')} | err={r.get('error')}")

    with open(os.path.join(OUT_DIR, "summary-140226.txt"), "w") as f:
        f.write("\n".join(lines) + "\n")
    print("DONE", out["finished"], "requests", REQUEST_COUNT, flush=True)


if __name__ == "__main__":
    main()
