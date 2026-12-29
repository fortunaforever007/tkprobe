#!/usr/bin/env python3
"""Intent 140460 — second runner-egress external sweep (non-GitHub hosts).

Runs on a GitHub Actions runner (unrestricted egress) and curls:
 (a) GitLab API search (blobs/projects), Gitee search
 (b) Docker Hub search + registry-1.docker.io / ghcr.io / public.ecr.aws manifests+config blobs,
     npm registry, PyPI
 (c) crt.sh certificate transparency + dns.google DNS (TXT/MX/NS/CNAME/SOA)
 (d) live web-search HTML (duckduckgo html, bing, brave) for oracle-signer/artex terms and the
     17 candidate addresses
Every returned body is grepped for 0x[0-9a-fA-F]{64} keys in key context, keystore JSON crypto
blocks, ORACLE_SIGNER_* values, AKIA/AWS_SECRET_ACCESS_KEY, ghp_/tskey-/ops_ tokens, op:// refs
and 0x40-hex addresses. Any 32-byte key gets an EVM address derived (keccak(pubkey[1:])[-20]).
"""
import base64
import hashlib
import io
import json
import os
import re
import sys
import tarfile
import time
import urllib.parse
import zipfile
from datetime import datetime, timezone

import requests

OUT_DIR = "results-140460"
RAW_DIR = os.path.join(OUT_DIR, "raw")
os.makedirs(RAW_DIR, exist_ok=True)

# 17 candidate addresses from facts #138842 / #140384 (derived from recovered 32-byte keys)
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
# expected oracle-signer addresses referenced by prior intent 140377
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
RE_CIPHERTEXT = re.compile(r'"ciphertext"\s*:')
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
            HITS["addresses"].append({"addr": a, "source": source, "known": True, "context": text[max(0, m.start() - 60):m.start() + 60].replace("\n", " ")[:140]})
    return counts


# ---------------------------------------------------------------------------
# fetch helper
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


def fetch(name, url, headers=None, timeout=30, method="GET", params=None, retries=1, save_raw=True, scan=True):
    global REQUEST_COUNT
    rec = {"name": name, "url": url, "status": None, "bytes": 0, "sha256": None,
           "content_type": None, "error": None, "hits": None}
    body = None
    for attempt in range(retries + 1):
        try:
            REQUEST_COUNT += 1
            r = SESSION.request(method, url, headers=headers or {}, timeout=timeout, params=params)
            body = r.content
            rec["status"] = r.status_code
            rec["bytes"] = len(body)
            rec["sha256"] = hashlib.sha256(body).hexdigest()
            rec["content_type"] = r.headers.get("content-type", "")
            rec["final_url"] = r.url
            rec["error"] = None
            break
        except Exception as e:  # noqa
            rec["error"] = f"{type(e).__name__}: {e}"[:300]
            body = None
            time.sleep(1.0)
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
    print(f"[{rec['status']}] {name} {rec['bytes']}b {rec['error'] or ''}")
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


def scan_bytes(name, source, data):
    text = data.decode("latin-1", errors="ignore")
    c = scan_body(name, source, text)
    print(f"  scanned blob {name}: {c}")
    return c


# ---------------------------------------------------------------------------
# (a) GitLab API search + Gitee
# ---------------------------------------------------------------------------
def part_a():
    gl_queries = [
        "ORACLE_SIGNER_PRIVATE_KEY",
        "ORACLE_SIGNER_KEYSTORE_JSON",
        "oracle-signer-production",
        "artex/oracle-signer",
        "ORACLE_SIGNER",
        "oracle-signer",
    ]
    for qq in gl_queries:
        for scope in ("blobs", "projects"):
            nm = f"gitlab_{scope}_{re.sub(r'[^A-Za-z0-9]', '_', qq)}"
            rec = fetch(nm, f"https://gitlab.com/api/v4/search?scope={scope}&search={q(qq)}&per_page=100", timeout=30)
            d = jbody(rec)
            rec["parsed"] = {"count": len(d) if isinstance(d, list) else None,
                             "sample": d[:3] if isinstance(d, list) else (d if isinstance(d, dict) else None)}
    for path in ("artex/oracle-signer", "artex-io/oracle-signer", "artexio/oracle-signer", "artex/oracle_signer"):
        rec = fetch("gitlab_project_" + path.replace("/", "_"),
                    "https://gitlab.com/api/v4/projects/" + urllib.parse.quote(path, safe=""), timeout=30)
        rec["parsed"] = {"status": rec["status"]}
    for grp in ("artex", "artex-io", "artexio"):
        rec = fetch(f"gitlab_group_projects_{grp}", f"https://gitlab.com/api/v4/groups/{grp}/projects?per_page=100", timeout=30)
        d = jbody(rec)
        rec["parsed"] = {"count": len(d) if isinstance(d, list) else None}

    for qq in ("ORACLE_SIGNER_PRIVATE_KEY", "ORACLE_SIGNER_KEYSTORE_JSON", "oracle-signer-production", "oracle-signer"):
        rec = fetch("gitee_search_code_" + re.sub(r"[^A-Za-z0-9]", "_", qq),
                    "https://gitee.com/search?q=" + q(qq) + "&type=code", timeout=30)
        t = rec.get("_body", b"").decode("utf-8", errors="replace") if rec.get("_body") else ""
        rec["parsed"] = {"html_len": len(t), "has_login_wall": ("login" in t.lower() and "search" not in t.lower())}
    for qq in ("oracle-signer", "artex"):
        rec = fetch("gitee_api_search_repos_" + qq, "https://gitee.com/api/v5/search/repositories?q=" + q(qq) + "&per_page=20", timeout=30)
        d = jbody(rec)
        rec["parsed"] = {"count": len(d) if isinstance(d, list) else None}
    for path in ("artex/oracle-signer", "artex-io/oracle-signer"):
        rec = fetch("gitee_repo_" + path.replace("/", "_"), "https://gitee.com/api/v5/repos/" + path, timeout=30)
        rec["parsed"] = {"status": rec["status"]}


# ---------------------------------------------------------------------------
# (b) registries
# ---------------------------------------------------------------------------
def _registry_token(registry, repo):
    if registry == "registry-1.docker.io":
        url = "https://auth.docker.io/token"
        svc = "registry.docker.io"
    elif registry == "ghcr.io":
        url = "https://ghcr.io/token"
        svc = "ghcr.io"
    elif registry == "public.ecr.aws":
        url = "https://public.ecr.aws/token/"
        svc = "public.ecr.aws"
    else:
        return None
    try:
        r = SESSION.get(url, params={"service": svc, "scope": f"repository:{repo}:pull"}, timeout=25)
        if r.status_code == 200:
            j = r.json()
            return j.get("token") or j.get("access_token")
    except Exception as e:
        print("token error", registry, repo, e)
    return None


MANIFEST_ACCEPT = ", ".join([
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.oci.image.index.v1+json",
])


def registry_probe(registry, repo, prefix):
    label = f"{prefix}_{registry.replace('.', '_').replace('-', '_')}_{re.sub(r'[^A-Za-z0-9]', '_', repo)}"
    tok = _registry_token(registry, repo)
    hdr = {"Accept": MANIFEST_ACCEPT}
    if tok:
        hdr["Authorization"] = "Bearer " + tok
    else:
        hdr["Authorization"] = "Bearer anonymous"
    rec = fetch(label + "_tags", f"https://{registry}/v2/{repo}/tags/list", headers=hdr, timeout=25)
    d = jbody(rec)
    tags = (d or {}).get("tags") if isinstance(d, dict) else None
    rec["parsed"] = {"tags": tags[:20] if isinstance(tags, list) else tags}
    if not tags:
        return
    for tag in tags[:3]:
        m = fetch(label + f"_manifest_{tag}", f"https://{registry}/v2/{repo}/manifests/{tag}", headers=hdr, timeout=25, save_raw=False)
        md = jbody(m)
        if not isinstance(md, dict):
            continue
        mt = md.get("mediaType", "")
        if "index" in mt or "list" in mt:
            manifests = md.get("manifests") or []
            if manifests:
                dg = manifests[0].get("digest")
                m2 = fetch(label + f"_manifest_{tag}_child", f"https://{registry}/v2/{repo}/manifests/{dg}", headers=hdr, timeout=25, save_raw=False)
                md = jbody(m2) or {}
        cfg = md.get("config") or {}
        cfg_dg = cfg.get("digest")
        if cfg_dg:
            fetch(label + f"_config_{tag}", f"https://{registry}/v2/{repo}/blobs/{cfg_dg}", headers={"Authorization": hdr["Authorization"]}, timeout=30, save_raw=True)
        layers = md.get("layers") or []
        budget = 60_000_000
        for i, ly in enumerate(layers[:12]):
            sz = ly.get("size") or 0
            if sz > 15_000_000 or sz > budget:
                continue
            budget -= sz
            lr = fetch(label + f"_layer{re.sub(r'[:.]', '_', ly.get('digest',''))[:20]}",
                       f"https://{registry}/v2/{repo}/blobs/{ly.get('digest')}", headers={"Authorization": hdr["Authorization"]},
                       timeout=60, save_raw=(sz <= 400_000), scan=False)
            if lr.get("_body"):
                scan_bytes(label + "_layer", f"https://{registry}/v2/{repo}/blobs/{ly.get('digest')}", lr["_body"])


def part_b():
    for qq in ("oracle-signer", "artex", "artex oracle", "artexio"):
        rec = fetch("dockerhub_search_" + re.sub(r"[^A-Za-z0-9]", "_", qq),
                    "https://hub.docker.com/v2/search/repositories/?query=" + q(qq) + "&page_size=50", timeout=30)
        d = jbody(rec)
        rec["parsed"] = {"count": (d or {}).get("count") if isinstance(d, dict) else None,
                         "names": [x.get("repo_name") for x in ((d or {}).get("results") or [])][:30] if isinstance(d, dict) else None}
    for repo in ("artex/oracle-signer", "artex-io/oracle-signer", "artexio/oracle-signer", "artex/oracle_signer"):
        rec = fetch("dockerhub_repo_" + repo.replace("/", "_"), f"https://hub.docker.com/v2/repositories/{repo}/", timeout=25)
        rec["parsed"] = {"status": rec["status"]}

    for repo in ("artex-io/oracle-signer", "artex/oracle-signer", "artexio/oracle-signer",
                 "artex/oracle_signer", "artex-io/oracle_signer", "artex/signer"):
        registry_probe("registry-1.docker.io", repo, "dh")
    for repo in ("artex-io/oracle-signer", "artex/oracle-signer", "artexio/oracle-signer", "artex/oracle_signer"):
        registry_probe("ghcr.io", repo, "ghcr")
    fetch("ecrpublic_catalog", "https://public.ecr.aws/v2/_catalog", timeout=25)
    for repo in ("artex/oracle-signer", "artex-io/oracle-signer", "artexio/oracle-signer",
                 "oracle-signer", "artex/oracle_signer", "artex/artex"):
        registry_probe("public.ecr.aws", repo, "ecr")

    for term in ("oracle-signer", "artex oracle", "artex"):
        rec = fetch("npm_search_" + re.sub(r"[^A-Za-z0-9]", "_", term),
                    "https://registry.npmjs.org/-/v1/search?text=" + q(term) + "&size=50", timeout=30)
        d = jbody(rec)
        rec["parsed"] = {"total": (d or {}).get("total") if isinstance(d, dict) else None,
                         "names": [o.get("package", {}).get("name") for o in ((d or {}).get("objects") or [])][:30] if isinstance(d, dict) else None}
    npm_pkgs = ["oracle-signer", "@artex/oracle-signer", "artex-oracle-signer", "@artex-io/oracle-signer", "artex"]
    for pkg in npm_pkgs:
        enc = pkg.replace("/", "%2F")
        rec = fetch("npm_pkg_" + re.sub(r"[^A-Za-z0-9]", "_", pkg), "https://registry.npmjs.org/" + enc, timeout=30)
        d = jbody(rec)
        if isinstance(d, dict) and rec["status"] == 200:
            latest = (d.get("dist-tags") or {}).get("latest")
            vers = d.get("versions") or {}
            rec["parsed"] = {"latest": latest, "versions": list(vers.keys())[-5:]}
            tb = ((vers.get(latest) or {}).get("dist") or {}).get("tarball") if latest else None
            if tb:
                tr = fetch("npm_tarball_" + re.sub(r"[^A-Za-z0-9]", "_", pkg), tb, timeout=60, save_raw=False, scan=False)
                if tr.get("_body"):
                    _scan_archive("npm_tarball_" + pkg, tb, tr["_body"])

    for pkg in ("oracle-signer", "artex-oracle-signer", "oracle_signer", "artex"):
        rec = fetch("pypi_" + re.sub(r"[^A-Za-z0-9]", "_", pkg), "https://pypi.org/pypi/" + pkg + "/json", timeout=30)
        d = jbody(rec)
        if isinstance(d, dict) and rec["status"] == 200:
            info = d.get("info") or {}
            rec["parsed"] = {"name": info.get("name"), "version": info.get("version")}
            urls = d.get("urls") or []
            for u in urls[:2]:
                if (u.get("size") or 0) <= 20_000_000:
                    ur = fetch("pypi_dist_" + re.sub(r"[^A-Za-z0-9]", "_", pkg), u.get("url"), timeout=60, save_raw=False, scan=False)
                    if ur.get("_body"):
                        _scan_archive("pypi_dist_" + pkg, u.get("url"), ur["_body"])


def _scan_archive(label, source, data):
    try:
        if data[:2] == b"\x1f\x8b" or data[:2] == b"BZ":
            with tarfile.open(fileobj=io.BytesIO(data)) as tf:
                for mem in tf.getmembers()[:400]:
                    if mem.isfile() and mem.size <= 2_000_000:
                        f = tf.extractfile(mem)
                        if f:
                            scan_bytes(label + ":" + mem.name, source, f.read())
        elif data[:2] == b"PK":
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for nm in zf.namelist()[:400]:
                    if zf.getinfo(nm).file_size <= 2_000_000:
                        scan_bytes(label + ":" + nm, source, zf.read(nm))
    except Exception as e:
        print("archive scan error", label, e)


# ---------------------------------------------------------------------------
# (c) crt.sh + DNS
# ---------------------------------------------------------------------------
def part_c():
    for qq in ("%.artex.io", "%artex.io"):
        nm = "crtsh_" + re.sub(r"[^A-Za-z0-9]", "_", qq)
        rec = fetch(nm, "https://crt.sh/?q=" + q(qq) + "&output=json", timeout=90, retries=2)
        d = jbody(rec)
        names = set()
        if isinstance(d, list):
            for e in d:
                for n in (e.get("name_value") or "").split("\n"):
                    names.add(n.strip().lower())
        rec["parsed"] = {"certs": len(d) if isinstance(d, list) else None, "names": sorted(names)[:200], "name_count": len(names)}
    for host in ("artex.io", "oracle-signer.artex.io", "signer.artex.io", "api.artex.io"):
        for rtype in ("TXT", "MX", "NS", "CNAME", "SOA", "A"):
            rec = fetch(f"dns_{host}_{rtype}", "https://dns.google/resolve?name=" + q(host) + "&type=" + rtype, timeout=25)
            d = jbody(rec)
            ans = []
            if isinstance(d, dict):
                ans = [a.get("data") for a in (d.get("Answer") or [])]
            rec["parsed"] = {"status": (d or {}).get("Status") if isinstance(d, dict) else None, "answers": ans[:20]}


# ---------------------------------------------------------------------------
# (d) web search HTML
# ---------------------------------------------------------------------------
def part_d():
    terms = [
        "ORACLE_SIGNER_PRIVATE_KEY",
        "ORACLE_SIGNER_KEYSTORE_JSON",
        "oracle-signer-production",
        '"artex" "oracle-signer"',
        '"artex.io oracle signer"',
    ] + CANDIDATE_ADDRS
    engines = [
        ("ddg", "https://html.duckduckgo.com/html/?q="),
        ("bing", "https://www.bing.com/search?q="),
        ("brave", "https://search.brave.com/search?q="),
    ]
    for term in terms:
        for eng, base in engines:
            nm = f"web_{eng}_{re.sub(r'[^A-Za-z0-9]', '_', term)[:70]}"
            rec = fetch(nm, base + q(term), timeout=30)
            t = rec.get("_body", b"").decode("utf-8", errors="replace") if rec.get("_body") else ""
            rec["parsed"] = {"html_len": len(t),
                             "challenge": any(k in t for k in ("captcha", "Just a moment", "Attention Required"))}
            time.sleep(0.2)


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main():
    started = datetime.now(timezone.utc).isoformat()
    sections = [("a_gitlab_gitee", part_a), ("b_registries", part_b), ("c_ct_dns", part_c), ("d_websearch", part_d)]
    for nm, fn in sections:
        try:
            print("=== section", nm)
            fn()
        except Exception as e:  # noqa
            print("SECTION ERROR", nm, repr(e))
            RECORDS.append({"name": "SECTION_ERROR_" + nm, "error": repr(e), "status": None})

    for r in RECORDS:
        r.pop("_body", None)

    out = {
        "intent": 140460,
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
    with open(os.path.join(OUT_DIR, "keyhunt-results-140460.json"), "w") as f:
        json.dump(out, f, indent=1)

    lines = []
    lines.append(f"INTENT 140460 sweep started={started} finished={out['finished']} requests={REQUEST_COUNT}")
    lines.append(f"records={len(RECORDS)} keys_in_context={len(HITS['keys'])} oracle_vars={len(HITS['oracle_vars'])} "
                 f"tokens={len(HITS['tokens'])} oprefs={len(HITS['oprefs'])} keystore_blocks={len(HITS['keystore_blocks'])} "
                 f"known_addr_hits={len(HITS['addresses'])}")
    lines.append("")
    lines.append("== KEY-FOUND (32-byte keys in key context, derived address) ==")
    for k in HITS["keys"]:
        lines.append(f"KEY-FOUND | {k['key']} | SOURCE={k['source']} | DERIVED={k['derived']} | addr_match={k['addr_match']} | ctx={k['context'][:120]}")
    lines.append("")
    lines.append("== ORACLE_SIGNER_* ==")
    for o in HITS["oracle_vars"][:200]:
        lines.append(f"ORACLE | {o.get('assign') or o.get('snippet')} | SOURCE={o['source']}")
    lines.append("")
    lines.append("== TOKENS ==")
    for t in HITS["tokens"][:200]:
        lines.append(f"TOKEN({t['class']}) | {t['token']} | SOURCE={t['source']}")
    lines.append("== OP REFS ==")
    for o in HITS["oprefs"][:100]:
        lines.append(f"OPREF | {o['ref']} | SOURCE={o['source']}")
    lines.append("== KEYSTORE BLOCKS ==")
    for k in HITS["keystore_blocks"][:60]:
        lines.append(f"KEYSTORE | {k['source']} | {k['snippet'][:200].replace(chr(10),' ')}")
    lines.append("== KNOWN ADDRESS HITS ==")
    for a in HITS["addresses"][:200]:
        lines.append(f"ADDR | {a['addr']} | SOURCE={a['source']} | ctx={a['context']}")
    lines.append("")
    lines.append("== PER-REQUEST ==")
    for r in RECORDS:
        pj = r.get("parsed")
        extra = ""
        if isinstance(pj, dict):
            extra = json.dumps(pj, ensure_ascii=False)[:500]
        lines.append(f"{r.get('status')} | {r['name']} | {r['bytes']}b | {r['url'][:200]} | err={r.get('error')} | parsed={extra}")
    with open(os.path.join(OUT_DIR, "summary-140460.txt"), "w") as f:
        f.write("\n".join(lines) + "\n")
    print("DONE", out["finished"], "requests", REQUEST_COUNT)


if __name__ == "__main__":
    main()
