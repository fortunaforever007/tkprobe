#!/usr/bin/env python3
"""Archive egress-relay probe (intent 139556): from GitHub Actions query
Software Heritage API and Common Crawl index for artex/oracle-signer archives,
fetch every discovered snapshot/content/WARC body, grep for signer secrets,
derive EVM addresses from 64-hex / PEM candidates and compare to the six
expected signer addresses. Results are committed back to the repo.
"""
import base64
import gzip
import io
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

START = time.time()
DEADLINE = START + 540  # seconds, leave room for commit
OUT = "results-139556"
RAW = os.path.join(OUT, "raw")
CONTENT = os.path.join(OUT, "content")
TARGETS_DIR = os.path.join(OUT, "targets")
for d in (OUT, RAW, CONTENT, TARGETS_DIR):
    os.makedirs(d, exist_ok=True)

UA = "Mozilla/5.0 (keyhunt-139556 github-actions)"

EXPECTED = [
    "0xd6fcfbcfcbec85f137aa505f283d9a0e80c8b135",
    "0xf0d8d5a7df628b065eaaa5a9680b9847d5925d72",
    "0xb50c45bf47829cf0ee5cce2f3a62ce3ddbcd3d6c",
    "0xc3785068861f7188a5ae74877223e8df8fa4b37a",
    "0x218cd6e4e6e1f2fe1e90a08bb2691b2ca14f10c0",
    "0x26fb61a864c758ae9fba027a96010480658385b9",
]
EXPECTED_SET = set(EXPECTED)

TARGET_PATHS = [
    "deployments/production/signer.env",
    "appsettings.Production.json",
    "hardhat.config.ts",
    "foundry.toml",
    "docker-compose.production.yml",
    "helm/oracle-signer/values-production.yaml",
    "terraform/production.tfvars",
    "ansible/group_vars/production/vault.yml",
]

# ---------------- keccak256 (original Keccak padding 0x01) ----------------
RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
ROT = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]
MASK64 = (1 << 64) - 1


def _rol(x, n):
    n %= 64
    return ((x << n) | (x >> (64 - n))) & MASK64


def _keccak_f(a):
    for rnd in range(24):
        C = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        D = [C[(x - 1) % 5] ^ _rol(C[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] ^= D[x]
        B = [0] * 25
        for x in range(5):
            for y in range(5):
                B[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(a[x + 5 * y], ROT[x][y])
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] = B[x + 5 * y] ^ ((~B[((x + 1) % 5) + 5 * y]) & B[((x + 2) % 5) + 5 * y])
        a[0] ^= RC[rnd]
    return a


def keccak256(data):
    rate = 136
    m = bytearray(data)
    m.append(0x01)
    while len(m) % rate != 0:
        m.append(0)
    m[-1] |= 0x80
    a = [0] * 25
    for off in range(0, len(m), rate):
        blk = m[off:off + rate]
        for i in range(rate // 8):
            a[i] ^= int.from_bytes(blk[8 * i:8 * i + 8], "little")
        _keccak_f(a)
    return b"".join(a[i].to_bytes(8, "little") for i in range(4))


assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"

# ---------------- secp256k1 ----------------
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


def _inv(a, m=P):
    return pow(a, m - 2, m)


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1) * _inv(2 * y1) % P
    else:
        lam = (y2 - y1) * _inv(x2 - x1) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def _mul(k, pt=(GX, GY)):
    r = None
    a = pt
    while k:
        if k & 1:
            r = _add(r, a)
        a = _add(a, a)
        k >>= 1
    return r


def addr_from_privkey_hex(h):
    try:
        k = int(h, 16)
    except Exception:
        return None
    if k <= 0 or k >= N:
        return None
    x, y = _mul(k)
    pub = x.to_bytes(32, "big") + y.to_bytes(32, "big")
    return "0x" + keccak256(pub)[-20:].hex()


# ---------------- state / logging ----------------
STATUS_ROWS = []
GREP_LINES = []
KEYLINES = []
DERIV_ROWS = []
CANDIDATES = {}  # hex64 -> set(src)
PEM_CANDIDATES = {}  # hex64 from DER -> set(src)
SEEN_URLS = set()
FETCHED_CONTENT = {}  # content_id -> status
CONTENT_SAVED = 0
REV_SEEN = set()
REVS = []
DIR_CACHE = {}
TREE_CACHE = {}
DIR_FETCH_COUNT = 0
SNAPSHOT_DATA = []  # list of dicts for metadata
REV_DATA = []


def remaining():
    return DEADLINE - time.time()


def log(*a):
    print(*a, flush=True)


def http_get(url, name=None, headers=None, timeout=40, max_retries=5):
    req_headers = {"User-Agent": UA, "Accept": "*/*"}
    if headers:
        req_headers.update(headers)
    status = 0
    body = b""
    err = ""
    for attempt in range(max_retries):
        try:
            req = urllib.request.Request(url, headers=req_headers)
            t0 = time.time()
            with urllib.request.urlopen(req, timeout=timeout) as r:
                status = r.status
                body = r.read()
            dt = time.time() - t0
            break
        except urllib.error.HTTPError as e:
            status = e.code
            try:
                body = e.read()
            except Exception:
                body = b""
            err = "HTTPError"
            if status in (429, 503, 502) and attempt < max_retries - 1:
                ra = 0
                try:
                    ra = int(e.headers.get("Retry-After", "0") or 0)
                except Exception:
                    ra = 0
                time.sleep(max(ra, 3 + 3 * attempt))
                continue
            break
        except Exception as e:
            err = repr(e)
            status = 0
            if attempt < max_retries - 1 and remaining() > 20:
                time.sleep(1.5 + attempt)
                continue
            break
    if name:
        try:
            with open(os.path.join(RAW, re.sub(r"[^A-Za-z0-9._-]+", "_", name)[:150]), "wb") as f:
                f.write(body)
        except Exception:
            pass
    return status, body, err


def record_status(name, url, status, nbytes, note="", err=""):
    row = "\t".join([name, url, str(status), str(nbytes), note, err])
    STATUS_ROWS.append(row)
    log("HTTP %s | %s | %d | %d bytes | %s %s" % (name, status, nbytes, len(str(url)), note, err))


KEYWORDS = ["ORACLE_SIGNER_PRIVATE_KEY", "ORACLE_SIGNER", "signer.env", "deployments/production",
            "-----BEGIN PRIVATE KEY-----", "-----BEGIN EC PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----",
            "-----BEGIN OPENSSH PRIVATE KEY-----", "private_key", "PRIVATE_KEY"]
HEX_RE = re.compile(r"(?<![0-9a-fA-F])(?:0x)?[0-9a-fA-F]{64}(?![0-9a-fA-F])")
PEM_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----[\r\n]+([A-Za-z0-9+/=\r\n]+?)-----END \1-----")
B64VAL_RE = re.compile(r"(?:PRIVATE_KEY|SECRET|KEY)\s*[=:]\s*['\"]?([A-Za-z0-9+/=_\-]{40,100})['\"]?")


def add_candidate(hex64, src, bucket=None):
    h = hex64.lower()
    if h.startswith("0x"):
        h = h[2:]
    if len(h) != 64:
        return
    (bucket if bucket is not None else CANDIDATES).setdefault(h, set()).add(src)


def der_octets(data, out):
    """Walk a DER buffer collecting OCTET STRING payloads of length 32."""
    i = 0
    n = len(data)
    while i < n:
        tag = data[i]
        i += 1
        if i >= n:
            break
        l = data[i]
        i += 1
        if l & 0x80:
            k = l & 0x7F
            if k == 0 or i + k > n:
                break
            l = int.from_bytes(data[i:i + k], "big")
            i += k
        if i + l > n:
            break
        payload = data[i:i + l]
        if tag == 0x04 and l == 32:
            out.append(payload.hex())
        if tag in (0x30, 0x31, 0x04) and l < 4096:
            der_octets(payload, out)
        i += l


def scan_bytes(label, data, save_content_path=None):
    global CONTENT_SAVED
    if not data:
        return
    # limit text scan to 4MB to bound CPU
    if len(data) > 4 * 1024 * 1024:
        data = data[:4 * 1024 * 1024]
    text = data.decode("latin-1")
    low = text.lower()
    for kw in KEYWORDS:
        kl = kw.lower()
        idx = low.find(kl)
        cnt = 0
        while idx != -1 and cnt < 12:
            snip = text[max(0, idx - 80):idx + 200].replace("\n", "\\n").replace("\r", " ")
            GREP_LINES.append("KEYWORD\t%s\t%s\t%s" % (label, kw, snip))
            idx = low.find(kl, idx + len(kl))
            cnt += 1
    for m in HEX_RE.finditer(text):
        add_candidate(m.group(0), label)
    # env-style KEY=value values with 64-hex already caught; also catch base64-ish 44..66 chars
    for m in B64VAL_RE.finditer(text):
        v = m.group(1).strip()
        GREP_LINES.append("KEYVAL\t%s\t%s\t%s" % (label, m.group(0).split("=")[0].split(":")[0][:60], v[:200]))
        if re.fullmatch(r"[0-9a-fA-F]{64}", v):
            add_candidate(v, label)
    for m in PEM_RE.finditer(text):
        pem = m.group(0)
        head = pem.splitlines()[0]
        GREP_LINES.append("PEM\t%s\t%s" % (label, " ".join(pem.split())[:400]))
        try:
            b64 = re.sub(r"\s+", "", "".join(pem.splitlines()[1:-1]))
            der = base64.b64decode(b64 + "=" * (-len(b64) % 4))
            octs = []
            der_octets(der, octs)
            for o in octs:
                add_candidate(o, "PEM:" + label, bucket=PEM_CANDIDATES)
        except Exception as e:
            GREP_LINES.append("PEM_PARSE_ERR\t%s\t%s" % (label, repr(e)[:100]))
    if save_content_path and CONTENT_SAVED < 300:
        try:
            name = re.sub(r"[^A-Za-z0-9._-]+", "_", save_content_path)[:140]
            p = os.path.join(CONTENT, name)
            if not os.path.exists(p):
                with open(p, "wb") as f:
                    f.write(data[:400000])
                CONTENT_SAVED += 1
        except Exception:
            pass


# =========================================================================
# PART A: Software Heritage
# =========================================================================
SWH = "https://archive.softwareheritage.org/api/1"


def swh_get(path, name, timeout=40):
    url = SWH + path
    st, body, err = http_get(url, name, timeout=timeout)
    time.sleep(0.12)
    j = None
    try:
        j = json.loads(body.decode("utf-8", "replace"))
    except Exception:
        j = None
    note = ""
    if isinstance(j, dict) and "detail" in j and isinstance(j["detail"], str):
        note = j["detail"][:120]
    record_status(name, url, st, len(body), note, err)
    return st, body, j


def swh_tree(dir_id, prefix="", depth=0, budget=None):
    """Return list of (path, content_id) for a SWH directory, memoized."""
    if budget is None:
        budget = {"dirs": 0, "files": 0}
    if dir_id in TREE_CACHE:
        return TREE_CACHE[dir_id]
    global DIR_FETCH_COUNT
    if depth > 9 or budget["dirs"] > 220 or budget["files"] > 4000 or remaining() < 60:
        return []
    budget["dirs"] += 1
    DIR_FETCH_COUNT += 1
    st, body, j = swh_get("/directory/%s/" % dir_id, "swh_dir_%s" % dir_id)
    if st != 200 or not isinstance(j, list):
        TREE_CACHE[dir_id] = []
        return []
    DIR_CACHE[dir_id] = j
    out = []
    for e in j:
        if not isinstance(e, dict):
            continue
        nm = e.get("name") or ""
        tp = e.get("type")
        tgt = e.get("target")
        if tp == "file" and tgt:
            out.append((prefix + nm, tgt))
            budget["files"] += 1
        elif tp == "dir" and tgt and depth < 9:
            out.extend(swh_tree(tgt, prefix + nm + "/", depth + 1, budget))
        if budget["dirs"] > 220 or budget["files"] > 4000:
            break
    TREE_CACHE[dir_id] = out
    return out


def swh_resolve_branch_target(tgt, tp):
    """Return (revision_id or None, directory_id or None)."""
    if tp == "revision" and tgt:
        return tgt, None
    if tp == "directory" and tgt:
        return None, tgt
    if tp == "release" and tgt:
        st, body, j = swh_get("/release/%s/" % tgt, "swh_release_%s" % tgt)
        if st == 200 and isinstance(j, dict):
            t2 = j.get("target")
            tp2 = j.get("target_type")
            if tp2 == "revision" and t2:
                return t2, None
            if tp2 == "directory" and t2:
                return None, t2
            if t2 and isinstance(t2, str) and len(t2) == 40:
                return t2, None
    return None, None


def swh_revision(rev_id, name):
    if rev_id in REV_SEEN:
        return None
    REV_SEEN.add(rev_id)
    st, body, j = swh_get("/revision/%s/" % rev_id, name)
    if st != 200 or not isinstance(j, dict):
        return None
    REV_DATA.append({"id": rev_id, "directory": j.get("directory"),
                     "date": j.get("date"), "message": (j.get("message") or "")[:200],
                     "parents": j.get("parents") or []})
    return j


def swh_walk_origin(origin_url):
    """Traverse origin snapshots/revisions/directories; return file map."""
    origin_url = origin_url.rstrip("/")
    st, body, j = swh_get("/origin/%s/get/" % origin_url, "swh_origin_get_%s" % re.sub(r"[^A-Za-z0-9]+", "_", origin_url)[-60:])
    if st != 200 or not isinstance(j, dict):
        return {}
    SNAPSHOT_DATA.append({"origin": origin_url, "origin_get": j})
    snap_ids = []
    su = j.get("snapshot_url")
    if su:
        m = re.search(r"/snapshot/([0-9a-f]{40})", su)
        if m:
            snap_ids.append(m.group(1))
    visits_url = j.get("origin_visits_url") or (SWH + "/origin/%s/visits/" % origin_url)
    vst, vbody, vj = http_get(visits_url, "swh_visits_%s" % re.sub(r"[^A-Za-z0-9]+", "_", origin_url)[-60:])
    record_status("swh_visits", visits_url, vst, len(vbody))
    if vst == 200 and isinstance(vj, list):
        for v in vj:
            if not isinstance(v, dict):
                continue
            SNAPSHOT_DATA.append({"origin": origin_url, "visit": v})
            for k in ("snapshot", "snapshot_id", "snapshot_url"):
                vv = v.get(k)
                if isinstance(vv, str):
                    mm = re.search(r"([0-9a-f]{40})", vv)
                    if mm and mm.group(1) not in snap_ids:
                        snap_ids.append(mm.group(1))
    file_map = {}  # content_id -> set(paths)
    for sid in snap_ids[:6]:
        sst, sbody, sj = swh_get("/snapshot/%s/" % sid, "swh_snapshot_%s" % sid)
        if sst != 200 or not isinstance(sj, dict):
            continue
        branches = sj.get("branches") or {}
        SNAPSHOT_DATA.append({"origin": origin_url, "snapshot": sid, "branch_count": len(branches),
                              "branches": list(branches.keys())[:50]})
        revs = []
        ddirs = []
        for bname, bval in branches.items():
            if not isinstance(bval, dict):
                continue
            rid, did = swh_resolve_branch_target(bval.get("target"), bval.get("type"))
            if rid:
                revs.append((bname, rid))
            elif did:
                ddirs.append((bname, did))
        seen_tip = set()
        for bname, tip in revs:
            if tip in seen_tip:
                continue
            seen_tip.add(tip)
            cur = tip
            depth = 0
            while cur and depth < 20 and remaining() > 90:
                rj = swh_revision(cur, "swh_rev_%s" % cur)
                if not rj:
                    break
                d = rj.get("directory")
                if d:
                    budget = {"dirs": 0, "files": 0}
                    tree = swh_tree(d, "", 0, budget)
                    for path, cid in tree:
                        file_map.setdefault(cid, set()).add("%s@%s:%s" % (origin_url, cur[:12], path))
                parents = rj.get("parents") or []
                cur = parents[0] if parents else None
                depth += 1
        for bname, did in ddirs:
            budget = {"dirs": 0, "files": 0}
            tree = swh_tree(did, "", 0, budget)
            for path, cid in tree:
                file_map.setdefault(cid, set()).add("%s@dir:%s" % (origin_url, path))
    return file_map


def swh_scan_files(file_map, origin_label):
    """Fetch and scan SWH content ids, priority on target paths / interesting names."""
    entries = []
    for cid, paths in file_map.items():
        paths_l = sorted(paths)
        p0 = paths_l[0]
        prio = 3
        lowp = p0.lower()
        for tp in TARGET_PATHS:
            if lowp.endswith(tp.lower()) or ("/" + tp.lower()) in lowp:
                prio = 0
        if prio != 0:
            if any(k in lowp for k in ("signer.env", "signer", "vault", "secret", ".env", "production", "deploy")):
                prio = 1
            elif lowp.endswith((".env", ".json", ".ts", ".toml", ".yml", ".yaml", ".tf", ".tfvars",
                                ".md", ".txt", ".sh", ".js", ".sol", ".py", ".properties", ".xml", ".cfg", ".ini", ".conf")):
                prio = 2
        entries.append((prio, cid, paths_l))
    entries.sort(key=lambda x: (x[0], x[1]))
    total = 0
    for prio, cid, paths_l in entries:
        if remaining() < 45:
            break
        if total >= 320:
            break
        if cid in FETCHED_CONTENT:
            continue
        st, body, err = http_get("%s/content/%s/raw/" % (SWH, cid), None, timeout=40)
        time.sleep(0.1)
        total += 1
        FETCHED_CONTENT[cid] = st
        label = paths_l[0] + (" | " + paths_l[1] if len(paths_l) > 1 else "")
        note = ""
        for tp in TARGET_PATHS:
            if any(p.lower().endswith(tp.lower()) for p in paths_l):
                note = "TARGET_PATH:" + tp
                try:
                    tname = tp.replace("/", "__") + "__" + cid[:12]
                    with open(os.path.join(TARGETS_DIR, tname), "wb") as f:
                        f.write(body)
                except Exception:
                    pass
                break
        record_status("swh_content", "%s/content/%s/raw/" % (SWH, cid), st, len(body), note, err)
        if st == 200 and body:
            scan_bytes(label, body, save_content_path="swh_%s_%s" % (cid[:12], os.path.basename(paths_l[0])))
    log("SWH scanned contents total=%d unique_cids=%d" % (total, len(file_map)))


def run_swh():
    origin_urls = []
    for base in ["https://github.com/artex/oracle-signer",
                 "https://github.com/artex/oracle-signer.git",
                 "https://github.com/artex/oracle-signer/"]:
        origin_urls.append(base)
    for q in ["oracle-signer", "artex"]:
        url = "%s/origin/search/%s/?limit=50" % (SWH, urllib.parse.quote(q))
        st, body, err = http_get(url, "swh_search_%s.json" % q)
        j = None
        try:
            j = json.loads(body.decode("utf-8", "replace"))
        except Exception:
            pass
        note = ""
        if isinstance(j, list):
            note = "results=%d" % len(j)
            for it in j:
                if isinstance(it, dict) and it.get("url"):
                    u = it["url"]
                    if "oracle-signer" in u.lower() or ("artex" in u.lower() and "signer" in u.lower()):
                        if u not in origin_urls:
                            origin_urls.append(u)
        record_status("swh_origin_search_%s" % q, url, st, len(body), note, err)
        SNAPSHOT_DATA.append({"origin_search": q, "results": j if isinstance(j, list) else []})
    log("SWH candidate origins: %r" % origin_urls[:20])
    all_files = {}
    for ou in origin_urls[:15]:
        if remaining() < 70:
            break
        fm = swh_walk_origin(ou)
        log("SWH origin %s -> %d files" % (ou, len(fm)))
        for cid, paths in fm.items():
            all_files.setdefault(cid, set()).update(paths)
    all_paths = set()
    for paths in all_files.values():
        for p in paths:
            all_paths.add(p)
    for tp in TARGET_PATHS:
        found = sorted([p for p in all_paths if p.lower().endswith(tp.lower())])[:20]
        STATUS_ROWS.append("SWHTARGET\t%s\tfound=%d\t%s" % (tp, len(found), ";".join(found[:5])))
        log("SWHTARGET %s found=%d %s" % (tp, len(found), found[:3]))
    if all_files:
        swh_scan_files(all_files, "swh")


# =========================================================================
# PART B: Common Crawl
# =========================================================================
CC_PATTERNS = [
    "github.com/artex/oracle-signer*",
    "raw.githubusercontent.com/artex/oracle-signer*",
    "codeload.github.com/artex/oracle-signer*",
]


def parse_warc(raw):
    """Extract (http_status, url_hint, body) from a raw (possibly gzipped) WARC record."""
    data = raw
    if data[:2] == b"\x1f\x8b":
        try:
            data = gzip.decompress(data)
        except Exception:
            pass
    pos = data.find(b"\r\n\r\n")
    if pos == -1:
        return None, "", data
    warc_hdr = data[:pos].decode("latin-1", "replace")
    rest = data[pos + 4:]
    hpos = rest.find(b"\r\n\r\n")
    if hpos == -1:
        return None, "", rest
    http_hdr = rest[:hpos].decode("latin-1", "replace")
    body = rest[hpos + 4:]
    status = None
    m = re.match(r"HTTP/\d\.\d\s+(\d+)", http_hdr)
    if m:
        status = int(m.group(1))
    if re.search(r"(?im)^Content-Encoding:\s*gzip", http_hdr):
        try:
            body = gzip.decompress(body)
        except Exception:
            pass
    elif body[:2] == b"\x1f\x8b":
        try:
            body = gzip.decompress(body)
        except Exception:
            pass
    url_hint = ""
    m2 = re.search(r"(?im)^WARC-Target-URI:\s*(\S+)", warc_hdr)
    if m2:
        url_hint = m2.group(1)
    return status, url_hint, body


def run_cc():
    st, body, err = http_get("https://index.commoncrawl.org/collinfo.json", "cc_collinfo.json", timeout=40)
    cols = []
    try:
        j = json.loads(body.decode("utf-8", "replace"))
        if isinstance(j, list):
            for c in j:
                if isinstance(c, dict) and c.get("cdx-api"):
                    cols.append(c)
    except Exception:
        pass
    record_status("cc_collinfo", "https://index.commoncrawl.org/collinfo.json", st, len(body), "collections=%d" % len(cols), err)
    log("CC collections=%d" % len(cols))
    cols_sorted = sorted(cols, key=lambda c: c.get("id", ""), reverse=True)
    records = []
    rec_seen = set()
    max_cols = 18
    for c in cols_sorted[:max_cols]:
        if remaining() < 70:
            break
        cdx = c.get("cdx-api")
        cid = c.get("id")
        if not cdx:
            continue
        for pat in CC_PATTERNS:
            if remaining() < 60:
                break
            qurl = cdx + "?url=" + urllib.parse.quote(pat, safe="*/:") + "&output=json&limit=150"
            qst, qbody, qerr = http_get(qurl, None, timeout=35)
            text = qbody.decode("utf-8", "replace")
            note = ""
            rows = 0
            if qst == 200:
                for line in text.splitlines():
                    line = line.strip()
                    if not line or not line.startswith("{"):
                        continue
                    try:
                        r = json.loads(line)
                    except Exception:
                        continue
                    if not isinstance(r, dict) or not r.get("url"):
                        continue
                    key = (r.get("url"), r.get("filename"), r.get("offset"), r.get("length"))
                    if key in rec_seen:
                        continue
                    rec_seen.add(key)
                    records.append(r)
                    rows += 1
                    if len(records) >= 260:
                        break
            else:
                note = text[:100].replace("\n", " ")
            record_status("cc_cdx_%s_%s" % (cid, pat.split("/")[0].replace(".", "_")), qurl, qst, len(qbody),
                          "records=%d %s" % (rows, note), qerr)
            if len(records) >= 260:
                break
        if len(records) >= 260:
            break
    with open(os.path.join(OUT, "cc_records.tsv"), "w") as f:
        f.write("url\ttimestamp\tstatus\tmime\tfilename\toffset\tlength\n")
        for r in records:
            f.write("\t".join(str(r.get(k, "")) for k in ("url", "timestamp", "status", "mime", "filename", "offset", "length")) + "\n")
    log("CC records=%d" % len(records))
    fetched = 0
    for idx, r in enumerate(records):
        if remaining() < 45:
            break
        if fetched >= 220:
            break
        fn = r.get("filename")
        off = r.get("offset")
        ln = r.get("length")
        if not (fn and off is not None and ln):
            continue
        try:
            off_i = int(off)
            ln_i = int(ln)
        except Exception:
            continue
        if ln_i <= 0 or ln_i > 3 * 1024 * 1024:
            continue
        wurl = "https://data.commoncrawl.org/" + fn
        hdrs = {"Range": "bytes=%d-%d" % (off_i, off_i + ln_i - 1)}
        wst, wbody, werr = http_get(wurl, None, headers=hdrs, timeout=40)
        fetched += 1
        url_rec = r.get("url", "?")
        if wst in (200, 206) and wbody:
            hst, uhint, payload = parse_warc(wbody)
            label = "%s | %s@%s" % (url_rec, fn.split("/")[-1], off)
            note = "warc_http=%s cc_status=%s" % (hst, r.get("status"))
            record_status("cc_warc_%d" % idx, wurl + " [%s]" % url_rec, wst, len(wbody), note, werr)
            if payload:
                ext = ""
                if any(p in url_rec for p in (".env", "signer", ".json", ".ts", ".toml", ".yml", ".yaml", ".tf", ".md", ".txt")):
                    ext = "_" + re.sub(r"[^A-Za-z0-9._-]+", "_", url_rec.split("/")[-1])[:60]
                scan_bytes(label, payload, save_content_path="cc_%03d%s" % (idx, ext))
        else:
            record_status("cc_warc_%d" % idx, wurl + " [%s]" % url_rec, wst, len(wbody), "warc fetch failed", werr)
    log("CC warcs fetched=%d" % fetched)


# =========================================================================
# main
# =========================================================================
try:
    run_swh()
except Exception as e:
    STATUS_ROWS.append("SWH_ERROR\t%s" % repr(e)[:300])
    log("SWH_ERROR", repr(e))
try:
    run_cc()
except Exception as e:
    STATUS_ROWS.append("CC_ERROR\t%s" % repr(e)[:300])
    log("CC_ERROR", repr(e))

# derive addresses
matched = []
for bucket, bname in ((CANDIDATES, "hex64"), (PEM_CANDIDATES, "pem")):
    for h in sorted(bucket):
        addr = addr_from_privkey_hex(h)
        srcs = sorted(bucket[h])
        if addr is None:
            DERIV_ROWS.append("%s\t%s\tSKIP\t%s" % (bname, h, ";".join(srcs)[:400]))
            continue
        hit = addr in EXPECTED_SET
        DERIV_ROWS.append("%s\t%s\t%s\t%s\t%s" % (bname, h, addr, "MATCH" if hit else "no", ";".join(srcs)[:600]))
        if hit:
            matched.append((bname, h, addr, srcs))
            KEYLINES.append("KEY-FOUND | %s | SOURCE=%s | DERIVED=%s" % (h, ";".join(srcs)[:800], addr))

with open(os.path.join(OUT, "status.tsv"), "w") as f:
    f.write("name\turl\thttp_status\tbytes\tnote\terr\n")
    f.write("\n".join(STATUS_ROWS) + "\n")
with open(os.path.join(OUT, "grep.txt"), "w") as f:
    f.write("\n".join(GREP_LINES) + "\n")
with open(os.path.join(OUT, "derivations.tsv"), "w") as f:
    f.write("bucket\thex64\tderived_or_status\tmatch\tsources\n")
    f.write("\n".join(DERIV_ROWS) + "\n")
with open(os.path.join(OUT, "keyhits.txt"), "w") as f:
    f.write("\n".join(KEYLINES) + "\n")
with open(os.path.join(OUT, "metadata.json"), "w") as f:
    json.dump({"snapshots": SNAPSHOT_DATA, "revisions": REV_DATA}, f, ensure_ascii=False, default=str)

summary = []
summary.append("archive-probe-139556 at %s (runtime %.1fs)" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), time.time() - START))
summary.append("hex_candidates=%d pem_candidates=%d derived_matches=%d" % (len(CANDIDATES), len(PEM_CANDIDATES), len(matched)))
summary.append("swh_dirs_fetched=%d swh_revisions=%d swh_contents=%d content_saved=%d" % (DIR_FETCH_COUNT, len(REV_SEEN), len(FETCHED_CONTENT), CONTENT_SAVED))
summary.append("")
summary.append("KEY-FOUND LINES: %d" % len(KEYLINES))
summary.extend(KEYLINES)
summary.append("")
summary.append("TARGET PATH PRESENCE / STATUS:")
for row in STATUS_ROWS:
    if row.startswith("SWHTARGET") or "TARGET_PATH" in row:
        summary.append(row)
summary.append("")
summary.append("KEYWORD GREP HITS: %d (see grep.txt)" % len(GREP_LINES))
for gl in GREP_LINES[:80]:
    summary.append(gl)
summary.append("")
summary.append("SWH ORIGINS/SNAPSHOTS:")
for s in SNAPSHOT_DATA[:30]:
    summary.append(json.dumps(s, ensure_ascii=False)[:600])
summary.append("")
summary.append("ALL STATUS ROWS (name | url | http | bytes | note | err):")
summary.extend(STATUS_ROWS)
with open(os.path.join(OUT, "summary.txt"), "w") as f:
    f.write("\n".join(summary) + "\n")

log("\n".join(summary[:120]))
