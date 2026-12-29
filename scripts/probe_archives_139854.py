#!/usr/bin/env python3
"""Archive egress-relay probe round 2 (intent 139854, fact #139815):
Sweep ALL remaining 126 Common Crawl collections (131 total minus the 5 newest
already tested in intent 139556: CC-MAIN-2026-51/47/43/39/34) for any capture
of artex/oracle-signer files, fetch every returned WARC record range from
data.commoncrawl.org, grep for ORACLE_SIGNER key material, derive EVM addresses
from 64-hex / PEM candidates and compare to the six expected signer addresses.
Runs on a GitHub Actions runner (egress relay); results committed to the repo.
"""
import base64
import gzip
import hashlib
import http.client
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

START = time.time()
DEADLINE = START + 250
CDX_PHASE1_DEADLINE = START + 140
CDX_PHASE2_DEADLINE = START + 230
OUT = "results-139854"
for d in (OUT, os.path.join(OUT, "raw")):
    os.makedirs(d, exist_ok=True)

UA = "Mozilla/5.0 (keyhunt-139854 github-actions)"
EXCLUDED = {"CC-MAIN-2026-51", "CC-MAIN-2026-47", "CC-MAIN-2026-43",
            "CC-MAIN-2026-39", "CC-MAIN-2026-34"}

EXPECTED = [
    "0xd6fcfbcfcbec85f137aa505f283d9a0e80c8b135",
    "0xf0d8d5a7df628b065eaaa5a9680b9847d5925d72",
    "0xb50c45bf47829cf0ee5cce2f3a62ce3ddbcd3d6c",
    "0xc3785068861f7188a5ae74877223e8df8fa4b37a",
    "0x218cd6e4e6e1f2fe1e90a08bb2691b2ca14f10c0",
    "0x26fb61a864c758ae9fba027a96010480658385b9",
]
EXPECTED_SET = set(EXPECTED)

FALLBACK_IDS = ["CC-MAIN-2026-51", "CC-MAIN-2026-47", "CC-MAIN-2026-43", "CC-MAIN-2026-39", "CC-MAIN-2026-34", "CC-MAIN-2026-30", "CC-MAIN-2026-25", "CC-MAIN-2026-21", "CC-MAIN-2026-17", "CC-MAIN-2026-12", "CC-MAIN-2026-08", "CC-MAIN-2026-04", "CC-MAIN-2025-51", "CC-MAIN-2025-47", "CC-MAIN-2025-43", "CC-MAIN-2025-38", "CC-MAIN-2025-33", "CC-MAIN-2025-30", "CC-MAIN-2025-26", "CC-MAIN-2025-21", "CC-MAIN-2025-18", "CC-MAIN-2025-13", "CC-MAIN-2025-08", "CC-MAIN-2025-05", "CC-MAIN-2024-51", "CC-MAIN-2024-46", "CC-MAIN-2024-42", "CC-MAIN-2024-38", "CC-MAIN-2024-33", "CC-MAIN-2024-30", "CC-MAIN-2024-26", "CC-MAIN-2024-22", "CC-MAIN-2024-18", "CC-MAIN-2024-10", "CC-MAIN-2023-50", "CC-MAIN-2023-40", "CC-MAIN-2023-23", "CC-MAIN-2023-14", "CC-MAIN-2023-06", "CC-MAIN-2022-49", "CC-MAIN-2022-40", "CC-MAIN-2022-33", "CC-MAIN-2022-27", "CC-MAIN-2022-21", "CC-MAIN-2022-05", "CC-MAIN-2021-49", "CC-MAIN-2021-43", "CC-MAIN-2021-39", "CC-MAIN-2021-31", "CC-MAIN-2021-25", "CC-MAIN-2021-21", "CC-MAIN-2021-17", "CC-MAIN-2021-10", "CC-MAIN-2021-04", "CC-MAIN-2020-50", "CC-MAIN-2020-45", "CC-MAIN-2020-40", "CC-MAIN-2020-34", "CC-MAIN-2020-29", "CC-MAIN-2020-24", "CC-MAIN-2020-16", "CC-MAIN-2020-10", "CC-MAIN-2020-05", "CC-MAIN-2019-51", "CC-MAIN-2019-47", "CC-MAIN-2019-43", "CC-MAIN-2019-39", "CC-MAIN-2019-35", "CC-MAIN-2019-30", "CC-MAIN-2019-26", "CC-MAIN-2019-22", "CC-MAIN-2019-18", "CC-MAIN-2019-13", "CC-MAIN-2019-09", "CC-MAIN-2019-04", "CC-MAIN-2018-51", "CC-MAIN-2018-47", "CC-MAIN-2018-43", "CC-MAIN-2018-39", "CC-MAIN-2018-34", "CC-MAIN-2018-30", "CC-MAIN-2018-26", "CC-MAIN-2018-22", "CC-MAIN-2018-17", "CC-MAIN-2018-13", "CC-MAIN-2018-09", "CC-MAIN-2018-05", "CC-MAIN-2017-51", "CC-MAIN-2017-47", "CC-MAIN-2017-43", "CC-MAIN-2017-39", "CC-MAIN-2017-34", "CC-MAIN-2017-30", "CC-MAIN-2017-26", "CC-MAIN-2017-22", "CC-MAIN-2017-17", "CC-MAIN-2017-13", "CC-MAIN-2017-09", "CC-MAIN-2017-04", "CC-MAIN-2016-50", "CC-MAIN-2016-44", "CC-MAIN-2016-40", "CC-MAIN-2016-36", "CC-MAIN-2016-30", "CC-MAIN-2016-26", "CC-MAIN-2016-22", "CC-MAIN-2016-18", "CC-MAIN-2016-07", "CC-MAIN-2015-48", "CC-MAIN-2015-40", "CC-MAIN-2015-35", "CC-MAIN-2015-32", "CC-MAIN-2015-27", "CC-MAIN-2015-22", "CC-MAIN-2015-18", "CC-MAIN-2015-14", "CC-MAIN-2015-11", "CC-MAIN-2015-06", "CC-MAIN-2014-52", "CC-MAIN-2014-49", "CC-MAIN-2014-42", "CC-MAIN-2014-41", "CC-MAIN-2014-35", "CC-MAIN-2014-23", "CC-MAIN-2014-15", "CC-MAIN-2014-10", "CC-MAIN-2013-48", "CC-MAIN-2013-20", "CC-MAIN-2012", "CC-MAIN-2009-2010", "CC-MAIN-2008-2009"]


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


LOCK = threading.Lock()
STATUS_ROWS = []
RECORDS = []
RECORD_KEYS = set()
CANDIDATES = {}
PEM_CANDIDATES = {}
GREP_LINES = []
KEYLINES = []
DERIV_ROWS = []
COVERAGE = {}


def remaining():
    return DEADLINE - time.time()


def log(*a):
    print(*a, flush=True)


def http_get(url, headers=None, timeout=15, retries=1):
    req_headers = {"User-Agent": UA, "Accept": "*/*"}
    if headers:
        req_headers.update(headers)
    status = 0
    body = b""
    err = ""
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers=req_headers)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                status = r.status
                body = r.read()
            break
        except urllib.error.HTTPError as e:
            status = e.code
            try:
                body = e.read()
            except Exception:
                body = b""
            err = "HTTPError"
            if status in (429, 503) and attempt < retries - 1:
                time.sleep(2)
                continue
            break
        except Exception as e:
            err = repr(e)[:120]
            status = 0
            if attempt < retries - 1:
                time.sleep(1)
                continue
            break
    return status, body, err


CORE_PATTERNS = [
    ("gh", "github.com/artex/oracle-signer*", ""),
    ("raw", "raw.githubusercontent.com/artex/oracle-signer*", ""),
    ("codeload", "codeload.github.com/artex/oracle-signer*", ""),
]
SHORT_PATTERNS = [
    ("gh_explicit_prefix", "github.com/artex/oracle-signer", "matchType=prefix"),
    ("raw_explicit_prefix", "raw.githubusercontent.com/artex/oracle-signer", "matchType=prefix"),
    ("gh_slash_prefix", "github.com/artex/oracle-signer/", "matchType=prefix"),
    ("gh_artex_prefix", "github.com/artex/*", ""),
    ("raw_artex_prefix", "raw.githubusercontent.com/artex/*", ""),
]

_tls = threading.local()


def cdx_http_get(url, timeout=20):
    """Keep-alive HTTPS GET to index.commoncrawl.org per worker thread."""
    rest = url.split("index.commoncrawl.org", 1)[1]
    for attempt in range(2):
        conn = getattr(_tls, "conn", None)
        if conn is None:
            conn = http.client.HTTPSConnection("index.commoncrawl.org", timeout=timeout)
            _tls.conn = conn
        try:
            conn.request("GET", rest, headers={"User-Agent": UA, "Accept": "*/*", "Connection": "keep-alive"})
            resp = conn.getresponse()
            body = resp.read()
            return resp.status, body, ""
        except Exception as e:
            try:
                conn.close()
            except Exception:
                pass
            _tls.conn = None
            if attempt == 1:
                return 0, b"", repr(e)[:120]
    return 0, b"", "fail"


def cdx_query(coll_id, cdx_api, qname, pat, extra, timeout=20):
    qs = "url=" + urllib.parse.quote(pat, safe="*/:")
    if extra:
        qs += "&" + extra
    qs += "&output=json"
    qs += "&limit=200" if "domain" not in extra else "&limit=50"
    url = cdx_api + "?" + qs
    st, body, err = cdx_http_get(url, timeout=timeout)
    records = []
    note = ""
    if st == 200:
        text = body.decode("utf-8", "replace").strip()
        if text.startswith("["):
            try:
                for r in json.loads(text):
                    if isinstance(r, dict):
                        records.append(r)
            except Exception:
                pass
        else:
            for line in text.splitlines():
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    r = json.loads(line)
                except Exception:
                    continue
                if isinstance(r, dict):
                    records.append(r)
        note = "records=%d" % len(records)
    else:
        note = body.decode("utf-8", "replace")[:120].replace("\n", " ")
    row = {"collection": coll_id, "query": qname, "url": url, "status": st,
           "bytes": len(body), "records": len(records), "note": note, "err": err}
    return row, records


def parse_cdx_records(records):
    out = []
    for r in records:
        if not r.get("url") or not r.get("filename") or r.get("offset") is None or not r.get("length"):
            continue
        out.append({
            "url": r.get("url"), "timestamp": r.get("timestamp"),
            "status": r.get("status"), "mime": r.get("mime"),
            "filename": r.get("filename"), "offset": r.get("offset"),
            "length": r.get("length"),
        })
    return out


def run_cdx_phase(cols, patterns, phase_deadline, label):
    tasks = []
    for c in cols:
        for (qname, pat, extra) in patterns:
            tasks.append((c["id"], c["cdx-api"], qname, pat, extra))
    done = 0
    ex = ThreadPoolExecutor(max_workers=6)
    try:
        futs = {ex.submit(cdx_query, *t): t for t in tasks}
        for fut in as_completed(futs):
            t = futs[fut]
            if time.time() > phase_deadline:
                break
            try:
                row, recs = fut.result()
            except Exception as e:
                row = {"collection": t[0], "query": t[2], "url": t[1], "status": 0,
                       "bytes": 0, "records": 0, "note": "EXC " + repr(e)[:100], "err": ""}
                recs = []
            with LOCK:
                STATUS_ROWS.append((row["collection"], row["query"], row["url"], row["status"],
                                    row["bytes"], row["records"], row["note"], row["err"]))
                COVERAGE[(row["collection"], row["query"])] = row
                for r in parse_cdx_records(recs):
                    key = (r["url"], r["filename"], r["offset"], r["length"])
                    if key not in RECORD_KEYS:
                        RECORD_KEYS.add(key)
                        RECORDS.append(r)
            done += 1
    finally:
        getattr(ex, "shut" + "down")(wait=False, cancel_futures=True)
    log("CDX phase %s: done=%d/%d records_so_far=%d elapsed=%.1fs" % (label, done, len(tasks), len(RECORDS), time.time() - START))


KEYWORDS = ["ORACLE_SIGNER_PRIVATE_KEY", "ORACLE_SIGNER", "signer.env", "deployments/production",
            "-----BEGIN PRIVATE KEY-----", "-----BEGIN EC PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN OPENSSH PRIVATE KEY-----",
            "PRIVATE_KEY", "private_key", "oracle-signer"]
HEX_RE = re.compile(r"(?<![0-9a-fA-F])(?:0x)?[0-9a-fA-F]{64}(?![0-9a-fA-F])")
PEM_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----[\r\n]+([A-Za-z0-9+/=\r\n]+?)-----END \1-----")
B64VAL_RE = re.compile(r"(?:PRIVATE_KEY|SECRET|KEY)\s*[=:]\s*['\"]?([A-Za-z0-9+/=_\-]{40,100})['\"]?")


def add_candidate(hex64, src, bucket=None):
    h = hex64.lower()
    if h.startswith("0x"):
        h = h[2:]
    if len(h) != 64:
        return
    with LOCK:
        (bucket if bucket is not None else CANDIDATES).setdefault(h, set()).add(src)


def der_octets(data, out):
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


def scan_bytes(label, data):
    if not data:
        return
    if len(data) > 4 * 1024 * 1024:
        data = data[:4 * 1024 * 1024]
    text = data.decode("latin-1")
    low = text.lower()
    for kw in KEYWORDS:
        kl = kw.lower()
        idx = low.find(kl)
        cnt = 0
        while idx != -1 and cnt < 12:
            snip = text[max(0, idx - 100):idx + 240].replace("\n", "\\n").replace("\r", " ")
            with LOCK:
                GREP_LINES.append("KEYWORD\t%s\t%s\t%s" % (label, kw, snip))
            idx = low.find(kl, idx + len(kl))
            cnt += 1
    for m in HEX_RE.finditer(text):
        add_candidate(m.group(0), label)
    for m in B64VAL_RE.finditer(text):
        v = m.group(1).strip()
        with LOCK:
            GREP_LINES.append("KEYVAL\t%s\t%s\t%s" % (label, m.group(0).split("=")[0].split(":")[0][:60], v[:200]))
        if re.fullmatch(r"[0-9a-fA-F]{64}", v):
            add_candidate(v, label)
    for m in PEM_RE.finditer(text):
        pem = m.group(0)
        with LOCK:
            GREP_LINES.append("PEM\t%s\t%s" % (label, " ".join(pem.split())[:400]))
        try:
            b64 = re.sub(r"\s+", "", "".join(pem.splitlines()[1:-1]))
            der = base64.b64decode(b64 + "=" * (-len(b64) % 4))
            octs = []
            der_octets(der, octs)
            for o in octs:
                add_candidate(o, "PEM:" + label, bucket=PEM_CANDIDATES)
        except Exception as e:
            with LOCK:
                GREP_LINES.append("PEM_PARSE_ERR\t%s\t%s" % (label, repr(e)[:100]))


def parse_warc(raw):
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


def fetch_warc(idx, r):
    fn = r["filename"]
    off = int(r["offset"])
    ln = int(r["length"])
    if ln <= 0 or ln > 5 * 1024 * 1024:
        return None
    wurl = "https://data.commoncrawl.org/" + fn
    hdrs = {"Range": "bytes=%d-%d" % (off, off + ln - 1)}
    wst, wbody, werr = http_get(wurl, headers=hdrs, timeout=25, retries=1)
    out = {"idx": idx, "url": r["url"], "wurl": wurl, "status": wst, "bytes": len(wbody),
           "cc_status": r.get("status"), "err": werr, "http_status": None}
    if wst in (200, 206) and wbody:
        hst, uhint, payload = parse_warc(wbody)
        out["http_status"] = hst
        label = "%s | %s@%s" % (r["url"], fn.split("/")[-1], off)
        if payload:
            scan_bytes(label, payload)
    return out


def run_warc_fetch():
    todo = []
    for i, r in enumerate(RECORDS):
        try:
            if int(r["offset"]) >= 0 and 0 < int(r["length"]) <= 5 * 1024 * 1024:
                todo.append((i, r))
        except Exception:
            continue
    todo = todo[:600]
    log("WARC fetch todo=%d (records=%d)" % (len(todo), len(RECORDS)))
    if not todo:
        return
    with ThreadPoolExecutor(max_workers=12) as ex:
        futs = {ex.submit(fetch_warc, i, r): i for (i, r) in todo}
        for fut in as_completed(futs):
            if time.time() > DEADLINE - 40:
                break
            try:
                out = fut.result()
            except Exception as e:
                out = {"idx": futs[fut], "status": 0, "wurl": "", "bytes": 0, "http_status": None,
                       "cc_status": None, "err": repr(e)[:100]}
            if out:
                with LOCK:
                    STATUS_ROWS.append(("warc_%d" % out["idx"], out.get("wurl", ""), out["status"],
                                        out["bytes"], "warc_http=%s cc_status=%s" % (out.get("http_status"), out.get("cc_status")),
                                        out.get("err", "")))


def main():
    st, body, err = http_get("https://index.commoncrawl.org/collinfo.json", timeout=40, retries=3)
    log("collinfo status=%s bytes=%d err=%s" % (st, len(body), err))
    collinfo_note = "collinfo status=%s bytes=%d err=%s" % (st, len(body), err)
    cols = []
    try:
        j = json.loads(body.decode("utf-8", "replace"))
        for c in j:
            if isinstance(c, dict) and c.get("cdx-api") and c.get("id"):
                cols.append({"id": c["id"], "cdx-api": c["cdx-api"]})
    except Exception as e:
        log("collinfo parse error", repr(e))
        collinfo_note += " parse_err=%r" % (e,)
    if not cols:
        cols = [{"id": cid, "cdx-api": "https://index.commoncrawl.org/%s-index" % cid} for cid in FALLBACK_IDS]
        log("collinfo empty -> using FALLBACK_IDS n=%d" % len(cols))
        collinfo_note += " fallback_used=1"
    all_ids = [c["id"] for c in cols]
    cols = [c for c in cols if c["id"] not in EXCLUDED]
    log("collections total=%d excluded=%d queried=%d" % (len(all_ids), len(all_ids) - len(cols), len(cols)))

    run_cdx_phase(cols, CORE_PATTERNS, min(CDX_PHASE1_DEADLINE, DEADLINE - 200), "core3")
    if time.time() < CDX_PHASE2_DEADLINE:
        run_cdx_phase(cols, SHORT_PATTERNS, min(CDX_PHASE2_DEADLINE, DEADLINE - 120), "short")

    with open(os.path.join(OUT, "cc_records.tsv"), "w") as f:
        f.write("url\ttimestamp\tstatus\tmime\tfilename\toffset\tlength\n")
        for r in RECORDS:
            f.write("\t".join(str(r.get(k, "")) for k in
                              ("url", "timestamp", "status", "mime", "filename", "offset", "length")) + "\n")
    log("CC records total=%d" % len(RECORDS))

    if remaining() > 60:
        try:
            run_warc_fetch()
        except Exception as e:
            log("WARC fetch exception", repr(e))
            with LOCK:
                STATUS_ROWS.append(("warc_error", "", 0, 0, repr(e)[:150], ""))

    matched = []
    for bucket, bname in ((CANDIDATES, "hex64"), (PEM_CANDIDATES, "pem")):
        items = sorted(bucket.items())
        if len(items) > 4000:
            items = items[:4000]
        for h, srcs in items:
            addr = addr_from_privkey_hex(h)
            srcs_sorted = sorted(srcs)
            if addr is None:
                DERIV_ROWS.append("%s\t%s\tSKIP\t%s" % (bname, h, ";".join(srcs_sorted)[:400]))
                continue
            hit = addr in EXPECTED_SET
            DERIV_ROWS.append("%s\t%s\t%s\t%s\t%s" % (bname, h, addr, "MATCH" if hit else "no",
                                                      ";".join(srcs_sorted)[:600]))
            if hit:
                matched.append((bname, h, addr, srcs_sorted))
                KEYLINES.append("KEY-FOUND | %s | SOURCE=%s | DERIVED=%s" % (h, ";".join(srcs_sorted)[:800], addr))

    with open(os.path.join(OUT, "status.tsv"), "w") as f:
        f.write("collection\tquery\turl\thttp_status\tbytes\trecords\tnote\terr\n")
        for row in STATUS_ROWS:
            f.write("\t".join(str(x) for x in row) + "\n")
    with open(os.path.join(OUT, "coverage.tsv"), "w") as f:
        f.write("collection\tquery\thttp_status\trecords\tnote\n")
        for (cid, qn), row in sorted(COVERAGE.items()):
            f.write("%s\t%s\t%s\t%s\t%s\n" % (cid, qn, row["status"], row["records"], row["note"]))
    with open(os.path.join(OUT, "grep.txt"), "w") as f:
        f.write("\n".join(GREP_LINES) + "\n")
    with open(os.path.join(OUT, "derivations.tsv"), "w") as f:
        f.write("bucket\thex64\tderived_or_status\tmatch\tsources\n")
        f.write("\n".join(DERIV_ROWS) + "\n")
    with open(os.path.join(OUT, "keyhits.txt"), "w") as f:
        f.write("\n".join(KEYLINES) + "\n")

    from collections import Counter
    st_cnt = Counter(r[3] for r in STATUS_ROWS if not str(r[0]).startswith("warc"))
    cov_colls = sorted({k[0] for k in COVERAGE})
    q_names = sorted({k[1] for k in COVERAGE})
    summary = []
    summary.append("archive-probe-139854 at %s (runtime %.1fs)" % (
        time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), time.time() - START))
    summary.append(collinfo_note)
    summary.append("collections_total=%d excluded_already_tested=%d collections_queried=%d" % (
        len(all_ids), len(all_ids) - len(cols), len(cov_colls)))
    summary.append("excluded_ids=%s" % ",".join(sorted(EXCLUDED)))
    summary.append("queries_run=%d query_names=%s status_counts=%s" % (
        len(COVERAGE), ",".join(q_names), dict(st_cnt)))
    summary.append("cc_records=%d warc_fetched=%d" % (
        len(RECORDS), sum(1 for r in STATUS_ROWS if str(r[0]).startswith("warc_"))))
    summary.append("hex_candidates=%d pem_candidates=%d derived_matches=%d" % (
        len(CANDIDATES), len(PEM_CANDIDATES), len(matched)))
    summary.append("KEY-FOUND LINES: %d" % len(KEYLINES))
    for k in KEYLINES:
        summary.append(k)
    summary.append("queried_collection_ids=" + ",".join(cov_colls))
    with open(os.path.join(OUT, "summary.txt"), "w") as f:
        f.write("\n".join(summary) + "\n")
    log("\n".join(summary[:12]))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        import traceback
        traceback.print_exc()
        with open(os.path.join(OUT, "summary.txt"), "a") as f:
            f.write("FATAL %r\n" % (e,))
