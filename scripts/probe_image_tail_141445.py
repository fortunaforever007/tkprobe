#!/usr/bin/env python3
"""Close the LAST unscanned byte range of the round-2b image-layer sweep (intent 141445).

Target: the single partially-read blob of round-2b run 52480342349:
  sha256:1317fe15185685e9cd27f7542cd96f4847343401288a8b6798273a4ac60844eb
  https://ghcr.io/v2/sylr/fluent-bit/unstable/blobs/sha256:1317fe...
  image/tag: ghcr.io/sylr/fluent-bit/unstable:windows-2025-master
  declared size 2,215,307,110 bytes; round-2b read 1,835,008,000 before
  ChunkedEncodingError IncompleteRead (380,299,110 bytes missing).

Approach: re-fetch ONLY this blob with HTTP Range requests, in 64 MB chunks with
per-chunk retries. First fetch the 380,299,110-byte tail (bytes 1835008000..end)
with Range requests (as assigned); then fetch bytes 0..1835007999 with Range
requests so the gzip stream can be decompressed end to end (the round-2b worker
lost its Scanner state on the exception, so the whole blob is re-scanned with the
SAME extractor: 0x-prefixed/bare 64-hex, PEM blocks, ORACLE_SIGNER_PRIVATE_KEY /
signer.env / ORACLE_SIGNER / deployments/production keywords). Fallback on any
tail failure: single 64 MB range-chunked retrying download of the full blob.

Derivation: secp256k1 scalar mult -> keccak256(uncompressed_pubkey[1:])[-20:],
self-test privkey=1 -> 0x7e5f4552091a69125d5dfcb7b8c2659029395bdf; compare in
full against the six expected signer addresses (and the keccak(privkey) alt
reading, as round-2b did). sha256 of all fetched bytes is verified against the
blob digest before results are written.
"""
import hashlib
import json
import os
import re
import sys
import time

import requests

OUT = "results-141445"
os.makedirs(OUT, exist_ok=True)

START = time.time()
DIGEST = "sha256:1317fe15185685e9cd27f7542cd96f4847343401288a8b6798273a4ac60844eb"
DIGEST_HEX = DIGEST.split(":", 1)[1]
BLOB_URL = "https://ghcr.io/v2/sylr/fluent-bit/unstable/blobs/" + DIGEST
IMAGE_TAG = "ghcr.io/sylr/fluent-bit/unstable:windows-2025-master"
SIZE = 2215307110
PARTIAL_END = 1835008000          # round-2b read bytes [0, PARTIAL_END)
MISSING = SIZE - PARTIAL_END      # 380299110
CHUNK = 64 * 1024 * 1024          # 64 MB range chunks
MAX_TRIES = 8

EXPECTED = [
    "0xd6fcfbcfcbec85f137aa505f283d9a0e80c8b135",
    "0xf0d8d5a7df628b065eaaa5a9680b9847d5925d72",
    "0xb50c45bf47829cf0ee5cce2f3a62ce3ddbcd3d6c",
    "0xc3785068861f7188a5ae74877223e8df8fa4b37a",
    "0x218cd6e4e6e1f2fe1e90a08bb2691b2ca14f10c0",
    "0x26fb61a864c758ae9fba027a96010480658385b9",
]
EXPECTED_SET = set(EXPECTED)

# ---------------- keccak256 ----------------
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

# ---------------- secp256k1 pure python fallback ----------------
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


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
        lam = (3 * x1 * x1) * pow(2 * y1, P - 2, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, P - 2, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def addr_pure(h):
    k = int(h, 16)
    if k <= 0 or k >= N:
        return None
    r = None
    a = (GX, GY)
    while k:
        if k & 1:
            r = _add(r, a)
        a = _add(a, a)
        k >>= 1
    if r is None:
        return None
    pub = r[0].to_bytes(32, "big") + r[1].to_bytes(32, "big")
    return "0x" + keccak256(pub)[-20:].hex()


try:
    from eth_keys import keys as _ethkeys
    _HAS_ETH = True
except Exception:
    _HAS_ETH = False

try:
    from eth_hash.auto import keccak as _eth_keccak
except Exception:
    _eth_keccak = None

_ETH_ERR_PRINTED = [0]


def _kk(data):
    if _eth_keccak is not None:
        try:
            return _eth_keccak(data)
        except Exception:
            pass
    return keccak256(data)


def _addr_coincurve(h):
    try:
        from coincurve import PrivateKey as _CCPrivKey
        pub = _CCPrivKey(bytes.fromhex(h)).public_key.format(compressed=False)[1:]
        return "0x" + _kk(pub)[-20:].hex()
    except Exception:
        return None


def addr_of(h):
    if _HAS_ETH:
        try:
            return _ethkeys.PrivateKey(bytes.fromhex(h)).public_key.to_checksum_address().lower()
        except Exception as e:
            if _ETH_ERR_PRINTED[0] < 3:
                _ETH_ERR_PRINTED[0] += 1
                import traceback
                print("ETH_KEYS_ERR", repr(e), flush=True)
                traceback.print_exc()
            a = _addr_coincurve(h)
            if a:
                return a
            return None
    return addr_pure(h)


# ---------------- scan patterns (identical to round-2b probe) ----------------
KW = [b"ORACLE_SIGNER_PRIVATE_KEY", b"ORACLE_SIGNER", b"signer.env", b"deployments/production"]
HEX_RE = re.compile(rb"(?<![0-9a-fA-F])(?:0[xX])?[0-9a-fA-F]{64}(?![0-9a-fA-F])")
PEM_RE = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{20,8000}?-----END [A-Z0-9 ]*PRIVATE KEY-----")
TAIL = 16384
KW_CAP_PER_KEY = 4000


def printable(b, limit=1200):
    b = b[:limit]
    s = b.decode("latin-1", "replace")
    s = "".join(ch if (32 <= ord(ch) < 127 or ch in "\r\n\t") else "." for ch in s)
    return s.replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")


class Scanner:
    def __init__(self):
        self.tail = b""
        self.cands = {}
        self.kws = {k: [] for k in KW}
        self.kw_counts = {k: 0 for k in KW}
        self.kw_begin_skipped = {}
        self.pems = {}
        self.pem_total = 0
        self.bytes_fed = 0

    def feed(self, chunk):
        if not chunk:
            return
        self.bytes_fed += len(chunk)
        data = self.tail + chunk
        for kw in KW:
            start = 0
            while True:
                i = data.find(kw, start)
                if i < 0:
                    break
                self.kw_counts[kw] += 1
                if len(self.kws[kw]) < KW_CAP_PER_KEY:
                    ctx = data[max(0, i - 200): i + len(kw) + 600]
                    if b"-----BEGIN" in ctx:
                        self.kw_begin_skipped[kw] = self.kw_begin_skipped.get(kw, 0) + 1
                        start = i + len(kw)
                        continue
                    key = ctx[:160]
                    if key not in self.kws[kw]:
                        self.kws[kw].append(ctx)
                start = i + len(kw)
        for m in HEX_RE.finditer(data):
            tok = m.group(0)
            if tok[:2] in (b"0x", b"0X"):
                tok = tok[2:]
            h = tok.decode("ascii").lower()
            if h not in self.cands:
                self.cands[h] = 1
        for m in PEM_RE.finditer(data):
            pem = m.group(0)
            if pem not in self.pems:
                self.pems[pem] = 1
                self.pem_total += 1
        self.tail = data[-TAIL:]


class GzStream:
    """Streaming gzip decompressor -> Scanner, same logic as round-2b feed_gzip_stream."""

    def __init__(self, scanner):
        import zlib
        self.zlib = zlib
        self.sc = scanner
        self.dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        self.decompressed_bytes = 0
        self.broken = False
        self.raw_fallback_bytes = 0
        self.eof_seen = False
        self.flushed = False

    def _feed_out(self, out):
        if out:
            self.decompressed_bytes += len(out)
            for off in range(0, len(out), 1024 * 1024):
                self.sc.feed(out[off:off + 1024 * 1024])

    def feed(self, chunk):
        if not chunk:
            return
        if self.broken:
            self.raw_fallback_bytes += len(chunk)
            self.sc.feed(chunk)
            return
        try:
            out = self.dec.decompress(chunk)
            self._feed_out(out)
            if self.dec.eof and self.dec.unused_data:
                rest = self.dec.unused_data
                self.dec = self.zlib.decompressobj(16 + self.zlib.MAX_WBITS)
                try:
                    out = self.dec.decompress(rest)
                except Exception:
                    self.broken = True
                    self.raw_fallback_bytes += len(rest)
                    self.sc.feed(rest)
                    return
                self._feed_out(out)
        except Exception as e:
            print("GZ_DECOMP_ERR at decompressed=%d raw_fallback from next chunk: %r" % (
                self.decompressed_bytes, e), flush=True)
            self.broken = True
            self.raw_fallback_bytes += len(chunk)
            self.sc.feed(chunk)

    def finish(self):
        if not self.broken:
            try:
                out = self.dec.flush()
                self._feed_out(out)
                self.flushed = True
            except Exception as e:
                print("GZ_FLUSH_ERR %r" % (e,), flush=True)
            self.eof_seen = bool(self.dec.eof)
        return self.eof_seen


# ---------------- range fetch ----------------
S = requests.Session()
S.headers.update({"User-Agent": "keyhunt-141445-github-actions"})
HTTP_LOG = []   # (status, nbytes, note, range_header)


def log_http(status, nbytes, note, rng=""):
    HTTP_LOG.append((status, nbytes, note, rng))
    print("HTTP %s bytes=%d %s %s elapsed=%.0fs" % (status, nbytes, note, rng, time.time() - START), flush=True)


def get_token():
    import urllib.parse
    scope_lit = urllib.parse.quote("repository:sylr/fluent-bit/unstable:pull", safe=":")
    scope_enc = urllib.parse.quote("repository:sylr/fluent-bit/unstable:pull", safe=":/")
    urls = [
        "https://ghcr.io/token?service=ghcr.io&scope=" + scope_lit,
        "https://ghcr.io/token?service=ghcr.io&scope=" + scope_enc,
    ]
    for url in urls:
        for attempt in range(1, 4):
            try:
                r = S.get(url, timeout=40)
                log_http(r.status_code, len(r.content), "token sylr/fluent-bit body=%s" %
                         r.text[:200].replace("\n", " "), url.split("scope=", 1)[1])
                if r.status_code == 200:
                    j = r.json()
                    tok = j.get("token") or j.get("access_token")
                    if tok:
                        return tok
            except Exception as e:
                log_http(0, 0, "token err %r" % (e,), "")
            time.sleep(2 * attempt)
    return None


def fetch_range(token, start, end, note):
    """Fetch bytes [start, end] inclusive via HTTP Range with retries. Returns bytes or raises."""
    expect = end - start + 1
    hdr = {"Authorization": "Bearer " + token, "Range": "bytes=%d-%d" % (start, end)}
    last = None
    for attempt in range(1, MAX_TRIES + 1):
        try:
            r = S.get(BLOB_URL, headers=hdr, stream=True, timeout=(30, 300))
            status = r.status_code
            cr = r.headers.get("Content-Range", "")
            if status not in (200, 206):
                last = "http=%d body=%s" % (status, r.text[:120].replace("\n", " "))
                log_http(status, 0, note + " attempt=%d %s" % (attempt, last), hdr["Range"])
                r.close()
                time.sleep(min(30, 3 * attempt))
                continue
            if status == 206 and cr and not cr.startswith("bytes %d-%d/" % (start, end)):
                last = "bad Content-Range %r" % cr
                log_http(status, 0, note + " attempt=%d %s" % (attempt, last), hdr["Range"])
                r.close()
                time.sleep(min(30, 3 * attempt))
                continue
            buf = bytearray()
            for part in r.iter_content(1024 * 1024):
                if part:
                    buf += part
            r.close()
            if len(buf) != expect:
                last = "short read %d/%d" % (len(buf), expect)
                log_http(status, len(buf), note + " attempt=%d %s" % (attempt, last), hdr["Range"])
                time.sleep(min(30, 3 * attempt))
                continue
            if status == 200 and start != 0:
                # server ignored Range: only acceptable when it is the full blob
                if len(buf) != SIZE:
                    last = "http 200 unexpected len %d" % len(buf)
                    time.sleep(min(30, 3 * attempt))
                    continue
            log_http(status, len(buf), note + " attempt=%d OK" % attempt, hdr["Range"])
            return bytes(buf)
        except Exception as e:
            last = repr(e)[:200]
            log_http(0, 0, note + " attempt=%d exc %s" % (attempt, last), hdr["Range"])
            time.sleep(min(30, 3 * attempt))
    raise RuntimeError("range fetch %d-%d failed: %s" % (start, end, last))


def main():
    print("HAS_ETH_KEYS=%s blob=%s" % (_HAS_ETH, BLOB_URL), flush=True)
    st = addr_of("0" * 63 + "1")
    assert st == "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf", st
    print("SELFTEST privkey=1 -> %s OK" % st, flush=True)

    token = get_token()
    if not token:
        print("NO_GHCR_TOKEN -> trying anonymous blob fetch", flush=True)
        token = ""

    # --- Phase A: the assigned tail range 1835008000..SIZE-1 via Range requests ---
    tail_chunks = []        # list of (start, bytes)
    tail_ok = True
    pos = PARTIAL_END
    while pos < SIZE:
        e = min(pos + CHUNK - 1, SIZE - 1)
        try:
            b = fetch_range(token, pos, e, "TAIL 1835008000-end")
            tail_chunks.append((pos, b))
        except Exception as ex:
            print("TAIL_FETCH_FAILED %r -> falling back to full ranged download" % (ex,), flush=True)
            tail_ok = False
            tail_chunks = []
            break
        pos = e + 1
    tail_bytes = sum(len(b) for _, b in tail_chunks)
    print("TAIL_RANGE_DONE ok=%s chunks=%d bytes=%d" % (tail_ok, len(tail_chunks), tail_bytes), flush=True)

    # --- Phase B: head range 0..PARTIAL_END-1 via Range requests (needed for gzip) ---
    # If tail fetch failed, the head download continues to SIZE-1 (full ranged re-download).
    head_end = (PARTIAL_END - 1) if tail_ok else (SIZE - 1)
    head_chunks = []
    pos = 0
    while pos <= head_end:
        e = min(pos + CHUNK - 1, head_end)
        b = fetch_range(token, pos, e, "HEAD 0-%d" % head_end)
        head_chunks.append((pos, b))
        pos = e + 1
    print("HEAD_RANGE_DONE chunks=%d bytes=%d elapsed=%.0fs" % (
        len(head_chunks), sum(len(b) for _, b in head_chunks), time.time() - START), flush=True)

    # --- scan: gzip stream over head then tail, sha256 over all bytes in order ---
    sc = Scanner()
    gz = GzStream(sc)
    h = hashlib.sha256()
    total = 0
    for _, b in head_chunks:
        h.update(b)
        total += len(b)
        for off in range(0, len(b), 1024 * 1024):
            gz.feed(b[off:off + 1024 * 1024])
    for _, b in tail_chunks:
        h.update(b)
        total += len(b)
        for off in range(0, len(b), 1024 * 1024):
            gz.feed(b[off:off + 1024 * 1024])
    gz.finish()
    sha_hex = h.hexdigest()
    sha_ok = (sha_hex == DIGEST_HEX)
    print("SHA256 %s ok=%s total_bytes=%d ==%d decompressed=%d gz_eof=%s broken=%s raw_fallback=%d" % (
        sha_hex, sha_ok, total, SIZE, gz.decompressed_bytes, gz.eof_seen, gz.broken,
        gz.raw_fallback_bytes), flush=True)

    # --- derivation (same as round-2b) ---
    def alt_addr(hx):
        try:
            return "0x" + _kk(bytes.fromhex(hx))[-20:].hex()
        except Exception:
            return ""

    deriv_rows = []
    found = []
    n_derived = 0
    n_invalid = 0
    n_alt_matches = 0
    for hx in sorted(sc.cands.keys()):
        a = addr_of(hx)
        if a is None:
            n_invalid += 1
            deriv_rows.append([hx, "INVALID_RANGE", "no", ""])
            continue
        n_derived += 1
        aa = alt_addr(hx)
        hit_std = a in EXPECTED_SET
        hit_alt = aa in EXPECTED_SET
        if hit_alt and not hit_std:
            n_alt_matches += 1
        match = "YES" if (hit_std or hit_alt) else "no"
        deriv_rows.append([hx, a, match, aa])
        if match == "YES":
            found.append((hx, a if hit_std else aa, "standard" if hit_std else "keccak_privkey"))
    print("DERIVED candidates=%d derived=%d invalid=%d matches=%d alt_matches=%d elapsed=%.0fs" % (
        len(sc.cands), n_derived, n_invalid, len(found), n_alt_matches, time.time() - START), flush=True)

    # --- PEM parse (same cryptography logic as round-2b) ---
    pem_rows = []
    pem_map = {}
    for i, pem in enumerate(sc.pems.keys()):
        pem_map[pem] = {"url": BLOB_URL, "ref": IMAGE_TAG, "digest": DIGEST, "idx": i}
    CRYPTO_OK = False
    SSHK_OK = False
    try:
        from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_ssh_private_key
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
        CRYPTO_OK = True
        SSHK_OK = True
    except Exception:
        pass
    for pem, info in pem_map.items():
        ptype = "unknown"
        curve = ""
        hx = ""
        a = ""
        match = "no"
        err = ""
        if CRYPTO_OK:
            k = None
            try:
                k = load_pem_private_key(pem.encode("latin-1"), password=None)
            except Exception as e1:
                if SSHK_OK:
                    try:
                        k = load_ssh_private_key(pem.encode("latin-1"), password=None)
                    except Exception as e2:
                        err = repr(e1)[:80] + " / ssh:" + repr(e2)[:80]
                else:
                    err = repr(e1)[:120]
            if k is not None:
                ptype = type(k).__name__
                try:
                    if isinstance(k, ec.EllipticCurvePrivateKey):
                        curve = k.curve.name
                        val = k.private_numbers().private_value
                        hx = "%064x" % val
                        a = addr_of(hx) or ""
                        if a in EXPECTED_SET:
                            match = "YES"
                            found.append((hx, a, "pem_ec"))
                    elif isinstance(k, rsa.RSAPrivateKey):
                        curve = "rsa%d" % k.key_size
                except Exception as e3:
                    err = (err + " / " + repr(e3))[:160]
        pem_rows.append([ptype, curve, hx, a, match, IMAGE_TAG, BLOB_URL, err])
    print("PEM unique=%d crypto=%s matches=%d" % (
        len(pem_rows), CRYPTO_OK, sum(1 for r in pem_rows if r[4] == "YES")), flush=True)

    keyfound_lines = []
    for hx, a, mech in found:
        keyfound_lines.append("KEY-FOUND | 0x%s | SOURCE=%s (%s) byte_range=0-%d | DERIVED=%s | MECH=%s" % (
            hx, BLOB_URL, IMAGE_TAG, SIZE - 1, a, mech))

    # --- outputs ---
    with open(os.path.join(OUT, "blob_result.tsv"), "w") as f:
        f.write("digest\turl\tref\tsize\tfetched_bytes\tsha256_fetched\tsha_ok\ttail_ok\tdecompressed_bytes\tgz_eof\t"
                "cand\tderived\tinvalid\tmatches\tpem\tkw\tverdict\n")
        verdict = "KEY_FOUND" if found else ("CANDIDATES_%d_NOMATCH" % len(sc.cands) if sc.cands else "NO_HIT")
        f.write("\t".join(str(x) for x in [
            DIGEST, BLOB_URL, IMAGE_TAG, SIZE, total, sha_hex, "YES" if sha_ok else "NO", "YES" if tail_ok else "NO",
            gz.decompressed_bytes, "YES" if gz.eof_seen else "NO",
            len(sc.cands), n_derived, n_invalid, len(found), sc.pem_total, sum(sc.kw_counts.values()), verdict]) + "\n")
    with open(os.path.join(OUT, "candidates.tsv"), "w") as f:
        f.write("candidate_hex\tderived_address\tmatch\talt_keccak_privkey_address\n")
        for r in deriv_rows:
            f.write("\t".join(r) + "\n")
    with open(os.path.join(OUT, "pems.tsv"), "w") as f:
        f.write("pem_type\tcurve\tprivkey_hex\tderived_address\tmatch\timage_tag\tlayer_url\terror\n")
        for r in pem_rows:
            f.write("\t".join(r) + "\n")
    with open(os.path.join(OUT, "pems_raw.txt"), "w") as f:
        for pem, info in pem_map.items():
            f.write("=== ref=%s url=%s ===\n%s\n" % (info["ref"], info["url"], pem))
    with open(os.path.join(OUT, "keyword_hits.tsv"), "w") as f:
        f.write("keyword\timage_tag\tlayer_url\tcontext\n")
        for kw in KW:
            for ctx in sc.kws[kw]:
                f.write("%s\t%s\t%s\t%s\n" % (kw.decode(), IMAGE_TAG, BLOB_URL, printable(ctx, 1000)))
    with open(os.path.join(OUT, "keyfound.txt"), "w") as f:
        for ln in keyfound_lines:
            f.write(ln + "\n")
    with open(os.path.join(OUT, "http_log.tsv"), "w") as f:
        f.write("status\tbytes\tnote\trange\n")
        for r in HTTP_LOG:
            f.write("\t".join(str(x) for x in r) + "\n")
    with open(os.path.join(OUT, "summary.txt"), "w") as f:
        f.write("INTENT 141445 last-unscanned-range close-out for round-2b blob\n")
        f.write("blob=%s\nimage_tag=%s\nsize=%d partial_end=%d missing=%d\n" % (
            BLOB_URL, IMAGE_TAG, SIZE, PARTIAL_END, MISSING))
        f.write("elapsed_s=%.0f\n" % (time.time() - START))
        f.write("tail_range_1835008000_end_ok=%s tail_bytes=%d\n" % (tail_ok, tail_bytes))
        f.write("fetched_bytes=%d ==declared=%s sha256=%s sha_ok=%s\n" % (
            total, total == SIZE, sha_hex, sha_ok))
        f.write("decompressed_bytes=%d gz_eof=%s gz_broken=%s raw_fallback_bytes=%d\n" % (
            gz.decompressed_bytes, gz.eof_seen, gz.broken, gz.raw_fallback_bytes))
        f.write("candidates_total=%d derived=%d invalid=%d matches=%d alt_privkey_matches=%d\n" % (
            len(sc.cands), n_derived, n_invalid, len(found), n_alt_matches))
        f.write("KEYWORD TOTALS: %s\n" % json.dumps({k.decode(): v for k, v in sc.kw_counts.items() if v}))
        f.write("KW_BEGIN_SKIPPED: %s\n" % json.dumps({k.decode(): v for k, v in sc.kw_begin_skipped.items() if v}))
        f.write("PEM unique=%d parsed=%d crypto_lib=%s\n" % (len(sc.pems), len(pem_rows), CRYPTO_OK))
        f.write("KEY-FOUND COUNT: %d\n" % len(keyfound_lines))
        for ln in keyfound_lines:
            f.write(ln + "\n")
        f.write("\n--- keyword hit contexts (first 200) ---\n")
        n = 0
        for kw in KW:
            for ctx in sc.kws[kw]:
                if n >= 200:
                    break
                f.write("%s @ %s :: %s\n" % (kw.decode(), IMAGE_TAG, printable(ctx, 300)))
                n += 1
        f.write("\ndone\n")
    print(open(os.path.join(OUT, "summary.txt")).read()[:5000], flush=True)
    print("DONE", flush=True)


if __name__ == "__main__":
    main()
