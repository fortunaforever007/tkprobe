#!/usr/bin/env python3
"""Registry egress-relay probe (intent 139469): query Packagist / RubyGems / Maven / NuGet
from GitHub Actions, download matching packages, unpack, grep for signer secrets,
derive EVM addresses from 64-hex candidates and compare to the six expected signer addresses.
All query responses + listings are saved base64 in results/b64/.
"""
import base64
import io
import json
import os
import re
import sys
import tarfile
import time
import urllib.error
import urllib.request
import zipfile

OUT = "results"
B64 = os.path.join(OUT, "b64")
RAW = os.path.join(OUT, "raw")
PKGS = os.path.join(OUT, "pkgs")
UNP = os.path.join(OUT, "unpacked")
for d in (OUT, B64, RAW, PKGS, UNP):
    os.makedirs(d, exist_ok=True)

UA = "Mozilla/5.0 (keyhunt-139469 github-actions)"

EXPECTED = [
    "0xd6fcfbcfcbec85f137aa505f283d9a0e80c8b135",
    "0xf0d8d5a7df628b065eaaa5a9680b9847d5925d72",
    "0xb50c45bf47829cf0ee5cce2f3a62ce3ddbcd3d6c",
    "0xc3785068861f7188a5ae74877223e8df8fa4b37a",
    "0x218cd6e4e6e1f2fe1e90a08bb2691b2ca14f10c0",
    "0x26fb61a864c758ae9fba027a96010480658385b9",
]
EXPECTED_SET = set(EXPECTED)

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
    k = int(h, 16)
    if k <= 0 or k >= N:
        return None
    x, y = _mul(k)
    pub = x.to_bytes(32, "big") + y.to_bytes(32, "big")
    return "0x" + keccak256(pub)[-20:].hex()


# ---------------- helpers ----------------
STATUS_ROWS = []
GREP_LINES = []
KEYLINES = []
METADATA = []


def http_get(url, name, timeout=45, save_b64=True):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    status = 0
    body = b""
    err = ""
    try:
        t0 = time.time()
        with urllib.request.urlopen(req, timeout=timeout) as r:
            status = r.status
            body = r.read()
        dt = time.time() - t0
    except urllib.error.HTTPError as e:
        status = e.code
        try:
            body = e.read()
        except Exception:
            body = b""
        err = "HTTPError"
    except Exception as e:
        err = repr(e)
    if name:
        with open(os.path.join(RAW, name), "wb") as f:
            f.write(body)
        if save_b64:
            with open(os.path.join(B64, name + ".b64"), "wb") as f:
                f.write(base64.b64encode(body))
    return status, body, err


def qurl(name, url):
    status, body, err = http_get(url, name)
    hits = 0
    note = ""
    try:
        j = json.loads(body.decode("utf-8", "replace"))
    except Exception:
        j = None
    if j is not None:
        if isinstance(j, dict) and "results" in j and isinstance(j["results"], list):
            hits = len(j["results"])
        elif isinstance(j, list):
            hits = len(j)
        elif isinstance(j, dict) and "response" in j and isinstance(j["response"], dict):
            hits = int(j["response"].get("numFound", len(j["response"].get("docs", []))))
            note = "docs=%d" % len(j["response"].get("docs", []))
        elif isinstance(j, dict) and "data" in j and isinstance(j["data"], list):
            hits = int(j.get("totalHits", len(j["data"])))
            note = "data=%d" % len(j["data"])
        elif isinstance(j, dict) and "resources" in j:
            hits = len(j["resources"])
    STATUS_ROWS.append("\t".join([name, url, str(status), str(len(body)), str(hits), note, err]))
    print("QUERY %s status=%s bytes=%d hits=%s %s %s" % (name, status, len(body), hits, note, err))
    return status, body, j


def is_match(*vals):
    blob = " ".join(str(v) for v in vals if v is not None).lower()
    return ("artex" in blob) or ("oracle-signer" in blob) or ("oracle_signer" in blob) or ("oraclesigner" in blob)


def save_pkg(label, url, ext, content=None, timeout=60):
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", label)[:120]
    path = os.path.join(PKGS, safe + ("" if safe.endswith(ext) else ext))
    if content is None:
        status, content, err = http_get(url, None, timeout=timeout, save_b64=False)
        if status != 200 or not content:
            GREP_LINES.append("DOWNLOAD_FAIL\t%s\t%s\tstatus=%s\terr=%s" % (label, url, status, err))
            return None
    with open(path, "wb") as f:
        f.write(content)
    return path


def unpack_zip(path, dest):
    try:
        with zipfile.ZipFile(path) as z:
            z.extractall(dest)
        return True
    except Exception as e:
        GREP_LINES.append("UNPACK_FAIL\t%s\t%s" % (path, repr(e)))
        return False


def unpack_gem(path, dest):
    try:
        with tarfile.open(path, "r:*") as t:
            for m in t.getmembers():
                if m.name in ("data.tar.gz", "metadata.gz"):
                    data = t.extractfile(m).read()
                    if m.name == "metadata.gz":
                        import gzip
                        try:
                            yml = gzip.decompress(data)
                        except Exception:
                            yml = data
                        with open(os.path.join(dest, "gem_metadata.yml"), "wb") as f:
                            f.write(yml)
                    elif m.name == "data.tar.gz":
                        dt = tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")
                        dt.extractall(dest)
        return True
    except Exception as e:
        GREP_LINES.append("UNPACK_FAIL_GEM\t%s\t%s" % (path, repr(e)))
        return False


def unpack_tar(path, dest):
    try:
        with tarfile.open(path, "r:*") as t:
            t.extractall(dest)
        return True
    except Exception as e:
        GREP_LINES.append("UNPACK_FAIL_TAR\t%s\t%s" % (path, repr(e)))
        return False


KEYWORDS = ["ORACLE_SIGNER_PRIVATE_KEY", "ORACLE_SIGNER", "signer.env", "deployments/production",
            "-----BEGIN PRIVATE KEY-----", "-----BEGIN EC PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----"]
HEX_RE = re.compile(r"(?<![0-9a-fA-F])(?:0x)?[0-9a-fA-F]{64}(?![0-9a-fA-F])")
URL_RE = re.compile(r"https?://[^\s\"'<>)\]}]+")
CANDIDATES = {}


def scan_bytes(label, src, data):
    text = data.decode("latin-1")
    low = text.lower()
    for kw in KEYWORDS:
        kl = kw.lower()
        idx = low.find(kl)
        while idx != -1:
            snip = text[max(0, idx - 60):idx + 160].replace("\n", "\\n").replace("\r", " ")
            GREP_LINES.append("KEYWORD\t%s\t%s\t%s" % (label, kw, snip))
            idx = low.find(kl, idx + len(kl))
    for m in URL_RE.finditer(text):
        METADATA.append("URL\t%s\t%s" % (label, m.group(0)))
    for m in HEX_RE.finditer(text):
        h = m.group(0).lower()
        if h.startswith("0x"):
            h = h[2:]
        CANDIDATES.setdefault(h, set()).add("%s:%s" % (label, src))


def scan_file(path, label):
    try:
        with open(path, "rb") as f:
            data = f.read()
    except Exception:
        return
    scan_bytes(label, path, data)


def scan_tree(root, label):
    for dp, dn, fn in os.walk(root):
        for f in fn:
            p = os.path.join(dp, f)
            try:
                if os.path.getsize(p) <= 60 * 1024 * 1024:
                    scan_file(p, label)
            except Exception:
                pass


# ---------------- 1. queries ----------------
QUERIES = [
    ("packagist_oracle-signer.json", "https://repo.packagist.org/search.json?q=oracle-signer", "packagist"),
    ("packagist_artex.json", "https://repo.packagist.org/search.json?q=artex", "packagist"),
    ("packagist_org_oracle-signer.json", "https://packagist.org/search.json?q=oracle-signer", "packagist"),
    ("packagist_org_artex.json", "https://packagist.org/search.json?q=artex", "packagist"),
    ("rubygems_oracle-signer.json", "https://rubygems.org/api/v1/search.json?query=oracle-signer", "rubygems"),
    ("rubygems_artex.json", "https://rubygems.org/api/v1/search.json?query=artex", "rubygems"),
    ("maven_oracle-signer.json", "https://search.maven.org/solrsearch/select?q=oracle-signer&rows=20&wt=json", "maven"),
    ("maven_artex.json", "https://search.maven.org/solrsearch/select?q=artex&rows=20&wt=json", "maven"),
    ("nuget_index.json", "https://api.nuget.org/v3/index.json", "nuget_idx"),
    ("nuget_oracle-signer.json", "https://azuresearch-usnc.nuget.org/query?q=oracle-signer&prerelease=true", "nuget"),
    ("nuget_artex.json", "https://azuresearch-usnc.nuget.org/query?q=artex&prerelease=true", "nuget"),
    ("nuget_artex-io.json", "https://azuresearch-usnc.nuget.org/query?q=artex-io&prerelease=true", "nuget"),
    ("nuget_ORACLE_SIGNER.json", "https://azuresearch-usnc.nuget.org/query?q=ORACLE_SIGNER&prerelease=true", "nuget"),
    ("nuget_oraclesigner.json", "https://azuresearch-usnc.nuget.org/query?q=oraclesigner&prerelease=true", "nuget"),
    ("nuget_owner_alexppxela.json", "https://azuresearch-usnc.nuget.org/query?q=owner%3Aalexppxela&prerelease=true", "nuget"),
    ("nuget_owner_alexm126.json", "https://azuresearch-usnc.nuget.org/query?q=owner%3Aalexm126&prerelease=true", "nuget"),
    ("nuget_owner_nicolartex.json", "https://azuresearch-usnc.nuget.org/query?q=owner%3Anicolartex&prerelease=true", "nuget"),
    ("nuget_owner_sylr.json", "https://azuresearch-usnc.nuget.org/query?q=owner%3Asylr&prerelease=true", "nuget"),
]

packages_done = set()
matching_count = 0


def record_meta(kind, entry, extra=""):
    METADATA.append("META\t%s\t%s\t%s" % (kind, json.dumps(entry, ensure_ascii=False)[:4000], extra))


def handle_packagist(r, query_name):
    global matching_count
    if not is_match(r.get("name"), r.get("description"), r.get("repository"), r.get("url")):
        return
    matching_count += 1
    pkg = r.get("name", "")
    record_meta("packagist", r, "query=" + query_name)
    if pkg in packages_done:
        return
    packages_done.add(pkg)
    mname = "packagist_p2_" + re.sub(r"[^A-Za-z0-9._-]+", "_", pkg) + ".json"
    st2, body2, j2 = qurl(mname, "https://repo.packagist.org/p2/%s.json" % pkg)
    vers = []
    try:
        vers = (j2 or {}).get("packages", {}).get(pkg, [])
    except Exception:
        vers = []
    vers_sorted = sorted(vers, key=lambda v: v.get("time", ""), reverse=True)[:3]
    for ver in vers_sorted:
        record_meta("packagist_ver", {k: ver.get(k) for k in ("version", "time", "dist", "source", "authors", "require", "autoload")},
                    "pkg=" + pkg)
        dist = ver.get("dist") or {}
        durl = dist.get("url")
        if durl and dist.get("type", "zip") in ("zip", "tar"):
            label = "packagist_%s_%s" % (pkg.replace("/", "_"), ver.get("version", "0"))
            ext = ".zip" if dist.get("type", "zip") == "zip" else ".tar"
            p = save_pkg(label, durl, ext)
            if p:
                dest = os.path.join(UNP, re.sub(r"[^A-Za-z0-9._-]+", "_", label))
                os.makedirs(dest, exist_ok=True)
                ok = unpack_zip(p, dest) if ext == ".zip" else unpack_tar(p, dest)
                if ok:
                    scan_tree(dest, label)


def handle_rubygems(g, query_name):
    global matching_count
    if not is_match(g.get("name"), g.get("info"), g.get("authors"), g.get("home_uri"), g.get("project_uri"), g.get("source_code_uri")):
        return
    matching_count += 1
    gname = g.get("name", "")
    record_meta("rubygems", {k: g.get(k) for k in ("name", "version", "authors", "info", "project_uri", "gem_uri", "home_uri", "source_code_uri", "metadata")},
                "query=" + query_name)
    # versions endpoint -> all versions of this matching gem
    vname = "rubygems_versions_" + re.sub(r"[^A-Za-z0-9._-]+", "_", gname) + ".json"
    vst, vbody, vj = qurl(vname, "https://rubygems.org/api/v1/versions/%s.json" % gname)
    versions = []
    if isinstance(vj, list):
        for v in vj[:8]:
            versions.append((v.get("number"), v.get("sha"), v.get("authors"), v.get("created_at")))
            record_meta("rubygems_ver", v, "gem=" + gname)
    if not versions:
        versions = [(g.get("version"), g.get("sha"), g.get("authors"), "")]
    for gver, sha, authors, created in versions:
        key = "rubygems:%s-%s" % (gname, gver)
        if key in packages_done:
            continue
        packages_done.add(key)
        durl = "https://rubygems.org/downloads/%s-%s.gem" % (gname, gver)
        label = "rubygems_%s_%s" % (gname, gver)
        p = save_pkg(label, durl, ".gem")
        if p:
            dest = os.path.join(UNP, re.sub(r"[^A-Za-z0-9._-]+", "_", label))
            os.makedirs(dest, exist_ok=True)
            if unpack_gem(p, dest):
                scan_tree(dest, label)


def handle_maven(d, query_name):
    global matching_count
    g, a, v = d.get("g"), d.get("a"), d.get("v")
    if not is_match(g, a, d.get("p"), d.get("text"), d.get("ec")):
        return
    matching_count += 1
    record_meta("maven", {k: d.get(k) for k in ("g", "a", "v", "p", "ec", "latestVersion", "repositoryId", "text")}, "query=" + query_name)
    key = "maven:%s:%s" % (g, a)
    if key in packages_done:
        return
    packages_done.add(key)
    gpath = (g or "").replace(".", "/")
    base = "https://repo1.maven.org/maven2/%s/%s/%s/" % (gpath, a, v)
    for suffix in ("%s-%s.pom" % (a, v), "%s-%s.jar" % (a, v), "%s-%s-sources.jar" % (a, v)):
        durl = base + suffix
        label = "maven_%s_%s_%s" % (g, a, suffix)
        p = save_pkg(label, durl, os.path.splitext(suffix)[1], timeout=60)
        if p:
            dest = os.path.join(UNP, re.sub(r"[^A-Za-z0-9._-]+", "_", label))
            os.makedirs(dest, exist_ok=True)
            if suffix.endswith(".jar"):
                unpack_zip(p, dest)
                scan_tree(dest, label)
            scan_file(p, label)


def handle_nuget(d, query_name):
    global matching_count
    if not is_match(d.get("id"), d.get("description"), d.get("authors"), d.get("owners"), d.get("projectUrl"), d.get("tags"), d.get("title")):
        return
    matching_count += 1
    record_meta("nuget", {k: d.get(k) for k in ("id", "version", "authors", "owners", "projectUrl", "description", "tags", "totalDownloads", "verified")}, "query=" + query_name)
    nid = (d.get("id") or "").lower()
    # download latest version + every listed version (cap 6)
    vlist = []
    for vv in (d.get("versions") or [])[-6:]:
        vlist.append(vv.get("version"))
    if d.get("version"):
        vlist.append(d.get("version"))
    for nver0 in vlist:
        nver = (nver0 or "").lower()
        if not nver:
            continue
        key = "nuget:%s:%s" % (nid, nver)
        if key in packages_done:
            continue
        packages_done.add(key)
        durl = "https://api.nuget.org/v3-flatcontainer/%s/%s/%s.%s.nupkg" % (nid, nver, nid, nver)
        label = "nuget_%s_%s" % (nid, nver)
        p = save_pkg(label, durl, ".nupkg")
        if p:
            dest = os.path.join(UNP, re.sub(r"[^A-Za-z0-9._-]+", "_", label))
            os.makedirs(dest, exist_ok=True)
            if unpack_zip(p, dest):
                scan_tree(dest, label)


for name, url, kind in QUERIES:
    st, body, j = qurl(name, url)
    if kind == "packagist":
        if isinstance(j, dict) and isinstance(j.get("results"), list):
            for r in j["results"]:
                handle_packagist(r, name)
    elif kind == "rubygems":
        if isinstance(j, list):
            for g in j:
                handle_rubygems(g, name)
    elif kind == "maven":
        docs = []
        try:
            docs = (j or {}).get("response", {}).get("docs", [])
        except Exception:
            docs = []
        for d in docs[:20]:
            handle_maven(d, name)
    elif kind == "nuget":
        data = []
        try:
            data = (j or {}).get("data", [])
        except Exception:
            data = []
        for d in data[:20]:
            handle_nuget(d, name)

# --- Maven repo1 directory listings ---
for name, url in [
    ("maven2_root.html", "https://repo1.maven.org/maven2/"),
    ("maven2_artex.html", "https://repo1.maven.org/maven2/artex/"),
    ("maven2_io_artex.html", "https://repo1.maven.org/maven2/io/artex/"),
    ("maven2_com_artex.html", "https://repo1.maven.org/maven2/com/artex/"),
    ("maven2_io_artex_oracle-signer.html", "https://repo1.maven.org/maven2/io/artex/oracle-signer/"),
    ("maven2_com_artex_oracle-signer.html", "https://repo1.maven.org/maven2/com/artex/oracle-signer/"),
    ("maven2_artex_oracle-signer.html", "https://repo1.maven.org/maven2/artex/oracle-signer/"),
    ("maven2_io_artex_oraclesigner.html", "https://repo1.maven.org/maven2/io/artex/oraclesigner/"),
    ("maven2_com_artex_oraclesigner.html", "https://repo1.maven.org/maven2/com/artex/oraclesigner/"),
]:
    st, body, _ = qurl(name, url)
    if st == 200 and body:
        text = body.decode("utf-8", "replace")
        links = re.findall(r'href="([^"]+)"', text)
        hits = [l for l in links if re.search(r"artex|oracle", l, re.I)]
        STATUS_ROWS.append("LISTING_LINKS\t%s\t%s\thits=%d\t%s" % (name, url, len(hits), ",".join(hits[:30])))
        for l in hits:
            if l.endswith("/") and not l.startswith("http") and ".." not in l:
                child_name = name.replace(".html", "") + "_" + re.sub(r"[^A-Za-z0-9._-]+", "_", l.strip("/")) + ".html"
                cu = url.rstrip("/") + "/" + l.strip("/") + "/"
                cst, cbody, _ = qurl(child_name, cu)
                if cst == 200 and cbody:
                    clinks = re.findall(r'href="([^"]+)"', cbody.decode("utf-8", "replace"))
                    STATUS_ROWS.append("LISTING_LINKS\t%s\t%s\thits=%d" % (child_name, cu, len(clinks)))

# ---------------- 2. derived EVM addresses ----------------
DERIV_ROWS = []
matched = []
for h in sorted(CANDIDATES):
    srcs = CANDIDATES[h]
    try:
        addr = addr_from_privkey_hex(h)
    except Exception:
        addr = None
    if addr is None:
        DERIV_ROWS.append("%s\tSKIP_OUT_OF_RANGE\t%s" % (h, ";".join(sorted(srcs))[:300]))
        continue
    is_hit = addr in EXPECTED_SET
    DERIV_ROWS.append("%s\t%s\t%s\t%s" % (h, addr, "MATCH" if is_hit else "no", ";".join(sorted(srcs))[:300]))
    if is_hit:
        matched.append((h, addr, srcs))
        KEYLINES.append("KEY-FOUND | %s | SOURCE=%s | DERIVED=%s" % (h, ";".join(sorted(srcs))[:500], addr))

print("candidates=%d matched=%d" % (len(CANDIDATES), len(matched)))

with open(os.path.join(OUT, "status.tsv"), "w") as f:
    f.write("name\turl\thttp_status\tbytes\thits\tnote\terr\n")
    f.write("\n".join(STATUS_ROWS) + "\n")

with open(os.path.join(OUT, "grep.txt"), "w") as f:
    f.write("\n".join(GREP_LINES) + "\n")

with open(os.path.join(OUT, "metadata.txt"), "w") as f:
    f.write("\n".join(METADATA) + "\n")

with open(os.path.join(OUT, "derivations.tsv"), "w") as f:
    f.write("hex64\tderived_or_status\tmatch\tsources\n")
    f.write("\n".join(DERIV_ROWS) + "\n")

with open(os.path.join(OUT, "keyhits.txt"), "w") as f:
    f.write("\n".join(KEYLINES) + "\n")

summary = []
summary.append("registry-probe-139469 run2 at %s" % time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
summary.append("matching_packages=%d unique_candidates=%d derived_matches=%d" % (matching_count, len(CANDIDATES), len(matched)))
summary.append("")
summary.append("QUERY STATUS (name | url | http | bytes | hits | note | err):")
summary.extend(STATUS_ROWS)
summary.append("")
summary.append("KEYWORD GREP HITS: %d (see grep.txt)" % len(GREP_LINES))
summary.append("KEY-FOUND LINES: %d" % len(KEYLINES))
summary.extend(KEYLINES)
summary.append("")
summary.append("DOWNLOADED PACKAGES:")
for fn in sorted(os.listdir(PKGS)):
    summary.append("  %s (%d bytes)" % (fn, os.path.getsize(os.path.join(PKGS, fn))))
with open(os.path.join(OUT, "summary.txt"), "w") as f:
    f.write("\n".join(summary) + "\n")

print("\n".join(summary[:100]))
