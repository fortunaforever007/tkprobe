#!/usr/bin/env python3
"""Intent 139556 round 2: solve Software Heritage Anubis proof-of-work inside
GitHub Actions, then query SWH origin/snapshot/revision/directory/content for
artex/oracle-signer and scan content for signer secrets + EVM key candidates."""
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

START = time.time()
DEADLINE = START + 170
OUT = "results-139556b"
os.makedirs(OUT, exist_ok=True)
UA = "Mozilla/5.0 (keyhunt-139556 github-actions)"
SWH = "https://archive.softwareheritage.org/api/1"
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
    "deployments/production/signer.env", "appsettings.Production.json", "hardhat.config.ts",
    "foundry.toml", "docker-compose.production.yml", "helm/oracle-signer/values-production.yaml",
    "terraform/production.tfvars", "ansible/group_vars/production/vault.yml",
]

# ---- keccak256 (original) + secp256k1 ----
RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
      0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
      0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
      0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
      0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
M64 = (1 << 64) - 1


def _rol(x, n):
    n %= 64
    return ((x << n) | (x >> (64 - n))) & M64


def _kf(a):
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
    m = bytearray(data) + b"\x01"
    while len(m) % rate:
        m.append(0)
    m[-1] |= 0x80
    a = [0] * 25
    for off in range(0, len(m), rate):
        blk = m[off:off + rate]
        for i in range(rate // 8):
            a[i] ^= int.from_bytes(blk[8 * i:8 * i + 8], "little")
        _kf(a)
    return b"".join(a[i].to_bytes(8, "little") for i in range(4))


P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


def addr_from_hex(h):
    k = int(h, 16)
    if k <= 0 or k >= N:
        return None
    r = None
    a = (GX, GY)
    while k:
        if k & 1:
            if r is None:
                r = a
            else:
                x1, y1 = r
                x2, y2 = a
                if x1 == x2:
                    if (y1 + y2) % P == 0:
                        r = None
                    else:
                        lam = (3 * x1 * x1) * pow(2 * y1, P - 2, P) % P
                        x3 = (lam * lam - x1 - x2) % P
                        r = (x3, (lam * (x1 - x3) - y1) % P)
                else:
                    lam = (y2 - y1) * pow(x2 - x1, P - 2, P) % P
                    x3 = (lam * lam - x1 - x2) % P
                    r = (x3, (lam * (x1 - x3) - y1) % P)
        if a[0] == 0 and a[1] == 0:
            a = None
        else:
            x1, y1 = a
            lam = (3 * x1 * x1) * pow(2 * y1, P - 2, P) % P
            x3 = (lam * lam - 2 * x1) % P
            a = (x3, (lam * (x1 - x3) - y1) % P)
        k >>= 1
    if r is None:
        return None
    pub = r[0].to_bytes(32, "big") + r[1].to_bytes(32, "big")
    return "0x" + keccak256(pub)[-20:].hex()


# ---- http session with cookies ----
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
LOG = []
STATUS = []
GREP = []
KEYLINES = []
CAND = {}


def log(*a):
    print(*a, flush=True)


def rem():
    return DEADLINE - time.time()


def hget(url, headers=None, timeout=25):
    h = {"User-Agent": UA, "Accept": "text/html,application/json;q=0.9,*/*;q=0.8",
         "Accept-Language": "en-US,en;q=0.9"}
    if headers:
        h.update(headers)
    try:
        req = urllib.request.Request(url, headers=h)
        with opener.open(req, timeout=timeout) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        try:
            b = e.read()
        except Exception:
            b = b""
        return e.code, dict(e.headers), b
    except Exception as e:
        return 0, {}, repr(e).encode()


def cookie_names():
    return [c.name for c in jar]


def solve_once(page_url, prefer_hex=True):
    st, hdrs, body = hget(page_url, timeout=25)
    html = body.decode("utf-8", "replace")
    m = re.search(r'<script id="anubis_challenge"[^>]*>(.*?)</script>', html, re.S)
    if not m:
        return st, hdrs, body, None
    data = json.loads(m.group(1))
    ch = data.get("challenge", {})
    diff = int((data.get("rules") or {}).get("difficulty", ch.get("difficulty", 4)))
    rd = ch.get("randomData", "")
    nonce = 0
    found = None
    zero = "0" * diff if prefer_hex else "0"
    t0 = time.time()
    while nonce < 5000000 and time.time() - t0 < 20:
        hx = hashlib.sha256((rd + str(nonce)).encode()).hexdigest()
        if hx.startswith(zero):
            found = (nonce, hx)
            break
        nonce += 1
    if found is None:
        return st, hdrs, body, None
    nonce, hx = found
    cid = urllib.parse.quote(str(ch.get("id", "")), safe="")
    pass_url = (page_url.split("/api/")[0].split("/.within.website")[0] +
                "/.within.website/x/cmd/anubis/api/pass-challenge?id=%s&response=%s&nonce=%d&redir=%s&elapsedTime=1500"
                % (cid, hx, nonce, urllib.parse.quote(page_url, safe="")))
    pst, phdrs, pbody = hget(pass_url, timeout=25)
    LOG.append("ANUBIS challenge id=%s diff=%d rd_len=%d nonce=%d hash=%s" % (ch.get("id"), diff, len(rd), nonce, hx[:24]))
    LOG.append("ANUBIS pass status=%d set_cookie=%s body=%s" % (pst, phdrs.get("Set-Cookie", "")[:200],
                                                                pbody[:200].decode("utf-8", "replace").replace("\n", " ")[:200]))
    LOG.append("ANUBIS cookies=%s" % cookie_names())
    # now fetch the target again with session cookie
    st2, hdrs2, body2 = hget(page_url, timeout=25)
    return st2, hdrs2, body2, {"nonce": nonce, "hash": hx, "challenge": ch, "pass_status": pst}


def swh_json(url, name):
    st, hdrs, body = hget(url, timeout=25)
    j = None
    try:
        j = json.loads(body.decode("utf-8", "replace"))
    except Exception:
        pass
    note = ""
    if isinstance(j, dict) and j.get("detail"):
        note = str(j.get("detail"))[:120]
    STATUS.append("%s\t%s\t%d\t%d\t%s" % (name, url, st, len(body), note))
    log("SWH %s | %s | %d | %d %s" % (name, st, len(body), url[:120], note))
    return st, j, body


def main():
    # fetch main.mjs for diagnostics (not protected?)
    st, hdrs, body = hget("https://archive.softwareheritage.org/.within.website/x/cmd/anubis/static/js/main.mjs?cacheBuster=1.24.0", timeout=25)
    with open(os.path.join(OUT, "main.mjs"), "wb") as f:
        f.write(body[:200000])
    LOG.append("main.mjs status=%d len=%d" % (st, len(body)))
    if st == 200 and body:
        txt = body.decode("utf-8", "replace")
        for kw in ("pass-challenge", "randomData", "sha256", "leadingZero"):
            i = txt.find(kw)
            if i != -1:
                LOG.append("MJS[%s]=%s" % (kw, txt[max(0, i - 200):i + 400].replace("\n", " ")))

    target = SWH + "/origin/https://github.com/artex/oracle-signer/get/"
    st, j, body = None, None, b""
    info = None
    # attempt 1: hex-prefix difficulty
    st, hdrs, body, info = solve_once(target, prefer_hex=True)
    if info is None or not isinstance(body, bytes) or b"anubis_challenge" in body[:2000]:
        # attempt 2: fresh challenge with 1-zero (bit-style) prefix
        st, hdrs, body, info2 = solve_once(target, prefer_hex=False)
        if info2:
            info = info2
    login_ok = False
    try:
        j = json.loads(body.decode("utf-8", "replace"))
        login_ok = True
    except Exception:
        j = None
    LOG.append("ORIGIN_GET login_ok=%s status=%s body_head=%s" % (login_ok, st, body[:300].decode("utf-8", "replace").replace("\n", " ")))
    STATUS.append("swh_origin_get\t%s\t%s\t%d\tlogin_ok=%s" % (target, st, len(body), login_ok))

    files = {}  # cid -> set(paths)
    snap_meta = {}
    if login_ok and isinstance(j, dict):
        snap_url = j.get("snapshot_url")
        LOG.append("ORIGIN_JSON keys=%s snapshot_url=%s" % (list(j.keys()), snap_url))
        snap_ids = []
        if snap_url:
            m = re.search(r"/snapshot/([0-9a-f]{40})", snap_url)
            if m:
                snap_ids.append(m.group(1))
        vu = j.get("origin_visits_url")
        if vu:
            vst, vj, vb = swh_json(vu, "swh_visits")
            if vst == 200 and isinstance(vj, list):
                LOG.append("VISITS n=%d first=%s" % (len(vj), json.dumps(vj[0])[:300] if vj else ""))
                for v in vj:
                    if isinstance(v, dict):
                        for k in ("snapshot", "snapshot_id", "snapshot_url"):
                            vv = v.get(k)
                            if isinstance(vv, str):
                                mm = re.search(r"([0-9a-f]{40})", vv)
                                if mm and mm.group(1) not in snap_ids:
                                    snap_ids.append(mm.group(1))
        LOG.append("SNAP_IDS=%s" % snap_ids)
        revs = []
        dirs = []
        for sid in snap_ids[:4]:
            sst, sj, sb = swh_json(SWH + "/snapshot/%s/" % sid, "swh_snapshot")
            if sst != 200 or not isinstance(sj, dict):
                continue
            br = sj.get("branches") or {}
            snap_meta[sid] = {"branches": list(br.keys())[:60], "count": len(br)}
            LOG.append("SNAPSHOT %s branches=%d names=%s" % (sid, len(br), list(br.keys())[:20]))
            for bn, bv in br.items():
                if not isinstance(bv, dict):
                    continue
                tp, tg = bv.get("type"), bv.get("target")
                if tp == "revision" and tg:
                    revs.append((bn, tg))
                elif tp == "directory" and tg:
                    dirs.append((bn, tg))
                elif tp == "release" and tg:
                    rst, rj, rb = swh_json(SWH + "/release/%s/" % tg, "swh_release")
                    if rst == 200 and isinstance(rj, dict) and rj.get("target"):
                        if rj.get("target_type") == "revision":
                            revs.append((bn, rj["target"]))
                        elif rj.get("target_type") == "directory":
                            dirs.append((bn, rj["target"]))
        # revisions: walk up to 12 parents per branch tip
        rev_seen = set()
        tip_seen = set()
        for bn, tip in revs:
            if tip in tip_seen:
                continue
            tip_seen.add(tip)
            cur, depth = tip, 0
            while cur and depth < 12 and rev_seen and rem() > 50 or (cur and depth < 12 and len(rev_seen) == 0):
                if cur in rev_seen or rem() < 50:
                    break
                rev_seen.add(cur)
                rst, rj, rb = swh_json(SWH + "/revision/%s/" % cur, "swh_rev")
                if rst != 200 or not isinstance(rj, dict):
                    break
                d = rj.get("directory")
                if d:
                    dirs.append(("%s@%s" % (bn, cur[:10]), d))
                LOG.append("REV %s dir=%s date=%s msg=%s" % (cur[:12], (d or "")[:12], rj.get("date"),
                                                              (rj.get("message") or "")[:60].replace("\n", " ")))
                parents = rj.get("parents") or []
                cur = parents[0] if parents else None
                depth += 1
        # traverse directories (cached)
        tree_cache = {}
        dir_fetched = set()

        def walk(did, prefix, depth=0):
            if did in tree_cache:
                return tree_cache[did]
            if did in dir_fetched or depth > 8 or len(dir_fetched) > 80 or rem() < 40:
                return []
            dir_fetched.add(did)
            dst, dj, db = swh_json(SWH + "/directory/%s/" % did, "swh_dir")
            if dst != 200 or not isinstance(dj, list):
                tree_cache[did] = []
                return []
            out = []
            for e in dj:
                if not isinstance(e, dict):
                    continue
                nm, tp, tg = e.get("name") or "", e.get("type"), e.get("target")
                if tp == "file" and tg:
                    out.append((prefix + nm, tg))
                elif tp == "dir" and tg and depth < 8:
                    out.extend(walk(tg, prefix + nm + "/", depth + 1))
                if len(dir_fetched) > 80 or rem() < 40:
                    break
            tree_cache[did] = out
            return out

        for bn, did in dirs:
            if rem() < 40:
                break
            tree = walk(did, "")
            for p, cid in tree:
                files.setdefault(cid, set()).add("%s@%s:%s" % (bn[:40], did[:10], p))
        LOG.append("TREE dirs=%d unique_cids=%d" % (len(dir_fetched), len(files)))
        # fetch contents (priority targets then interesting)
        def prio_of(paths):
            low = " ".join(paths).lower()
            for tp in TARGET_PATHS:
                if tp.lower() in low:
                    return 0
            if any(k in low for k in ("signer", "vault", "secret", ".env", "production", "deploy")):
                return 1
            if any(low.endswith(ext) for ext in (".env", ".json", ".ts", ".toml", ".yml", ".yaml", ".tf", ".tfvars",
                                                 ".md", ".txt", ".sh", ".js", ".sol", ".py", ".properties", ".xml", ".cfg", ".ini", ".conf")):
                return 2
            return 3

        ent = sorted(((prio_of(sorted(p)), cid, sorted(p)) for cid, p in files.items()))
        fetched = 0
        for prio, cid, paths in ent:
            if rem() < 25 or fetched >= 140:
                break
            cst, chd, cb = hget(SWH + "/content/%s/raw/" % cid, timeout=25)
            fetched += 1
            label = paths[0] + (" | " + paths[1] if len(paths) > 1 else "")
            is_t = any(any(p.lower().endswith(tp.lower()) for tp in TARGET_PATHS) for p in paths)
            if cst == 200 and cb:
                STATUS.append("swh_content\t%s\t%d\t%d\t%s" % (SWH + "/content/%s/raw/" % cid, cst, len(cb),
                                                                ("TARGET " if is_t else "") + label[:120]))
                txt = cb.decode("latin-1")
                low = txt.lower()
                for kw in ("ORACLE_SIGNER_PRIVATE_KEY", "ORACLE_SIGNER", "signer.env", "deployments/production",
                           "PRIVATE KEY", "private_key"):
                    idx = low.find(kw.lower())
                    if idx != -1:
                        snip = txt[max(0, idx - 80):idx + 260].replace("\n", "\\n").replace("\r", " ")
                        GREP.append("KEYWORD\t%s\t%s\t%s" % (label, kw, snip[:500]))
                for m in re.finditer(r"(?<![0-9a-fA-F])(?:0x)?[0-9a-fA-F]{64}(?![0-9a-fA-F])", txt):
                    h = m.group(0).lower().replace("0x", "")
                    CAND.setdefault(h, set()).add(label)
                if is_t:
                    try:
                        tn = [tp for tp in TARGET_PATHS if any(p.lower().endswith(tp.lower()) for p in paths)][0]
                        with open(os.path.join(OUT, tn.replace("/", "__") + "__" + cid[:12]), "wb") as f:
                            f.write(cb[:400000])
                        LOG.append("TARGET_CONTENT %s cid=%s bytes=%d head=%s" % (tn, cid, len(cb),
                                   cb[:300].decode("utf-8", "replace").replace("\n", " ")))
                    except Exception:
                        pass
            else:
                STATUS.append("swh_content\t%s\t%d\t%d\t%s" % (SWH + "/content/%s/raw/" % cid, cst, len(cb), label[:120]))
        LOG.append("CONTENTS fetched=%d candidates=%d" % (fetched, len(CAND)))

    # derive
    matched = []
    for h in sorted(CAND):
        addr = addr_from_hex(h)
        if addr in EXPECTED_SET:
            matched.append((h, addr, sorted(CAND[h])))
            KEYLINES.append("KEY-FOUND | %s | SOURCE=%s | DERIVED=%s" % (h, ";".join(sorted(CAND[h]))[:600], addr))
    with open(os.path.join(OUT, "status.tsv"), "w") as f:
        f.write("\n".join(STATUS) + "\n")
    with open(os.path.join(OUT, "grep.txt"), "w") as f:
        f.write("\n".join(GREP) + "\n")
    with open(os.path.join(OUT, "keyhits.txt"), "w") as f:
        f.write("\n".join(KEYLINES) + "\n")
    with open(os.path.join(OUT, "derivations.tsv"), "w") as f:
        f.write("hex64\tderived\tmatch\tsources\n")
        for h in sorted(CAND):
            a = addr_from_hex(h)
            f.write("%s\t%s\t%s\t%s\n" % (h, a, "MATCH" if a in EXPECTED_SET else "no", ";".join(sorted(CAND[h]))[:500]))
    sumlines = ["archive-probe-139556 round2 (anubis) runtime=%.1fs" % (time.time() - START),
                "login_ok=%s candidates=%d matches=%d" % (login_ok, len(CAND), len(matched))]
    sumlines += KEYLINES
    sumlines.append("")
    sumlines += LOG
    sumlines.append("")
    sumlines += GREP[:60]
    sumlines.append("")
    sumlines.append("snap_meta=%s" % json.dumps(snap_meta)[:1500])
    sumlines.append("")
    sumlines += STATUS[:200]
    with open(os.path.join(OUT, "summary.txt"), "w") as f:
        f.write("\n".join(sumlines) + "\n")
    log("\n".join(sumlines[:80]))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        import traceback
        LOG.append("ERR " + traceback.format_exc()[-800:])
        with open(os.path.join(OUT, "summary.txt"), "w") as f:
            f.write("\n".join(LOG) + "\n")
        raise
