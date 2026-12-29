#!/usr/bin/env python3
"""Intent 140388 repair round: complete Base (rate-limited) and Scroll (batch-too-large)
with sequential individual RPC calls (0.15s spacing), and retry Blast on extra hosts."""
import json, os, time, urllib.request, urllib.error
from datetime import datetime, timezone

OUT_DIR = "results-140388b"
OUT_JSON = os.path.join(OUT_DIR, "repair_140388b.json")
SUM_TXT = os.path.join(OUT_DIR, "summary-140388b.txt")

ADDRESSES = [
    "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
    "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc",
    "0x90f79bf6eb2c4f870365e785982e1f101e93b906",
    "0x067abc270c4638869cd347530be34cbdd93d0ea1",
    "0xfbce3ca18556301f60de387f706787527afc23a4",
    "0x5f9f8420fc91e604e68c47c36db92cbd34b7c552",
    "0xfc46da4cbabdca9f903863de571e03a39d9079ad",
    "0x5a6472782a098230e04a891a78beee1b7d48e90c",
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

TARGETS = [
    ("base", 8453, ["https://mainnet.base.org"]),
    ("scroll", 534352, ["https://rpc.scroll.io"]),
    ("blast", 81457, [
        "https://rpc.blast.io",
        "https://blast.blockpi.network/v1/rpc/public",
        "https://blast-mainnet.public.blastapi.io",
        "https://blast.api.onfinality.io/public",
        "https://blast.llamarpc.com",
        "https://1rpc.io/blast",
        "https://blast.drpc.org",
        "https://blast-rpc.publicnode.com",
    ]),
]

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
sumlines = []
_id = [0]

def log(s):
    print(s, flush=True); sumlines.append(s)

def post_json(url, payload, timeout=30):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers={
        "User-Agent": UA, "Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return {"http": r.status, "raw": r.read().decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        try: raw = e.read().decode("utf-8", "replace")
        except Exception: raw = ""
        return {"http": e.code, "raw": raw, "error": "HTTPError"}
    except Exception as e:
        return {"http": None, "raw": "", "error": repr(e)[:300]}

def call(url, method, params):
    _id[0] += 1
    return post_json(url, {"jsonrpc": "2.0", "method": method, "params": params, "id": _id[0]})

def result_of(resp):
    try:
        j = json.loads(resp["raw"])
        return j.get("result"), j.get("error")
    except Exception:
        return None, "unparseable"

def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    out = {"intent": 140388, "round": "b",
           "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "addresses": ADDRESSES, "chains": {}}

    for chain, cid, hosts in TARGETS:
        crec = {"chain": chain, "chain_id": cid, "host_attempts": [], "host_used": None,
                "block_number": None, "eth_chainId": None, "results": {}, "raw_calls": []}
        active = None
        for h in hosts:
            r = call(h, "eth_blockNumber", [])
            bn = None; bi = 0
            try:
                j = json.loads(r["raw"]); bn = j.get("result")
                if isinstance(bn, str) and bn.startswith("0x"): bi = int(bn, 16)
            except Exception:
                pass
            crec["host_attempts"].append({"url": h, "http": r.get("http"), "raw": r.get("raw", "")[:300],
                                          "block": bn})
            log("BLOCK %s %s http=%s block=%s raw=%s" % (chain, h, r.get("http"), bn, str(r.get("raw"))[:120]))
            if bi > 0:
                active = h; crec["host_used"] = h; crec["block_number"] = bn
                break
            time.sleep(0.3)
        if not active:
            log("CHAIN-UNAVAILABLE %s" % chain)
            out["chains"][chain] = crec
            continue

        r = call(active, "eth_chainId", [])
        ci, _ = result_of(r)
        try: ci_int = int(ci, 16)
        except Exception: ci_int = None
        crec["eth_chainId"] = {"raw": r.get("raw", "")[:200], "parsed": ci_int}
        log("CHAINID %s %s expected=%d got=%s" % (chain, active, cid, ci_int))
        time.sleep(0.2)

        for a in ADDRESSES:
            rec = {}
            for meth in ["eth_getBalance", "eth_getTransactionCount", "eth_getCode"]:
                rr = call(active, meth, [a, "latest"])
                crec["raw_calls"].append({"addr": a, "method": meth, "http": rr.get("http"),
                                          "raw": rr.get("raw", "")})
                val, err = result_of(rr)
                rec[meth] = {"result": val, "error": err}
                time.sleep(0.15)
            crec["results"][a] = rec

        nz_bal=[]; nz_nonce=[]; code=[]
        for a in ADDRESSES:
            r = crec["results"][a]
            b = r["eth_getBalance"]["result"]; n = r["eth_getTransactionCount"]["result"]; c = r["eth_getCode"]["result"]
            try:
                if b and int(b, 16) > 0: nz_bal.append((a, b, int(b, 16)))
            except Exception: pass
            try:
                if n and int(n, 16) > 0: nz_nonce.append((a, n, int(n, 16)))
            except Exception: pass
            if isinstance(c, str) and c not in ("0x", "0x0", ""): code.append((a, c, len(c)))
        errors = sum(1 for a in ADDRESSES for m in ["eth_getBalance","eth_getTransactionCount","eth_getCode"]
                     if crec["results"][a][m]["result"] is None)
        crec["summary"] = {"nonzero_balance": nz_bal, "nonzero_nonce": nz_nonce, "has_code": code,
                           "null_results": errors}
        log("SUMMARY %s host=%s block=%s nonzero_bal=%d nonzero_nonce=%d has_code=%d nulls=%d" % (
            chain, active, crec["block_number"], len(nz_bal), len(nz_nonce), len(code), errors))
        for a, b, bi in nz_bal: log("  NONZERO-BAL %s %s %s wei=%d" % (chain, a, b, bi))
        for a, n, ni in nz_nonce: log("  NONZERO-NONCE %s %s %s nonce=%d" % (chain, a, n, ni))
        for a, c, ln in code: log("  HAS-CODE %s %s code_len=%d code=%s" % (chain, a, ln, c))
        out["chains"][chain] = crec

    with open(OUT_JSON, "w") as f:
        json.dump(out, f, indent=1)
    with open(SUM_TXT, "w") as f:
        f.write("\n".join(sumlines) + "\n")
    log("DONE")

if __name__ == "__main__":
    main()
