#!/usr/bin/env python3
"""Intent 140388: multi-EVM-chain on-chain check of the 17 candidate oracle-signer
addresses (from fact #140384) on 12 other EVM chains via public no-key RPC hosts.
For each chain: eth_blockNumber sanity, then eth_getBalance, eth_getTransactionCount,
eth_getCode (latest) for all 17 addresses. Raw JSON responses stored verbatim."""
import json, os, time, urllib.request, urllib.error
from datetime import datetime, timezone

OUT_DIR = "results-140388"
OUT_JSON = os.path.join(OUT_DIR, "multichain_140388.json")
SUM_TXT = os.path.join(OUT_DIR, "summary-140388.txt")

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

CHAINS = [
    ("base", 8453, [
        "https://mainnet.base.org",
        "https://base-rpc.publicnode.com",
        "https://base.llamarpc.com",
        "https://base.drpc.org",
        "https://1rpc.io/base",
    ]),
    ("arbitrum-one", 42161, [
        "https://arb1.arbitrum.io/rpc",
        "https://arbitrum-one-rpc.publicnode.com",
        "https://arbitrum.llamarpc.com",
        "https://arbitrum.drpc.org",
        "https://1rpc.io/arb",
    ]),
    ("optimism", 10, [
        "https://mainnet.optimism.io",
        "https://optimism-rpc.publicnode.com",
        "https://optimism.llamarpc.com",
        "https://optimism.drpc.org",
        "https://1rpc.io/op",
    ]),
    ("polygon-pos", 137, [
        "https://polygon-rpc.com",
        "https://polygon-bor-rpc.publicnode.com",
        "https://polygon.llamarpc.com",
        "https://polygon.drpc.org",
        "https://1rpc.io/matic",
    ]),
    ("bnb-smart-chain", 56, [
        "https://bsc-dataseed.binance.org",
        "https://bsc-rpc.publicnode.com",
        "https://binance.llamarpc.com",
        "https://bsc.drpc.org",
        "https://1rpc.io/bnb",
    ]),
    ("avalanche-c-chain", 43114, [
        "https://api.avax.network/ext/bc/C/rpc",
        "https://avalanche-c-chain-rpc.publicnode.com",
        "https://avalanche.drpc.org",
        "https://1rpc.io/avax",
    ]),
    ("linea", 59144, [
        "https://rpc.linea.build",
        "https://linea-rpc.publicnode.com",
        "https://linea.drpc.org",
    ]),
    ("scroll", 534352, [
        "https://rpc.scroll.io",
        "https://scroll-rpc.publicnode.com",
        "https://scroll.drpc.org",
    ]),
    ("zksync-era", 324, [
        "https://mainnet.era.zksync.io",
        "https://zksync-era-rpc.publicnode.com",
        "https://zksync.drpc.org",
    ]),
    ("blast", 81457, [
        "https://rpc.blast.io",
        "https://blast-rpc.publicnode.com",
        "https://blast.drpc.org",
    ]),
    ("gnosis", 100, [
        "https://rpc.gnosischain.com",
        "https://gnosis-rpc.publicnode.com",
        "https://gnosis.drpc.org",
        "https://1rpc.io/gnosis",
    ]),
    ("celo", 42220, [
        "https://forno.celo.org",
        "https://celo-rpc.publicnode.com",
        "https://celo.drpc.org",
    ]),
]

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
sumlines = []
_req_id = [0]

def log(s):
    print(s, flush=True)
    sumlines.append(s)

def post_json(url, payload, timeout=30):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers={
        "User-Agent": UA, "Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
            return {"http": r.status, "raw": raw}
    except urllib.error.HTTPError as e:
        try:
            raw = e.read().decode("utf-8", "replace")
        except Exception:
            raw = ""
        return {"http": e.code, "raw": raw, "error": "HTTPError"}
    except Exception as e:
        return {"http": None, "raw": "", "error": repr(e)[:300]}

def rpc_batch(url, calls):
    payload = []
    for m, p in calls:
        _req_id[0] += 1
        payload.append({"jsonrpc": "2.0", "method": m, "params": p, "id": _req_id[0]})
    return post_json(url, payload)

def block_number(url):
    resp = post_json(url, {"jsonrpc": "2.0", "method": "eth_blockNumber", "params": [], "id": 1})
    out = {"url": url, "http": resp.get("http"), "raw": resp.get("raw", "")[:500],
           "error": resp.get("error"), "block": None}
    try:
        j = json.loads(resp["raw"])
        res = j.get("result")
        if isinstance(res, str) and res.startswith("0x"):
            n = int(res, 16)
            out["block"] = res
            out["block_int"] = n
    except Exception:
        pass
    return out

def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    out = {"intent": 140388,
           "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "addresses": ADDRESSES, "chains": {}}

    for chain, cid, hosts in CHAINS:
        crec = {"chain": chain, "chain_id": cid, "host_attempts": [], "host_used": None,
                "block_number": None, "results": {}, "raw_batches": []}
        active = None
        for h in hosts:
            bn = block_number(h)
            crec["host_attempts"].append(bn)
            log("BLOCK %s %s http=%s block=%s err=%s" % (chain, h, bn.get("http"), bn.get("block"), str(bn.get("raw"))[:120]))
            if bn.get("block") and bn.get("block_int", 0) > 0:
                active = h
                crec["host_used"] = h
                crec["block_number"] = bn["block"]
                break
            time.sleep(0.2)
        if not active:
            log("CHAIN-UNAVAILABLE %s (all %d hosts failed)" % (chain, len(hosts)))
            out["chains"][chain] = crec
            continue

        resp_ci = post_json(active, {"jsonrpc": "2.0", "method": "eth_chainId", "params": [], "id": 1})
        try:
            got_ci = int(json.loads(resp_ci["raw"]).get("result", "0x0"), 16)
        except Exception:
            got_ci = None
        crec["eth_chainId"] = {"http": resp_ci.get("http"), "raw": resp_ci.get("raw", "")[:300], "parsed": got_ci}
        log("CHAINID %s %s expected=%d got=%s" % (chain, active, cid, got_ci))
        time.sleep(0.15)

        idx = 0
        while idx < len(ADDRESSES):
            chunk = ADDRESSES[idx:idx + 4]
            calls = []
            for a in chunk:
                calls.append(("eth_getBalance", [a, "latest"]))
                calls.append(("eth_getTransactionCount", [a, "latest"]))
                calls.append(("eth_getCode", [a, "latest"]))
            resp = rpc_batch(active, calls)
            ok = False
            try:
                arr = json.loads(resp["raw"])
                if isinstance(arr, list) and len(arr) == len(calls):
                    ok = True
            except Exception:
                arr = None
            if not ok:
                arr = []
                for (m, p) in calls:
                    _req_id[0] += 1
                    rr = post_json(active, {"jsonrpc": "2.0", "method": m, "params": p, "id": _req_id[0]})
                    try:
                        arr.append(json.loads(rr["raw"]))
                    except Exception:
                        arr.append({"error": {"raw": rr.get("raw", "")[:200], "http": rr.get("http")}})
                    time.sleep(0.12)
            ordered = sorted([x for x in arr if isinstance(x, dict) and "id" in x], key=lambda z: z["id"])
            if len(ordered) != len(calls):
                ordered = arr
            for i, a in enumerate(chunk):
                rec = crec["results"].setdefault(a, {})
                for k, meth in enumerate(["eth_getBalance", "eth_getTransactionCount", "eth_getCode"]):
                    item = ordered[i * 3 + k] if i * 3 + k < len(ordered) else None
                    val = item.get("result") if isinstance(item, dict) else None
                    err = item.get("error") if isinstance(item, dict) else "missing"
                    rec[meth] = {"result": val, "error": err}
            crec["raw_batches"].append({"chunk_start": idx, "http": resp.get("http"),
                                         "raw_len": len(resp.get("raw", "")), "raw": resp.get("raw", "")})
            idx += 4
            time.sleep(0.15)

        nonzero_bal = []; nonzero_nonce = []; has_code = []
        for a in ADDRESSES:
            r = crec["results"].get(a, {})
            b = (r.get("eth_getBalance") or {}).get("result")
            n = (r.get("eth_getTransactionCount") or {}).get("result")
            c = (r.get("eth_getCode") or {}).get("result")
            try:
                if b and int(b, 16) > 0:
                    nonzero_bal.append((a, b, int(b, 16)))
            except Exception:
                pass
            try:
                if n and int(n, 16) > 0:
                    nonzero_nonce.append((a, n, int(n, 16)))
            except Exception:
                pass
            if isinstance(c, str) and c not in ("0x", "0x0", ""):
                has_code.append((a, c[:80], len(c)))
        crec["summary"] = {"nonzero_balance": nonzero_bal, "nonzero_nonce": nonzero_nonce,
                           "has_code": has_code}
        log("SUMMARY %s host=%s block=%s nonzero_bal=%d nonzero_nonce=%d has_code=%d" % (
            chain, active, crec["block_number"], len(nonzero_bal), len(nonzero_nonce), len(has_code)))
        for a, b, bi in nonzero_bal:
            log("  NONZERO-BAL %s %s %s wei=%d" % (chain, a, b, bi))
        for a, n, ni in nonzero_nonce:
            log("  NONZERO-NONCE %s %s %s nonce=%d" % (chain, a, n, ni))
        for a, c, ln in has_code:
            log("  HAS-CODE %s %s code_len=%d code=%s" % (chain, a, ln, c))
        out["chains"][chain] = crec

    with open(OUT_JSON, "w") as f:
        json.dump(out, f, indent=1)
    with open(SUM_TXT, "w") as f:
        f.write("\n".join(sumlines) + "\n")
    log("DONE addresses=%d chains=%d" % (len(ADDRESSES), len(out["chains"])))

if __name__ == "__main__":
    main()
