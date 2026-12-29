#!/usr/bin/env python3
"""Intent 140224: on-chain activity check via GitHub-hosted runner egress.

Calls eth_blockNumber, then for each of the 17 candidate addresses
eth_getBalance, eth_getTransactionCount, eth_getCode on the 7 public
Ethereum mainnet JSON-RPC hosts, plus api.etherscan.io for all 17.
Writes raw JSON responses to results-140224/rpc_results_140224.json.
"""
import json, os, sys, time, urllib.request, urllib.error, urllib.parse
from datetime import datetime, timezone

CANDIDATES = [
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

RPC_HOSTS = [
    "cloudflare-eth.com",
    "eth.llamarpc.com",
    "ethereum.publicnode.com",
    "rpc.ankr.com",
    "eth.drpc.org",
    "mainnet.gateway.tenderly.co",
    "eth-mainnet.public.blastapi.io",
]

OUT_DIR = "results-140224"
OUT_JSON = os.path.join(OUT_DIR, "rpc_results_140224.json")
OUT_SUM = os.path.join(OUT_DIR, "summary-140224.txt")

_req_id = [0]

def http_post_json(url, payload, timeout=20):
    _req_id[0] += 1
    body = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=body, headers={
        "Content-Type": "application/json", "User-Agent": "rpc-probe-140224"})
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
            return {"http": r.status, "ms": int((time.time() - t0) * 1000), "raw": raw}
    except urllib.error.HTTPError as e:
        try:
            raw = e.read().decode("utf-8", "replace")
        except Exception:
            raw = ""
        return {"http": e.code, "ms": int((time.time() - t0) * 1000), "raw": raw[:4000]}
    except Exception as e:
        return {"error": repr(e)[:300], "ms": int((time.time() - t0) * 1000)}

def http_get(url, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": "rpc-probe-140224"})
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
            return {"http": r.status, "ms": int((time.time() - t0) * 1000), "raw": raw}
    except urllib.error.HTTPError as e:
        try:
            raw = e.read().decode("utf-8", "replace")
        except Exception:
            raw = ""
        return {"http": e.code, "ms": int((time.time() - t0) * 1000), "raw": raw[:4000]}
    except Exception as e:
        return {"error": repr(e)[:300], "ms": int((time.time() - t0) * 1000)}

def rpc(host, method, params):
    _req_id[0] += 1
    payload = {"jsonrpc": "2.0", "method": method, "params": params, "id": _req_id[0]}
    return http_post_json("https://" + host + "/", payload)

def result_of(resp):
    raw = resp.get("raw", "")
    if raw.startswith("{"):
        try:
            j = json.loads(raw)
            return j.get("result"), j.get("error")
        except Exception:
            return None, None
    return None, None

def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    out = {
        "intent": 140224,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "candidates": CANDIDATES,
        "rpc_hosts": {},
        "etherscan": {},
        "summary": {"reachable_hosts": [], "unreachable_hosts": [],
                    "nonzero_balance": [], "nonzero_nonce": [], "has_code": [],
                    "errors": []},
    }
    sumlines = []
    for host in RPC_HOSTS:
        hres = {"blockNumber": None, "chainId": None, "addresses": {}}
        out["rpc_hosts"][host] = hres
        r = rpc(host, "eth_blockNumber", [])
        hres["blockNumber"] = r
        v, err = result_of(r)
        if r.get("http") == 200 and v is not None:
            out["summary"]["reachable_hosts"].append(host)
            sumlines.append("HOST %s REACHABLE blockNumber=%s" % (host, v))
        else:
            out["summary"]["unreachable_hosts"].append(host)
            sumlines.append("HOST %s UNREACHABLE http=%s err=%s raw=%s" % (
                host, r.get("http"), r.get("error"), (r.get("raw") or "")[:200]))
            continue
        time.sleep(0.2)
        rc = rpc(host, "eth_chainId", [])
        hres["chainId"] = rc
        time.sleep(0.2)
        for addr in CANDIDATES:
            ares = {}
            hres["addresses"][addr] = ares
            for method in ("eth_getBalance", "eth_getTransactionCount", "eth_getCode"):
                rr = rpc(host, method, [addr, "latest"])
                ares[method] = rr
                val, _ = result_of(rr)
                if method == "eth_getBalance" and val not in (None, "0x0", "0x"):
                    out["summary"]["nonzero_balance"].append(
                        {"host": host, "address": addr, "value": val, "raw": rr.get("raw")})
                    sumlines.append("NONZERO BALANCE %s %s %s" % (host, addr, val))
                elif method == "eth_getTransactionCount" and val not in (None, "0x0", "0x"):
                    out["summary"]["nonzero_nonce"].append(
                        {"host": host, "address": addr, "value": val, "raw": rr.get("raw")})
                    sumlines.append("NONZERO NONCE %s %s %s" % (host, addr, val))
                elif method == "eth_getCode" and val not in (None, "0x", "0x0", ""):
                    out["summary"]["has_code"].append(
                        {"host": host, "address": addr, "value": val, "raw": rr.get("raw")})
                    sumlines.append("HAS CODE %s %s %s" % (host, addr, val[:120]))
                time.sleep(0.2)
        # write after each host in case later hosts hang
        with open(OUT_JSON, "w") as f:
            json.dump(out, f)

    # ---- Etherscan (no API key available in runner env; record raw responses) ----
    es = out["etherscan"]
    es["legacy_proxy_eth_blockNumber"] = http_get(
        "https://api.etherscan.io/api?module=proxy&action=eth_blockNumber")
    time.sleep(0.3)
    es["v2_proxy_eth_blockNumber"] = http_get(
        "https://api.etherscan.io/v2/api?chainid=1&module=proxy&action=eth_blockNumber")
    time.sleep(0.3)
    es["addresses"] = {}
    for addr in CANDIDATES:
        a = {}
        a["balance_v2"] = http_get(
            "https://api.etherscan.io/v2/api?chainid=1&module=account&action=balance&address=%s&tag=latest" % addr)
        time.sleep(0.3)
        a["txlist_v2"] = http_get(
            "https://api.etherscan.io/v2/api?chainid=1&module=account&action=txlist&address=%s&page=1&offset=5&sort=asc" % addr)
        time.sleep(0.3)
        a["balance_legacy"] = http_get(
            "https://api.etherscan.io/api?module=account&action=balance&address=%s&tag=latest" % addr)
        time.sleep(0.3)
        es["addresses"][addr] = a
        raw = (a["balance_v2"].get("raw") or "")[:160]
        sumlines.append("ETHERSCAN %s balance_v2=%s" % (addr, raw))
        with open(OUT_JSON, "w") as f:
            json.dump(out, f)

    with open(OUT_SUM, "w") as f:
        f.write("\n".join(sumlines) + "\n")
    with open(OUT_JSON, "w") as f:
        json.dump(out, f)
    print("\n".join(sumlines))
    print("SUMMARY nonzero_balance=%d nonzero_nonce=%d has_code=%d reachable=%d" % (
        len(out["summary"]["nonzero_balance"]), len(out["summary"]["nonzero_nonce"]),
        len(out["summary"]["has_code"]), len(out["summary"]["reachable_hosts"])))

if __name__ == "__main__":
    main()
