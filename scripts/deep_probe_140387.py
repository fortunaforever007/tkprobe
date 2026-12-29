#!/usr/bin/env python3
"""Intent 140387: deep on-chain inspection of 5 live candidate EOAs + 3 EIP-7702 delegate
contracts via GitHub-hosted runner egress.

Sources (no API key):
  - eth.blockscout.com API v1 (module=account txlist/tokentx/tokenlist/balance, contract getsourcecode)
  - eth.blockscout.com API v2 (/api/v2/addresses/<a>, token-balances, tokens, logs, smart-contracts/<a>)
  - 5 reachable public Ethereum mainnet JSON-RPC hosts: eth_getCode/eth_getBalance/
    eth_getTransactionCount/eth_getStorageAt for delegates, balance/nonce for EOAs,
    eth_call owner()/balanceOf(), eth_getLogs (address filter)
  - repo.sourcify.dev metadata for delegates (best effort)

Writes raw JSON to results-140387/ and a compact summary-140387.txt.
"""
import json, os, sys, time, urllib.request, urllib.error
from datetime import datetime, timezone

EOAS = [
    ("0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266", "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80", "Anvil default #0"),
    ("0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc", "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a", "Anvil default #2"),
    ("0x90f79bf6eb2c4f870365e785982e1f101e93b906", "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6", "Anvil default #3"),
    ("0xfc46da4cbabdca9f903863de571e03a39d9079ad", "0xd15ba7076d9bc4d05135c6d9c22e20af053ba2b0d66f0b944ce5d66a8b3c8141", "yug49 WarriorsAI-rena deployer"),
    ("0x5a6472782a098230e04a891a78beee1b7d48e90c", "0xc6354f2a405a24b97b0afefd1374d1ba490f3db8944217f8d53387cc9fdecaa2", "yug49 WarriorsAI-rena deployer"),
]
DELEGATES = [
    "0x8a67b5020ee254ef48e3b6a04927f39baf7e408a",
    "0x3ae1f70cf6da80955936f5599d103fcf62162d10",
    "0x0727ca41efc85f75cef26ee48f825893b4836786",
]
RPC_HOSTS = [
    "cloudflare-eth.com",
    "ethereum.publicnode.com",
    "eth.drpc.org",
    "mainnet.gateway.tenderly.co",
    "eth-mainnet.public.blastapi.io",
]
BLOCKSCOUT = "https://eth.blockscout.com"
OUT_DIR = "results-140387"
RPC_JSON = os.path.join(OUT_DIR, "rpc_140387.json")
BS_JSON = os.path.join(OUT_DIR, "blockscout_140387.json")
SUM_TXT = os.path.join(OUT_DIR, "summary-140387.txt")

MAX_RAW = 60000
_req_id = [0]
sumlines = []

def log(s):
    print(s, flush=True)
    sumlines.append(s)

def http(url, data=None, timeout=25, headers=None):
    h = {"User-Agent": "deep-probe-140387"}
    if headers:
        h.update(headers)
    if data is not None:
        h.setdefault("Content-Type", "application/json")
    t0 = time.time()
    for attempt in (0, 1):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=h), timeout=timeout) as r:
                raw = r.read().decode("utf-8", "replace")
                return {"http": r.status, "ms": int((time.time() - t0) * 1000), "raw": raw[:MAX_RAW],
                        "raw_len": len(raw)}
        except urllib.error.HTTPError as e:
            try:
                raw = e.read().decode("utf-8", "replace")
            except Exception:
                raw = ""
            if e.code in (429, 502, 503, 504) and attempt == 0:
                time.sleep(3)
                continue
            return {"http": e.code, "ms": int((time.time() - t0) * 1000), "raw": raw[:MAX_RAW], "raw_len": len(raw)}
        except Exception as e:
            if attempt == 0:
                time.sleep(1)
                continue
            return {"error": repr(e)[:300], "ms": int((time.time() - t0) * 1000)}

def rpc(host, method, params, timeout=20):
    _req_id[0] += 1
    body = json.dumps({"jsonrpc": "2.0", "method": method, "params": params, "id": _req_id[0]}).encode()
    return http("https://" + host + "/", data=body, timeout=timeout)

def rpc_result(resp):
    raw = resp.get("raw", "") if isinstance(resp, dict) else ""
    if raw.startswith("{"):
        try:
            j = json.loads(raw)
            return j.get("result"), j.get("error")
        except Exception:
            return None, None
    return None, None

def bs_get(path):
    if not path.startswith("/"):
        path = "/" + path
    return http(BLOCKSCOUT + path, timeout=30)

def short(x, n=200):
    return (x or "")[:n].replace("\n", " ")

def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    rpc_out = {"intent": 140387, "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
               "hosts": {}, "eth_call": {}, "getlogs": {}, "sourcify": {}}
    bs_out = {"intent": 140387, "generated_at": rpc_out["generated_at"], "addresses": {}, "smart_contracts": {}}
    all_addrs = [a for a, _, _ in EOAS] + DELEGATES

    # ---------------- RPC: per-host checks ----------------
    for host in RPC_HOSTS:
        hres = {"blockNumber": None, "blockNumber_raw": None, "addresses": {}}
        rpc_out["hosts"][host] = hres
        r = rpc(host, "eth_blockNumber", [])
        bn, _ = rpc_result(r)
        hres["blockNumber"] = bn
        hres["blockNumber_raw"] = r
        if bn is None:
            log("HOST %s UNREACHABLE http=%s raw=%s" % (host, r.get("http"), short(r.get("raw"), 160)))
            continue
        log("HOST %s REACHABLE block=%s" % (host, bn))
        for a in all_addrs:
            ares = {"balance": rpc(host, "eth_getBalance", [a, "latest"])}
            time.sleep(0.15)
            ares["nonce"] = rpc(host, "eth_getTransactionCount", [a, "latest"])
            time.sleep(0.15)
            if a in DELEGATES:
                ares["code"] = rpc(host, "eth_getCode", [a, "latest"])
                time.sleep(0.15)
            hres["addresses"][a] = ares
        with open(RPC_JSON, "w") as f:
            json.dump(rpc_out, f)

    # ---------------- RPC: delegate storage slots + owner/name calls (one host) ----------------
    SLOTS = [hex(i) for i in range(0, 9)] + [
        "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",  # EIP-1967 impl
        "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50",  # EIP-1967 beacon
        "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103",  # EIP-1967 admin
    ]
    call_host = "ethereum.publicnode.com"
    storage = {}
    for d in DELEGATES:
        sres = {}
        for slot in SLOTS:
            rr = rpc(call_host, "eth_getStorageAt", [d, slot, "latest"])
            val, _ = rpc_result(rr)
            sres[slot] = {"result": val, "http": rr.get("http"), "err": (rr.get("error") or "")}
            if val not in (None, "0x" + "0" * 64):
                log("STORAGE %s slot=%s value=%s" % (d, slot, val))
            time.sleep(0.12)
        storage[d] = sres
    rpc_out["delegate_storage"] = storage

    # eth_call for owner()/name()/symbol()/implementation() on delegates
    SELECTORS = {"owner()": "0x8da5cb5b", "name()": "0x06fdde03", "symbol()": "0x95d89b41",
                 "implementation()": "0x5c60da1b", "paused()": "0x5c975abb"}
    for d in DELEGATES:
        cres = {}
        for name, sel in SELECTORS.items():
            rr = rpc(call_host, "eth_call", [{"to": d, "data": sel}, "latest"])
            val, err = rpc_result(rr)
            cres[name] = {"result": val, "error": err, "http": rr.get("http")}
            if val and val != "0x":
                log("ETHCALL %s %s -> %s" % (d, name, short(val, 300)))
            time.sleep(0.12)
        rpc_out["eth_call"].setdefault(d, {}).update(cres)

    # eth_getLogs per delegate (address filter) over full range
    for d in DELEGATES:
        rr = rpc(call_host, "eth_getLogs", [{"address": d, "fromBlock": "0x0", "toBlock": "latest"}], timeout=40)
        val, err = rpc_result(rr)
        rec = {"response": rr, "result_count": None, "error": err}
        if isinstance(val, list):
            rec["result_count"] = len(val)
            rec["logs"] = val[:200]
            log("GETLOGS %s count=%d" % (d, len(val)))
        else:
            log("GETLOGS %s err=%s raw=%s" % (d, short(json.dumps(err) if err else "", 200), short(rr.get("raw"), 200)))
        rpc_out["getlogs"][d] = rec
        time.sleep(0.3)

    # ---------------- Blockscout per address ----------------
    tokens_to_check = []  # (holder, token, symbol, source)
    for a in all_addrs:
        ares = {"v2": {}, "v1": {}}
        bs_out["addresses"][a] = ares
        # v2 endpoints
        for label, path in [
            ("addr", "/api/v2/addresses/%s" % a),
            ("token_balances", "/api/v2/addresses/%s/token-balances" % a),
            ("tokens", "/api/v2/addresses/%s/tokens" % a),
            ("logs", "/api/v2/addresses/%s/logs" % a),
        ]:
            ares["v2"][label] = bs_get(path)
            time.sleep(0.35)
        # v1 endpoints
        for label, path in [
            ("balance", "/api?module=account&action=balance&address=%s" % a),
            ("tokenlist", "/api?module=account&action=tokenlist&address=%s" % a),
        ]:
            ares["v1"][label] = bs_get(path)
            time.sleep(0.35)
        # txlist + tokentx paged (up to 3 pages of 100)
        for label, action in [("txlist", "txlist"), ("tokentx", "tokentx")]:
            pages = []
            for page in (1, 2, 3):
                r = bs_get("/api?module=account&action=%s&address=%s&sort=asc&page=%d&offset=100" % (action, a, page))
                pages.append(r)
                raw = r.get("raw", "")
                n = 0
                try:
                    j = json.loads(raw)
                    n = len(j.get("result") or []) if isinstance(j.get("result"), list) else 0
                except Exception:
                    pass
                time.sleep(0.35)
                if n < 100:
                    break
            ares["v1"][label] = pages

        # parse summary + collect tokens from v1 tokenlist and v2 token_balances
        v2addr = ares["v2"]["addr"].get("raw", "")
        is_contract = None
        try:
            j = json.loads(v2addr)
            is_contract = j.get("is_contract")
            ares["v2_addr_summary"] = {
                "is_contract": is_contract, "coin_balance": j.get("coin_balance"),
                "has_tokens": j.get("has_tokens"), "has_logs": j.get("has_logs"),
                "implementation": j.get("implementation"), "proxy_type": j.get("proxy_type"),
                "creation_tx_hash": j.get("creation_tx_hash"), "creator_address_hash": j.get("creator_address_hash"),
                "name": j.get("name"), "public_tags": j.get("public_tags"),
            }
        except Exception:
            ares["v2_addr_summary"] = None

        # collect tokens
        try:
            j = json.loads(ares["v1"]["tokenlist"].get("raw", "{}"))
            for t in (j.get("result") or []):
                if isinstance(t, dict):
                    tokens_to_check.append((a, (t.get("contractAddress") or "").lower(),
                                            t.get("symbol") or t.get("name") or "", t.get("balance")))
        except Exception:
            pass
        try:
            raw_tb = ares["v2"]["token_balances"].get("raw", "")
            j = json.loads(raw_tb) if raw_tb.startswith("[") else []
            for t in (j if isinstance(j, list) else []):
                if isinstance(t, dict):
                    tk = t.get("token") or {}
                    tokens_to_check.append((a, (tk.get("address_hash") or tk.get("address") or "").lower(),
                                            tk.get("symbol") or tk.get("name") or "", str(t.get("value"))))
        except Exception:
            pass

        # summarize txlist / tokentx page1
        try:
            j = json.loads(ares["v1"]["txlist"][0].get("raw", "{}"))
            txs = j.get("result") if isinstance(j.get("result"), list) else []
            ares["txlist_page1_count"] = len(txs)
            if txs:
                log("TX %s page1=%d first=%s -> %s val=%s input=%s" % (
                    a, len(txs), txs[0].get("from"), txs[0].get("to"), txs[0].get("value"),
                    short(txs[0].get("input"), 20)))
        except Exception:
            pass
        try:
            j = json.loads(ares["v1"]["tokentx"][0].get("raw", "{}"))
            tts = j.get("result") if isinstance(j.get("result"), list) else []
            ares["tokentx_page1_count"] = len(tts)
            if tts:
                log("TOKENTX %s page1=%d first=%s %s from=%s to=%s" % (
                    a, len(tts), tts[0].get("tokenSymbol"), tts[0].get("tokenName"),
                    tts[0].get("from"), tts[0].get("to")))
        except Exception:
            pass
        with open(BS_JSON, "w") as f:
            json.dump(bs_out, f)

    # ---------------- Blockscout smart-contract details for delegates ----------------
    for d in DELEGATES:
        sc = {}
        sc["v2"] = bs_get("/api/v2/smart-contracts/%s" % d)
        time.sleep(0.4)
        sc["v1_getsourcecode"] = bs_get("/api?module=contract&action=getsourcecode&address=%s" % d)
        time.sleep(0.4)
        bs_out["smart_contracts"][d] = sc
        raw = sc["v2"].get("raw", "")
        try:
            j = json.loads(raw)
            log("SC %s name=%s verified=%s proxy_type=%s impl=%s" % (
                d, j.get("name"), j.get("is_verified"), j.get("proxy_type"), j.get("implementations")))
            src = j.get("source_code") or ""
            if src:
                log("SC %s source_len=%d first_lines=%s" % (d, len(src), short(src, 300)))
            abi = j.get("abi")
            if abi:
                try:
                    fns = [x.get("name") for x in abi if isinstance(x, dict) and x.get("type") == "function"]
                    log("SC %s abi_functions=%s" % (d, ",".join([f for f in fns if f])))
                except Exception:
                    pass
        except Exception as e:
            log("SC %s parse err=%s raw=%s" % (d, e, short(raw, 200)))
        # sourcify metadata (best effort)
        sr = http("https://repo.sourcify.dev/contracts/full_match/1/%s/metadata.json" % d, timeout=20)
        if sr.get("http") != 200:
            sr = http("https://repo.sourcify.dev/contracts/partial_match/1/%s/metadata.json" % d, timeout=20)
        rpc_out["sourcify"][d] = sr
        if sr.get("http") == 200:
            try:
                j = json.loads(sr.get("raw", "{}"))
                log("SOURCIFY %s verified settings=%s" % (d, short(json.dumps(j.get("settings")), 200)))
            except Exception:
                pass

    # ---------------- ERC-20 balanceOf via eth_call ----------------
    seen = set()
    calls = {}
    pairs = []
    for holder, token, sym, bal in tokens_to_check:
        if not token or not token.startswith("0x") or len(token) != 42:
            continue
        key = (holder, token)
        if key in seen:
            continue
        seen.add(key)
        pairs.append((holder, token, sym, bal))
    per_holder = {}
    capped = []
    for p in pairs:
        c = per_holder.get(p[0], 0)
        if c >= 40:
            capped.append(p)
            continue
        per_holder[p[0]] = c + 1
        capped.append(p)
    for holder, token, sym, bal in capped:
        data = "0x70a08231" + "0" * 24 + holder[2:]
        rr = rpc(call_host, "eth_call", [{"to": token, "data": data}, "latest"])
        val, err = rpc_result(rr)
        calls["%s|%s" % (holder, token)] = {"symbol": sym, "tokenlist_balance": bal,
                                            "balanceOf": val, "error": err, "http": rr.get("http")}
        nz = False
        if isinstance(val, str) and val.startswith("0x") and len(val) > 2:
            try:
                nz = int(val, 16) > 0
            except Exception:
                nz = False
        if nz:
            log("TOKEN-NONZERO %s token=%s sym=%s balanceOf=%s (int=%d)" % (holder, token, sym, val, int(val, 16)))
        else:
            log("TOKEN %s token=%s sym=%s balanceOf=%s" % (holder, token, sym, val))
        time.sleep(0.15)
    rpc_out["erc20_balanceOf"] = {"total_pairs": len(pairs), "capped_to": len(capped), "calls": calls,
                                  "capped_out": capped[len(calls):][:50]}

    rpc_out["generated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    bs_out["generated_at"] = rpc_out["generated_at"]
    with open(RPC_JSON, "w") as f:
        json.dump(rpc_out, f)
    with open(BS_JSON, "w") as f:
        json.dump(bs_out, f)
    with open(SUM_TXT, "w") as f:
        f.write("\n".join(sumlines) + "\n")
    log("DONE")

if __name__ == "__main__":
    main()
