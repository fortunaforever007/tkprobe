#!/usr/bin/env python3
"""Intent 140387 (probe 3): blockscout (browser UA now works) token balances/transfers/txs/source,
and direct eth_call balanceOf for real major tokens on the 5 EOAs + 3 delegates + destinations."""
import json, os, time, urllib.request, urllib.error
from datetime import datetime, timezone

EOAS = [
    "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
    "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc",
    "0x90f79bf6eb2c4f870365e785982e1f101e93b906",
    "0xfc46da4cbabdca9f903863de571e03a39d9079ad",
    "0x5a6472782a098230e04a891a78beee1b7d48e90c",
]
DELEGATES = [
    "0x8a67b5020ee254ef48e3b6a04927f39baf7e408a",
    "0x3ae1f70cf6da80955936f5599d103fcf62162d10",
    "0x0727ca41efc85f75cef26ee48f825893b4836786",
]
EXTRA = [
    "0xcc04506d439d338bde8ebbb074f17a54b7673b95",
    "0x43b18f8fb488e30d524757d78da1438881d1aaaa",
    "0x810b0cfd3efc3006e8819a2f96225be6a228b752",
    "0x63c0c19a282a1b52b07dd5a65b58948a07dae32b",
]
ALL = EOAS + DELEGATES + EXTRA
TOKENS = [
    ("USDT", "0xdac17f958d2ee523a2206206994597c13d831ec7", 6),
    ("USDC", "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", 6),
    ("WETH", "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2", 18),
    ("DAI", "0x6b175474e89094c44da98b954eedeac495271d0f", 18),
    ("WBTC", "0x2260fac5e5542a773aa44fbcfedf7c193bc2c599", 8),
    ("FAKEUSDT_f286", "0xf2866680bdaeedfe3266f0d0b3abe1f3dfe12339", 6),
]
APPROVAL = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"

OUT_DIR = "results-140387c"
OUT_JSON = os.path.join(OUT_DIR, "probe3_140387c.json")
SUM_TXT = os.path.join(OUT_DIR, "summary-140387c.txt")
MAX_RAW = 100000
sumlines = []
_req_id = [0]

def log(s):
    print(s, flush=True)
    sumlines.append(s)

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

def http(url, data=None, timeout=35, headers=None):
    h = {"User-Agent": UA, "Accept": "application/json, text/plain, */*",
         "Accept-Language": "en-US,en;q=0.9"}
    if headers:
        h.update(headers)
    if data is not None:
        h.setdefault("Content-Type", "application/json")
    t0 = time.time()
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=h), timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
            return {"http": r.status, "ms": int((time.time() - t0) * 1000), "raw": raw[:MAX_RAW], "raw_len": len(raw)}
    except urllib.error.HTTPError as e:
        try:
            raw = e.read().decode("utf-8", "replace")
        except Exception:
            raw = ""
        if e.code in (429, 502, 503, 504):
            time.sleep(2)
        return {"http": e.code, "ms": int((time.time() - t0) * 1000), "raw": raw[:MAX_RAW], "raw_len": len(raw)}
    except Exception as e:
        return {"error": repr(e)[:300], "ms": int((time.time() - t0) * 1000)}

def rpc(url, method, params, timeout=25):
    _req_id[0] += 1
    body = json.dumps({"jsonrpc": "2.0", "method": method, "params": params, "id": _req_id[0]}).encode()
    return http(url, data=body, timeout=timeout)

def rpc_result(resp):
    raw = resp.get("raw", "") if isinstance(resp, dict) else ""
    if raw.startswith("{"):
        try:
            j = json.loads(raw)
            return j.get("result"), j.get("error")
        except Exception:
            return None, None
    return None, None

def short(x, n=200):
    return (x or "")[:n].replace("\n", " ")

def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    out = {"intent": 140387, "probe": 3,
           "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    out["blockscout"] = {}
    out["smart_contracts"] = {}
    out["balanceOf"] = {}
    out["approvals"] = {}

    BS = "https://eth.blockscout.com"
    # ---- blockscout per address ----
    for a in ALL:
        rec = {}
        out["blockscout"][a] = rec
        rec["v2_addr"] = http(BS + "/api/v2/addresses/" + a)
        time.sleep(0.4)
        rec["v2_token_balances"] = http(BS + "/api/v2/addresses/" + a + "/token-balances")
        time.sleep(0.4)
        rec["v2_token_transfers"] = http(BS + "/api/v2/addresses/" + a + "/token-transfers?page_size=50")
        time.sleep(0.4)
        rec["v2_transactions"] = http(BS + "/api/v2/addresses/" + a + "/transactions?page_size=50")
        time.sleep(0.4)
        rec["v1_tokenlist"] = http(BS + "/api?module=account&action=tokenlist&address=" + a)
        time.sleep(0.4)

        # parse token balances
        try:
            j = json.loads(rec["v2_token_balances"].get("raw", "[]"))
            tlist = []
            for t in (j if isinstance(j, list) else []):
                tk = t.get("token") or {}
                tlist.append({"symbol": tk.get("symbol"), "name": tk.get("name"),
                              "addr": (tk.get("address_hash") or tk.get("address") or tk.get("address_hash")),
                              "decimals": tk.get("decimals"), "value": t.get("value"),
                              "exchange_rate": tk.get("exchange_rate")})
            rec["token_balances_parsed"] = tlist
            log("BS-TOKENS %s n=%d %s" % (a, len(tlist), [(x["symbol"], x["value"]) for x in tlist[:12]]))
        except Exception as e:
            log("BS-TOKENS %s parse_err=%s http=%s raw=%s" % (a, e, rec["v2_token_balances"].get("http"),
                                                              short(rec["v2_token_balances"].get("raw"), 120)))
        try:
            j = json.loads(rec["v2_addr"].get("raw", "{}"))
            rec["v2_addr_summary"] = {k: j.get(k) for k in
                                      ("is_contract", "coin_balance", "has_tokens", "has_logs",
                                       "creation_transaction_hash", "creator_address_hash", "proxy_type",
                                       "implementations", "name", "public_tags")}
            log("BS-ADDR %s is_contract=%s bal=%s has_tokens=%s" % (
                a, j.get("is_contract"), j.get("coin_balance"), j.get("has_tokens")))
        except Exception:
            rec["v2_addr_summary"] = None
        # tx summary
        try:
            j = json.loads((rec["v2_transactions"].get("raw") or "{}"))
            items = j.get("items") if isinstance(j, dict) else None
            if isinstance(items, list) and items:
                rec["tx_first"] = {"hash": items[0].get("hash"), "from": (items[0].get("from") or {}).get("hash"),
                                   "to": (items[0].get("to") or {}).get("hash"), "value": items[0].get("value"),
                                   "method": items[0].get("method"), "timestamp": items[0].get("timestamp"),
                                   "status": items[0].get("status")}
                log("BS-TX %s n_first_page=%d first=%s method=%s" % (
                    a, len(items), short(json.dumps(rec["tx_first"]), 220), items[0].get("method")))
            else:
                rec["tx_first"] = None
                log("BS-TX %s no txs page (http=%s raw=%s)" % (a, rec["v2_transactions"].get("http"),
                                                              short(rec["v2_transactions"].get("raw"), 120)))
        except Exception as e:
            log("BS-TX %s parse_err=%s" % (a, e))
        # transfers summary
        try:
            j = json.loads((rec["v2_token_transfers"].get("raw") or "{}"))
            items = j.get("items") if isinstance(j, dict) else None
            if isinstance(items, list):
                rec["transfers_count_page"] = len(items)
                if items:
                    it = items[0]
                    rec["transfer_first"] = {"token_symbol": (it.get("token") or {}).get("symbol"),
                                             "token_addr": (it.get("token") or {}).get("address_hash"),
                                             "total": it.get("total"),
                                             "from": (it.get("from") or {}).get("hash"),
                                             "to": (it.get("to") or {}).get("hash")}
                    log("BS-TRANSFERS %s page_n=%d first=%s" % (a, len(items), short(json.dumps(rec["transfer_first"]), 200)))
                else:
                    log("BS-TRANSFERS %s page_n=0" % a)
        except Exception:
            pass
        with open(OUT_JSON, "w") as f:
            json.dump(out, f)

    # ---- blockscout smart contract source for delegates + 0x63c0 ----
    for d in DELEGATES + ["0x63c0c19a282a1b52b07dd5a65b58948a07dae32b"]:
        rec = {"v2_sc": http(BS + "/api/v2/smart-contracts/" + d)}
        time.sleep(0.4)
        rec["v1_getsourcecode"] = http(BS + "/api?module=contract&action=getsourcecode&address=" + d)
        time.sleep(0.4)
        out["smart_contracts"][d] = rec
        try:
            j = json.loads(rec["v2_sc"].get("raw", "{}"))
            log("BS-SC %s name=%s verified=%s proxy=%s impl=%s compiler=%s" % (
                d, j.get("name"), j.get("is_verified"), j.get("proxy_type"), j.get("implementations"),
                j.get("compiler_version")))
            src = j.get("source_code") or ""
            if src:
                log("BS-SC %s source_len=%d snippet=%s" % (d, len(src), short(src, 400)))
        except Exception as e:
            log("BS-SC %s parse_err=%s http=%s raw=%s" % (d, e, rec["v2_sc"].get("http"),
                                                          short(rec["v2_sc"].get("raw"), 150)))
        with open(OUT_JSON, "w") as f:
            json.dump(out, f)

    # ---- eth_call balanceOf for real tokens ----
    base = "https://ethereum.publicnode.com"
    for a in ALL:
        rec = {}
        out["balanceOf"][a] = rec
        for sym, tok, dec in TOKENS:
            data = "0x70a08231" + "0" * 24 + a[2:].lower()
            rr = rpc(base, "eth_call", [{"to": tok, "data": data}, "latest"])
            val, err = rpc_result(rr)
            n = None
            if isinstance(val, str) and val.startswith("0x") and len(val) > 2:
                try:
                    n = int(val, 16)
                except Exception:
                    n = None
            rec[sym] = {"raw": val, "int": n, "human": (n / (10 ** dec)) if n is not None else None, "error": err}
            if n:
                log("BALANCEOF %s %s = %s (%s)" % (a, sym, val, rec[sym]["human"]))
            time.sleep(0.12)
        log("BALANCEOF-DONE %s %s" % (a, {k: v["human"] for k, v in rec.items() if v["int"]}))

    # ---- blockscout v1 logs: Approval events for the 5 EOAs ----
    for a in EOAS:
        pad = "0x" + "0" * 24 + a[2:].lower()
        r = http(BS + "/api?module=logs&action=getLogs&fromBlock=0&toBlock=latest&topic0=%s&topic1=%s" % (APPROVAL, pad))
        time.sleep(0.5)
        out["approvals"][a] = r
        try:
            j = json.loads(r.get("raw", "{}"))
            res = j.get("result") or []
            log("APPROVALS %s n=%d http=%s sample=%s" % (a, len(res) if isinstance(res, list) else -1,
                                                         r.get("http"), short(str(res[:2]), 200)))
        except Exception:
            log("APPROVALS %s http=%s raw=%s" % (a, r.get("http"), short(r.get("raw"), 150)))
        with open(OUT_JSON, "w") as f:
            json.dump(out, f)

    out["generated_at_end"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with open(OUT_JSON, "w") as f:
        json.dump(out, f)
    with open(SUM_TXT, "w") as f:
        f.write("\n".join(sumlines) + "\n")
    log("DONE")

if __name__ == "__main__":
    main()
