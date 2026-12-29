#!/usr/bin/env python3
"""Intent 140387 (probe 2): token balances / tx history / logs for the 5 live candidate EOAs
+ 3 EIP-7702 delegate contracts + 3 hardcoded sweep destinations.

eth.blockscout.com was Cloudflare-403'd for the runner in probe 1, so this probe adds
keyless indexers (ethplorer freekey, blockchair), extra public RPC hosts for eth_getLogs,
Sourcify v2 metadata, 4byte selector lookup, and eth_call getters on the delegates.
"""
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
    "0xcc04506d439d338bde8ebbb074f17a54b7673b95",  # 0x8a67 sweeper recipient
    "0x43b18f8fb488e30d524757d78da1438881d1aaaa",  # 0x3ae1 destination
    "0x810b0cfd3efc3006e8819a2f96225be6a228b752",  # 0x0727 destination (slot0)
]
ALL = EOAS + DELEGATES + EXTRA

LOG_HOSTS = [
    "https://eth.drpc.org",
    "https://mainnet.gateway.tenderly.co",
    "https://eth-mainnet.public.blastapi.io",
    "https://cloudflare-eth.com",
    "https://1rpc.io/eth",
    "https://eth.merkle.io",
    "https://eth.meowrpc.com",
    "https://rpc.flashbots.net",
    "https://api.securerpc.com/v1",
    "https://ethereum-rpc.publicnode.com",
]
TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
APPROVAL = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"
SELECTORS = ["0x3f707e6b", "0x4ed8de18", "0x6171d1c9", "0x8feb1b8b", "0xaffed0e0", "0xf436d5c8",
             "0xb269681d", "0xc4d66de8"]

OUT_DIR = "results-140387b"
OUT_JSON = os.path.join(OUT_DIR, "probe2_140387b.json")
SUM_TXT = os.path.join(OUT_DIR, "summary-140387b.txt")
MAX_RAW = 80000
sumlines = []
_req_id = [0]

def log(s):
    print(s, flush=True)
    sumlines.append(s)

def http(url, data=None, timeout=30, headers=None):
    h = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) deep-probe-140387b",
         "Accept": "application/json,*/*"}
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
        return {"http": e.code, "ms": int((time.time() - t0) * 1000), "raw": raw[:MAX_RAW], "raw_len": len(raw)}
    except Exception as e:
        return {"error": repr(e)[:300], "ms": int((time.time() - t0) * 1000)}

def rpc_url(base, method, params, timeout=30):
    _req_id[0] += 1
    body = json.dumps({"jsonrpc": "2.0", "method": method, "params": params, "id": _req_id[0]}).encode()
    return http(base, data=body, timeout=timeout)

def rpc_result(resp):
    raw = resp.get("raw", "") if isinstance(resp, dict) else ""
    if raw.startswith("{"):
        try:
            j = json.loads(raw)
            return j.get("result"), j.get("error")
        except Exception:
            return None, None
    return None, None

def pad(a):
    return "0x" + "0" * 24 + a[2:].lower()

def short(x, n=200):
    return (x or "")[:n].replace("\n", " ")

def ends(result):
    try:
        return [(e.get("from") or "", e.get("to") or "", e.get("value")) for e in result[:5]]
    except Exception:
        return []

def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    out = {"intent": 140387, "probe": 2,
           "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    out["rpc_hosts_logs_test"] = {}
    out["getlogs"] = {}
    out["eth_call"] = {}
    out["extra_addr"] = {}
    out["ethplorer"] = {}
    out["blockchair"] = {}
    out["sourcify"] = {}
    out["fourbyte"] = {}
    out["blockscout_retry"] = {}

    latest_block = None
    full_hosts = []
    # ---- test hosts: blockNumber + full-range getLogs on delegate 0x8a67 ----
    for base in LOG_HOSTS:
        rec = {"blockNumber": None, "getLogs_full": None, "full_ok": False}
        out["rpc_hosts_logs_test"][base] = rec
        r = rpc_url(base, "eth_blockNumber", [])
        bn, _ = rpc_result(r)
        rec["blockNumber"] = bn
        if bn is None:
            rec["blockNumber_raw"] = r
            log("LOG-HOST %s blockNumber FAIL http=%s raw=%s" % (base, r.get("http"), short(r.get("raw"), 120)))
            continue
        if latest_block is None:
            latest_block = int(bn, 16)
        rec["blockNumber"] = bn
        time.sleep(0.2)
        rr = rpc_url(base, "eth_getLogs", [{"address": DELEGATES[0], "fromBlock": "0x0", "toBlock": "latest"}], timeout=45)
        val, err = rpc_result(rr)
        rec["getLogs_full"] = {"http": rr.get("http"), "error": err, "n": len(val) if isinstance(val, list) else None,
                               "sample": (val[:3] if isinstance(val, list) else None), "raw": rr.get("raw", "")[:2000]}
        if isinstance(val, list):
            rec["full_ok"] = True
            full_hosts.append(base)
            log("LOG-HOST %s FULL-RANGE OK n=%d" % (base, len(val)))
        else:
            log("LOG-HOST %s block=%s full-range FAIL err=%s http=%s raw=%s" % (
                base, bn, short(str(err), 120), rr.get("http"), short(rr.get("raw"), 120)))
        time.sleep(0.2)

    out["full_range_hosts"] = full_hosts
    out["latest_block"] = latest_block

    # ---- topic-filtered getLogs for the 5 EOAs + address logs for delegates ----
    def getlogs_with_fallback(query, label):
        for base in (full_hosts or LOG_HOSTS[:3]):
            rr = rpc_url(base, "eth_getLogs", [query], timeout=45)
            val, err = rpc_result(rr)
            if isinstance(val, list):
                return {"host": base, "n": len(val), "logs": val[:400], "error": None,
                        "http": rr.get("http")}
            if latest_block is not None and base == (full_hosts or LOG_HOSTS[:3])[-1]:
                # windowed fallback over last 1,000,000 blocks in 5 x 200k
                logs = []
                ok = True
                for k in range(5):
                    hi = latest_block - k * 200000
                    lo = hi - 199999
                    q = dict(query)
                    q["fromBlock"] = hex(lo)
                    q["toBlock"] = hex(hi)
                    r2 = rpc_url(base, "eth_getLogs", [q], timeout=45)
                    v2, e2 = rpc_result(r2)
                    if isinstance(v2, list):
                        logs.extend(v2)
                    else:
                        ok = False
                    time.sleep(0.2)
                if ok:
                    return {"host": base, "n": len(logs), "logs": logs[:400], "error": None,
                            "windowed_last_1M": True}
        return {"host": None, "n": None, "error": "all hosts failed", "last": short(str(err), 200)}

    # delegate address logs
    for d in DELEGATES:
        res = getlogs_with_fallback({"address": d, "fromBlock": "0x0", "toBlock": "latest"}, "addr:" + d)
        out["getlogs"]["addr:" + d] = res
        log("GETLOGS addr=%s host=%s n=%s err=%s" % (d, res.get("host"), res.get("n"), short(str(res.get("error")), 100)))
        time.sleep(0.2)

    # EOA topic logs: Transfer out (topic1=addr), Transfer in (topic2=addr), Approval (topic1=addr)
    for a in EOAS:
        for label, topics in [
            ("transfer_out", [TRANSFER, pad(a)]),
            ("transfer_in", [TRANSFER, None, pad(a)]),
            ("approval_out", [APPROVAL, pad(a)]),
        ]:
            res = getlogs_with_fallback({"fromBlock": "0x0", "toBlock": "latest", "topics": topics},
                                        "%s:%s" % (label, a))
            out["getlogs"]["%s:%s" % (label, a)] = res
            # summarize tokens
            toks = {}
            try:
                for lg in (res.get("logs") or []):
                    t = (lg.get("address") or "").lower()
                    toks[t] = toks.get(t, 0) + 1
            except Exception:
                pass
            log("GETLOGS %s %s host=%s n=%s tokens=%s err=%s" % (
                label, a, res.get("host"), res.get("n"), list(toks.keys())[:12], short(str(res.get("error")), 80)))
            time.sleep(0.2)

    # ---- eth_call getters on delegates + extra address state (publicnode) ----
    base = "https://ethereum.publicnode.com"
    for d, sel, name in [
        (DELEGATES[2], "0xb269681d", "destination()"),
        (DELEGATES[1], "0xaffed0e0", "nonce()"),
        (DELEGATES[1], "0x4ed8de18", "sel_4ed8de18"),
        (DELEGATES[1], "0x3f707e6b", "sel_3f707e6b"),
    ]:
        rr = rpc_url(base, "eth_call", [{"to": d, "data": sel}, "latest"])
        val, err = rpc_result(rr)
        out["eth_call"].setdefault(d, {})[name] = {"result": val, "error": err, "http": rr.get("http")}
        log("ETHCALL %s %s -> %s err=%s" % (d, name, val, err))
        time.sleep(0.15)

    for a in EXTRA:
        rec = {}
        for m, p in [("eth_getCode", [a, "latest"]), ("eth_getBalance", [a, "latest"]),
                     ("eth_getTransactionCount", [a, "latest"])]:
            rr = rpc_url(base, m, p)
            val, err = rpc_result(rr)
            rec[m] = {"result": (val[:200] if isinstance(val, str) else val), "error": err}
            time.sleep(0.15)
        out["extra_addr"][a] = rec
        log("EXTRA %s bal=%s nonce=%s code=%s" % (a, rec["eth_getBalance"].get("result"),
            rec["eth_getTransactionCount"].get("result"), short(str(rec["eth_getCode"].get("result")), 60)))

    # ---- ethplorer freekey: getAddressInfo + getAddressHistory ----
    for a in ALL:
        info = http("https://api.ethplorer.io/getAddressInfo/%s?apiKey=freekey" % a, timeout=30)
        out["ethplorer"]["info:" + a] = info
        raw = info.get("raw", "")
        try:
            j = json.loads(raw)
            toks = j.get("tokens") or []
            tsum = [(t.get("tokenInfo", {}).get("symbol"), t.get("balance"), t.get("rawBalance"))
                    for t in toks[:30]]
            log("ETHPLORER %s ETH=%s tokens=%d %s" % (a, j.get("ETH", {}).get("balance"), len(toks), tsum[:10]))
        except Exception as e:
            log("ETHPLORER %s parse_err=%s http=%s raw=%s" % (a, e, info.get("http"), short(raw, 150)))
        time.sleep(1.2)
        hist = http("https://api.ethplorer.io/getAddressHistory/%s?apiKey=freekey&limit=100" % a, timeout=30)
        out["ethplorer"]["history:" + a] = hist
        raw = hist.get("raw", "")
        try:
            j = json.loads(raw)
            ops = j.get("operations") or []
            log("ETHPLORER-HIST %s ops=%d" % (a, len(ops)))
        except Exception as e:
            log("ETHPLORER-HIST %s parse_err=%s http=%s raw=%s" % (a, e, hist.get("http"), short(raw, 150)))
        time.sleep(1.2)

    # ---- blockchair dashboards ----
    for a in ALL:
        r = http("https://api.blockchair.com/ethereum/dashboards/address/%s?limit=50" % a, timeout=30)
        out["blockchair"][a] = r
        try:
            j = json.loads(r.get("raw", ""))
            data = (j.get("data") or {}).get(a) or {}
            addr = data.get("address") or {}
            log("BLOCKCHAIR %s balance=%s txcount=%s received=%s" % (
                a, addr.get("balance"), addr.get("transaction_count"), addr.get("received")))
        except Exception as e:
            log("BLOCKCHAIR %s parse_err=%s http=%s raw=%s" % (a, e, r.get("http"), short(r.get("raw"), 120)))
        time.sleep(1.0)

    # ---- sourcify v2 metadata for delegates ----
    for d in DELEGATES:
        r = http("https://sourcify.dev/server/v2/contract/1/%s?fields=all" % d, timeout=30)
        out["sourcify"][d] = r
        log("SOURCIFY2 %s http=%s raw=%s" % (d, r.get("http"), short(r.get("raw"), 200)))
        time.sleep(0.5)

    # ---- 4byte directory selector lookup ----
    for sel in SELECTORS:
        r = http("https://www.4byte.directory/api/v1/signatures/?hex_signature=%s" % sel, timeout=25)
        out["fourbyte"][sel] = r
        try:
            j = json.loads(r.get("raw", "{}"))
            names = [x.get("text_signature") for x in (j.get("results") or [])]
            log("FOURBYTE %s %s" % (sel, names[:5]))
        except Exception:
            log("FOURBYTE %s http=%s raw=%s" % (sel, r.get("http"), short(r.get("raw"), 100)))
        time.sleep(0.4)

    # ---- blockscout retry with browser headers (one call) ----
    rr = http("https://eth.blockscout.com/api/v2/addresses/" + EOAS[0], timeout=30)
    out["blockscout_retry"] = rr
    log("BLOCKSCOUT-RETRY http=%s raw=%s" % (rr.get("http"), short(rr.get("raw"), 120)))

    out["generated_at_end"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with open(OUT_JSON, "w") as f:
        json.dump(out, f)
    with open(SUM_TXT, "w") as f:
        f.write("\n".join(sumlines) + "\n")
    log("DONE")

if __name__ == "__main__":
    main()
