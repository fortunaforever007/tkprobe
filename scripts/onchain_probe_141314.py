#!/usr/bin/env python3
# Intent 141314 - PythLazer owner/implementation/event-log probe (Ethereum mainnet).
# Uses publicnode JSON-RPC batch via GitHub Actions runner egress; writes results back via Contents API.
import json, os, time, base64, urllib.request, urllib.parse, urllib.error

GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
REPO = os.environ.get("GITHUB_REPOSITORY", "fortunaforever007/tkprobe")
GH_API = "https://api.github.com"
OUT_DIR = "results-141314"
OUT_JSON = OUT_DIR + "/onchain_results.json"
OUT_SUMMARY = OUT_DIR + "/summary.txt"
DEADLINE_S = float(os.environ.get("PROBE_DEADLINE_S", "600"))

PYTHLAZER = "0xACeA761c27A909d4D3895128EBe6370FDE2dF481"
OWNER = "0xCcD7e24e71ba746CBc758C39CBAb11f4E0dfc46F"
IMPL = "0xa089a10d05ce37f4b99dc4f1824ba253434a779e"
SIGNER_LIVE = "0x26fb61a864c758ae9fba027a96010480658385b9"
SIGNER_B8D5 = "0xb8d50f0bae75bf6e03c104903d7c3afc4a6596da"
EXPECTED6 = [
    "0xd6fcfbcfcbec85f137aa505f283d9a0e80c8b135",
    "0xf0d8d5a7df628b065eaaa5a9680b9847d5925d72",
    "0xb50c45bf47829cf0ee5cce2f3a62ce3ddbcd3d6c",
    "0xc3785068861f7188a5ae74877223e8df8fa4b37a",
    "0x218cd6e4e6e1f2fe1e90a08bb2691b2ca14f10c0",
    "0x26fb61a864c758ae9fba027a96010480658385b9",
]
IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
ADMIN_SLOT = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
TOKENS = [
    ("WETH", "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"),
    ("USDC", "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
    ("USDT", "0xdAC17F958D2ee523a2206206994597C13D831ec7"),
    ("DAI", "0x6B175474E89094C44Da98b954EedeAC495271d0F"),
]
RPC_URLS = [
    ("ethereum-publicnode", "https://ethereum-rpc.publicnode.com"),
    ("eth-llamarpc", "https://eth.llamarpc.com"),
    ("cloudflare-eth", "https://cloudflare-eth.com"),
    ("rpc-ankr", "https://rpc.ankr.com/eth"),
    ("1rpc", "https://1rpc.io/eth"),
]
UA = "Mozilla/5.0 (compatible; artex-onchain-probe-141314)"

# ---- keccak256 (pure python, verified vs empty-string vector) ----
RS = [0x0000000000000001,0x0000000000008082,0x800000000000808A,0x8000000080008000,
0x000000000000808B,0x0000000080000001,0x8000000080008081,0x8000000000008009,
0x000000000000008A,0x0000000000000088,0x0000000080008009,0x000000008000000A,
0x000000008000808B,0x800000000000008B,0x8000000000008089,0x8000000000008003,
0x8000000000008002,0x8000000000000080,0x000000000000800A,0x800000008000000A,
0x8000000080008081,0x8000000000008080,0x0000000080000001,0x8000000080008008]
RHO = [1,3,6,10,15,21,28,36,45,55,2,14,27,41,56,8,25,43,62,18,39,61,20,44]
PILN = [10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1]
M64 = (1<<64)-1
def rol(x,n):
    n%=64
    return ((x<<n)|(x>>(64-n))) & M64 if n else x
def kf(st):
    for ir in range(24):
        bc=[st[i]^st[i+5]^st[i+10]^st[i+15]^st[i+20] for i in range(5)]
        for i in range(5):
            t=bc[(i+4)%5]^rol(bc[(i+1)%5],1)
            for j in range(0,25,5): st[j+i]^=t
        t=st[1]
        for i in range(24):
            j=PILN[i]; bc0=st[j]; st[j]=rol(t,RHO[i]); t=bc0
        for j in range(0,25,5):
            bc=[st[j+i] for i in range(5)]
            for i in range(5): st[j+i]^=(~bc[(i+1)%5])&bc[(i+2)%5]
        st[0]^=RS[ir]
    return st
def keccak256(data):
    rate=136
    data=bytearray(data); data.append(0x01)
    while len(data)%rate: data.append(0)
    data[-1]^=0x80
    st=[0]*25
    for off in range(0,len(data),rate):
        blk=data[off:off+rate]
        for i in range(17):
            st[i]^=int.from_bytes(blk[i*8:(i+1)*8],'little')
        kf(st)
    out=b''
    for i in range(4): out+=st[i].to_bytes(8,'little')
    return out
def sel(sig):
    return "0x" + keccak256(sig.encode()).hex()[:8]

SEL = {
    "owner()": sel("owner()"),
    "version()": sel("version()"),
    "getTrustedSigners()": sel("getTrustedSigners()"),
    "verification_fee()": sel("verification_fee()"),
    "proxiableUUID()": sel("proxiableUUID()"),
    "UPGRADE_INTERFACE_VERSION()": sel("UPGRADE_INTERFACE_VERSION()"),
    "getOwnerChainId()": sel("getOwnerChainId()"),
    "getOwnerEmitterAddress()": sel("getOwnerEmitterAddress()"),
    "getLastExecutedSequence()": sel("getLastExecutedSequence()"),
    "getGovernanceDataSource()": sel("getGovernanceDataSource()"),
    "getConsistencyLevel()": sel("getConsistencyLevel()"),
    "consistencyLevel()": sel("consistencyLevel()"),
    "chainId()": sel("chainId()"),
    "upgradeTo(address)": sel("upgradeTo(address)"),
    "upgradeToAndCall(address,bytes)": sel("upgradeToAndCall(address,bytes)"),
    "updateTrustedSigner(address,uint256)": sel("updateTrustedSigner(address,uint256)"),
    "withdrawFees(address)": sel("withdrawFees(address)"),
    "setVerificationFee(uint256)": sel("setVerificationFee(uint256)"),
    "transferOwnership(address)": sel("transferOwnership(address)"),
    "renounceOwnership()": sel("renounceOwnership()"),
    "execute(bytes)": sel("execute(bytes)"),
    "balanceOf(address)": sel("balanceOf(address)"),
    "getTrustedSignerExpiry(address)": sel("getTrustedSignerExpiry(address)"),
    "isValidSigner(address)": sel("isValidSigner(address)"),
}
EVENTS = {
    keccak256(s.encode()).hex(): s for s in [
        "VerificationFeeSet(uint256,uint256)",
        "RefundFailed(address,uint256)",
        "FeesWithdrawn(address,uint256)",
        "OwnershipTransferred(address,address)",
        "Upgraded(address)",
        "Initialized(uint64)",
        "TrustedSignerSet(address,uint256)",
        "TrustedSignerAdded(address,uint256)",
        "TrustedSignerRemoved(address)",
        "TrustedSignerUpdated(address,uint256)",
    ]
}

def pad(addr):
    return "0"*24 + addr[2:].lower()

def http_json(url, data=None, timeout=40):
    h = {"User-Agent": UA, "Accept": "application/json"}
    if data is not None:
        h["Content-Type"] = "application/json"
        data = json.dumps(data).encode()
    req = urllib.request.Request(url, data=data, headers=h)
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read(); status = r.status
        text = raw.decode("utf-8", "replace")
        try: body = json.loads(text)
        except Exception: body = None
        return {"http_status": status, "json": body, "text_head": text[:1200],
                "bytes": len(raw), "elapsed_ms": int((time.time()-t0)*1000)}
    except urllib.error.HTTPError as e:
        try: text = e.read().decode("utf-8", "replace")
        except Exception: text = ""
        return {"http_status": e.code, "json": None, "text_head": text[:1200],
                "elapsed_ms": int((time.time()-t0)*1000)}
    except Exception as e:
        return {"http_status": None, "error": repr(e), "elapsed_ms": int((time.time()-t0)*1000)}

_id = [0]
def nextid():
    _id[0] += 1
    return _id[0]

def rpc_batch(calls, timeout=45):
    """calls: list of (method, params, label). Tries RPC hosts in order. Returns (host, parsed list, raw_rec)."""
    body = []
    for i, (m, p, lab) in enumerate(calls):
        body.append({"jsonrpc": "2.0", "id": i+1, "method": m, "params": p})
    last = None
    for host, url in RPC_URLS:
        r = http_json(url, data=body, timeout=timeout)
        js = r.get("json")
        last = r
        if r.get("http_status") == 200 and isinstance(js, list):
            parsed = []
            for item in js:
                if not isinstance(item, dict):
                    parsed.append({"raw": item}); continue
                rid = item.get("id")
                lab = calls[rid-1][2] if isinstance(rid, int) and 1 <= rid <= len(calls) else "?"
                parsed.append({"id": rid, "label": lab, "result": item.get("result"), "error": item.get("error")})
            parsed.sort(key=lambda x: x.get("id") or 0)
            return host, parsed, {"http_status": 200, "elapsed_ms": r.get("elapsed_ms")}
    return None, None, last

def rpc_one(method, params, label):
    host, parsed, meta = rpc_batch([(method, params, label)])
    if parsed:
        return parsed[0]
    return {"label": label, "error": "no_rpc", "meta": meta}

def main():
    t0 = time.time()
    out = {"intent": 141314, "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "pythlazer": PYTHLAZER, "owner": OWNER, "impl": IMPL,
           "selectors": SEL, "events": EVENTS, "rpc_hosts_used": []}
    log = []
    def L(s):
        print(s); log.append(s)

    # 1) baseline
    h, p, meta = rpc_batch([
        ("eth_chainId", [], "eth_chainId"),
        ("eth_blockNumber", [], "eth_blockNumber"),
        ("eth_getCode", [PYTHLAZER, "latest"], "eth_getCode PythLazer"),
        ("eth_getCode", [OWNER, "latest"], "eth_getCode owner"),
        ("eth_getCode", [IMPL, "latest"], "eth_getCode impl"),
    ])
    out["baseline"] = {"host": h, "responses": p, "meta": meta}
    chainid = blocknum = None
    codes = {}
    if p:
        for x in p:
            if x["label"] == "eth_chainId": chainid = x.get("result")
            if x["label"] == "eth_blockNumber": blocknum = x.get("result")
            if x["label"].startswith("eth_getCode"):
                codes[x["label"]] = (x.get("result") or "").lower()
    latest = int(blocknum, 16) if blocknum else None
    L("BASELINE host=%s chainId=%s block=%s(%s)" % (h, chainid, blocknum, latest))
    for k, v in codes.items():
        L("CODE %s len=%d head=%s" % (k, len(v), v[:80]))
    out["latest_block"] = latest
    out["codes"] = {k: {"len": len(v), "head": v[:200]} for k, v in codes.items()}

    # 2) binary search deployment block of PythLazer
    deploy_block = None
    if latest:
        lo, hi = 0, latest
        iters = 0
        while lo < hi and iters < 40:
            iters += 1
            mid = (lo + hi) // 2
            r = rpc_one("eth_getCode", [PYTHLAZER, hex(mid)], "getCode@p%d" % mid)
            c = (r.get("result") or "0x").lower()
            if c and c != "0x":
                hi = mid
            else:
                lo = mid + 1
        deploy_block = lo
        L("DEPLOY_BLOCK binary_search iters=%d block=%s" % (iters, deploy_block))
    out["deploy_block"] = deploy_block

    # block header at deploy block
    if deploy_block is not None:
        rb = rpc_one("eth_getBlockByNumber", [hex(deploy_block), False], "block@deploy")
        bres = rb.get("result") or {}
        out["deploy_block_header"] = {"number": bres.get("number"), "timestamp": bres.get("timestamp"),
            "hash": bres.get("hash"), "parentHash": bres.get("parentHash")}
        L("DEPLOY_BLOCK_HEADER number=%s ts=%s hash=%s" % (bres.get("number"), bres.get("timestamp"), bres.get("hash")))

    # 3) eth_getLogs for PythLazer entire history
    logs_out = {"requests": [], "logs": [], "topic_counts": {}, "error": None}
    if deploy_block is not None:
        # first try full range with first host
        req = [("eth_getLogs", [{"address": PYTHLAZER,
                                   "fromBlock": hex(deploy_block), "toBlock": "latest"}], "logs_full")]
        h2, p2, meta2 = rpc_batch(req, timeout=60)
        logs_out["requests"].append({"host": h2, "range": [deploy_block, latest], "meta": meta2,
                                      "error": (p2[0].get("error") if p2 else None)})
        got = None
        if p2 and p2[0].get("error") is None and isinstance(p2[0].get("result"), list):
            got = p2[0]["result"]
        if got is None:
            # chunked fallback by 250000-block windows
            got = []
            chunk = 250000
            b = deploy_block
            while b <= latest and time.time() - t0 < DEADLINE_S:
                rb2 = rpc_batch([("eth_getLogs", [{"address": PYTHLAZER,
                                  "fromBlock": hex(b), "toBlock": hex(min(b+chunk-1, latest))}], "logs_chunk")], timeout=45)
                rp = rb2[1]
                logs_out["requests"].append({"host": rb2[0], "range": [b, min(b+chunk-1, latest)],
                                              "meta": rb2[2],
                                              "error": (rp[0].get("error") if rp else "no_rpc")})
                if rp and rp[0].get("error") is None and isinstance(rp[0].get("result"), list):
                    got.extend(rp[0]["result"])
                b += chunk
                time.sleep(0.3)
        logs_out["logs"] = got
        tc = {}
        for lg in got:
            t0p = (lg.get("topics") or ["(none)"])[0]
            tc[t0p] = tc.get(t0p, 0) + 1
        logs_out["topic_counts"] = tc
        L("LOGS total=%d topics=%s" % (len(got), json.dumps(tc)[:600]))
        # decode distinct topics
        dec = {}
        for t, c in tc.items():
            dec[t] = {"event": EVENTS.get(t, "UNKNOWN"), "count": c}
        logs_out["decoded_topics"] = dec
        L("LOGS_DECODED %s" % json.dumps(dec)[:800])
        # earliest log -> creation/init tx candidate
        if got:
            def blk(lg):
                try: return int(lg.get("blockNumber"), 16)
                except Exception: return 10**18
            earliest = sorted(got, key=blk)[0]
            logs_out["earliest_log"] = {"blockNumber": earliest.get("blockNumber"),
                "transactionHash": earliest.get("transactionHash"),
                "address": earliest.get("address"), "topics": earliest.get("topics"),
                "data": (earliest.get("data") or "")[:300]}
            L("EARLIEST_LOG block=%s tx=%s topic0=%s" % (earliest.get("blockNumber"),
                earliest.get("transactionHash"), (earliest.get("topics") or ["?"])[0]))
            txh = earliest.get("transactionHash")
            if txh:
                rtx = rpc_one("eth_getTransactionByHash", [txh], "tx@creation")
                tx = rtx.get("result") or {}
                logs_out["creation_tx"] = {"hash": tx.get("hash"), "from": tx.get("from"),
                    "to": tx.get("to"), "blockNumber": tx.get("blockNumber"),
                    "input_head": (tx.get("input") or "")[:200]}
                L("CREATION_TX from=%s to=%s block=%s hash=%s" % (tx.get("from"), tx.get("to"),
                    tx.get("blockNumber"), tx.get("hash")))
    out["logs"] = logs_out

    # 4) eth_call battery (PythLazer, owner, impl)
    calls = []
    def addcall(to, data, label):
        calls.append(("eth_call", [{"to": to, "data": data}, "latest"], label))
    # PythLazer proxy
    for k in ["owner()", "version()", "getTrustedSigners()", "verification_fee()",
              "UPGRADE_INTERFACE_VERSION()", "proxiableUUID()"]:
        addcall(PYTHLAZER, SEL[k], "PL." + k)
    addcall(PYTHLAZER, SEL["getTrustedSignerExpiry(address)"] + pad(SIGNER_LIVE), "PL.getTrustedSignerExpiry(live26fb)")
    addcall(PYTHLAZER, SEL["isValidSigner(address)"] + pad(SIGNER_LIVE), "PL.isValidSigner(live26fb)")
    addcall(PYTHLAZER, SEL["getTrustedSignerExpiry(address)"] + pad(SIGNER_B8D5), "PL.getTrustedSignerExpiry(b8d5)")
    addcall(PYTHLAZER, SEL["isValidSigner(address)"] + pad(SIGNER_B8D5), "PL.isValidSigner(b8d5)")
    for a in EXPECTED6:
        addcall(PYTHLAZER, SEL["getTrustedSignerExpiry(address)"] + pad(a), "PL.expiry(" + a + ")")
        addcall(PYTHLAZER, SEL["isValidSigner(address)"] + pad(a), "PL.isValid(" + a + ")")
    # owner (executor)
    for k in ["owner()", "getOwnerChainId()", "getOwnerEmitterAddress()", "getLastExecutedSequence()",
              "getGovernanceDataSource()", "getConsistencyLevel()", "consistencyLevel()", "chainId()",
              "UPGRADE_INTERFACE_VERSION()", "proxiableUUID()", "version()"]:
        addcall(OWNER, SEL[k], "OWNER." + k)
    # implementation
    for k in ["version()", "owner()", "proxiableUUID()", "UPGRADE_INTERFACE_VERSION()", "verification_fee()"]:
        addcall(IMPL, SEL[k], "IMPL." + k)
    # storage slots
    calls.append(("eth_getStorageAt", [PYTHLAZER, IMPL_SLOT, "latest"], "PL.storage.impl"))
    calls.append(("eth_getStorageAt", [PYTHLAZER, ADMIN_SLOT, "latest"], "PL.storage.admin"))
    calls.append(("eth_getStorageAt", [OWNER, IMPL_SLOT, "latest"], "OWNER.storage.impl"))
    calls.append(("eth_getStorageAt", [OWNER, ADMIN_SLOT, "latest"], "OWNER.storage.admin"))
    # balances/nonces
    for nm, a in (("PL", PYTHLAZER), ("OWNER", OWNER), ("IMPL", IMPL)):
        calls.append(("eth_getBalance", [a, "latest"], nm + ".ethBalance"))
        calls.append(("eth_getTransactionCount", [a, "latest"], nm + ".nonce"))
    # token balances
    for tname, taddr in TOKENS:
        for nm, a in (("PL", PYTHLAZER), ("OWNER", OWNER), ("IMPL", IMPL)):
            addcall(taddr, SEL["balanceOf(address)"] + pad(a), "TOKEN." + tname + ".balanceOf(" + nm + ")")

    L("CALLS total=%d" % len(calls))
    call_results = []
    CH = 20
    for i in range(0, len(calls), CH):
        chunk = calls[i:i+CH]
        hh, pp, mm = rpc_batch(chunk, timeout=60)
        if pp is None:
            call_results.append({"chunk": i, "host": hh, "meta": mm, "responses": None})
            L("CALLCHUNK %d FAILED host=%s meta=%s" % (i, hh, json.dumps(mm)[:200]))
            time.sleep(0.5)
            continue
        call_results.extend(pp)
        for x in pp:
            r = x.get("result")
            if r is None: r = "ERR:" + json.dumps(x.get("error"))[:120]
            L("CALL %s => %s" % (x.get("label"), str(r)[:180]))
        time.sleep(0.25)
    out["eth_calls"] = call_results

    # 5) selector presence in owner/impl code
    def sel_scan(code_hex, name):
        res = {}
        c = code_hex[2:] if code_hex.startswith("0x") else code_hex
        for k in ["upgradeTo(address)", "upgradeToAndCall(address,bytes)", "updateTrustedSigner(address,uint256)",
                  "withdrawFees(address)", "setVerificationFee(uint256)", "transferOwnership(address)",
                  "renounceOwnership()", "owner()", "execute(bytes)", "getOwnerChainId()",
                  "getOwnerEmitterAddress()", "getGovernanceDataSource()", "getConsistencyLevel()",
                  "chainId()", "proxiableUUID()", "UPGRADE_INTERFACE_VERSION()"]:
            s = SEL[k][2:]
            # count PUSH4 occurrences ("63"+selector) and bare selector occurrences
            res[k] = {"push4": c.count("63" + s), "bare": c.count(s)}
        return res
    out["selector_scan_owner"] = sel_scan(codes.get("eth_getCode owner", ""), "owner")
    out["selector_scan_impl"] = sel_scan(codes.get("eth_getCode impl", ""), "impl")
    out["selector_scan_pythlazer"] = sel_scan(codes.get("eth_getCode PythLazer", ""), "pythlazer")
    L("SELSCAN_OWNER %s" % json.dumps(out["selector_scan_owner"])[:600])
    L("SELSCAN_IMPL %s" % json.dumps(out["selector_scan_impl"])[:600])

    # write back
    out["log_tail"] = log[-80:]
    out["duration_s"] = round(time.time() - t0, 1)
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(OUT_JSON, "w") as f:
        json.dump(out, f, indent=1)
    with open(OUT_SUMMARY, "w") as f:
        f.write("\n".join(log) + "\n")
    gh_put(OUT_JSON, json.dumps(out, indent=1).encode(), "onchain probe 141314 results " + time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    gh_put(OUT_SUMMARY, ("\n".join(log) + "\n").encode(), "onchain probe 141314 summary " + time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    L("DONE duration_s=%.1f" % (time.time() - t0))

def gh_headers():
    h = {"Accept": "application/vnd.github+json",
         "User-Agent": "artex-onchain-probe-141314",
         "X-GitHub-Api-Version": "2022-11-28"}
    if GITHUB_TOKEN: h["Authorization"] = "Bearer " + GITHUB_TOKEN
    return h

def gh_put(path, data_bytes, message):
    url = GH_API + "/repos/" + REPO + "/contents/" + path
    sha = None
    req = urllib.request.Request(url, headers=gh_headers())
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            meta = json.loads(r.read()); sha = meta.get("sha")
    except urllib.error.HTTPError as e:
        if e.code != 404: print("GH_GET %s -> %s" % (path, e.code))
    except Exception as e:
        print("GH_GET %s -> %r" % (path, e))
    payload = {"message": message, "content": base64.b64encode(data_bytes).decode(), "branch": "main"}
    if sha: payload["sha"] = sha
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers=dict(gh_headers(), **{"Content-Type": "application/json"}), method="PUT")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            body = json.loads(r.read())
            print("GH_PUT %s -> %s sha=%s" % (path, r.status, (body.get("content") or {}).get("sha")))
            return r.status
    except urllib.error.HTTPError as e:
        print("GH_PUT %s FAILED %s %s" % (path, e.code, e.read().decode("utf-8", "replace")[:400]))
        return e.code
    except Exception as e:
        print("GH_PUT %s ERR %r" % (path, e)); return None

if __name__ == "__main__":
    main()
