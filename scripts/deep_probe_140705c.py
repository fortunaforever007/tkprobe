#!/usr/bin/env python3
"""Intent 140705 round 3: corrected keccak, fixed sims, USDT/DM/EP log details, DisabledDelegation tx."""
import json, os, time, urllib.request, urllib.error, urllib.parse

OUT_DIR = "results-140705"
OUT_JSON = os.path.join(OUT_DIR, "probe_140705c.json")
SUM_TXT = os.path.join(OUT_DIR, "summary-140705c.txt")

A = "0x63c0c19a282a1b52b07dd5a65b58948a07dae32b"
USDT = "0xdac17f958d2ee523a2206206994597c13d831ec7"
EP = "0x0000000071727de22e5e9d8baf0edac6f37da032"
DM = "0xdb9b1e94b5b69df7e401ddbede43491141047db3"
DEPLOY = 22167034
ATTACKER = "0x0000000000000000000000000000000000001111"
XTRA = "0x18ffe0ef3ab518d59e29d672fddef0d0131578a0"
DM_TX = "0x9ee0a6acc81607ba23ea0f01aa6fd397cc8deb24a11f864a9e862793536c498a"
DEPOSIT_BLOCKS = [23220340, 24978437, 26696669]

RPC_HOSTS = ["https://cloudflare-eth.com", "https://ethereum.publicnode.com", "https://eth.drpc.org",
             "https://mainnet.gateway.tenderly.co", "https://eth-mainnet.public.blastapi.io"]
ROUTESCAN = "https://api.routescan.io/v2/network/mainnet/evm/1/etherscan/api"
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
sumlines = []; req_id = [0]; host_idx = [0]

def log(s): print(s, flush=True); sumlines.append(s)

def keccak256(data: bytes) -> bytes:
    RC = [0x0000000000000001,0x0000000000008082,0x800000000000808A,0x8000000080008000,0x000000000000808B,0x0000000080000001,0x8000000080008081,0x8000000000008009,0x000000000000008A,0x0000000000000088,0x0000000080008009,0x000000008000800A,0x000000008000808B,0x800000000000008B,0x8000000000008089,0x8000000000008003,0x8000000000008002,0x8000000000000080,0x000000000000800A,0x800000008000000A,0x8000000080008081,0x8000000000008080,0x0000000080000001,0x8000000080008008]
    ROT = [[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]]
    M = (1 << 64) - 1
    def rol(x, n): return ((x << n) | (x >> (64 - n))) & M
    rate = 136
    data = bytearray(data) + b"\x01"
    while len(data) % rate != 0: data.append(0)
    data[-1] |= 0x80
    st = [[0] * 5 for _ in range(5)]
    for off in range(0, len(data), rate):
        block = data[off:off + rate]
        for i in range(rate // 8):
            x, y = i % 5, i // 5
            st[x][y] ^= int.from_bytes(block[i*8:(i+1)*8], "little")
        for rnd in range(24):
            C = [st[x][0] ^ st[x][1] ^ st[x][2] ^ st[x][3] ^ st[x][4] for x in range(5)]
            D = [C[(x - 1) % 5] ^ rol(C[(x + 1) % 5], 1) for x in range(5)]
            for x in range(5):
                for y in range(5): st[x][y] ^= D[x]
            B = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5): B[y][(2 * x + 3 * y) % 5] = rol(st[x][y], ROT[x][y])
            for x in range(5):
                for y in range(5): st[x][y] = B[x][y] ^ ((~B[(x + 1) % 5][y]) & B[(x + 2) % 5][y])
            st[0][0] ^= RC[rnd]
    outb = bytearray()
    for i in range(4): outb += st[i % 5][i // 5].to_bytes(8, "little")
    return bytes(outb[:32])

def kh(s): return "0x" + keccak256(s.encode()).hex()
def sel(sig): return "0x" + keccak256(sig.encode())[:4].hex()
def wb(x):
    if isinstance(x, str) and x.startswith("0x"): x = int(x, 16)
    return int(x).to_bytes(32, "big")
def pad32(a): return "0x" + "0" * 24 + a[2:].lower()

def http(url, data=None, timeout=35):
    h = {"User-Agent": UA, "Accept": "application/json,*/*"}
    if data is not None: h["Content-Type"] = "application/json"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=h), timeout=timeout) as r:
            return {"http": r.status, "raw": r.read().decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        try: raw = e.read().decode("utf-8", "replace")
        except Exception: raw = ""
        return {"http": e.code, "raw": raw[:100000]}
    except Exception as e:
        return {"error": repr(e)[:250]}

def rpc(method, params, host=None, tries=2):
    last = None
    hosts = [host] if host else (RPC_HOSTS[host_idx[0] % len(RPC_HOSTS):] + RPC_HOSTS[:host_idx[0] % len(RPC_HOSTS)])
    if not host: host_idx[0] += 1
    for attempt in range(tries):
        for h in hosts:
            req_id[0] += 1
            body = json.dumps({"jsonrpc": "2.0", "id": req_id[0], "method": method, "params": params}).encode()
            r = http(h, data=body, timeout=25)
            if "raw" in r and r.get("raw", "").lstrip().startswith("{"):
                try:
                    j = json.loads(r["raw"])
                    if "result" in j: return {"host": h, "result": j["result"], "error": None}
                    last = {"host": h, "result": None, "error": j.get("error")}
                except Exception:
                    last = {"host": h, "result": None, "error": r.get("raw", "")[:200]}
            else:
                last = {"host": h, "result": None, "error": r}
        time.sleep(0.2)
    return last or {"host": None, "result": None, "error": "none"}

def rs_logs(**kw):
    p = {"module": "logs", "action": "getLogs"}
    p.update(kw)
    url = ROUTESCAN + "?" + urllib.parse.urlencode(p)
    r = http(url, timeout=35)
    try:
        j = json.loads(r.get("raw", ""))
        if isinstance(j.get("result"), list): return {"ok": True, "result": j["result"]}
        return {"ok": False, "msg": str(j.get("message"))[:150] + " | " + str(j.get("result"))[:150], "http": r.get("http")}
    except Exception:
        return {"ok": False, "msg": (r.get("raw") or str(r.get("error")))[:200], "http": r.get("http")}

out = {"intent": 140705, "round": "c"}

try:
    lb = rpc("eth_getBlockByNumber", ["latest", False])
    latest = int(lb["result"]["number"], 16) if lb.get("result") else 26733750
    out["latest"] = latest
    log("LATEST %d" % latest)

    P = pad32(A)
    t_sig = kh("Transfer(address,address,uint256)")
    a_sig = kh("Approval(address,address,uint256)")
    log("TOPICS transfer=%s approval=%s" % (t_sig, a_sig))

    # ---- corrected sims ----
    tr = sel("transfer(address,uint256)") + pad32(ATTACKER)[2:] + wb(3123 * 10**6).hex()
    trb = bytes.fromhex(tr[2:]); padb = (32 - len(trb) % 32) % 32
    single_packed = bytes.fromhex(USDT[2:]) + wb(0) + trb
    efe_cd = sel("executeFromExecutor(bytes32,bytes)") + ("00" * 32) + wb(0x40).hex() + wb(len(single_packed)).hex() + single_packed.hex() + ("00" * padb)
    ex_mode_cd = sel("execute(bytes32,bytes)") + ("00" * 32) + wb(0x40).hex() + wb(len(single_packed)).hex() + single_packed.hex() + ("00" * padb)
    ex_struct = wb(0x20) + wb(int(USDT, 16)) + wb(0) + wb(0x60) + wb(len(trb)) + trb + b"\x00" * padb
    ex_cd = sel("execute((address,uint256,bytes))") + ex_struct.hex()

    def call(to, data, frm=None):
        p = [{"to": to, "data": data}, "latest"]
        if frm: p[0]["from"] = frm
        return rpc("eth_call", p)

    calls = {}
    calls["sel_execute_struct"] = sel("execute((address,uint256,bytes))")
    calls["sel_efe"] = sel("executeFromExecutor(bytes32,bytes)")
    calls["execute_struct_from_EP"] = call(A, ex_cd, frm=EP)
    calls["execute_struct_from_self"] = call(A, ex_cd, frm=A)
    calls["execute_struct_from_attacker"] = call(A, ex_cd, frm=ATTACKER)
    calls["executeFromExecutor_packed_from_DM"] = call(A, efe_cd, frm=DM)
    calls["executeFromExecutor_packed_from_attacker"] = call(A, efe_cd, frm=ATTACKER)
    calls["execute_mode_packed_from_EP"] = call(A, ex_mode_cd, frm=EP)
    calls["execute_mode_packed_from_attacker"] = call(A, ex_mode_cd, frm=ATTACKER)
    out["calls"] = calls
    log("CALLS " + json.dumps({k: ({"r": str(v.get("result"))[:70], "e": str(v.get("error"))[:120]} if isinstance(v, dict) else v) for k, v in calls.items()})[:1400])

    # error selector names
    for n in ["UnauthorizedCallContext()", "NotEntryPointOrSelf()", "NotDelegationManager()", "NotEntryPoint()", "NotSelf()", "InvalidSignature()", "ECDSAInvalidSignature()", "InvalidEOASignature()", "InvalidERC1271Signature()", "InvalidDelegate()", "InvalidDelegator()"]:
        out.setdefault("err_selectors", {})[sel(n)] = n

    # ---- USDT logs (correct topics) ----
    usdt = {}
    r1 = rs_logs(address=USDT, topic0=t_sig, topic1=P, fromBlock=DEPLOY, toBlock=latest)
    usdt["Transfer_fromA"] = {"ok": r1["ok"], "n": len(r1.get("result", [])) if r1["ok"] else None, "msg": r1.get("msg"), "logs": r1.get("result")}
    r2 = rs_logs(address=USDT, topic0=t_sig, topic2=P, fromBlock=DEPLOY, toBlock=latest)
    usdt["Transfer_toA_topic2_only"] = {"ok": r2["ok"], "n": len(r2.get("result", [])) if r2["ok"] else None, "msg": r2.get("msg"), "logs": r2.get("result")}
    if not r2["ok"] or len(r2.get("result", [])) == 0:
        r2b = rs_logs(address=USDT, topic0=t_sig, topic0_2_opr="and", topic2=P, fromBlock=DEPLOY, toBlock=latest)
        usdt["Transfer_toA_opr"] = {"ok": r2b["ok"], "n": len(r2b.get("result", [])) if r2b["ok"] else None, "msg": r2b.get("msg"), "logs": r2b.get("result")}
    # narrow window around known deposit blocks (all USDT transfers, filter locally to/from A)
    win = []
    for b in DEPOSIT_BLOCKS:
        r = rs_logs(address=USDT, topic0=t_sig, fromBlock=b - 20, toBlock=b + 20)
        if r["ok"]:
            for lg in r["result"]:
                if len(lg.get("topics", [])) >= 3 and (lg["topics"][1].lower().endswith(A[2:]) or lg["topics"][2].lower().endswith(A[2:])):
                    win.append(lg)
        else:
            log("WIN err block %d %s" % (b, r.get("msg")))
    usdt["Transfer_to_from_A_windows"] = win
    r3 = rs_logs(address=USDT, topic0=a_sig, topic1=P, fromBlock=DEPLOY, toBlock=latest)
    usdt["Approval_ownerA"] = {"ok": r3["ok"], "n": len(r3.get("result", [])) if r3["ok"] else None, "msg": r3.get("msg"), "logs": r3.get("result")}
    out["usdt_logs"] = usdt
    log("USDT fromA=%s toA_topic2=%s toA_opr=%s win=%d approval=%s" % (
        usdt["Transfer_fromA"]["n"], usdt["Transfer_toA_topic2_only"]["n"],
        usdt.get("Transfer_toA_opr", {}).get("n"), len(win), usdt["Approval_ownerA"]["n"]))

    # ---- ALL contracts: Transfer/Approval with A in topic1 (from/owner); chunk 100k ----
    all_tr = []; all_ap = []
    chunk = 100000
    cur = DEPLOY; appr_ok = True; tr_ok = True
    while cur <= latest and (tr_ok or appr_ok):
        to = min(latest, cur + chunk - 1)
        if tr_ok:
            r = rs_logs(topic0=t_sig, topic1=P, fromBlock=cur, toBlock=to)
            if r["ok"]: all_tr.extend(r["result"])
            else: tr_ok = False; log("ALL_TR ERR at %d: %s" % (cur, r.get("msg")))
        if appr_ok:
            r = rs_logs(topic0=a_sig, topic1=P, fromBlock=cur, toBlock=to)
            if r["ok"]: all_ap.extend(r["result"])
            else: appr_ok = False; log("ALL_AP ERR at %d: %s" % (cur, r.get("msg")))
        cur = to + 1
    out["all_logs"] = {"Transfer_fromA": all_tr, "Approval_ownerA": all_ap, "tr_complete": tr_ok, "ap_complete": appr_ok}
    log("ALL Transfer_fromA n=%d complete=%s ; Approval n=%d complete=%s" % (len(all_tr), tr_ok, len(all_ap), appr_ok))

    # ---- DM DisabledDelegation tx + XTRA address ----
    dtx = rpc("eth_getTransactionByHash", [DM_TX])
    drc = rpc("eth_getTransactionReceipt", [DM_TX])
    ex = {}
    if dtx.get("result"):
        t = dtx["result"]
        ex = {"from": t.get("from"), "to": t.get("to"), "block": int(t["blockNumber"], 16),
              "input": t.get("input")[:200], "input_len": len(t.get("input", "")),
              "selector": t.get("input", "")[:10],
              "status": drc.get("result", {}).get("status") if drc.get("result") else None}
        # try decode notification: DM.disableDelegation(Delegation) selector
        ex["sel_disableDelegation"] = sel("disableDelegation((address,address,bytes32,(address,bytes,bytes)[],uint256,bytes))")
        for cand in ["disableDelegation((address,address,bytes32,(address,bytes,bytes)[],uint256,bytes))",
                     "disableDelegation((address,address,bytes32,(address,bytes,bytes)[],uint256,bytes)[])"]:
            if t.get("input", "").startswith(sel(cand)):
                ex["decoded_as"] = cand
        # tx receipt logs count
        if drc.get("result"): ex["nlogs"] = len(drc["result"].get("logs", []))
    out["dm_tx"] = ex
    log("DM_TX %s" % json.dumps(ex)[:500])

    xcode = rpc("eth_getCode", [XTRA, "latest"]).get("result")
    xt = {"code": xcode, "code_len": (len(xcode) - 2) // 2 if xcode else 0,
          "nonce": rpc("eth_getTransactionCount", [XTRA, "latest"]).get("result"),
          "eth": rpc("eth_getBalance", [XTRA, "latest"]).get("result")}
    ei = http("https://api.ethplorer.io/getAddressInfo/" + XTRA + "?apiKey=freekey", timeout=35)
    xt["ethplorer"] = (ei.get("raw") or "")[:50000]
    out["xtra"] = xt
    log("XTRA code=%s nonce=%s eth=%s" % (str(xcode)[:80], xt["nonce"], xt["eth"]))

    # ---- EP Deposited event tx ----
    ep_t1 = None
    try:
        j = json.load(open("probe_140705b.json"))
        ep_t1 = j["apilogs"]["EP_t1"]["result"][0]
    except Exception:
        pass
    if ep_t1:
        dtx2 = rpc("eth_getTransactionByHash", [ep_t1["transactionHash"]])
        epinfo = {"log": ep_t1}
        if dtx2.get("result"):
            t2 = dtx2["result"]
            epinfo["tx"] = {"from": t2.get("from"), "to": t2.get("to"), "block": int(t2["blockNumber"], 16),
                            "input": t2.get("input", "")[:200], "len": len(t2.get("input", ""))}
            epinfo["sel_depositTo"] = sel("depositTo(address)")
        out["ep_deposit"] = epinfo
        log("EP_DEPOSIT %s" % json.dumps(epinfo)[:500])

    # ---- DM domain for completeness ----
    out["dm_domain"] = {
        "getDomainHash": call(DM, sel("getDomainHash()")).get("result"),
        "eip712Domain": call(DM, sel("eip712Domain()")).get("result"),
        "DOMAIN_SEPARATOR": call(DM, sel("DOMAIN_SEPARATOR()")).get("result"),
    }
    log("DM_DOMAIN %s" % json.dumps(out["dm_domain"])[:400])

except Exception as e:
    import traceback
    log("FATAL " + traceback.format_exc()[:2000])
    out["fatal"] = traceback.format_exc()[:2000]

out["generated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
os.makedirs(OUT_DIR, exist_ok=True)
with open(OUT_JSON, "w") as f: json.dump(out, f, indent=1)
with open(SUM_TXT, "w") as f: f.write("\n".join(sumlines) + "\n")
log("DONE " + OUT_JSON)
