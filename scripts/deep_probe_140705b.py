#!/usr/bin/env python3
"""Intent 140705 round 2: logs via Blockscout/Routescan + fixed executeFromExecutor sim + DM source."""
import json, os, time, urllib.request, urllib.error, urllib.parse

OUT_DIR = "results-140705"
OUT_JSON = os.path.join(OUT_DIR, "probe_140705b.json")
SUM_TXT = os.path.join(OUT_DIR, "summary-140705b.txt")

A = "0x63c0c19a282a1b52b07dd5a65b58948a07dae32b"
B = "0x43b18f8fb488e30d524757d78da1438881d1aaaa"
USDT = "0xdac17f958d2ee523a2206206994597c13d831ec7"
EP = "0x0000000071727de22e5e9d8baf0edac6f37da032"
DM = "0xdb9b1e94b5b69df7e401ddbede43491141047db3"
DEPLOY = 22167034
DM_DEPLOY = 22166908
ATTACKER = "0x0000000000000000000000000000000000001111"

RPC_HOSTS = [
    "https://cloudflare-eth.com", "https://ethereum.publicnode.com", "https://eth.drpc.org",
    "https://mainnet.gateway.tenderly.co", "https://eth-mainnet.public.blastapi.io",
]
EXTRA_RPC = [
    "https://eth.llamarpc.com", "https://rpc.ankr.com/eth", "https://1rpc.io/eth", "https://eth.merkle.io",
    "https://rpc.flashbots.net", "https://eth.rpc.blxrbdn.com", "https://rpc.mevblocker.io",
    "https://api.securerpc.com/v1", "https://eth-mainnet.g.alchemy.com/v2/demo",
    "https://ethereum-rpc.publicnode.com",
]
API_BASES = [
    "https://eth.blockscout.com/api",
    "https://api.routescan.io/v2/network/mainnet/evm/1/etherscan/api",
    "https://api.etherscan.io/v2/api?chainid=1",
]
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
sumlines = []
req_id = [0]
host_idx = [0]

def log(s):
    print(s, flush=True); sumlines.append(s)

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

def http(url, data=None, timeout=40):
    h = {"User-Agent": UA, "Accept": "application/json,*/*"}
    if data is not None: h["Content-Type"] = "application/json"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=h), timeout=timeout) as r:
            return {"http": r.status, "raw": r.read().decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        try: raw = e.read().decode("utf-8", "replace")
        except Exception: raw = ""
        return {"http": e.code, "raw": raw[:200000]}
    except Exception as e:
        return {"error": repr(e)[:300]}

def rpc(method, params, host=None, tries=2):
    last = None
    if host: hosts = [host]
    else:
        n = len(RPC_HOSTS); start = host_idx[0] % n; host_idx[0] += 1
        hosts = RPC_HOSTS[start:] + RPC_HOSTS[:start]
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
    return last or {"host": None, "result": None, "error": "no hosts"}

def api_logs(params):
    """Try Etherscan-compatible getLogs on Blockscout/Routescan/Etherscan."""
    out = {"attempts": []}
    for base in API_BASES:
        q = dict(params); q["module"] = "logs"; q["action"] = "getLogs"
        url = base + ("&" if "?" in base else "?") + urllib.parse.urlencode(q)
        r = http(url, timeout=40)
        raw = r.get("raw", "")
        status = None; res = None; msg = None
        try:
            j = json.loads(raw)
            status = j.get("status"); msg = j.get("message")
            if isinstance(j.get("result"), list): res = j["result"]
            else: msg = (str(msg) + " | " + str(j.get("result")))[:200]
        except Exception:
            msg = ("http=%s " % r.get("http")) + (raw[:150] if raw else str(r.get("error"))[:150])
        out["attempts"].append({"base": base.split("/")[2], "status": status, "n": len(res) if isinstance(res, list) else None, "msg": str(msg)[:200]})
        if isinstance(res, list):
            out["result"] = res; out["base"] = base
            break
    if "result" not in out: out["result"] = None
    return out

out = {"intent": 140705, "round": "b"}

try:
    lb = rpc("eth_getBlockByNumber", ["latest", False])
    latest = int(lb["result"]["number"], 16) if lb.get("result") else 26733714
    out["latest_block"] = latest
    log("LATEST %d" % latest)

    # ---------- API log discovery + queries ----------
    def qblocks(fromb, **kw):
        p = {"fromBlock": fromb, "toBlock": latest}
        p.update(kw)
        return p

    t_sig = kh("Transfer(address,address,uint256)")
    a_sig = kh("Approval(address,address,uint256)")
    P = pad32(A)

    # discovery: can we get A's emitted logs?
    disc = api_logs(qblocks(DEPLOY, address=A))
    out["api_discovery"] = {"attempts": disc["attempts"], "n": len(disc["result"] or []) if disc["result"] is not None else None}
    log("API_DISCOVERY " + json.dumps(disc["attempts"])[:700])

    queries = [
        ("A_emitted", dict(address=A)),
        ("EP_t1", dict(address=EP, topic1=P)),
        ("EP_t2", dict(address=EP, topic2=P)),
        ("EP_t3", dict(address=EP, topic3=P)),
        ("DM_t1", dict(address=DM, topic1=P)),
        ("DM_t2", dict(address=DM, topic2=P)),
        ("DM_t3", dict(address=DM, topic3=P)),
        ("USDT_Transfer_fromA", dict(address=USDT, topic0=t_sig, topic1=P)),
        ("USDT_Transfer_toA", dict(address=USDT, topic0=t_sig, topic2=P)),
        ("USDT_Approval_ownerA", dict(address=USDT, topic0=a_sig, topic1=P)),
        ("ALL_Transfer_fromA", dict(topic0=t_sig, topic1=P)),
        ("ALL_Approval_ownerA", dict(topic0=a_sig, topic1=P)),
    ]
    logs = {}
    for label, kw in queries:
        frm = DM_DEPLOY if label.startswith("DM_") else DEPLOY
        r = api_logs(qblocks(frm, **kw))
        logs[label] = {"result": r["result"], "base": r.get("base"), "attempts": r["attempts"] if r["result"] is None else None}
        log("APILOG %s n=%s %s" % (label, len(r["result"]) if r["result"] is not None else None,
                                    "" if r["result"] is not None else json.dumps(r["attempts"])[:200]))
    out["apilogs"] = logs

    # ---------- Blockscout v2 token transfers / txs / internal txs ----------
    bs = {}
    for name, path in [
        ("token_transfers", "/api/v2/addresses/%s/token-transfers?type=ERC-20" % A),
        ("transactions", "/api/v2/addresses/%s/transactions" % A),
        ("internal_txs", "/api/v2/addresses/%s/internal-transactions" % A),
        ("logs", "/api/v2/addresses/%s/logs" % A),
    ]:
        r = http("https://eth.blockscout.com" + path, timeout=40)
        bs[name] = {"http": r.get("http"), "raw": (r.get("raw") or "")[:60000], "error": r.get("error")}
        log("BS_V2 %s http=%s len=%d" % (name, r.get("http"), len(r.get("raw") or "")))
    out["blockscout_v2"] = bs

    # ---------- RPC host wide eth_getLogs capability probe ----------
    cap = {}
    for h in EXTRA_RPC:
        r0 = rpc("eth_blockNumber", [], host=h)
        e = {"alive": r0.get("result") is not None, "err0": str(r0.get("error"))[:120]}
        if e["alive"]:
            r1 = rpc("eth_getLogs", [{"fromBlock": hex(DEPLOY), "toBlock": hex(latest), "address": A}], host=h)
            if r1.get("result") is not None:
                e["fullrange"] = len(r1["result"])
            else:
                e["fullrange_err"] = str(r1.get("error"))[:200]
                # try 50000-block range
                r2 = rpc("eth_getLogs", [{"fromBlock": hex(DEPLOY), "toBlock": hex(DEPLOY + 49999), "address": A}], host=h)
                e["chunk50k"] = len(r2["result"]) if r2.get("result") is not None else str(r2.get("error"))[:150]
        cap[h] = e
        log("CAP %s %s" % (h, json.dumps(e)[:300]))
    out["rpc_log_capability"] = cap

    # ---------- fixed executeFromExecutor simulation (ERC-7579 packed single) ----------
    tr = sel("transfer(address,uint256)") + pad32(ATTACKER)[2:] + wb(3123 * 10**6).hex()
    trb = bytes.fromhex(tr[2:])
    padb = (32 - len(trb) % 32) % 32
    # ERC-7579 single execution calldata = abi.encodePacked(target, value, callData)
    single_packed = bytes.fromhex(USDT[2:]) + wb(0) + trb
    efe_cd = sel("executeFromExecutor(bytes32,bytes)") + ("00" * 32) + wb(0x40).hex() + wb(len(single_packed)).hex() + single_packed.hex() + ("00" * padb)
    ex_mode_cd = sel("execute(bytes32,bytes)") + ("00" * 32) + wb(0x40).hex() + wb(len(single_packed)).hex() + single_packed.hex() + ("00" * padb)
    # struct execute (as in round 1)
    ex_struct = wb(0x20) + wb(int(USDT, 16)) + wb(0) + wb(0x60) + wb(len(trb)) + trb + b"\x00" * padb
    ex_cd = sel("execute((address,uint256,bytes))") + ex_struct.hex()

    def call(to, data, frm=None):
        p = [{"to": to, "data": data}, "latest"]
        if frm: p[0]["from"] = frm
        return rpc("eth_call", p)

    calls = {}
    calls["executeFromExecutor_packed_from_DM"] = call(A, efe_cd, frm=DM)
    calls["executeFromExecutor_packed_from_attacker"] = call(A, efe_cd, frm=ATTACKER)
    calls["execute_mode_packed_from_EP"] = call(A, ex_mode_cd, frm=EP)
    calls["execute_struct_from_EP"] = call(A, ex_cd, frm=EP)
    calls["execute_mode_packed_from_attacker"] = call(A, ex_mode_cd, frm=ATTACKER)
    out["calls2"] = calls
    log("CALLS2 " + json.dumps({k: {"r": str(v.get("result"))[:80], "e": str(v.get("error"))[:140]} for k, v in calls.items()})[:1200])

    # ---------- DM source from Sourcify ----------
    sd = http("https://sourcify.dev/server/v2/contract/1/" + DM + "?fields=all", timeout=60)
    dm = {}
    if "raw" in sd:
        try:
            jd = json.loads(sd["raw"])
            srcs = {k: v["content"] for k, v in jd.get("sources", {}).items()}
            dm = {"match": jd.get("match"),
                  "source_keys": list(srcs.keys()),
                  "sources": srcs if sum(len(v) for v in srcs.values()) < 500000 else "too_big"}
            # also ABI full
            dm["abi"] = jd.get("abi")
        except Exception as e:
            dm = {"parse_error": repr(e)[:200]}
    out["dm_sourcify"] = dm
    log("DM_SOURCES %s" % (list(dm.get("source_keys", []))[:40]))

    # ---------- ethplorer tokens for A ----------
    ei = http("https://api.ethplorer.io/getAddressInfo/" + A + "?apiKey=freekey", timeout=40)
    out["ethplorer_info"] = (ei.get("raw") or "")[:100000]
    log("ETHPLORER_INFO http=%s len=%d" % (ei.get("http"), len(ei.get("raw") or "")))

except Exception as e:
    import traceback
    log("FATAL " + traceback.format_exc()[:2000])
    out["fatal"] = traceback.format_exc()[:2000]

out["generated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
os.makedirs(OUT_DIR, exist_ok=True)
with open(OUT_JSON, "w") as f:
    json.dump(out, f, indent=1)
with open(SUM_TXT, "w") as f:
    f.write("\n".join(sumlines) + "\n")
log("DONE " + OUT_JSON)
