#!/usr/bin/env python3
"""Intent 140705: full on-chain state of the 3123-USDT smart account A=0x63c0c19a...
Owner/signer identity + key material hunt."""
import json, os, time, urllib.request, urllib.error

OUT_DIR = "results-140705"
OUT_JSON = os.path.join(OUT_DIR, "probe_140705.json")
SUM_TXT = os.path.join(OUT_DIR, "summary-140705.txt")

A = "0x63c0c19a282a1b52b07dd5a65b58948a07dae32b"
B = "0x43b18f8fb488e30d524757d78da1438881d1aaaa"
USDT = "0xdac17f958d2ee523a2206206994597c13d831ec7"
EP = "0x0000000071727de22e5e9d8baf0edac6f37da032"
DM = "0xdb9b1e94b5b69df7e401ddbede43491141047db3"
CREATE2_PROXY = "0x4e59b44847b379578588920ca78fbf26c0b4956c"
CREATE_TX = "0xa5626441a9b3893e9d118160c593491647b875c02b3b6336e40fd1d1c68f2b57"
DEPLOYER = "0xb0403b32f54d0bd752113f4009e8b534c6669f44"
DEPOSITORS = [
    "0xb6ecb531a4f500c1714e92c9bac831dfe0a14a5b",
    "0x27e177afe9a26850845674d3ab34269155b793c3",
    "0x0ebcfb87c2de40f50b93f9594002b6417dba09a7",
]
ATTACKER = "0x0000000000000000000000000000000000001111"
A_DEPLOY_BLOCK = 22167034

RPC_HOSTS = [
    "https://cloudflare-eth.com",
    "https://ethereum.publicnode.com",
    "https://eth.drpc.org",
    "https://mainnet.gateway.tenderly.co",
    "https://eth-mainnet.public.blastapi.io",
]
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
sumlines = []
req_id = [0]
host_idx = [0]

def log(s):
    print(s, flush=True); sumlines.append(s)

def keccak256(data: bytes) -> bytes:
    RC = [0x0000000000000001,0x0000000000008082,0x800000000000808A,0x8000000080008000,0x000000000000808B,0x0000000080000001,0x8000000080008081,0x8000000000008009,0x000000000000008A,0x0000000000000088,0x0000000080008009,0x000000008000000A,0x000000008000808B,0x800000000000008B,0x8000000000008089,0x8000000000008003,0x8000000000008002,0x8000000000000080,0x000000000000800A,0x800000008000000A,0x8000000080008081,0x8000000000008080,0x0000000080000001,0x8000000080008008]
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
    for i in range(4):
        outb += st[i % 5][i // 5].to_bytes(8, "little")
    return bytes(outb[:32])

def kh(s): return "0x" + keccak256(s.encode()).hex()
def sel(sig): return "0x" + keccak256(sig.encode())[:4].hex()
def wb(x):
    if isinstance(x, str) and x.startswith("0x"): x = int(x, 16)
    return int(x).to_bytes(32, "big")
def waddr(a): return wb(int(a, 16))
def pad32(a): return "0x" + "0" * 24 + a[2:].lower()

def http(url, data=None, timeout=45):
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

def rpc(method, params, host=None, tries=3):
    last = None
    if host:
        hosts = [host]
    else:
        n = len(RPC_HOSTS)
        start = host_idx[0] % n
        host_idx[0] += 1
        hosts = RPC_HOSTS[start:] + RPC_HOSTS[:start]
    for attempt in range(tries):
        for h in hosts:
            req_id[0] += 1
            body = json.dumps({"jsonrpc": "2.0", "id": req_id[0], "method": method, "params": params}).encode()
            r = http(h, data=body, timeout=30)
            if "raw" in r and r.get("raw", "").lstrip().startswith("{"):
                try:
                    j = json.loads(r["raw"])
                    if "result" in j: return {"host": h, "result": j["result"], "error": None}
                    last = {"host": h, "result": None, "error": j.get("error")}
                except Exception:
                    last = {"host": h, "result": None, "error": r.get("raw", "")[:250]}
            else:
                last = {"host": h, "result": None, "error": r}
        time.sleep(0.3)
    return last or {"host": None, "result": None, "error": "no hosts"}

def getlogs_chunked(address, topics, start, end, label, chunk=200000):
    out = []
    cur = start; ch = chunk; errs = 0
    while cur <= end:
        to = min(end, cur + ch - 1)
        f = {"fromBlock": hex(cur), "toBlock": hex(to), "topics": topics}
        if address: f["address"] = address
        r = rpc("eth_getLogs", [f])
        if r.get("result") is not None:
            n = len(r["result"]); out.extend(r["result"])
            if n or True: log(f"LOGS {label} {cur}-{to} n={n}")
            cur = to + 1
        else:
            e = json.dumps(r.get("error"))[:200]
            low = e.lower()
            sh = any(x in low for x in ["range", "limit", "exceed", "too many", "more than", "query returned", "block span", "-32005"])
            if sh and ch > 20000:
                ch = max(10000, ch // 2)
                log(f"LOGS {label} shrink chunk -> {ch} ({e[:120]})")
                continue
            errs += 1
            log(f"LOGS {label} ERR {cur}-{to}: {e}")
            if errs > 4: break
            time.sleep(0.4)
    return out

out = {"intent": 140705, "A": A, "B": B, "EP": EP, "DM": DM, "USDT": USDT}

try:
    lb = rpc("eth_getBlockByNumber", ["latest", False])
    latest = int(lb["result"]["number"], 16) if lb.get("result") else 26700000
    out["latest_block"] = latest
    log(f"LATEST block={latest} host={lb.get('host')}")

    # ---------- 1. creation/deployment tx ----------
    tx = rpc("eth_getTransactionByHash", [CREATE_TX])
    rc = rpc("eth_getTransactionReceipt", [CREATE_TX])
    ctx = {"tx": tx.get("result"), "receipt": rc.get("result")}
    if tx.get("result"):
        t = tx["result"]
        inp = t.get("input", "")
        data = bytes.fromhex(inp[2:]) if inp.startswith("0x") else b""
        salt = data[:32]; initcode = data[32:]
        ctx["decoded"] = {
            "from": t.get("from"), "to": t.get("to"), "blockNumber": int(t["blockNumber"], 16),
            "nonce": int(t["nonce"], 16), "value": t["value"], "gas": int(t["gas"], 16),
            "input_len_bytes": len(data), "salt": "0x" + salt.hex(),
            "initcode_len": len(initcode),
            "initcode_keccak": "0x" + keccak256(initcode).hex(),
            "tail_64bytes": "0x" + initcode[-64:].hex(),
            "tail_is_abi_encode_DM_EP": initcode[-64:] == (int(DM, 16).to_bytes(32, "big") + int(EP, 16).to_bytes(32, "big")),
        }
        if t.get("to", "").lower() == CREATE2_PROXY:
            h = keccak256(b"\xff" + bytes.fromhex(CREATE2_PROXY[2:]) + salt + keccak256(initcode))
            ctx["decoded"]["create2_derived_addr"] = "0x" + h[12:].hex()
            ctx["decoded"]["create2_matches_A"] = ("0x" + h[12:].hex()).lower() == A
        ctx["decoded"]["tx_status"] = rc["result"].get("status") if rc.get("result") else None
        if rc.get("result"):
            ctx["receipt_logs"] = rc["result"].get("logs", [])
            ctx["receipt_gasUsed"] = rc["result"].get("gasUsed")
            ctx["receipt_block"] = int(rc["result"]["blockNumber"], 16)
        log("CREATION_TX from=%s to=%s block=%s input_len=%d salt=%s create2_match=%s status=%s" % (
            t.get("from"), t.get("to"), ctx["decoded"]["blockNumber"], len(data),
            ctx["decoded"]["salt"], ctx["decoded"].get("create2_matches_A"), ctx["decoded"]["tx_status"]))
    else:
        log("CREATION_TX ERR %s" % str(tx.get("error"))[:200])
    out["creationTx"] = ctx

    # ---------- 2. code + immutables ----------
    code = rpc("eth_getCode", [A, "latest"])
    c = code.get("result") or "0x"
    out["code"] = {"len_hex": len(c), "len_bytes": (len(c) - 2) // 2,
                   "keccak": "0x" + keccak256(bytes.fromhex(c[2:])).hex() if len(c) > 2 else None,
                   "prefix": c[:42]}
    log(f"CODE A len_bytes={(len(c)-2)//2} keccak={out['code']['keccak']}")
    cb = rpc("eth_getCode", [B, "latest"]).get("result")
    out["code_B"] = cb
    log(f"CODE B={cb}")

    def call(to, data, frm=None, block="latest"):
        p = [{"to": to, "data": data}, block]
        if frm: p[0]["from"] = frm
        return rpc("eth_call", p)

    imm = {}
    for name, sg in [("entryPoint", "entryPoint()"), ("delegationManager", "delegationManager()"),
                     ("NAME", "NAME()"), ("VERSION", "VERSION()"), ("getDomainHash", "getDomainHash()")]:
        r = call(A, sel(sg))
        imm[name] = r.get("result") if r.get("result") is not None else {"error": r.get("error")}
    out["immutables_onchain"] = imm
    log("IMMUTABLES " + json.dumps(imm)[:600])

    # ---------- 3. storage ----------
    st = {"slots_0_127_nonzero": {}, "eip1967": {}, "eip1822": {}, "erc7201": {}, "debug": None}
    for i in range(128):
        r = rpc("eth_getStorageAt", [A, hex(i), "latest"])
        v = r.get("result")
        if v and int(v, 16) != 0: st["slots_0_127_nonzero"][str(i)] = v
        if i % 32 == 0: time.sleep(0.02)
    log(f"STORAGE slots0-127 nonzero={st['slots_0_127_nonzero']}")
    eip1967 = {
        "impl": "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
        "admin": "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103",
        "beacon": "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50",
    }
    for k, slot in eip1967.items():
        r = rpc("eth_getStorageAt", [A, slot, "latest"])
        st["eip1967"][k] = r.get("result")
    p1822 = "0x" + keccak256(b"PROXIABLE").hex()
    p1822 = "0x" + (int.from_bytes(bytes.fromhex(p1822[2:]), "big") - 1).to_bytes(32, "big").hex()
    st["eip1822"]["proxiable"] = rpc("eth_getStorageAt", [A, p1822, "latest"]).get("result")
    ns_list = [
        "openzeppelin.storage.EIP712", "openzeppelin.storage.Account", "openzeppelin.storage.ERC20",
        "erc4337.storage.Account", "erc7579.storage.Account",
        "delegation.storage.Delegator", "metamask.delegation.storage", "eip7702.storage.Delegator",
        "EIP7702StatelessDeleGator", "eip7702.stateless.delegator", "delegation.framework",
        "metaMask.delegation", "delegator.storage", "erc7201.storage.Delegator",
    ]
    for ns in ns_list:
        h = keccak256(ns.encode())
        x = (int.from_bytes(h, "big") - 1) % (1 << 256)
        slot = "0x" + (int.from_bytes(keccak256(x.to_bytes(32, "big")), "big") & ~0xff).to_bytes(32, "big").hex()
        r = rpc("eth_getStorageAt", [A, slot, "latest"])
        st["erc7201"][ns] = {"slot": slot, "value": r.get("result")}
    log("STORAGE eip1967=%s" % json.dumps(st["eip1967"]))
    log("STORAGE erc7201 nonzero=%s" % {k: v["value"] for k, v in st["erc7201"].items() if v["value"] and int(v["value"], 16) != 0})
    if lb.get("result"):
        bh = lb["result"]["hash"]
        for h in RPC_HOSTS[:3]:
            r = rpc("debug_storageRangeAt", [bh, 0, A, "0x" + "00" * 32, 100], host=h)
            if r.get("result") is not None:
                st["debug"] = {"host": h, "result": r["result"]}
                break
            else:
                st["debug"] = {"host": h, "error": str(r.get("error"))[:200]}
        log("STORAGE debug_storageRangeAt=%s" % json.dumps(st["debug"])[:400])
    out["storage"] = st

    # ---------- 4. balances / nonce / EP state ----------
    bal = {}
    bal["eth_A"] = rpc("eth_getBalance", [A, "latest"]).get("result")
    bal["eth_B"] = rpc("eth_getBalance", [B, "latest"]).get("result")
    bal["nonce_A"] = rpc("eth_getTransactionCount", [A, "latest"]).get("result")
    bal["usdt_balanceOf_A"] = call(USDT, sel("balanceOf(address)") + pad32(A)[2:]).get("result")
    bal["ep_getNonce_A"] = call(EP, sel("getNonce(address,uint192)") + A[2:].rjust(64, "0") + "0" * 64).get("result")
    bal["ep_balanceOf_A"] = call(EP, sel("balanceOf(address)") + pad32(A)[2:]).get("result")
    bal["A_getNonce_view"] = call(A, sel("getNonce()")).get("result")
    out["balances"] = bal
    log("BALANCES " + json.dumps(bal)[:600])

    # ---------- 5. authority eth_call matrix ----------
    tr = sel("transfer(address,uint256)") + pad32(ATTACKER)[2:] + wb(3123 * 10**6).hex()
    trb = bytes.fromhex(tr[2:])
    padlen = (32 - len(trb) % 32) % 32
    ex_struct = wb(0x20) + waddr(USDT) + wb(0) + wb(0x60) + wb(len(trb)) + trb + b"\x00" * padlen
    ex_cd = sel("execute((address,uint256,bytes))") + ex_struct.hex()
    exdata = waddr(USDT) + wb(0) + wb(0x60) + wb(len(trb)) + trb + b"\x00" * padlen
    efe_cd = sel("executeFromExecutor(bytes32,bytes)") + ("00" * 32) + wb(0x40).hex() + wb(len(exdata)).hex() + exdata.hex()
    calls = {}
    calls["execute_from_EP"] = call(A, ex_cd, frm=EP)
    calls["execute_from_self"] = call(A, ex_cd, frm=A)
    calls["execute_from_attacker"] = call(A, ex_cd, frm=ATTACKER)
    calls["executeFromExecutor_from_DM"] = call(A, efe_cd, frm=DM)
    calls["executeFromExecutor_from_attacker"] = call(A, efe_cd, frm=ATTACKER)
    isig_cd = sel("isValidSignature(bytes32,bytes)") + wb(0x1234).hex() + wb(0x40).hex() + wb(65).hex() + ("11" * 65) + "00" * ((32 - 65 % 32) % 32)
    calls["isValidSignature_on_A_from_EP"] = call(A, isig_cd, frm=EP)
    calls["isValidSignature_on_A_from_attacker"] = call(A, isig_cd, frm=ATTACKER)
    calls["supportsInterface_on_A"] = call(A, sel("supportsInterface(bytes4)") + "ffffffff" + "0" * 56)
    calls["supportsInterface_on_B"] = call(B, sel("supportsInterface(bytes4)") + "ffffffff" + "0" * 56)
    out["calls"] = calls
    log("CALLS " + json.dumps({k: {"result": str(v.get("result"))[:80], "error": str(v.get("error"))[:120]} for k, v in calls.items()})[:1200])

    # ---------- 6. logs ----------
    logs = {}
    logs["A_emitted"] = getlogs_chunked(A, [], A_DEPLOY_BLOCK, latest, "A_emitted")
    for pos in (1, 2, 3):
        topics = [None] * pos + [pad32(A)]
        logs[f"EP_padA_topic{pos}"] = getlogs_chunked(EP, topics, A_DEPLOY_BLOCK, latest, f"EP_padA_t{pos}")
    t_sig = kh("Transfer(address,address,uint256)")
    a_sig = kh("Approval(address,address,uint256)")
    logs["USDT_Transfer_fromA"] = getlogs_chunked(USDT, [t_sig, pad32(A)], A_DEPLOY_BLOCK, latest, "USDT_tr_fromA")
    logs["USDT_Transfer_toA"] = getlogs_chunked(USDT, [t_sig, None, pad32(A)], A_DEPLOY_BLOCK, latest, "USDT_tr_toA")
    logs["USDT_Approval_ownerA"] = getlogs_chunked(USDT, [a_sig, pad32(A)], A_DEPLOY_BLOCK, latest, "USDT_appr_ownerA")
    logs["ALL_Transfer_fromA"] = getlogs_chunked(None, [t_sig, pad32(A)], A_DEPLOY_BLOCK, latest, "ALL_tr_fromA")
    logs["ALL_Approval_ownerA"] = getlogs_chunked(None, [a_sig, pad32(A)], A_DEPLOY_BLOCK, latest, "ALL_appr_ownerA")
    out["logs"] = logs

    # ---------- 7. Sourcify A (fresh) + secret scan + DM ----------
    sc = {}
    sa = http("https://sourcify.dev/server/v2/contract/1/" + A + "?fields=all", timeout=60)
    if "raw" in sa and sa["raw"].lstrip().startswith("{"):
        try:
            ja = json.loads(sa["raw"])
            rk = "0x" + keccak256(bytes.fromhex(ja["runtimeBytecode"]["onchainBytecode"][2:])).hex()
            sc["A"] = {"match": ja.get("match"), "verifiedAt": ja.get("verifiedAt"),
                       "compiler": ja.get("compilation", {}).get("compilerVersion"),
                       "runtime_onchain_keccak": rk,
                       "runtime_keccak_matches_chain": rk == out["code"]["keccak"],
                       "immutables": ja["runtimeBytecode"].get("transformationValues", {}).get("immutables"),
                       "constructorArguments": ja["creationBytecode"].get("transformationValues", {}).get("constructorArguments"),
                       "storageLayout_vars": [(v.get("label"), v.get("slot"), v.get("type")) for v in ja.get("storageLayout", {}).get("storage", [])],
                       "deployment": ja.get("deployment")}
            text = json.dumps(ja.get("sources", {})) + json.dumps(ja.get("metadata", {}))
            import re
            hits = {}
            for kw in ["private key", "privatekey", "secret", "keystore", "mnemonic", "seed phrase", "signer", "owner"]:
                ms = [m.start() for m in re.finditer(kw, text, re.I)]
                if ms: hits[kw] = [text[max(0, i - 60):i + 80].replace("\n", " ")[:160] for i in ms[:6]]
            sc["A"]["keyword_hits"] = hits
            sc["A"]["addr_literals_in_sources"] = sorted(set(re.findall(r"0x[0-9a-fA-F]{40}\b", json.dumps(ja.get("sources", {})))))
            hex64 = sorted(set(re.findall(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])", json.dumps(ja.get("sources", {})))))
            sc["A"]["hex64_in_sources"] = hex64[:40]
        except Exception as e:
            sc["A"] = {"parse_error": repr(e)[:200], "http": sa.get("http")}
    else:
        sc["A"] = {"http": sa.get("http"), "error": str(sa.get("error"))[:200]}
    sd = http("https://sourcify.dev/server/v2/contract/1/" + DM + "?fields=all", timeout=60)
    dm_deploy_block = 19000000
    if "raw" in sd and sd["raw"].lstrip().startswith("{"):
        try:
            jd = json.loads(sd["raw"])
            evs = []
            for e in jd.get("abi", []):
                if e.get("type") == "event":
                    evs.append({"name": e.get("name"), "inputs": [(x.get("name"), x.get("type"), x.get("indexed")) for x in e.get("inputs", [])]})
            sc["DM"] = {"match": jd.get("match"), "name": jd.get("compilation", {}).get("name"),
                        "compiler": jd.get("compilation", {}).get("compilerVersion"),
                        "deployment": jd.get("deployment"),
                        "events": evs,
                        "storageLayout_vars": [(v.get("label"), v.get("slot"), v.get("type")) for v in jd.get("storageLayout", {}).get("storage", [])][:60]}
            dm_deploy_block = int(jd.get("deployment", {}).get("blockNumber") or 19000000)
        except Exception as e:
            sc["DM"] = {"parse_error": repr(e)[:200]}
    else:
        sc["DM"] = {"http": sd.get("http"), "error": str(sd.get("error"))[:200]}
    out["sourcify"] = sc
    log("SOURCIFY A match=%s keccak_match=%s imm=%s" % (sc["A"].get("match"), sc["A"].get("runtime_keccak_matches_chain"), str(sc["A"].get("immutables"))[:300]))
    log("SOURCIFY DM match=%s deploy=%s events=%s" % (sc["DM"].get("match"), str(sc["DM"].get("deployment"))[:120], [e["name"] for e in sc["DM"].get("events", [])]))

    logs["DM_padA_topic1"] = getlogs_chunked(DM, [None, pad32(A)], dm_deploy_block, latest, "DM_padA_t1")
    logs["DM_padA_topic2"] = getlogs_chunked(DM, [None, None, pad32(A)], dm_deploy_block, latest, "DM_padA_t2")
    logs["DM_padA_topic3"] = getlogs_chunked(DM, [None, None, None, pad32(A)], dm_deploy_block, latest, "DM_padA_t3")

    # ---------- 8. EIP-7702 delegators / related code ----------
    e772 = {}
    for a in [B] + DEPOSITORS + [DEPLOYER]:
        cc = rpc("eth_getCode", [a, "latest"]).get("result")
        e772[a] = {"code": cc, "code_len": (len(cc) - 2) // 2 if cc else 0,
                   "is_7702_to_A": bool(cc and cc.lower().startswith("0xef0100" + A[2:].lower())),
                   "nonce": rpc("eth_getTransactionCount", [a, "latest"]).get("result"),
                   "eth": rpc("eth_getBalance", [a, "latest"]).get("result")}
    out["eip7702"] = e772
    log("EIP7702 " + json.dumps({k: (v["code"][:30] if v["code"] else v["code"], v["is_7702_to_A"]) for k, v in e772.items()})[:800])

    # ---------- 9. ethplorer A transactions/tokens ----------
    ep1 = http("https://api.ethplorer.io/getAddressTransactions/" + A + "?apiKey=freekey&limit=1000")
    ep2 = http("https://api.ethplorer.io/getAddressInfo/" + A + "?apiKey=freekey")
    out["ethplorer"] = {"transactions": ep1.get("raw", "")[:120000], "info": ep2.get("raw", "")[:120000], "http": ep1.get("http")}
    log("ETHPLORER tx http=%s info http=%s" % (ep1.get("http"), ep2.get("http")))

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
log("DONE wrote " + OUT_JSON)
