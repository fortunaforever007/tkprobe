#!/usr/bin/env python3
"""Intent 140494 round 5: identify the 3 USDT depositors of A (nonce/balance/code + ethplorer history) and cross-check against the 17 candidate addresses + other known addresses."""
import json, os, time, urllib.request, urllib.error

OUT_DIR = "results-140494"
OUT_JSON = os.path.join(OUT_DIR, "probe9_140494e.json")
SUM_TXT = os.path.join(OUT_DIR, "summary-140494e.txt")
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

SENDERS = [
    "0xb6ecb531a4f500c1714e92c9bac831dfe0a14a5b",
    "0x27e177afe9a26850845674d3ab34269155b793c3",
    "0x0ebcfb87c2de40f50b93f9594002b6417dba09a7",
]
CAND = [
    "0xd9a9eb6796e81b8692392f2d93d86ffcb93521b0", "0x5bbcfb1ea0a3ae3d73e42420d002c11c91bd4f69",
    "0x5ea72db73825b6c151c2ff7129509c40dcc4ec02", "0x6c1ce305fa051a00ee873a2aeeb7448eb0f36dab",
    "0xacedf5fe5d30d440e2c07dce089ccedefce62d9a", "0xea1e59a531e387ed989a8277cf96b485a072c9b5",
    "0x1f65f23185bbcf0dc8299d2953c6dc7e46796683", "0x7017ff53e5ce4f75168becc30f36fdeed0ebe74d",
    "0x067abc270c4638869cd347530be34cbdd93d0ea1", "0xfbce3ca18556301f60de387f706787527afc23a4",
    "0xe361d104d6e5d19f9f3253ac765311cea199ac9b", "0x5f9f8420fc91e604e68c47c36db92cbd34b7c552",
    "0xfc46da4cbabdca9f903863de571e03a39d9079ad", "0x5a6472782a098230e04a891a78beee1b7d48e90c",
    "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266", "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc",
    "0x90f79bf6eb2c4f870365e785982e1f101e93b906",
]
OTHER = [
    "0xcc04506d439d338bde8ebbb074f17a54b7673b95", "0x810b0cfd3efc3006e8819a2f96225be6a228b752",
    "0x63c0c19a282a1b52b07dd5a65b58948a07dae32b", "0x43b18f8fb488e30d524757d78da1438881d1aaaa",
]

def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    out = {"intent": 140494, "round": 5, "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "senders": {}}
    for s in SENDERS:
        rec = {}
        for m in ("eth_getTransactionCount", "eth_getBalance", "eth_getCode"):
            r = rpc(m, [s, "latest"])
            rec[m] = r.get("result") if r.get("result") is not None else r.get("error")
            log("%s %s -> %s" % (m, s, str(rec[m])[:120]))
            time.sleep(0.1)
        for ep in ("getAddressInfo", "getAddressTransactions", "getAddressTokenTransfers"):
            url = "https://api.ethplorer.io/%s/%s?apiKey=freekey&limit=100" % (ep, s)
            r = http(url, timeout=30)
            raw = r.get("raw") or ""
            rec[ep] = {"http": r.get("http"), "len": len(raw), "raw": raw[:60000], "error": r.get("error")}
            log("ETHPLORER %s %s -> http=%s len=%s %s" % (ep, s[:12], r.get("http"), len(raw), raw[:200].replace("\n", " ")))
            time.sleep(0.3)
        blob = json.dumps(rec).lower()
        rec["candidate_hits"] = [c for c in CAND if c.lower() in blob]
        rec["other_known_hits"] = [c for c in OTHER if c.lower() in blob]
        log("CAND_HITS %s -> %s" % (s, rec["candidate_hits"]))
        log("OTHER_HITS %s -> %s" % (s, rec["other_known_hits"]))
        out["senders"][s] = rec
    out["candidates_checked"] = CAND
    out["other_checked"] = OTHER
    out["generated_at_end"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with open(OUT_JSON, "w") as f: json.dump(out, f)
    with open(SUM_TXT, "w") as f: f.write("\n".join(sumlines) + "\n")
    log("DONE")

if __name__ == "__main__":
    main()
