#!/usr/bin/env python3
"""Intent 140387 (probe 4): inspect 0x63c0c19a (delegate of sweep destination 0x43b18f8f, holds 3123 USDT)
and fetch full Sourcify sources for 0x3ae1f70c + 0x63c0c19a, dynamic view calls from their ABIs."""
import json, os, time, urllib.request, urllib.error
from datetime import datetime, timezone

OUT_DIR = "results-140387d"
OUT_JSON = os.path.join(OUT_DIR, "probe4_140387d.json")
SUM_TXT = os.path.join(OUT_DIR, "summary-140387d.txt")
MAX_RAW = 250000
sumlines = []
_req_id = [0]
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

def log(s):
    print(s, flush=True); sumlines.append(s)

def http(url, data=None, timeout=35):
    h = {"User-Agent": UA, "Accept": "application/json,*/*"}
    if data is not None: h["Content-Type"] = "application/json"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=h), timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
            return {"http": r.status, "raw": raw[:MAX_RAW], "raw_len": len(raw)}
    except urllib.error.HTTPError as e:
        try: raw = e.read().decode("utf-8", "replace")
        except Exception: raw = ""
        return {"http": e.code, "raw": raw[:MAX_RAW], "raw_len": len(raw)}
    except Exception as e:
        return {"error": repr(e)[:300]}

def rpc(method, params, timeout=25):
    _req_id[0] += 1
    body = json.dumps({"jsonrpc": "2.0", "method": method, "params": params, "id": _req_id[0]}).encode()
    return http("https://ethereum.publicnode.com", data=body, timeout=timeout)

def rpc_result(resp):
    raw = resp.get("raw", "")
    if raw.startswith("{"):
        try:
            j = json.loads(raw); return j.get("result"), j.get("error")
        except Exception: return None, None
    return None, None

def short(x, n=200): return (x or "")[:n].replace("\n", " ")

def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    out = {"intent": 140387, "probe": 4, "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    out["sourcify"] = {}
    out["rpc"] = {}
    out["ethplorer"] = {}
    out["abi_calls"] = {}

    for a in ["0x3ae1f70cf6da80955936f5599d103fcf62162d10", "0x63c0c19a282a1b52b07dd5a65b58948a07dae32b"]:
        r = http("https://sourcify.dev/server/v2/contract/1/%s?fields=all" % a)
        out["sourcify"][a] = r
        try:
            j = json.loads(r["raw"])
            log("SOURCIFY %s name=%s match=%s deployment=%s" % (
                a, j.get("name") or (j.get("compilation") or {}).get("name"),
                j.get("match"), json.dumps(j.get("deployment"))[:300]))
            srcs = (j.get("sources") or {})
            for k, v in srcs.items():
                c = (v.get("content") if isinstance(v, dict) else v) or ""
                log("SOURCE %s %s len=%d :: %s" % (a, k, len(c), short(c.replace("\n", " "), 500)))
            out["sourcify"][a + ":keys"] = list(j.keys())
        except Exception as e:
            log("SOURCIFY %s parse_err=%s http=%s raw=%s" % (a, e, r.get("http"), short(r.get("raw"), 200)))

    # eth_getCode / storage for 0x63c0c19a
    for a in ["0x63c0c19a282a1b52b07dd5a65b58948a07dae32b"]:
        rec = {}
        for m, p in [("eth_getCode", [a, "latest"]), ("eth_getBalance", [a, "latest"]),
                     ("eth_getTransactionCount", [a, "latest"])]:
            rr = rpc(m, p); val, err = rpc_result(rr)
            rec[m] = {"result": (val[:500] if isinstance(val, str) else val), "error": err}
            time.sleep(0.15)
        stor = {}
        for i in range(0, 8):
            rr = rpc("eth_getStorageAt", [a, hex(i), "latest"]); val, _ = rpc_result(rr)
            stor[hex(i)] = val
            time.sleep(0.12)
        rec["storage0_7"] = stor
        out["rpc"][a] = rec
        log("RPC %s bal=%s nonce=%s code_len=%s storage=%s" % (
            a, rec["eth_getBalance"]["result"], rec["eth_getTransactionCount"]["result"],
            len(rec["eth_getCode"]["result"] or ""), {k: v for k, v in stor.items() if v and v != "0x" + "0" * 64}))

    # dynamic zero-arg view calls from ABI of 0x63c0c19a + 0x3ae1f70c
    try:
        import itertools
        # very small keccak for selector: use the known selectors from ABI via eth_call only for zero-input functions
        # build selector with keccak256 implementation (pure python)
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
        for a in ["0x63c0c19a282a1b52b07dd5a65b58948a07dae32b", "0x3ae1f70cf6da80955936f5599d103fcf62162d10"]:
            raw = out["sourcify"][a]["raw"]
            try:
                j = json.loads(raw); abi = j.get("abi") or []
            except Exception:
                abi = []
            calls = {}
            for item in abi:
                if not isinstance(item, dict): continue
                if item.get("type") == "function" and not (item.get("inputs") or []):
                    sig = item["name"] + "()"
                    sel = "0x" + keccak256(sig.encode()).hex()[:8]
                    rr = rpc("eth_call", [{"to": a, "data": sel}, "latest"])
                    val, err = rpc_result(rr)
                    calls[sig] = {"selector": sel, "result": val, "error": err}
                    log("ABICALL %s %s (%s) -> %s err=%s" % (a, sig, sel, short(str(val), 200), err))
                    time.sleep(0.15)
            out["abi_calls"][a] = calls
    except Exception as e:
        log("ABI loop err %r" % e)

    # ethplorer for destination addresses (informational)
    for a in ["0x63c0c19a282a1b52b07dd5a65b58948a07dae32b", "0xcc04506d439d338bde8ebbb074f17a54b7673b95",
              "0x43b18f8fb488e30d524757d78da1438881d1aaaa", "0x810b0cfd3efc3006e8819a2f96225be6a228b752"]:
        r = http("https://api.ethplorer.io/getAddressInfo/%s?apiKey=freekey" % a)
        out["ethplorer"][a] = r
        log("ETHPLORER %s http=%s raw=%s" % (a, r.get("http"), short(r.get("raw"), 300)))
        time.sleep(1.5)

    out["generated_at_end"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with open(OUT_JSON, "w") as f: json.dump(out, f)
    with open(SUM_TXT, "w") as f: f.write("\n".join(sumlines) + "\n")
    log("DONE")

if __name__ == "__main__":
    main()
