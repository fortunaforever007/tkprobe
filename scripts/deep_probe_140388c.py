#!/usr/bin/env python3
"""Intent 140388 round c: Blast C-chain (chainid 81457) retry over extra public hosts,
with full error capture and next 4 calls for every address on the first healthy host."""
import json, os, time, urllib.request, urllib.error, socket
from datetime import datetime, timezone

OUT_DIR = "results-140388c"
OUT_JSON = os.path.join(OUT_DIR, "blast_140388c.json")
SUM_TXT = os.path.join(OUT_DIR, "summary-140388c.txt")

ADDRESSES = [
    "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
    "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc",
    "0x90f79bf6eb2c4f870365e785982e1f101e93b906",
    "0x067abc270c4638869cd347530be34cbdd93d0ea1",
    "0xfbce3ca18556301f60de387f706787527afc23a4",
    "0x5f9f8420fc91e604e68c47c36db92cbd34b7c552",
    "0xfc46da4cbabdca9f903863de571e03a39d9079ad",
    "0x5a6472782a098230e04a891a78beee1b7d48e90c",
    "0xe361d104d6e5d19f9f3253ac765311cea199ac9b",
    "0xd9a9eb6796e81b8692392f2d93d86ffcb93521b0",
    "0x5bbcfb1ea0a3ae3d73e42420d002c11c91bd4f69",
    "0x5ea72db73825b6c151c2ff7129509c40dcc4ec02",
    "0x6c1ce305fa051a00ee873a2aeeb7448eb0f36dab",
    "0xacedf5fe5d30d440e2c07dce089ccedefce62d9a",
    "0xea1e59a531e387ed989a8277cf96b485a072c9b5",
    "0x1f65f23185bbcf0dc8299d2953c6dc7e46796683",
    "0x7017ff53e5ce4f75168becc30f36fdeed0ebe74d",
]

HOSTS = [
    "https://rpc.blast.io",
    "https://blast.gateway.tenderly.co",
    "https://blast-mainnet.gateway.tenderly.co",
    "https://blast-mainnet.g.alchemy.com/v2/demo",
    "https://rpc.ankr.com/blast",
    "https://blast.blockpi.network/v1/rpc/public",
    "https://blast.api.onfinality.io/public",
    "https://blast-mainnet.public.blastapi.io",
    "https://blast.llamarpc.com",
    "https://blast.drpc.org",
]
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
sumlines = []; _id=[0]
def log(s):
    print(s, flush=True); sumlines.append(s)

def post_json(url, payload, timeout=20):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers={
        "User-Agent": UA, "Content-Type": "application/json", "Accept": "application/json"})
    t0=time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return {"http": r.status, "raw": r.read().decode("utf-8","replace"), "ms": int((time.time()-t0)*1000)}
    except urllib.error.HTTPError as e:
        try: raw=e.read().decode("utf-8","replace")
        except Exception: raw=""
        return {"http": e.code, "raw": raw, "error": "HTTPError", "ms": int((time.time()-t0)*1000)}
    except Exception as e:
        return {"http": None, "raw": "", "error": repr(e)[:300], "ms": int((time.time()-t0)*1000)}

def call(url, method, params):
    _id[0]+=1
    return post_json(url, {"jsonrpc":"2.0","method":method,"params":params,"id":_id[0]})

def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    out={"intent":140388,"round":"c","generated_at":datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
         "hosts":{}, "host_used":None, "results":{}}
    active=None
    for h in HOSTS:
        r=call(h,"eth_blockNumber",[])
        bn=None; bi=0
        try:
            j=json.loads(r["raw"]); bn=j.get("result")
            if isinstance(bn,str) and bn.startswith("0x"): bi=int(bn,16)
        except Exception: pass
        rec={"http":r.get("http"),"raw":r.get("raw","")[:300],"error":r.get("error"),"ms":r.get("ms"),"block":bn}
        out["hosts"][h]=rec
        log("BLOCK %s http=%s block=%s ms=%s err=%s raw=%s" % (h, r.get("http"), bn, r.get("ms"), r.get("error"), str(r.get("raw"))[:100]))
        if bi>0 and active is None:
            active=h; out["host_used"]=h; out["block_number"]=bn
            break
        time.sleep(0.3)
    if not active:
        log("BLAST-UNAVAILABLE")
        json.dump(out, open(OUT_JSON,"w"), indent=1)
        open(SUM_TXT,"w").write("\n".join(sumlines)+"\n")
        return
    r=call(active,"eth_chainId",[])
    out["chainId"]={"raw":r.get("raw","")[:200]}
    log("CHAINID %s %s" % (active, r.get("raw","")[:120]))
    for a in ADDRESSES:
        rec={}
        for meth in ["eth_getBalance","eth_getTransactionCount","eth_getCode"]:
            rr=call(active,meth,[a,"latest"])
            try:
                j=json.loads(rr["raw"]); val=j.get("result"); err=j.get("error")
            except Exception:
                val=None; err="unparseable"; j=None
            rec[meth]={"result":val,"error":err,"raw":rr.get("raw","")[:400]}
            time.sleep(0.15)
        out["results"][a]=rec
    nzb=[];nzn=[];code=[]
    for a in ADDRESSES:
        r=out["results"][a]
        b=r["eth_getBalance"]["result"]; n=r["eth_getTransactionCount"]["result"]; c=r["eth_getCode"]["result"]
        try:
            if b and int(b,16)>0: nzb.append((a,b,int(b,16)))
        except Exception: pass
        try:
            if n and int(n,16)>0: nzn.append((a,n,int(n,16)))
        except Exception: pass
        if isinstance(c,str) and c not in ("0x","0x0",""): code.append((a,c,len(c)))
    out["summary"]={"nonzero_balance":nzb,"nonzero_nonce":nzn,"has_code":code}
    log("SUMMARY blast host=%s block=%s nonzero_bal=%d nonzero_nonce=%d has_code=%d" % (active,out.get("block_number"),len(nzb),len(nzn),len(code)))
    for a,b,bi in nzb: log("  NONZERO-BAL blast %s %s wei=%d" % (a,b,bi))
    for a,n,ni in nzn: log("  NONZERO-NONCE blast %s %s nonce=%d" % (a,n,ni))
    for a,c,ln in code: log("  HAS-CODE blast %s code_len=%d code=%s" % (a,ln,c))
    json.dump(out, open(OUT_JSON,"w"), indent=1)
    open(SUM_TXT,"w").write("\n".join(sumlines)+"\n")
    log("DONE")

if __name__=="__main__":
    main()
