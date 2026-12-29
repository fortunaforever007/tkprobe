#!/usr/bin/env python3
# Intent 141416 - minimal round-2 retry for intent 141314:
#   cloudflare-eth, chunk=800 over [25855631, latest], flush-friendly logging,
#   hard deadline, recover log enumeration + creation tx/deployer + owner-impl selector scan.
import json, os, time, base64, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor

GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
REPO = os.environ.get("GITHUB_REPOSITORY", "fortunaforever007/tkprobe")
GH_API = "https://api.github.com"
OUT_DIR = "results-141314"
OUT_JSON = OUT_DIR + "/round2_results.json"
OUT_SUMMARY = OUT_DIR + "/round2_summary.txt"
ENUM_DEADLINE_S = float(os.environ.get("ENUM_DEADLINE_S", "380"))

T0 = time.time()
def elapsed(): return time.time() - T0

PYTHLAZER = "0xACeA761c27A909d4D3895128EBe6370FDE2dF481"
OWNER = "0xCcD7e24e71ba746CBc758C39CBAb11f4E0dfc46F"
OWNER_IMPL = "0x395921b642ba511d421ae834fef56ac886735ca2"
IMPL = "0xa089a10d05ce37f4b99dc4f1824ba253434a779e"
CREATEX = "0xba5ed099633d3b313e4d5f7bdc1305d3c28ba5ed"
DEPLOY_BLOCK = 25855631
LATEST_HINT = 26734978
IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
ADMIN_SLOT = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
CF = "https://cloudflare-eth.com"
FALLBACK_RPCS = [CF, "https://ethereum-rpc.publicnode.com", "https://eth.llamarpc.com"]
UA = "Mozilla/5.0 (compatible; artex-onchain-probe-141416-r2b)"
CHUNK = 800
MAX_WORKERS = 4
BATCH = 40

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
        for i in range(17): st[i]^=int.from_bytes(blk[i*8:(i+1)*8],'little')
        kf(st)
    out=b''
    for i in range(4): out+=st[i].to_bytes(8,'little')
    return out
def sel(s): return "0x"+keccak256(s.encode()).hex()[:8]
SEL = {}
for _k in ["owner()","version()","proxiableUUID()","UPGRADE_INTERFACE_VERSION()",
           "upgradeTo(address)","upgradeToAndCall(address,bytes)","updateTrustedSigner(address,uint256)",
           "withdrawFees(address)","setVerificationFee(uint256)","transferOwnership(address)",
           "renounceOwnership()","execute(bytes)","getOwnerChainId()","getOwnerEmitterAddress()",
           "getLastExecutedSequence()","getGovernanceDataSource()","getConsistencyLevel()",
           "chainId()","consistencyLevel()","getTrustedSigners()","verification_fee()",
           "getTrustedSignerExpiry(address)","isValidSigner(address)","getTrustedSigner(address)"]:
    SEL[_k]=sel(_k)
EVENTS = {}
for _s in ["VerificationFeeSet(uint256,uint256)","RefundFailed(address,uint256)","FeesWithdrawn(address,uint256)",
           "OwnershipTransferred(address,address)","Upgraded(address)","Initialized(uint64)",
           "TrustedSignerSet(address,uint256)","TrustedSignerAdded(address,uint256)","TrustedSignerRemoved(address)",
           "TrustedSignerUpdated(address,uint256)","TrustedSignerChanged(address,uint256)","SignerUpdated(address,uint256)",
           "ContractDeployed(address,address,address)","TrustedSignerDelete(address,uint256)"]:
    EVENTS[keccak256(_s.encode()).hex()]=_s
ADDRS_INTEREST = [
 "0xd6fcfbcfcbec85f137aa505f283d9a0e80c8b135","0xf0d8d5a7df628b065eaaa5a9680b9847d5925d72",
 "0xb50c45bf47829cf0ee5cce2f3a62ce3ddbcd3d6c","0xc3785068861f7188a5ae74877223e8df8fa4b37a",
 "0x218cd6e4e6e1f2fe1e90a08bb2691b2ca14f10c0","0x26fb61a864c758ae9fba027a96010480658385b9",
 "0xb8d50f0bae75bf6e03c104903d7c3afc4a6596da",
]

def http_json(url, data=None, timeout=15):
    h={"User-Agent":UA,"Accept":"application/json"}
    if data is not None:
        h["Content-Type"]="application/json"; data=json.dumps(data).encode()
    req=urllib.request.Request(url, data=data, headers=h)
    ts=time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw=r.read(); status=r.status
        text=raw.decode("utf-8","replace")
        try: body=json.loads(text)
        except Exception: body=None
        return {"http_status":status,"json":body,"text_head":text[:800],"elapsed_ms":int((time.time()-ts)*1000)}
    except urllib.error.HTTPError as e:
        try: text=e.read().decode("utf-8","replace")
        except Exception: text=""
        return {"http_status":e.code,"json":None,"text_head":text[:800],"elapsed_ms":int((time.time()-ts)*1000)}
    except Exception as e:
        return {"http_status":None,"error":repr(e),"elapsed_ms":int((time.time()-ts)*1000)}

def rpc_batch(calls, timeout=20):
    body=[{"jsonrpc":"2.0","id":i+1,"method":m,"params":p} for i,(m,p,lab) in enumerate(calls)]
    last=None
    for url in FALLBACK_RPCS:
        r=http_json(url, data=body, timeout=timeout); last=r; js=r.get("json")
        if r.get("http_status")==200 and isinstance(js,list):
            parsed=[]
            for item in js:
                if not isinstance(item,dict): parsed.append({"raw":item}); continue
                rid=item.get("id")
                lab=calls[rid-1][2] if isinstance(rid,int) and 1<=rid<=len(calls) else "?"
                parsed.append({"id":rid,"label":lab,"result":item.get("result"),"error":item.get("error")})
            parsed.sort(key=lambda x:x.get("id") or 0)
            return url, parsed, r
    return None, None, last

def rpc_one(method, params, label):
    h,p,m=rpc_batch([(method,params,label)])
    if p: return p[0]
    return {"label":label,"error":"no_rpc","meta":str(m)[:300]}

def logs_chunk_call(rg, retries=4, timeout=12):
    frm, to = rg
    payload=[{"jsonrpc":"2.0","id":1,"method":"eth_getLogs",
              "params":[{"address":PYTHLAZER,"fromBlock":hex(frm),"toBlock":hex(to)}]}]
    last=None
    for attempt in range(retries):
        r=http_json(CF, data=payload, timeout=timeout); last=r
        js=r.get("json")
        if r.get("http_status")==200 and isinstance(js,list) and js and isinstance(js[0],dict):
            if js[0].get("error") is None and isinstance(js[0].get("result"),list):
                return rg, {"ok":True,"logs":js[0]["result"],"elapsed_ms":r.get("elapsed_ms")}
            return rg, {"ok":False,"error":js[0].get("error"),"http_status":r.get("http_status")}
        if r.get("http_status") in (429,503) or (r.get("http_status") is None):
            time.sleep(0.6*(attempt+1)); continue
        return rg, {"ok":False,"error":r.get("error") or r.get("text_head") or ("http_"+str(r.get("http_status"))),
                    "http_status":r.get("http_status")}
    return rg, {"ok":False,"error":"retries_exhausted","http_status":(last or {}).get("http_status")}

def main():
    out={"intent":141416,"round":"2-r2b","for_intent":141314,
         "generated_at":time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()),
         "pythlazer":PYTHLAZER,"owner":OWNER,"owner_impl":OWNER_IMPL,"impl":IMPL,
         "deploy_block":DEPLOY_BLOCK,"chunk":CHUNK,"rpc":"cloudflare-eth"}
    log=[]
    def L(s):
        print("[%6.1fs] %s" % (elapsed(), s), flush=True); log.append(s)

    # baseline latest block
    rb=rpc_one("eth_blockNumber",[],"blockNumber")
    latest=int(rb.get("result","0x0"),16) if rb.get("result") else LATEST_HINT
    L("LATEST %d" % latest)
    out["latest_block"]=latest

    ranges=[(b, min(b+CHUNK-1, latest)) for b in range(DEPLOY_BLOCK, latest+1, CHUNK)]
    L("ENUM_START chunks=%d range=[%d,%d]" % (len(ranges), DEPLOY_BLOCK, latest))

    all_logs=[]; enum_rec={"chunks":len(ranges),"ok_chunks":0,"errors":[],"batches":0}
    stopped_early=False
    batches=[ranges[i:i+BATCH] for i in range(0, len(ranges), BATCH)]
    for bi, batch in enumerate(batches):
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
            reslist=list(ex.map(logs_chunk_call, batch))
        enum_rec["batches"]+=1
        for rg, res in reslist:
            if res.get("ok"):
                enum_rec["ok_chunks"]+=1
                all_logs.extend(res["logs"])
            else:
                if len(enum_rec["errors"])<40:
                    enum_rec["errors"].append({"range":list(rg),"error":res.get("error")})
        L("ENUM_PROGRESS batch=%d/%d done=%d/%d ok=%d logs=%d errors=%d" % (
            bi+1,len(batches), enum_rec["batches"]*BATCH if bi<len(batches)-1 else len(ranges),
            len(ranges), enum_rec["ok_chunks"], len(all_logs), len(enum_rec["errors"])))
        if elapsed() > ENUM_DEADLINE_S and bi < len(batches)-1:
            stopped_early=True
            break
    enum_rec["stopped_early"]=stopped_early
    enum_rec["elapsed_s"]=round(elapsed(),1)
    L("ENUM chunks=%d ok=%d logs=%d errors=%d stopped_early=%s" % (
        enum_rec["chunks"], enum_rec["ok_chunks"], len(all_logs), len(enum_rec["errors"]), stopped_early))
    if enum_rec["errors"]: L("ENUM_ERR sample %s" % json.dumps(enum_rec["errors"][:5])[:500])
    out["enum"]=enum_rec

    # dedupe
    seen=set(); ded=[]
    for lg in all_logs:
        k=(lg.get("transactionHash"), lg.get("logIndex"))
        if k in seen: continue
        seen.add(k); ded.append(lg)
    L("LOGS_UNIQUE %d" % len(ded))
    tc={}
    for lg in ded:
        tp=(lg.get("topics") or ["(none)"])[0]
        tc[tp]=tc.get(tp,0)+1
    out["topic_counts"]=tc
    out["decoded_topics"]={tp:{"event":EVENTS.get(tp,"UNKNOWN"),"count":c} for tp,c in tc.items()}
    L("TOPICS %s" % json.dumps(out["decoded_topics"])[:1500])

    hits=[]
    for addr in ADDRS_INTEREST:
        a=addr[2:].lower()
        for lg in ded:
            blob=json.dumps(lg).lower()
            if a in blob:
                hits.append({"addr":addr,"tx":lg.get("transactionHash"),"block":lg.get("blockNumber"),
                             "logIndex":lg.get("logIndex"),"event":EVENTS.get((lg.get("topics") or ["?"])[0],"UNKNOWN")})
    out["address_log_hits"]=hits
    L("ADDR_HITS %d" % len(hits))

    def blk(lg):
        try: return int(lg.get("blockNumber"),16)
        except Exception: return 10**18
    ded.sort(key=lambda lg:(blk(lg), int(lg.get("logIndex") or 0,16) if isinstance(lg.get("logIndex"),str) else 0))
    out["logs"]=[{"blockNumber":lg.get("blockNumber"),"logIndex":lg.get("logIndex"),
                  "transactionHash":lg.get("transactionHash"),"topics":lg.get("topics"),
                  "data":(lg.get("data") or "")[:500],
                  "event":EVENTS.get((lg.get("topics") or ["?"])[0],"UNKNOWN")} for lg in ded]
    for lg in ded[:80]:
        L("LOG blk=%s tx=%s event=%s topics=%s data=%s" % (lg.get("blockNumber"), lg.get("transactionHash"),
            EVENTS.get((lg.get("topics") or ["?"])[0],"UNKNOWN"), (lg.get("topics") or [])[:3], (lg.get("data") or "")[:140]))

    # creation tx / deployer
    creation={}
    if ded:
        earliest=ded[0]
        creation["earliest_log_tx"]=earliest.get("transactionHash")
        creation["earliest_log_block"]=earliest.get("blockNumber")
        rtx=rpc_one("eth_getTransactionByHash",[earliest.get("transactionHash")],"tx")
        tx=rtx.get("result") or {}
        creation["earliest_tx"]={"hash":tx.get("hash"),"from":tx.get("from"),"to":tx.get("to"),
                                 "blockNumber":tx.get("blockNumber"),"value":tx.get("value"),
                                 "input_head":(tx.get("input") or "")[:160]}
        L("CREATION_TX(earliest-log) from=%s to=%s block=%s hash=%s" % (
            tx.get("from"), tx.get("to"), tx.get("blockNumber"), tx.get("hash")))

    # deploy-block scan for CreateX tx candidates
    rblk=rpc_one("eth_getBlockByNumber",[hex(DEPLOY_BLOCK),True],"blockfull")
    bres=rblk.get("result") or {}
    txs=bres.get("transactions") or []
    creation["deploy_block"]=DEPLOY_BLOCK
    creation["deploy_block_number"]=bres.get("number")
    creation["deploy_block_ts"]=bres.get("timestamp")
    creation["deploy_block_hash"]=bres.get("hash")
    creation["deploy_block_tx_count"]=len(txs)
    cand=[t for t in txs if (t.get("to") or "").lower()==CREATEX.lower()]
    creation["createx_tx_hashes"]=[t.get("hash") for t in cand[:10]]
    creation["createx_tx_froms"]=[t.get("from") for t in cand[:10]]
    L("DEPLOY_BLOCK_TXS total=%d blockHash=%s createx=%d" % (len(txs), bres.get("hash"), len(cand)))
    if cand:
        rcalls=[("eth_getTransactionReceipt",[t["hash"]],"rcpt") for t in cand[:10]]
        hh,pp,mm=rpc_batch(rcalls, timeout=20)
        cre=[]; cxaddrs=[]; creator=None
        if pp:
            for x in pp:
                r=x.get("result") or {}
                logaddrs=[(l.get("address") or "").lower() for l in (r.get("logs") or [])]
                hit = PYTHLAZER.lower() in logaddrs or (r.get("contractAddress") or "").lower()==PYTHLAZER.lower()
                if r.get("contractAddress"): cxaddrs.append(r.get("contractAddress"))
                rec={"hash":r.get("transactionHash"),"status":r.get("status"),"from":r.get("from"),
                     "to":r.get("to"),"contractAddress":r.get("contractAddress"),
                     "logs":len(r.get("logs") or []),"log_addrs":logaddrs[:6],"pythlazer_log":hit}
                cre.append(rec)
                if hit and creator is None: creator=rec
        creation["createx_receipts"]=cre
        creation["createx_receipts_contract_addrs"]=cxaddrs
        if creator:
            creation["creation_tx_hash"]=creator.get("hash")
            creation["deployer"]=creator.get("from")
            creation["creation_tx_to"]=creator.get("to")
            creation["creation_tx_method"]="deploy-block CreateX receipt has a log from PythLazer"
        L("CREATEX_RECEIPTS %s" % json.dumps(cre)[:1200])
    out["creation"]=creation

    # owner proxy implementation inspection (batch)
    impl_calls=[]
    def add(to,data,label): impl_calls.append(("eth_call",[{"to":to,"data":data},"latest"],label))
    for k in ["version()","owner()","proxiableUUID()","UPGRADE_INTERFACE_VERSION()","getOwnerChainId()",
              "getOwnerEmitterAddress()","getLastExecutedSequence()","getGovernanceDataSource()",
              "getConsistencyLevel()","chainId()","consistencyLevel()","getTrustedSigners()","verification_fee()"]:
        add(OWNER_IMPL, SEL[k], "OWNERIMPL."+k)
    impl_calls.append(("eth_getCode",[OWNER_IMPL,"latest"],"OWNERIMPL.code"))
    impl_calls.append(("eth_getCode",[IMPL,"latest"],"IMPL.code"))
    impl_calls.append(("eth_getCode",[OWNER,"latest"],"OWNER.code"))
    impl_calls.append(("eth_getStorageAt",[OWNER,IMPL_SLOT,"latest"],"OWNER.storage.impl"))
    impl_calls.append(("eth_getStorageAt",[OWNER,ADMIN_SLOT,"latest"],"OWNER.storage.admin"))
    impl_calls.append(("eth_getStorageAt",[OWNER_IMPL,IMPL_SLOT,"latest"],"OWNERIMPL.storage.impl"))
    impl_calls.append(("eth_getStorageAt",[OWNER_IMPL,ADMIN_SLOT,"latest"],"OWNERIMPL.storage.admin"))
    impl_calls.append(("eth_getBalance",[OWNER,"latest"],"OWNER.ethBalance"))
    impl_calls.append(("eth_getBalance",[OWNER_IMPL,"latest"],"OWNERIMPL.ethBalance"))
    impl_calls.append(("eth_getTransactionCount",[OWNER,"latest"],"OWNER.nonce"))
    impl_calls.append(("eth_getTransactionCount",[OWNER_IMPL,"latest"],"OWNERIMPL.nonce"))
    hh,pp,mm=rpc_batch(impl_calls, timeout=25)
    ires=[]; code_map={}
    if pp:
        for x in pp:
            ires.append(x)
            L("CALL %s => %s" % (x.get("label"), str(x.get("result") if x.get("result") is not None else x.get("error"))[:200]))
            if x.get("label") in ("OWNERIMPL.code","IMPL.code","OWNER.code"):
                code_map[x["label"]]=(x.get("result") or "").lower()
    out["owner_impl_calls"]=ires
    def sel_scan(code_hex):
        res={}
        c=code_hex[2:] if code_hex.startswith("0x") else code_hex
        for k in ["upgradeTo(address)","upgradeToAndCall(address,bytes)","updateTrustedSigner(address,uint256)",
                  "withdrawFees(address)","setVerificationFee(uint256)","transferOwnership(address)",
                  "renounceOwnership()","owner()","execute(bytes)","getOwnerChainId()","getOwnerEmitterAddress()",
                  "getLastExecutedSequence()","getGovernanceDataSource()","getConsistencyLevel()","chainId()",
                  "proxiableUUID()","UPGRADE_INTERFACE_VERSION()"]:
            s=SEL[k][2:]
            res[k]={"selector":"0x"+s,"push4hex":"63"+s,"push4":c.count("63"+s),"bare":c.count(s)}
        return res
    out["selector_scan_owner_impl"]=sel_scan(code_map.get("OWNERIMPL.code",""))
    out["selector_scan_owner_proxy"]=sel_scan(code_map.get("OWNER.code",""))
    L("SELSCAN_OWNERIMPL %s" % json.dumps(out["selector_scan_owner_impl"])[:900])
    L("SELSCAN_OWNERPROXY %s" % json.dumps(out["selector_scan_owner_proxy"])[:900])
    out["code_lens"]={k:len(v) for k,v in code_map.items()}

    out["log_tail"]=log[-120:]
    out["duration_s"]=round(elapsed(),1)
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(OUT_JSON,"w") as f: json.dump(out,f,indent=1)
    with open(OUT_SUMMARY,"w") as f: f.write("\n".join(log)+"\n")
    L("WROTE local %s (%d bytes) and %s" % (OUT_JSON, os.path.getsize(OUT_JSON), OUT_SUMMARY))
    gh_put(OUT_JSON, json.dumps(out,indent=1).encode(),
           "onchain probe 141314 round2 r2b results "+time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()))
    gh_put(OUT_SUMMARY, ("\n".join(log)+"\n").encode(),
           "onchain probe 141314 round2 r2b summary "+time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()))
    L("DONE duration_s=%.1f" % elapsed())

def gh_headers():
    h={"Accept":"application/vnd.github+json","User-Agent":"artex-onchain-probe-141416",
       "X-GitHub-Api-Version":"2022-11-28"}
    if GITHUB_TOKEN: h["Authorization"]="Bearer "+GITHUB_TOKEN
    return h
def gh_put(path, data_bytes, message):
    url=GH_API+"/repos/"+REPO+"/contents/"+path
    sha=None
    try:
        req=urllib.request.Request(url, headers=gh_headers())
        with urllib.request.urlopen(req, timeout=30) as r: sha=json.loads(r.read()).get("sha")
    except urllib.error.HTTPError as e:
        if e.code!=404: print("GH_GET %s -> %s" % (path,e.code), flush=True)
    except Exception as e: print("GH_GET %s -> %r" % (path,e), flush=True)
    payload={"message":message,"content":base64.b64encode(data_bytes).decode(),"branch":"main"}
    if sha: payload["sha"]=sha
    req=urllib.request.Request(url, data=json.dumps(payload).encode(),
        headers=dict(gh_headers(), **{"Content-Type":"application/json"}), method="PUT")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            body=json.loads(r.read()); print("GH_PUT %s -> %s sha=%s" % (path,r.status,(body.get("content") or {}).get("sha")), flush=True)
            return r.status
    except urllib.error.HTTPError as e:
        print("GH_PUT %s FAILED %s %s" % (path,e.code,e.read().decode("utf-8","replace")[:400]), flush=True); return e.code
    except Exception as e:
        print("GH_PUT %s ERR %r" % (path,e), flush=True); return None

if __name__=="__main__":
    main()
