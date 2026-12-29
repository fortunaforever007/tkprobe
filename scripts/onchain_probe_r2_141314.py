#!/usr/bin/env python3
# Intent 141314 round 2 - eth_getLogs enumeration (chunked), creation tx/deployer, owner-proxy impl.
import json, os, time, base64, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor

GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
REPO = os.environ.get("GITHUB_REPOSITORY", "fortunaforever007/tkprobe")
GH_API = "https://api.github.com"
OUT_DIR = "results-141314"
OUT_JSON = OUT_DIR + "/round2_results.json"
OUT_SUMMARY = OUT_DIR + "/round2_summary.txt"
DEADLINE_S = float(os.environ.get("PROBE_DEADLINE_S", "600"))

PYTHLAZER = "0xACeA761c27A909d4D3895128EBe6370FDE2dF481"
OWNER = "0xCcD7e24e71ba746CBc758C39CBAb11f4E0dfc46F"
OWNER_IMPL = "0x395921b642ba511d421ae834fef56ac886735ca2"
IMPL = "0xa089a10d05ce37f4b99dc4f1824ba253434a779e"
CREATEX = "0xba5ed099633d3b313e4d5f7bdc1305d3c28ba5ed"
DEPLOY_BLOCK = 25855631
LATEST_HINT = 26734978
IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
ADMIN_SLOT = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
RPC_URLS = [
    ("ethereum-publicnode", "https://ethereum-rpc.publicnode.com"),
    ("eth-llamarpc", "https://eth.llamarpc.com"),
    ("cloudflare-eth", "https://cloudflare-eth.com"),
    ("rpc-ankr", "https://rpc.ankr.com/eth"),
    ("1rpc", "https://1rpc.io/eth"),
]
UA = "Mozilla/5.0 (compatible; artex-onchain-probe-141314-r2)"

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
SEL = {
 "owner()": sel("owner()"), "version()": sel("version()"),
 "proxiableUUID()": sel("proxiableUUID()"), "UPGRADE_INTERFACE_VERSION()": sel("UPGRADE_INTERFACE_VERSION()"),
 "upgradeTo(address)": sel("upgradeTo(address)"), "upgradeToAndCall(address,bytes)": sel("upgradeToAndCall(address,bytes)"),
 "updateTrustedSigner(address,uint256)": sel("updateTrustedSigner(address,uint256)"),
 "withdrawFees(address)": sel("withdrawFees(address)"), "setVerificationFee(uint256)": sel("setVerificationFee(uint256)"),
 "transferOwnership(address)": sel("transferOwnership(address)"), "renounceOwnership()": sel("renounceOwnership()"),
 "execute(bytes)": sel("execute(bytes)"), "getOwnerChainId()": sel("getOwnerChainId()"),
 "getOwnerEmitterAddress()": sel("getOwnerEmitterAddress()"), "getLastExecutedSequence()": sel("getLastExecutedSequence()"),
 "getGovernanceDataSource()": sel("getGovernanceDataSource()"), "getConsistencyLevel()": sel("getConsistencyLevel()"),
 "chainId()": sel("chainId()"), "consistencyLevel()": sel("consistencyLevel()"),
}
EVENTS = {
 keccak256(s.encode()).hex(): s for s in [
  "VerificationFeeSet(uint256,uint256)","RefundFailed(address,uint256)","FeesWithdrawn(address,uint256)",
  "OwnershipTransferred(address,address)","Upgraded(address)","Initialized(uint64)",
  "TrustedSignerSet(address,uint256)","TrustedSignerAdded(address,uint256)","TrustedSignerRemoved(address)",
  "TrustedSignerUpdated(address,uint256)","TrustedSignerChanged(address,uint256)","SignerUpdated(address,uint256)",
 ]
}
ADDRS_INTEREST = [
 "0xd6fcfbcfcbec85f137aa505f283d9a0e80c8b135","0xf0d8d5a7df628b065eaaa5a9680b9847d5925d72",
 "0xb50c45bf47829cf0ee5cce2f3a62ce3ddbcd3d6c","0xc3785068861f7188a5ae74877223e8df8fa4b37a",
 "0x218cd6e4e6e1f2fe1e90a08bb2691b2ca14f10c0","0x26fb61a864c758ae9fba027a96010480658385b9",
 "0xb8d50f0bae75bf6e03c104903d7c3afc4a6596da",
]

def http_json(url, data=None, timeout=30):
    h={"User-Agent":UA,"Accept":"application/json"}
    if data is not None:
        h["Content-Type"]="application/json"; data=json.dumps(data).encode()
    req=urllib.request.Request(url, data=data, headers=h)
    t0=time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw=r.read(); status=r.status
        text=raw.decode("utf-8","replace")
        try: body=json.loads(text)
        except Exception: body=None
        return {"http_status":status,"json":body,"text_head":text[:800],"elapsed_ms":int((time.time()-t0)*1000)}
    except urllib.error.HTTPError as e:
        try: text=e.read().decode("utf-8","replace")
        except Exception: text=""
        return {"http_status":e.code,"json":None,"text_head":text[:800],"elapsed_ms":int((time.time()-t0)*1000)}
    except Exception as e:
        return {"http_status":None,"error":repr(e),"elapsed_ms":int((time.time()-t0)*1000)}

def rpc_batch(calls, timeout=45):
    body=[{"jsonrpc":"2.0","id":i+1,"method":m,"params":p} for i,(m,p,lab) in enumerate(calls)]
    last=None
    for host,url in RPC_URLS:
        r=http_json(url, data=body, timeout=timeout); last=r; js=r.get("json")
        if r.get("http_status")==200 and isinstance(js,list):
            parsed=[]
            for item in js:
                if not isinstance(item,dict): parsed.append({"raw":item}); continue
                rid=item.get("id")
                lab=calls[rid-1][2] if isinstance(rid,int) and 1<=rid<=len(calls) else "?"
                parsed.append({"id":rid,"label":lab,"result":item.get("result"),"error":item.get("error")})
            parsed.sort(key=lambda x:x.get("id") or 0)
            return host, parsed, r
    return None, None, last

def rpc_one(method, params, label):
    h,p,m=rpc_batch([(method,params,label)])
    if p: return p[0]
    return {"label":label,"error":"no_rpc","meta":m}

def logs_call(url, frm, to, retries=3):
    payload=[{"jsonrpc":"2.0","id":1,"method":"eth_getLogs","params":[{"address":PYTHLAZER,"fromBlock":hex(frm),"toBlock":hex(to)}]}]
    for attempt in range(retries):
        r=http_json(url, data=payload, timeout=40)
        js=r.get("json")
        if r.get("http_status")==200 and isinstance(js,list) and js and isinstance(js[0],dict):
            if js[0].get("error") is None and isinstance(js[0].get("result"),list):
                return {"ok":True,"logs":js[0]["result"],"elapsed_ms":r.get("elapsed_ms")}
            err=js[0].get("error")
            return {"ok":False,"error":err,"http_status":r.get("http_status")}
        if r.get("http_status") in (429,503):
            time.sleep(1.0*(attempt+1)); continue
        return {"ok":False,"error":r.get("error") or r.get("text_head") or ("http_"+str(r.get("http_status"))),"http_status":r.get("http_status")}
    return {"ok":False,"error":"retries_exhausted","http_status":r.get("http_status")}

def main():
    t0=time.time()
    out={"intent":141314,"round":2,"generated_at":time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()),
         "pythlazer":PYTHLAZER,"owner":OWNER,"owner_impl":OWNER_IMPL,"impl":IMPL,"deploy_block":DEPLOY_BLOCK}
    log=[]
    def L(s): print(s); log.append(s)

    # baseline latest block
    rb=rpc_one("eth_blockNumber",[],"blockNumber")
    latest=int(rb.get("result","0x0"),16) if rb.get("result") else LATEST_HINT
    L("LATEST %d" % latest)
    out["latest_block"]=latest

    # 1) probe each host for eth_getLogs capability
    host_probe=[]
    for name,url in RPC_URLS:
        full=logs_call(url, DEPLOY_BLOCK, latest)
        small=logs_call(url, DEPLOY_BLOCK, DEPLOY_BLOCK+50)
        rec={"host":name,"url":url,
             "full":{"ok":full.get("ok"),"n":len(full.get("logs",[])),"error":full.get("error")},
             "small":{"ok":small.get("ok"),"n":len(small.get("logs",[])),"error":small.get("error")}}
        host_probe.append(rec)
        L("HOSTPROBE %s full_ok=%s full_err=%s small_ok=%s small_err=%s" % (
            name, full.get("ok"), str(full.get("error"))[:160], small.get("ok"), str(small.get("error"))[:160]))
        time.sleep(0.2)
    out["host_probe"]=host_probe

    # 2) pick a host+chunk size for full-history enumeration
    chosen=None
    # if any host succeeded full range, enumerate with it
    for rec in host_probe:
        if rec["full"]["ok"]:
            chosen=(rec["host"], rec["url"], latest-DEPLOY_BLOCK+1); break
    if chosen is None:
        # determine max chunk per host by testing sizes
        for name,url in RPC_URLS:
            for sz in (50000,10000,2000,800,100):
                t=logs_call(url, DEPLOY_BLOCK, min(DEPLOY_BLOCK+sz-1, latest))
                if t.get("ok"):
                    if chosen is None or sz>chosen[2]:
                        chosen=(name,url,sz)
                    L("CHUNKPROBE %s size=%d ok" % (name, sz))
                    break
                else:
                    L("CHUNKPROBE %s size=%d err=%s" % (name, sz, str(t.get("error"))[:120]))
                time.sleep(0.15)
    L("CHOSEN %s" % (chosen,))
    out["chosen"]=list(chosen) if chosen else None

    all_logs=[]
    enum_rec={"chunks":0,"errors":[],"ok_chunks":0}
    if chosen:
        name,url,chunk=chosen
        ranges=[(b, min(b+chunk-1, latest)) for b in range(DEPLOY_BLOCK, latest+1, chunk)]
        enum_rec["chunks"]=len(ranges)
        def work(rg):
            return rg, logs_call(url, rg[0], rg[1])
        with ThreadPoolExecutor(max_workers=5) as ex:
            for rg,res in ex.map(work, ranges):
                if res.get("ok"):
                    enum_rec["ok_chunks"]+=1
                    all_logs.extend(res["logs"])
                else:
                    if len(enum_rec["errors"])<30:
                        enum_rec["errors"].append({"range":list(rg),"error":res.get("error")})
        L("ENUM chunks=%d ok=%d logs=%d errors=%d" % (enum_rec["chunks"], enum_rec["ok_chunks"], len(all_logs), len(enum_rec["errors"])))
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
    L("TOPICS %s" % json.dumps(out["decoded_topics"])[:1200])
    # does any interest address appear in topics or data?
    hits=[]
    for addr in ADDRS_INTEREST:
        a=addr[2:].lower()
        for lg in ded:
            blob=json.dumps(lg).lower()
            if a in blob:
                hits.append({"addr":addr,"tx":lg.get("transactionHash"),"block":lg.get("blockNumber")})
    out["address_log_hits"]=hits
    L("ADDR_HITS %d" % len(hits))
    # store all logs (compact)
    def blk(lg):
        try: return int(lg.get("blockNumber"),16)
        except Exception: return 10**18
    ded.sort(key=lambda lg:(blk(lg), int(lg.get("logIndex") or 0,16) if isinstance(lg.get("logIndex"),str) else 0))
    out["logs"]=[{"blockNumber":lg.get("blockNumber"),"logIndex":lg.get("logIndex"),
                  "transactionHash":lg.get("transactionHash"),"topics":lg.get("topics"),
                  "data":(lg.get("data") or "")[:500],
                  "event":EVENTS.get((lg.get("topics") or ["?"])[0],"UNKNOWN")} for lg in ded]
    for lg in ded[:60]:
        L("LOG blk=%s tx=%s event=%s topics=%s data=%s" % (lg.get("blockNumber"), lg.get("transactionHash"),
            EVENTS.get((lg.get("topics") or ["?"])[0],"UNKNOWN"), (lg.get("topics") or [])[:3], (lg.get("data") or "")[:140]))

    # 3) creation tx / deployer
    creation={}
    if ded:
        earliest=ded[0]
        txh=earliest.get("transactionHash")
        creation["earliest_log_tx"]=txh
        creation["earliest_log_block"]=earliest.get("blockNumber")
        rtx=rpc_one("eth_getTransactionByHash",[txh],"tx")
        tx=rtx.get("result") or {}
        creation["tx"]={"hash":tx.get("hash"),"from":tx.get("from"),"to":tx.get("to"),
                        "blockNumber":tx.get("blockNumber"),"value":tx.get("value"),
                        "input_head":(tx.get("input") or "")[:160]}
        rrc=rpc_one("eth_getTransactionReceipt",[txh],"receipt")
        rc=rrc.get("result") or {}
        creation["receipt"]={"contractAddress":rc.get("contractAddress"),"status":rc.get("status"),
                             "from":rc.get("from"),"to":rc.get("to"),
                             "logs_count":len(rc.get("logs") or [])}
        L("CREATION_TX from=%s to=%s block=%s hash=%s contract=%s status=%s" % (
            tx.get("from"), tx.get("to"), tx.get("blockNumber"), tx.get("hash"),
            rc.get("contractAddress"), rc.get("status")))
        # scan deploy block for CreateX tx candidates
        rblk=rpc_one("eth_getBlockByNumber",[hex(DEPLOY_BLOCK),True],"blockfull")
        bres=rblk.get("result") or {}
        txs=bres.get("transactions") or []
        creation["deploy_block_tx_count"]=len(txs)
        cand=[t for t in txs if (t.get("to") or "").lower()==CREATEX]
        creation["createx_tx_hashes"]=[t.get("hash") for t in cand[:10]]
        L("DEPLOY_BLOCK_TXS total=%d createx=%d" % (len(txs), len(cand)))
        # receipts for createx candidates (batch)
        if cand:
            rcalls=[("eth_getTransactionReceipt",[t["hash"]],"rcpt") for t in cand[:10]]
            hh,pp,mm=rpc_batch(rcalls, timeout=45)
            cre=[]; logs_all=0; cxaddrs=[]
            if pp:
                for x in pp:
                    r=x.get("result") or {}
                    logs_all+=len(r.get("logs") or [])
                    if r.get("contractAddress"): cxaddrs.append(r.get("contractAddress"))
                    cre.append({"hash":r.get("transactionHash"),"status":r.get("status"),
                                "contractAddress":r.get("contractAddress"),"logs":len(r.get("logs") or []),
                                "from":r.get("from"),"to":r.get("to")})
            creation["createx_receipts"]=cre
            creation["createx_receipts_contract_addrs"]=cxaddrs
            L("CREATEX_RECEIPTS %s" % json.dumps(cre)[:800])
        # also earliest log tx receipt logs: are they from PYTHLAZER?
        creation["earliest_receipt_log_addrs"]=[l.get("address") for l in (rc.get("logs") or [])][:10]
    out["creation"]=creation

    # 4) owner proxy implementation inspection
    impl_calls=[]
    def add(to,data,label): impl_calls.append(("eth_call",[{"to":to,"data":data},"latest"],label))
    for k in ["version()","owner()","proxiableUUID()","UPGRADE_INTERFACE_VERSION()","getOwnerChainId()",
              "getOwnerEmitterAddress()","getLastExecutedSequence()","getGovernanceDataSource()",
              "getConsistencyLevel()","chainId()","consistencyLevel()"]:
        add(OWNER_IMPL, SEL[k], "OWNERIMPL."+k)
    impl_calls.append(("eth_getCode",[OWNER_IMPL,"latest"],"OWNERIMPL.code"))
    impl_calls.append(("eth_getCode",[IMPL,"latest"],"IMPL.code"))
    impl_calls.append(("eth_getCode",[OWNER,"latest"],"OWNER.code"))
    impl_calls.append(("eth_getStorageAt",[OWNER,IMPL_SLOT,"latest"],"OWNER.storage.impl"))
    impl_calls.append(("eth_getStorageAt",[OWNER_IMPL,IMPL_SLOT,"latest"],"OWNERIMPL.storage.impl"))
    impl_calls.append(("eth_getBalance",[OWNER,"latest"],"OWNER.ethBalance"))
    impl_calls.append(("eth_getBalance",[OWNER_IMPL,"latest"],"OWNERIMPL.ethBalance"))
    impl_calls.append(("eth_getTransactionCount",[OWNER,"latest"],"OWNER.nonce"))
    impl_calls.append(("eth_getTransactionCount",[OWNER_IMPL,"latest"],"OWNERIMPL.nonce"))
    hh,pp,mm=rpc_batch(impl_calls, timeout=45)
    ires=[]
    code_map={}
    if pp:
        for x in pp:
            ires.append(x)
            L("CALL %s => %s" % (x.get("label"), str(x.get("result") if x.get("result") is not None else x.get("error"))[:200]))
            if x.get("label") in ("OWNERIMPL.code","IMPL.code","OWNER.code"):
                code_map[x["label"]]=(x.get("result") or "").lower()
    out["owner_impl_calls"]=ires
    # selector scan for owner impl chain
    def sel_scan(code_hex):
        res={}
        c=code_hex[2:] if code_hex.startswith("0x") else code_hex
        for k in ["upgradeTo(address)","upgradeToAndCall(address,bytes)","updateTrustedSigner(address,uint256)",
                  "withdrawFees(address)","setVerificationFee(uint256)","transferOwnership(address)",
                  "renounceOwnership()","owner()","execute(bytes)","getOwnerChainId()","getOwnerEmitterAddress()",
                  "getLastExecutedSequence()","getGovernanceDataSource()","getConsistencyLevel()","chainId()",
                  "proxiableUUID()","UPGRADE_INTERFACE_VERSION()"]:
            s=SEL[k][2:]
            res[k]={"push4":c.count("63"+s),"bare":c.count(s)}
        return res
    out["selector_scan_owner_impl"]=sel_scan(code_map.get("OWNERIMPL.code",""))
    out["selector_scan_owner_proxy"]=sel_scan(code_map.get("OWNER.code",""))
    L("SELSCAN_OWNERIMPL %s" % json.dumps(out["selector_scan_owner_impl"])[:700])
    L("SELSCAN_OWNERPROXY %s" % json.dumps(out["selector_scan_owner_proxy"])[:700])
    out["code_lens"]={k:len(v) for k,v in code_map.items()}

    out["log_tail"]=log[-120:]
    out["duration_s"]=round(time.time()-t0,1)
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(OUT_JSON,"w") as f: json.dump(out,f,indent=1)
    with open(OUT_SUMMARY,"w") as f: f.write("\n".join(log)+"\n")
    gh_put(OUT_JSON, json.dumps(out,indent=1).encode(), "onchain probe 141314 round2 results "+time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()))
    gh_put(OUT_SUMMARY, ("\n".join(log)+"\n").encode(), "onchain probe 141314 round2 summary "+time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()))
    L("DONE duration_s=%.1f" % (time.time()-t0))

def gh_headers():
    h={"Accept":"application/vnd.github+json","User-Agent":"artex-onchain-probe-141314","X-GitHub-Api-Version":"2022-11-28"}
    if GITHUB_TOKEN: h["Authorization"]="Bearer "+GITHUB_TOKEN
    return h
def gh_put(path, data_bytes, message):
    url=GH_API+"/repos/"+REPO+"/contents/"+path
    sha=None
    try:
        req=urllib.request.Request(url, headers=gh_headers())
        with urllib.request.urlopen(req, timeout=30) as r: sha=json.loads(r.read()).get("sha")
    except urllib.error.HTTPError as e:
        if e.code!=404: print("GH_GET %s -> %s" % (path,e.code))
    except Exception as e: print("GH_GET %s -> %r" % (path,e))
    payload={"message":message,"content":base64.b64encode(data_bytes).decode(),"branch":"main"}
    if sha: payload["sha"]=sha
    req=urllib.request.Request(url, data=json.dumps(payload).encode(),
        headers=dict(gh_headers(), **{"Content-Type":"application/json"}), method="PUT")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            body=json.loads(r.read()); print("GH_PUT %s -> %s sha=%s" % (path,r.status,(body.get("content") or {}).get("sha")))
            return r.status
    except urllib.error.HTTPError as e:
        print("GH_PUT %s FAILED %s %s" % (path,e.code,e.read().decode("utf-8","replace")[:400])); return e.code
    except Exception as e:
        print("GH_PUT %s ERR %r" % (path,e)); return None

if __name__=="__main__":
    main()
