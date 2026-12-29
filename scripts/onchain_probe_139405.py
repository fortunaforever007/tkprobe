#!/usr/bin/env python3
# Intent 139405 - on-chain state probe via Blockscout REST API + publicnode JSON-RPC fallback.
# Runs on GitHub Actions (egress relay). Writes results back via GitHub contents API.
import json, os, time, base64, urllib.request, urllib.parse, urllib.error

GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
REPO = os.environ.get("GITHUB_REPOSITORY", "fortunaforever007/tkprobe")
GH_API = "https://api.github.com"
OUT_DIR = "results-139405"
OUT_JSON = OUT_DIR + "/onchain_results.json"
OUT_SUMMARY = OUT_DIR + "/summary.txt"

PYTHLAZER = "0xACeA761c27A909d4D3895128EBe6370FDE2dF481"
SIGNER_ARG = "b8d50f0bae75bf6e03c104903d7c3afc4a6596da"
SEL = {
    "owner()": "0x8da5cb5b",
    "getTrustedSigners()": "0x1d9c68c3",
    "getTrustedSignerExpiry(0xb8d5...)": "0xe656a69d" + "0" * 24 + SIGNER_ARG,
    "isValidSigner(0xb8d5...)": "0xd5f50582" + "0" * 24 + SIGNER_ARG,
}
ADDRS = [
    ("oracle-signer(DEV_SEED)", "0xd6fcfbcfcbec85f137aa505f283d9a0e80c8b135"),
    ("revoker-signer(DEV_SEED)", "0xf0d8d5a7df628b065eaaa5a9680b9847d5925d72"),
    ("admin-signer(DEV_SEED)", "0xb50c45bf47829cf0ee5cce2f3a62ce3ddbcd3d6c"),
    ("zk-notary-signer(DEV_SEED)", "0xc3785068861f7188a5ae74877223e8df8fa4b37a"),
    ("signer-7530", "0x7530bd7Cb142C50d5cC742EdF02263f368e89E2f"),
    ("signer-218c", "0x218cd6e4e6e1f2fe1e90a08bb2691b2ca14f10c0"),
    ("signer-26fb", "0x26fb61a864c758ae9fba027a96010480658385b9"),
    ("signer-b8d5", "0xb8d50f0bae75bf6e03c104903d7c3afc4a6596da"),
]
BLOCKSCOUT = [
    ("polygon", "https://polygon.blockscout.com/api"),
    ("ethereum", "https://eth.blockscout.com/api"),
]
RPC_FALLBACK = "https://ethereum-rpc.publicnode.com"
UA = "Mozilla/5.0 (compatible; artex-onchain-probe-139405)"


def http_json(url, data=None, headers=None, timeout=30):
    h = {"User-Agent": UA, "Accept": "application/json"}
    if headers:
        h.update(headers)
    if data is not None:
        h["Content-Type"] = "application/json"
        data = json.dumps(data).encode()
    req = urllib.request.Request(url, data=data, headers=h)
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            status = r.status
        text = raw.decode("utf-8", "replace")
        try:
            body = json.loads(text)
        except Exception:
            body = None
        return {"http_status": status, "json": body, "text_head": text[:1500],
                "bytes": len(raw), "elapsed_ms": int((time.time() - t0) * 1000)}
    except urllib.error.HTTPError as e:
        try:
            text = e.read().decode("utf-8", "replace")
        except Exception:
            text = ""
        return {"http_status": e.code, "json": None, "text_head": text[:1500],
                "bytes": len(text), "elapsed_ms": int((time.time() - t0) * 1000)}
    except Exception as e:
        return {"http_status": None, "error": repr(e), "elapsed_ms": int((time.time() - t0) * 1000)}


def blockscout_queries():
    qs = []
    for chain, base in BLOCKSCOUT:
        for label, data in SEL.items():
            qs.append((chain, base, "eth_call " + label,
                       {"module": "proxy", "action": "eth_call", "to": PYTHLAZER,
                        "data": data, "tag": "latest"}))
        qs.append((chain, base, "eth_getCode PythLazer " + PYTHLAZER,
                   {"module": "proxy", "action": "eth_getCode", "address": PYTHLAZER, "tag": "latest"}))
        for name, addr in ADDRS:
            qs.append((chain, base, "balance %s %s" % (name, addr),
                       {"module": "account", "action": "balance", "address": addr, "tag": "latest"}))
            qs.append((chain, base, "txlist %s %s" % (name, addr),
                       {"module": "account", "action": "txlist", "address": addr,
                        "startblock": 0, "endblock": 99999999, "page": 1, "offset": 100, "sort": "asc"}))
            qs.append((chain, base, "nonce %s %s" % (name, addr),
                       {"module": "proxy", "action": "eth_getTransactionCount", "address": addr, "tag": "latest"}))
            qs.append((chain, base, "txlistinternal %s %s" % (name, addr),
                       {"module": "account", "action": "txlistinternal", "address": addr,
                        "startblock": 0, "endblock": 99999999, "page": 1, "offset": 100, "sort": "asc"}))
    return qs


def run_blockscout():
    out = []
    qs = blockscout_queries()
    print("BLOCKSCOUT_QUERIES=%d" % len(qs))
    for i, (chain, base, label, params) in enumerate(qs):
        url = base + "?" + urllib.parse.urlencode(params)
        r = http_json(url, timeout=30)
        rec = {"idx": i, "chain": chain, "label": label, "url": url,
               "http_status": r.get("http_status")}
        if "error" in r:
            rec["error"] = r["error"]
        rec["elapsed_ms"] = r.get("elapsed_ms")
        if r.get("json") is not None:
            rec["response"] = r["json"]
        else:
            rec["text_head"] = r.get("text_head")
        out.append(rec)
        print("BS %d %s | %s | http=%s | %s" % (
            i, chain, label, r.get("http_status"),
            json.dumps(rec.get("response", rec.get("error", rec.get("text_head"))))[:300]))
        time.sleep(0.25)  # <= 4 req/s per host, sequential
    return out


def run_rpc_fallback():
    calls = [{"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []}]
    idmap = {1: "eth_chainId"}
    i = 2
    for label, data in SEL.items():
        calls.append({"jsonrpc": "2.0", "id": i, "method": "eth_call",
                      "params": [{"to": PYTHLAZER, "data": data}, "latest"]})
        idmap[i] = "eth_call " + label
        i += 1
    calls.append({"jsonrpc": "2.0", "id": i, "method": "eth_getCode", "params": [PYTHLAZER, "latest"]})
    idmap[i] = "eth_getCode PythLazer"
    i += 1
    for name, addr in ADDRS:
        calls.append({"jsonrpc": "2.0", "id": i, "method": "eth_getBalance", "params": [addr, "latest"]})
        idmap[i] = "eth_getBalance %s %s" % (name, addr)
        i += 1
        calls.append({"jsonrpc": "2.0", "id": i, "method": "eth_getTransactionCount", "params": [addr, "latest"]})
        idmap[i] = "eth_getTransactionCount %s %s" % (name, addr)
        i += 1
        calls.append({"jsonrpc": "2.0", "id": i, "method": "eth_getCode", "params": [addr, "latest"]})
        idmap[i] = "eth_getCode %s %s" % (name, addr)
        i += 1
    r = http_json(RPC_FALLBACK, data=calls, timeout=40)
    res = {"url": RPC_FALLBACK, "calls": len(calls), "http_status": r.get("http_status"),
           "elapsed_ms": r.get("elapsed_ms")}
    if "error" in r:
        res["error"] = r["error"]
    if r.get("json") is not None:
        items = r["json"]
        if isinstance(items, dict):
            items = [items]
        parsed = []
        for item in items:
            if not isinstance(item, dict):
                parsed.append({"raw": item})
                continue
            rid = item.get("id")
            parsed.append({"id": rid, "label": idmap.get(rid, "?"),
                           "result": item.get("result"), "error": item.get("error")})
        res["responses"] = parsed
    else:
        res["text_head"] = r.get("text_head")
    print("RPC_FALLBACK http=%s calls=%s" % (res.get("http_status"), len(calls)))
    if "responses" in res:
        for x in res["responses"]:
            print("RPC", x.get("label"), "=>", json.dumps(x.get("result", x.get("error")))[:300])
    return res


def build_summary(bs, rpc):
    lines = []
    lines.append("intent=139405 pythlazer=%s" % PYTHLAZER)
    lines.append("blockscout_records=%d" % len(bs))
    for rec in bs:
        if rec["label"].startswith("eth_call") or rec["label"].startswith("eth_getCode PythLazer"):
            resp = rec.get("response")
            val = None
            if isinstance(resp, dict):
                val = resp.get("result", resp)
            lines.append("CONTRACT %s | %s | http=%s | %s" % (
                rec["chain"], rec["label"], rec.get("http_status"),
                json.dumps(val)[:500] if val is not None else rec.get("error", rec.get("text_head"))))
    for chain in ("polygon", "ethereum"):
        for rec in bs:
            if rec["chain"] != chain:
                continue
            lab = rec["label"]
            resp = rec.get("response")
            if lab.startswith("balance ") or lab.startswith("nonce "):
                val = resp.get("result") if isinstance(resp, dict) else None
                lines.append("%s | %s | http=%s | %s" % (chain, lab, rec.get("http_status"), val))
            elif lab.startswith("txlist "):
                n = None
                if isinstance(resp, dict):
                    r = resp.get("result")
                    n = len(r) if isinstance(r, list) else r
                lines.append("%s | %s | http=%s | count=%s" % (chain, lab, rec.get("http_status"), n))
    if rpc.get("responses"):
        for x in rpc["responses"]:
            lines.append("RPC | %s | %s" % (x.get("label"), json.dumps(x.get("result", x.get("error")))[:300]))
    return "\n".join(lines)


def gh_headers():
    h = {"Accept": "application/vnd.github+json",
         "User-Agent": "artex-onchain-probe-139405",
         "X-GitHub-Api-Version": "2022-11-28"}
    if GITHUB_TOKEN:
        h["Authorization"] = "Bearer " + GITHUB_TOKEN
    return h


def gh_put(path, data_bytes, message):
    url = GH_API + "/repos/" + REPO + "/contents/" + path
    sha = None
    req = urllib.request.Request(url, headers=gh_headers())
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            meta = json.loads(r.read())
            sha = meta.get("sha")
    except urllib.error.HTTPError as e:
        if e.code != 404:
            print("GH_GET %s -> %s" % (path, e.code))
    except Exception as e:
        print("GH_GET %s -> %r" % (path, e))
    payload = {"message": message,
               "content": base64.b64encode(data_bytes).decode(),
               "branch": "main"}
    if sha:
        payload["sha"] = sha
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers=dict(gh_headers(), **{"Content-Type": "application/json"}),
                                 method="PUT")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            body = json.loads(r.read())
            print("GH_PUT %s -> %s sha=%s" % (path, r.status, (body.get("content") or {}).get("sha")))
            return r.status
    except urllib.error.HTTPError as e:
        print("GH_PUT %s FAILED %s %s" % (path, e.code, e.read().decode("utf-8", "replace")[:400]))
        return e.code
    except Exception as e:
        print("GH_PUT %s ERR %r" % (path, e))
        return None


def main():
    t0 = time.time()
    bs = run_blockscout()
    rpc = run_rpc_fallback()
    summary = build_summary(bs, rpc)
    results = {
        "intent": 139405,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "pythlazer": PYTHLAZER,
        "selectors": SEL,
        "addresses": ADDRS,
        "blockscout": bs,
        "rpc_fallback": rpc,
        "summary": summary,
        "duration_s": round(time.time() - t0, 1),
    }
    print("===== SUMMARY =====")
    print(summary)
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(OUT_JSON, "w") as f:
        json.dump(results, f, indent=1)
    with open(OUT_SUMMARY, "w") as f:
        f.write(summary + "\n")
    gh_put(OUT_JSON, json.dumps(results, indent=1).encode(), "onchain probe 139405 results %s" % time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    gh_put(OUT_SUMMARY, (summary + "\n").encode(), "onchain probe 139405 summary %s" % time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    print("DONE")


if __name__ == "__main__":
    main()
