#!/usr/bin/env python3
# Intent 139405 round 2 - on-chain state probe.
# Uses Blockscout /api/eth-rpc JSON-RPC endpoints + independent RPC fallbacks, plus slow-paced
# Blockscout legacy account queries. Writes results back via GitHub contents API.
import json, os, time, base64, urllib.request, urllib.parse, urllib.error

GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
REPO = os.environ.get("GITHUB_REPOSITORY", "fortunaforever007/tkprobe")
GH_API = "https://api.github.com"
OUT_DIR = "results-139405"
OUT_JSON = OUT_DIR + "/round2_results.json"
OUT_SUMMARY = OUT_DIR + "/round2_summary.txt"
DEADLINE_S = float(os.environ.get("ROUND2_DEADLINE_S", "420"))

PYTHLAZER = "0xACeA761c27A909d4D3895128EBe6370FDE2dF481"
SIGNER_ARG = "0xb8d50f0bae75bf6e03c104903d7c3afc4a6596da"
LIVE_SIGNER = "0x26fb61a864c758ae9fba027a96010480658385b9"
IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
ADMIN_SLOT = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
SEL = {
    "owner()": "0x8da5cb5b",
    "getTrustedSigners()": "0x1d9c68c3",
    "getTrustedSignerExpiry(0xb8d5...)": "0xe656a69d" + "0" * 24 + SIGNER_ARG[2:],
    "isValidSigner(0xb8d5...)": "0xd5f50582" + "0" * 24 + SIGNER_ARG[2:],
    "getTrustedSignerExpiry(0x26fb...)": "0xe656a69d" + "0" * 24 + LIVE_SIGNER[2:],
    "isValidSigner(0x26fb...)": "0xd5f50582" + "0" * 24 + LIVE_SIGNER[2:],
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
BLOCKSCOUT_RPC = [
    ("polygon-blockscout", "https://polygon.blockscout.com/api/eth-rpc"),
    ("ethereum-blockscout", "https://eth.blockscout.com/api/eth-rpc"),
    ("polygon-rpc", "https://polygon-rpc.com"),
    ("ethereum-publicnode", "https://ethereum-rpc.publicnode.com"),
]
BLOCKSCOUT_LEGACY = [
    ("polygon", "https://polygon.blockscout.com/api"),
    ("ethereum", "https://eth.blockscout.com/api"),
]
UA = "Mozilla/5.0 (compatible; artex-onchain-probe-139405-r2)"


def http_json(url, data=None, timeout=30):
    h = {"User-Agent": UA, "Accept": "application/json"}
    if data is not None:
        h["Content-Type"] = "application/json"
        data = json.dumps(data).encode()
    req = urllib.request.Request(url, data=data, headers=h)
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            status = r.status
            hdrs = dict(r.headers.items())
        text = raw.decode("utf-8", "replace")
        try:
            body = json.loads(text)
        except Exception:
            body = None
        return {"http_status": status, "json": body, "text_head": text[:1500],
                "retry_after": hdrs.get("Retry-After"),
                "bytes": len(raw), "elapsed_ms": int((time.time() - t0) * 1000)}
    except urllib.error.HTTPError as e:
        try:
            text = e.read().decode("utf-8", "replace")
        except Exception:
            text = ""
        return {"http_status": e.code, "json": None, "text_head": text[:1500],
                "retry_after": e.headers.get("Retry-After") if e.headers else None,
                "bytes": len(text), "elapsed_ms": int((time.time() - t0) * 1000)}
    except Exception as e:
        return {"http_status": None, "error": repr(e), "elapsed_ms": int((time.time() - t0) * 1000)}


def rpc_calls():
    calls = []
    idmap = {}
    i = 0
    def add(method, params, label):
        nonlocal i
        i += 1
        calls.append({"jsonrpc": "2.0", "id": i, "method": method, "params": params})
        idmap[i] = label
    add("eth_chainId", [], "eth_chainId")
    add("eth_blockNumber", [], "eth_blockNumber")
    for label, data in SEL.items():
        add("eth_call", [{"to": PYTHLAZER, "data": data}, "latest"], "eth_call " + label)
    add("eth_getCode", [PYTHLAZER, "latest"], "eth_getCode PythLazer")
    add("eth_getStorageAt", [PYTHLAZER, IMPL_SLOT, "latest"], "eth_getStorageAt PythLazer EIP1967-impl")
    add("eth_getStorageAt", [PYTHLAZER, ADMIN_SLOT, "latest"], "eth_getStorageAt PythLazer EIP1967-admin")
    for name, addr in ADDRS:
        add("eth_getBalance", [addr, "latest"], "eth_getBalance %s %s" % (name, addr))
        add("eth_getTransactionCount", [addr, "latest"], "eth_getTransactionCount %s %s" % (name, addr))
        add("eth_getCode", [addr, "latest"], "eth_getCode %s %s" % (name, addr))
    return calls, idmap


def run_rpc_hosts():
    out = []
    calls, idmap = rpc_calls()
    print("RPC_CALLS=%d" % len(calls))
    for name, url in BLOCKSCOUT_RPC:
        r = http_json(url, data=calls, timeout=45)
        rec = {"host": name, "url": url, "http_status": r.get("http_status"), "calls": len(calls),
               "elapsed_ms": r.get("elapsed_ms")}
        if "error" in r:
            rec["error"] = r["error"]
        if r.get("json") is not None:
            items = r["json"]
            if isinstance(items, dict):
                items = [items]
            parsed = []
            for item in items:
                if not isinstance(item, dict):
                    parsed.append({"raw": item}); continue
                rid = item.get("id")
                parsed.append({"id": rid, "label": idmap.get(rid, "?"),
                               "result": item.get("result"), "error": item.get("error")})
            rec["responses"] = parsed
        else:
            rec["text_head"] = r.get("text_head")
        out.append(rec)
        print("RPC_HOST %s http=%s" % (name, r.get("http_status")))
        if "responses" in rec:
            for x in rec["responses"]:
                if x["label"].startswith(("eth_chainId", "eth_blockNumber", "eth_call", "eth_getCode PythLazer", "eth_getStorageAt")):
                    print("  %s => %s" % (x["label"], json.dumps(x.get("result", x.get("error")))[:300]))
        else:
            print("  ERR", str(rec.get("error") or rec.get("text_head"))[:200])
        time.sleep(0.5)
    return out


def run_legacy():
    out = []
    t0 = time.time()
    for chain, base in BLOCKSCOUT_LEGACY:
        pace = 1.5
        for name, addr in ADDRS:
            for action, extra in (("balance", {"tag": "latest"}),
                                  ("txlist", {"startblock": 0, "endblock": 99999999,
                                              "page": 1, "offset": 100, "sort": "asc"})):
                if time.time() - t0 > DEADLINE_S:
                    out.append({"chain": chain, "label": "%s %s %s" % (action, name, addr),
                                "skipped": "deadline"})
                    continue
                params = {"module": "account", "action": action, "address": addr}
                params.update(extra)
                url = base + "?" + urllib.parse.urlencode(params)
                attempts = 0
                while True:
                    attempts += 1
                    r = http_json(url, timeout=30)
                    st = r.get("http_status")
                    if st == 429 and attempts <= 4:
                        wait = float(r.get("retry_after") or 0) or min(8.0, 2.0 * attempts)
                        time.sleep(min(wait, 10.0))
                        pace = min(pace * 1.5, 8.0)
                        continue
                    break
                rec = {"chain": chain, "label": "%s %s %s" % (action, name, addr),
                       "url": url, "http_status": st, "attempts": attempts,
                       "elapsed_ms": r.get("elapsed_ms")}
                if r.get("json") is not None:
                    rec["response"] = r["json"]
                else:
                    rec["text_head"] = r.get("text_head")
                out.append(rec)
                brief = rec.get("response")
                if isinstance(brief, dict):
                    res = brief.get("result")
                    if action == "txlist" and isinstance(res, list):
                        brief = {"count": len(res), "status": brief.get("status"), "message": brief.get("message")}
                print("LEGACY %s | %s | http=%s attempts=%d | %s" % (
                    chain, rec["label"], st, attempts, json.dumps(brief)[:200]))
                if st == 200:
                    pace = max(1.2, pace / 2.0)
                time.sleep(pace)
    return out


def build_summary(rpc_hosts, legacy):
    lines = ["intent=139405 round2 pythlazer=%s" % PYTHLAZER]
    for rec in rpc_hosts:
        lines.append("RPC_HOST %s | http=%s | %s" % (
            rec["host"], rec.get("http_status"),
            rec.get("error") or rec.get("text_head") or "ok"))
        for x in rec.get("responses", []):
            lines.append("  %s | %s | %s" % (rec["host"], x.get("label"),
                                              json.dumps(x.get("result", x.get("error")))[:600]))
    for rec in legacy:
        lines.append("LEGACY %s | %s | http=%s | %s" % (
            rec.get("chain"), rec.get("label"), rec.get("http_status"),
            json.dumps(rec.get("response", rec.get("text_head", rec.get("skipped"))))[:250]))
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
    rpc_hosts = run_rpc_hosts()
    legacy = run_legacy()
    summary = build_summary(rpc_hosts, legacy)
    results = {"intent": 139405, "round": 2,
               "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               "pythlazer": PYTHLAZER, "selectors": SEL, "addresses": ADDRS,
               "rpc_hosts": rpc_hosts, "legacy_account": legacy,
               "summary": summary, "duration_s": round(time.time() - t0, 1)}
    print("===== ROUND2 SUMMARY =====")
    print(summary)
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(OUT_JSON, "w") as f:
        json.dump(results, f, indent=1)
    with open(OUT_SUMMARY, "w") as f:
        f.write(summary + "\n")
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    gh_put(OUT_JSON, json.dumps(results, indent=1).encode(), "onchain probe 139405 round2 results " + ts)
    gh_put(OUT_SUMMARY, (summary + "\n").encode(), "onchain probe 139405 round2 summary " + ts)
    print("DONE")


if __name__ == "__main__":
    main()
