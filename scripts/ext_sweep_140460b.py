#!/usr/bin/env python3
"""Intent 140460 round 2 — close the gaps left by round 1 (results-140460).

Gaps: GitLab global search is 401 anonymous -> use anonymous project/group/user search;
Gitee HTML gave captcha -> use search.gitee.com; GHCR token "invalid token" -> proper token flow
with control repo; ECR-public alias existence check with control; Brave 429 for 13 addresses ->
retry slowly; DDG 202 anomaly -> try lite.duckduckgo.com; add mojeek; extract SERP result links.
"""
import base64
import hashlib
import io
import json
import os
import re
import time
import urllib.parse
from datetime import datetime, timezone

import requests

OUT_DIR = "results-140460b"
RAW_DIR = os.path.join(OUT_DIR, "raw")
os.makedirs(RAW_DIR, exist_ok=True)

CANDIDATE_ADDRS = [
    "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
    "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc",
    "0x90f79bf6eb2c4f870365e785982e1f101e93b906",
    "0xfc46da4cbabdca9f903863de571e03a39d9079ad",
    "0x5a6472782a098230e04a891a78beee1b7d48e90c",
    "0x067abc270c4638869cd347530be34cbdd93d0ea1",
    "0xfbce3ca18556301f60de387f706787527afc23a4",
    "0x5f9f8420fc91e604e68c47c36db92cbd34b7c552",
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

RE_0X64 = re.compile(r"(?<![0-9a-fA-F])0x[0-9a-fA-F]{64}(?![0-9a-fA-F])")
RE_HEX64 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
RE_ADDR40 = re.compile(r"(?<![0-9a-fA-F])0x[0-9a-fA-F]{40}(?![0-9a-fA-F])")
RE_ORACLE_ASSIGN = re.compile(r"ORACLE_SIGNER_[A-Z0-9_]+\s*[=:]\s*[\"']?([^\s\"'&,;<>]{1,120})")
RE_AKIA = re.compile(r"AKIA[0-9A-Z]{16}")
RE_GHP = re.compile(r"ghp_[A-Za-z0-9]{20,50}")
RE_OPREF = re.compile(r"op://[A-Za-z0-9_./\-]+")
RE_CRYPTO = re.compile(r'"crypto"\s*:')
KEYCTX = re.compile(r"(private[_-]?key|priv[_-]?key|PRIVATE_KEY|ORACLE_SIGNER|signer|secret|wallet|deployer|key\s*[=:])", re.IGNORECASE)

SESSION = requests.Session()
SESSION.headers.update({
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Accept-Language": "en-US,en;q=0.9",
})
RECORDS = []
HITS = {"keys": [], "oracle": [], "tokens": [], "oprefs": [], "keystore": 0, "addr_known": 0}
REQ = 0
MAXRAW = 300_000


def _safe(n):
    return re.sub(r"[^A-Za-z0-9_.\-]", "_", n)[:140]


def scan(rec_name, source, text):
    for m in RE_0X64.finditer(text):
        k = m.group(0).lower()
        ctx = text[max(0, m.start() - 100):m.start() + 60].replace("\n", " ")
        if KEYCTX.search(text[max(0, m.start() - 120):m.start() + 20]):
            HITS["keys"].append({"key": k, "source": source, "ctx": ctx[:200]})
    for m in RE_HEX64.finditer(text):
        h = m.group(0).lower()
        ctx = text[max(0, m.start() - 100):m.start() + 60].replace("\n", " ")
        if KEYCTX.search(text[max(0, m.start() - 120):m.start() + 20]):
            HITS["keys"].append({"key": "0x" + h, "source": source, "ctx": ctx[:200]})
    for m in RE_ORACLE_ASSIGN.finditer(text):
        s = text[m.start():m.start() + 120].replace("\n", " ")
        if "=" in s and not s.split("=", 1)[1].startswith("&"):
            HITS["oracle"].append({"source": source, "assign": s[:160]})
    for rx, cls in ((RE_GHP, "ghp_"), (RE_AKIA, "AKIA")):
        for m in rx.finditer(text):
            HITS["tokens"].append({"class": cls, "token": m.group(0), "source": source})
    for m in RE_OPREF.finditer(text):
        HITS["oprefs"].append({"ref": m.group(0), "source": source})
    if RE_CRYPTO.search(text):
        HITS["keystore"] += 1
    for m in RE_ADDR40.finditer(text):
        if m.group(0).lower() in CANDIDATE_ADDRS_SET:
            HITS["addr_known"] += 1


CANDIDATE_ADDRS_SET = set(CANDIDATE_ADDRS)


def fetch(name, url, headers=None, timeout=30, method="GET", retries=1, save_raw=True):
    global REQ
    rec = {"name": name, "url": url, "status": None, "bytes": 0, "error": None, "content_type": None, "final_url": None}
    body = None
    for attempt in range(retries + 1):
        try:
            REQ += 1
            r = SESSION.request(method, url, headers=headers or {}, timeout=timeout)
            body = r.content
            rec.update(status=r.status_code, bytes=len(body),
                       content_type=r.headers.get("content-type", ""), final_url=r.url)
            rec["error"] = None
            rec["www_auth"] = r.headers.get("WWW-Authenticate")
            break
        except Exception as e:  # noqa
            rec["error"] = f"{type(e).__name__}: {e}"[:250]
            body = None
            time.sleep(1.0)
    if body is not None:
        if save_raw:
            with open(os.path.join(RAW_DIR, _safe(name) + ".txt"), "wb") as f:
                f.write(body[:MAXRAW])
        scan(name, url, body.decode("utf-8", errors="replace"))
        rec["_body"] = body
    RECORDS.append(rec)
    print(f"[{rec['status']}] {name} {rec['bytes']}b {rec['error'] or ''}")
    return rec


def jb(rec):
    b = rec.get("_body")
    if b is None:
        return None
    try:
        return json.loads(b.decode("utf-8", errors="replace"))
    except Exception:
        return None


def q(s):
    return urllib.parse.quote(s, safe="")


def serp_links(engine, text):
    links = []
    if engine == "bing":
        for m in re.finditer(r'<li class="b_algo".*?<h2[^>]*>\s*<a[^>]*href="([^"]+)"[^>]*>(.*?)</a>', text, re.S):
            links.append({"url": m.group(1)[:300], "title": re.sub("<[^>]+>", "", m.group(2))[:150]})
    elif engine == "brave":
        for m in re.finditer(r'<a[^>]+href="(https?://[^"]+)"[^>]*class="[^"]*result', text):
            links.append({"url": m.group(1)[:300]})
        if not links:
            for m in re.finditer(r'"url":"(https?://[^"]+)"', text):
                u = m.group(1)
                if "brave.com" not in u and "search.brave" not in u:
                    links.append({"url": u[:300]})
    elif engine == "ddg_lite":
        for m in re.finditer(r"<a[^>]+class=['\"]result-link['\"][^>]*href=['\"]([^'\"]+)['\"]", text):
            links.append({"url": m.group(1)[:300]})
    elif engine == "mojeek":
        for m in re.finditer(r'<a[^>]+href="(https?://[^"]+)"[^>]*class="ob"', text):
            links.append({"url": m.group(1)[:300]})
    elif engine == "google":
        for m in re.finditer(r'<a href="/url\?q=(https?://[^&"]+)', text):
            links.append({"url": urllib.parse.unquote(m.group(1))[:300]})
    return links[:15]


# ---------------------------------------------------------------------------
def part_gitlab():
    for term in ("oracle-signer", "ORACLE_SIGNER_PRIVATE_KEY", "artex", "artex/oracle-signer", "artex-io"):
        rec = fetch("gitlab_projects_" + re.sub(r"[^A-Za-z0-9]", "_", term),
                    "https://gitlab.com/api/v4/projects?search=" + q(term) + "&per_page=100&order_by=star_count", timeout=30)
        d = jb(rec)
        if isinstance(d, list):
            rec["parsed"] = {"count": len(d),
                             "paths": [x.get("path_with_namespace") for x in d[:30]]}
        else:
            rec["parsed"] = d if isinstance(d, dict) else None
    rec = fetch("gitlab_groups_search_artex", "https://gitlab.com/api/v4/groups?search=artex&per_page=100", timeout=30)
    d = jb(rec)
    rec["parsed"] = {"count": len(d) if isinstance(d, list) else None,
                     "paths": [x.get("full_path") for x in (d or [])][:30] if isinstance(d, list) else None}
    rec = fetch("gitlab_users_search_artex", "https://gitlab.com/api/v4/users?search=artex&per_page=100", timeout=30)
    d = jb(rec)
    rec["parsed"] = {"count": len(d) if isinstance(d, list) else None,
                     "usernames": [x.get("username") for x in (d or [])][:30] if isinstance(d, list) else None}
    # web search page (anonymous)
    for term in ("ORACLE_SIGNER_PRIVATE_KEY", "oracle-signer"):
        rec = fetch("gitlab_websearch_" + re.sub(r"[^A-Za-z0-9]", "_", term),
                    "https://gitlab.com/search?search=" + q(term) + "&scope=blobs", timeout=30)
        t = rec.get("_body", b"").decode("utf-8", errors="replace") if rec.get("_body") else ""
        rec["parsed"] = {"html_len": len(t), "mentions_oracle_signer": t.lower().count("oracle-signer")}


def part_gitee():
    for term in ("ORACLE_SIGNER_PRIVATE_KEY", "ORACLE_SIGNER_KEYSTORE_JSON", "oracle-signer-production", "oracle-signer", "artex"):
        rec = fetch("gitee_search_" + re.sub(r"[^A-Za-z0-9]", "_", term),
                    "https://search.gitee.com/?q=" + q(term) + "&type=code", timeout=30)
        t = rec.get("_body", b"").decode("utf-8", errors="replace") if rec.get("_body") else ""
        rec["parsed"] = {"html_len": len(t), "captcha": ("BIOC" in t or "安全验证" in t),
                         "artex_mentions": t.lower().count("artex")}
    for term in ("oracle-signer", "artex"):
        rec = fetch("gitee_api_search_repos2_" + term,
                    "https://gitee.com/api/v5/search/repositories?q=" + q(term) + "&per_page=20", timeout=30)
        rec["parsed"] = {"body_head": (rec.get("_body") or b"")[:200].decode("utf-8", errors="replace")}


def part_ghcr_ecr():
    # --- ghcr proper flow
    rec = fetch("ghcr_v2_ping", "https://ghcr.io/v2/", timeout=25)
    rec["parsed"] = {"www_auth": rec.get("www_auth")}
    def ghcr(repo, label):
        tr = fetch(label + "_token", "https://ghcr.io/token?service=ghcr.io&scope=repository:" + repo + ":pull", timeout=25)
        d = jb(tr)
        tok = (d or {}).get("token") if isinstance(d, dict) else None
        tr["parsed"] = {"has_token": bool(tok), "keys": list(d.keys()) if isinstance(d, dict) else None,
                        "body_head": (tr.get("_body") or b"")[:150].decode("utf-8", errors="replace")}
        hdr = {"Accept": "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json"}
        if tok:
            hdr["Authorization"] = "Bearer " + tok
        tags = fetch(label + "_tags", f"https://ghcr.io/v2/{repo}/tags/list", headers=hdr, timeout=25)
        td = jb(tags)
        tags["parsed"] = {"body": td if isinstance(td, (dict, list)) else (tags.get("_body") or b"")[:200].decode("utf-8", errors="replace")}
        if isinstance(td, dict) and td.get("tags"):
            for tg in td["tags"][:2]:
                m = fetch(label + f"_manifest_{tg}", f"https://ghcr.io/v2/{repo}/manifests/{tg}", headers=hdr, timeout=25, save_raw=False)
                md = jb(m)
                if isinstance(md, dict):
                    cfg = (md.get("config") or {}).get("digest")
                    if cfg:
                        fetch(label + f"_config_{tg}", f"https://ghcr.io/v2/{repo}/blobs/{cfg}", headers={"Authorization": hdr.get("Authorization", "")}, timeout=30)
    ghcr("actions/actions-runner", "ghcr_ctrl")
    for repo in ("artex-io/oracle-signer", "artex/oracle-signer", "artexio/oracle-signer", "artex/oracle_signer", "artex-io/artex"):
        ghcr(repo, "ghcr2_" + re.sub(r"[^A-Za-z0-9]", "_", repo))

    # --- ECR public: control + alias existence
    def ecr_token(repo):
        tr = fetch("ecr_token_" + re.sub(r"[^A-Za-z0-9]", "_", repo),
                   "https://public.ecr.aws/token/?service=public.ecr.aws&scope=repository:" + repo + ":pull", timeout=25)
        d = jb(tr)
        tok = (d or {}).get("token") if isinstance(d, dict) else None
        tr["parsed"] = {"has_token": bool(tok), "body_head": (tr.get("_body") or b"")[:120].decode("utf-8", errors="replace")}
        return tok
    for repo in ("amazonlinux/amazonlinux", "artex/oracle-signer", "artex/oracle_signer", "artex-io/oracle-signer",
                 "fakealias12345/foo", "artex/definitely-no-such-repo-140460"):
        tok = ecr_token(repo)
        hdr = {"Accept": "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json"}
        if tok:
            hdr["Authorization"] = "Bearer " + tok
        r = fetch("ecr_tags_" + re.sub(r"[^A-Za-z0-9]", "_", repo), f"https://public.ecr.aws/v2/{repo}/tags/list", headers=hdr, timeout=25)
        r["parsed"] = {"body_head": (r.get("_body") or b"")[:250].decode("utf-8", errors="replace")}
        if isinstance(jb(r), dict) and jb(r).get("tags"):
            tg = jb(r)["tags"][0]
            m = fetch("ecr_manifest_" + re.sub(r"[^A-Za-z0-9]", "_", repo),
                      f"https://public.ecr.aws/v2/{repo}/manifests/{tg}", headers=hdr, timeout=25, save_raw=False)
            md = jb(m)
            if isinstance(md, dict):
                cfg = (md.get("config") or {}).get("digest")
                if cfg:
                    fetch("ecr_config_" + re.sub(r"[^A-Za-z0-9]", "_", repo),
                          f"https://public.ecr.aws/v2/{repo}/blobs/{cfg}", headers={"Authorization": hdr.get("Authorization", "")}, timeout=30)
    # ECR public API DescribeRepositories for registryId artex
    for ep in ("https://api.ecr-public.us-east-1.amazonaws.com/", "https://api.ecr-public.aws.com/"):
        body = json.dumps({"registryId": "artex", "maxResults": 100}).encode()
        rec = fetch("ecr_public_api_describe_repos_" + re.sub(r"[^A-Za-z0-9]", "_", ep),
                    ep, method="POST",
                    headers={"Content-Type": "application/x-amz-json-1.1",
                             "X-Amz-Target": "SpencerFrontendService.DescribeRepositories"},
                    timeout=25)
        rec["parsed"] = {"body_head": (rec.get("_body") or b"")[:400].decode("utf-8", errors="replace")}

    # --- Docker Hub: token flow control + user/org probe
    tr = fetch("dh_token_ctrl", "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/alpine:pull", timeout=25)
    tok = (jb(tr) or {}).get("token") if isinstance(jb(tr), dict) else None
    tr["parsed"] = {"has_token": bool(tok)}
    if tok:
        r = fetch("dh_ctrl_alpine_tags", "https://registry-1.docker.io/v2/library/alpine/tags/list",
                  headers={"Authorization": "Bearer " + tok}, timeout=25)
        d = jb(r)
        r["parsed"] = {"tag_count": len(d.get("tags", [])) if isinstance(d, dict) else None}
    for u in ("artex", "artex-io", "artexio"):
        r = fetch("dockerhub_user_" + u, f"https://hub.docker.com/v2/users/{u}/", timeout=25)
        r["parsed"] = {"body_head": (r.get("_body") or b"")[:200].decode("utf-8", errors="replace")}
    # hub search more terms
    for term in ("artex signer", "artex-oracle", "oraclesigner", "oracle_signer"):
        r = fetch("dockerhub_search2_" + re.sub(r"[^A-Za-z0-9]", "_", term),
                  "https://hub.docker.com/v2/search/repositories/?query=" + q(term) + "&page_size=50", timeout=25)
        d = jb(r)
        r["parsed"] = {"count": (d or {}).get("count") if isinstance(d, dict) else None,
                       "names": [x.get("repo_name") for x in ((d or {}).get("results") or [])][:20] if isinstance(d, dict) else None}


def part_web():
    # Brave: the 13 addresses rate-limited in round 1 (all but the first two)
    for addr in CANDIDATE_ADDRS[2:]:
        for attempt in range(3):
            rec = fetch("brave2_" + addr[:12], "https://search.brave.com/search?q=" + q(addr), timeout=30)
            if rec["status"] == 200:
                break
            time.sleep(8)
        t = rec.get("_body", b"").decode("utf-8", errors="replace") if rec.get("_body") else ""
        links = serp_links("brave", t)
        rec["parsed"] = {"html_len": len(t), "links": links[:10], "artex_mentions": t.lower().count("artex")}
        time.sleep(3.0)

    # DDG lite for the 5 terms
    for term in ("ORACLE_SIGNER_PRIVATE_KEY", "ORACLE_SIGNER_KEYSTORE_JSON", "oracle-signer-production",
                 '"artex" "oracle-signer"', '"artex.io oracle signer"'):
        rec = fetch("ddglite_" + re.sub(r"[^A-Za-z0-9]", "_", term)[:60],
                    "https://lite.duckduckgo.com/lite/?q=" + q(term), timeout=30)
        t = rec.get("_body", b"").decode("utf-8", errors="replace") if rec.get("_body") else ""
        rec["parsed"] = {"html_len": len(t), "links": serp_links("ddg_lite", t)[:10],
                         "anomaly": ("anomaly" in t.lower()), "artex_mentions": t.lower().count("artex")}
        time.sleep(2.0)

    # Mojeek for the 5 terms
    for term in ("ORACLE_SIGNER_PRIVATE_KEY", "ORACLE_SIGNER_KEYSTORE_JSON", "oracle-signer-production",
                 '"artex" "oracle-signer"', '"artex.io oracle signer"'):
        rec = fetch("mojeek_" + re.sub(r"[^A-Za-z0-9]", "_", term)[:60],
                    "https://www.mojeek.com/search?q=" + q(term), timeout=30)
        t = rec.get("_body", b"").decode("utf-8", errors="replace") if rec.get("_body") else ""
        rec["parsed"] = {"html_len": len(t), "links": serp_links("mojeek", t)[:10],
                         "artex_mentions": t.lower().count("artex")}
        time.sleep(2.0)

    # Google for the 5 terms
    for term in ("ORACLE_SIGNER_PRIVATE_KEY", "ORACLE_SIGNER_KEYSTORE_JSON", "oracle-signer-production",
                 '"artex" "oracle-signer"', '"artex.io oracle signer"'):
        rec = fetch("google_" + re.sub(r"[^A-Za-z0-9]", "_", term)[:60],
                    "https://www.google.com/search?q=" + q(term) + "&num=20", timeout=30)
        t = rec.get("_body", b"").decode("utf-8", errors="replace") if rec.get("_body") else ""
        rec["parsed"] = {"html_len": len(t), "links": serp_links("google", t)[:10],
                         "artex_mentions": t.lower().count("artex"),
                         "consent": ("consent" in t.lower() and "before you continue" in t.lower())}
        time.sleep(2.0)

    # Re-extract bing links for the 5 terms + 17 addresses to persist a machine-readable SERP summary
    bing_recs = []
    for term in ("ORACLE_SIGNER_PRIVATE_KEY", "ORACLE_SIGNER_KEYSTORE_JSON", "oracle-signer-production",
                 '"artex" "oracle-signer"', '"artex.io oracle signer"') + tuple(CANDIDATE_ADDRS):
        rec = fetch("bing2_" + re.sub(r"[^A-Za-z0-9]", "_", term)[:60],
                    "https://www.bing.com/search?q=" + q(term) + "&count=30", timeout=30)
        t = rec.get("_body", b"").decode("utf-8", errors="replace") if rec.get("_body") else ""
        links = serp_links("bing", t)
        rec["parsed"] = {"html_len": len(t), "links": links[:10], "artex_mentions": t.lower().count("artex"),
                         "b_algo": t.count("b_algo")}
        bing_recs.append(term)
        time.sleep(1.5)


def main():
    started = datetime.now(timezone.utc).isoformat()
    for nm, fn in (("gitlab", part_gitlab), ("gitee", part_gitee), ("ghcr_ecr_dh", part_ghcr_ecr), ("web", part_web)):
        try:
            print("=== section", nm)
            fn()
        except Exception as e:
            print("SECTION ERROR", nm, repr(e))
            RECORDS.append({"name": "SECTION_ERROR_" + nm, "error": repr(e), "status": None})
    for r in RECORDS:
        r.pop("_body", None)
    out = {"intent": 140460, "round": 2, "started": started,
           "finished": datetime.now(timezone.utc).isoformat(), "requests": REQ,
           "records": RECORDS, "hits": HITS}
    with open(os.path.join(OUT_DIR, "keyhunt-results-140460b.json"), "w") as f:
        json.dump(out, f, indent=1)
    lines = [f"INTENT 140460 ROUND2 started={started} finished={out['finished']} requests={REQ}",
             f"records={len(RECORDS)} keys={len(HITS['keys'])} oracle={len(HITS['oracle'])} tokens={len(HITS['tokens'])} oprefs={len(HITS['oprefs'])} keystore={HITS['keystore']} known_addr_hits={HITS['addr_known']}", ""]
    for k in HITS["keys"]:
        lines.append(f"KEY-HIT | {k['key']} | SOURCE={k['source']} | ctx={k['ctx'][:150]}")
    for o in HITS["oracle"]:
        lines.append(f"ORACLE | {o['assign']} | SOURCE={o['source']}")
    for t in HITS["tokens"]:
        lines.append(f"TOKEN | {t['token']} | SOURCE={t['source']}")
    for o in HITS["oprefs"]:
        lines.append(f"OPREF | {o['ref']} | SOURCE={o['source']}")
    lines.append("")
    for r in RECORDS:
        pj = r.get("parsed")
        lines.append(f"{r.get('status')} | {r['name']} | {r['bytes']}b | {r['url'][:200]} | err={r.get('error')} | parsed={json.dumps(pj, ensure_ascii=False)[:600]}")
    with open(os.path.join(OUT_DIR, "summary-140460b.txt"), "w") as f:
        f.write("\n".join(lines) + "\n")
    print("DONE", out["finished"], "requests", REQ)


if __name__ == "__main__":
    main()
