#!/usr/bin/env python3
"""Intent 140755 — deep live crawl of artex.io / www.artex.io (Nuxt), unauthenticated
Cloudflare Access probe of api.artex.io, and HCP (HashiCorp Cloud Platform) lookups
for the hcp-domain-verification TXT token.
"""
import hashlib
import json
import os
import re
import time
from datetime import datetime, timezone

import arch_sweep_140226 as base

OUT_DIR = "results-140755"
RAW_DIR = os.path.join(OUT_DIR, "raw")
os.makedirs(RAW_DIR, exist_ok=True)
base.OUT_DIR = OUT_DIR
base.RAW_DIR = RAW_DIR
base.RECORDS = []
base.REQUEST_COUNT = 0
base.HITS["keys"] = []
base.HITS["oracle_vars"] = []
base.HITS["tokens"] = []
base.HITS["oprefs"] = []
base.HITS["keystore_blocks"] = []
base.HITS["aws"] = []
base.HITS["addresses"] = []
base.HITS["key_candidates"] = set()
base.SEEN_KEYS = set()

HDR_KEEP = {
    "location", "server", "content-type", "cf-ray", "cf-mitigated", "cf-cache-status",
    "www-authenticate", "allow", "access-control-allow-origin", "access-control-allow-methods",
    "access-control-allow-headers", "access-control-allow-credentials", "x-powered-by",
    "x-frame-options", "strict-transport-security", "cache-control", "vary", "via",
    "x-nextjs", "x-vercel-id", "x-matched-path", "x-envoy-upstream-service-time",
    "x-amzn-requestid", "x-amzn-errortype", "x-amz-request-id", "x-amz-bucket-region",
    "x-ms-request-id",
}

EXTRA = {
    "addr40": {}, "hex64_any": {}, "hosts": {}, "paths_in_js": set(),
    "snippets": [], "snippet_counts": {}, "titles": {}, "sitemap_locs": [],
    "access_hosts": set(),
}

SNIPPET_TERMS = ("signer", "oracle", "keystore", "wallet", "mnemonic", "private key",
                 "privateKey", "PRIVATE_KEY", "0x63c0c19a", "api.artex.io")
SNIPPET_PER_TERM = 20


def _title(text):
    m = re.search(r"<title[^>]*>(.*?)</title>", text, re.S | re.I)
    return m.group(1).strip()[:200] if m else None


def extra_scan(name, url, text):
    for m in base.RE_0X64.finditer(text):
        v = m.group(0).lower()
        d = EXTRA["hex64_any"]
        if v not in d and len(d) < 300:
            d[v] = {"v": v, "src": url,
                    "ctx": text[max(0, m.start() - 100):m.start() + 100].replace("\n", " ")[:220]}
    for m in base.RE_HEX64.finditer(text):
        v = m.group(0).lower()
        if ("0x" + v) in EXTRA["hex64_any"]:
            continue
        d = EXTRA["hex64_any"]
        if v not in d and len(d) < 300:
            d[v] = {"v": "0x" + v, "src": url,
                    "ctx": text[max(0, m.start() - 100):m.start() + 100].replace("\n", " ")[:220]}
    for m in base.RE_ADDR40.finditer(text):
        v = m.group(0).lower()
        d = EXTRA["addr40"]
        if v in d:
            d[v]["count"] += 1
        elif len(d) < 400:
            d[v] = {"addr": v, "src": url, "count": 1,
                    "ctx": text[max(0, m.start() - 70):m.start() + 70].replace("\n", " ")[:180]}
    for m in re.finditer(r"https?://([A-Za-z0-9][A-Za-z0-9._\-]{2,60})", text):
        h = m.group(1).lower()
        EXTRA["hosts"][h] = EXTRA["hosts"].get(h, 0) + 1
    for m in re.finditer(r'["\'`](/(?:api|_nuxt|_payload|_schema|cdn-cgi|v1|graphql)[A-Za-z0-9_\-./]{0,120})', text):
        if len(EXTRA["paths_in_js"]) < 800:
            EXTRA["paths_in_js"].add(m.group(1))
    for term in SNIPPET_TERMS:
        if EXTRA["snippet_counts"].get(term, 0) >= SNIPPET_PER_TERM:
            continue
        for m in re.finditer(re.escape(term), text, re.I):
            if EXTRA["snippet_counts"].get(term, 0) >= SNIPPET_PER_TERM:
                break
            EXTRA["snippets"].append({"term": term, "src": url,
                                      "ctx": text[max(0, m.start() - 70):m.start() + 110].replace("\n", " ")[:200]})
            EXTRA["snippet_counts"][term] = EXTRA["snippet_counts"].get(term, 0) + 1


def fetch2(name, url, method="GET", headers=None, timeout=25, retries=1, params=None,
           allow_redirects=True, save_raw=True, scan=True):
    rec = {"name": name, "url": url, "method": method, "status": None, "bytes": 0,
           "sha256": None, "content_type": None, "error": None, "headers": {},
           "parsed": None, "final_url": None, "location": None, "server": None}
    body = None
    for attempt in range(retries + 1):
        try:
            base.REQUEST_COUNT += 1
            r = base.SESSION.request(method, url, headers=headers or {}, timeout=timeout,
                                     params=params, allow_redirects=allow_redirects)
            body = r.content
            rec["status"] = r.status_code
            rec["bytes"] = len(body)
            rec["sha256"] = hashlib.sha256(body).hexdigest()
            rec["content_type"] = r.headers.get("content-type", "")
            rec["final_url"] = r.url
            rec["location"] = r.headers.get("location")
            rec["server"] = r.headers.get("server")
            hdrs = {}
            for k, v in r.headers.items():
                if k.lower() in HDR_KEEP:
                    hdrs[k.lower()] = v[:400]
            try:
                sc = [c.split("=", 1)[0] for c in r.raw.headers.getlist("Set-Cookie")]
            except Exception:
                sc = []
            if sc:
                hdrs["set-cookie-names"] = sc
            rec["headers"] = hdrs
            if r.status_code in (429, 500, 502, 503, 504) and attempt < retries:
                time.sleep(3)
                continue
            break
        except Exception as e:  # noqa
            rec["error"] = f"{type(e).__name__}: {e}"[:240]
            body = None
            if attempt < retries:
                time.sleep(2)
    if body is not None:
        if save_raw:
            fn = re.sub(r"[^A-Za-z0-9_.\-]", "_", name)[:120] + ".txt"
            try:
                with open(os.path.join(RAW_DIR, fn), "wb") as f:
                    f.write(body[:400000])
            except Exception:
                pass
        if scan:
            text = body.decode("utf-8", "replace")
            rec["hits"] = base.scan_body(name, url, text)
            extra_scan(name, url, text)
        rec["_body"] = body
    base.RECORDS.append(rec)
    print(f"[{rec['status']}] {name} {rec['bytes']}b {rec['error'] or ''}", flush=True)
    time.sleep(0.2)
    return rec


def extract_refs(text):
    refs = set()
    for m in re.finditer(r"/_nuxt/[A-Za-z0-9_\-./]+\.(?:js|mjs|css|json|map|wasm)", text):
        refs.add("https://artex.io" + m.group(0))
    for m in re.finditer(r'(?:src|href)=["\']([^"\']{1,400})["\']', text):
        u = m.group(1).strip()
        if u.startswith("//"):
            u = "https:" + u
        elif u.startswith("/"):
            u = "https://artex.io" + u
        if "artex.io" in u:
            refs.add(u.split("#")[0])
    for m in re.finditer(r"https?://(?:www\.)?artex\.io/[A-Za-z0-9_\-./%?=&]{0,200}", text):
        refs.add(m.group(0))
    out = set()
    for u in refs:
        uu = u.replace("https://www.artex.io", "https://artex.io").split("#")[0]
        if not uu.startswith("https://artex.io/"):
            continue
        if re.search(r"\.(js|mjs|json|css|map|wasm)(\?|$)", uu) or "/_nuxt/" in uu:
            out.add(uu)
    return out


PATHS = [
    "/robots.txt", "/sitemap.xml", "/sitemap_index.xml", "/sitemap-index.xml", "/sitemap1.xml",
    "/favicon.ico", "/manifest.json", "/site.webmanifest", "/humans.txt",
    "/.well-known/security.txt", "/.well-known/openid-configuration", "/.well-known/assetlinks.json",
    "/.well-known/apple-app-site-association", "/.well-known/change-password",
    "/.well-known/terraform.json",
    "/.env", "/.env.production", "/.env.local", "/config.json", "/app.config.json",
    "/nuxt.config.js", "/_nuxt/builds/latest.json", "/_payload.json",
    "/api", "/api/health", "/api/config", "/api/v1/health", "/graphql", "/health", "/healthz",
    "/status", "/version", "/blog", "/docs", "/about", "/contact", "/pricing", "/terms",
    "/privacy", "/admin", "/dashboard", "/login", "/signin",
]


def part_a():
    q = []
    seen = set()
    home_sha = {}
    for host in ("https://artex.io", "https://www.artex.io"):
        nm = "home_" + host.split("//")[1].replace(".", "_")
        r = fetch2(nm, host + "/", timeout=30)
        if r.get("_body"):
            t = r["_body"].decode("utf-8", "replace")
            r["parsed"] = {"title": _title(t), "scripts": len(re.findall(r"<script", t)),
                           "links": len(re.findall(r"<link", t))}
            home_sha[host] = r.get("sha256")
            for u in extract_refs(t):
                if u not in seen:
                    seen.add(u)
                    q.append(u)

    for p in ("/robots.txt", "/sitemap.xml", "/sitemap_index.xml", "/sitemap-index.xml"):
        r = fetch2("sm_" + re.sub(r"[^A-Za-z0-9]", "_", p).strip("_"), "https://artex.io" + p, timeout=20)
        if r.get("_body"):
            t = r["_body"].decode("utf-8", "replace")
            locs = re.findall(r"<loc>\s*([^<]+?)\s*</loc>", t)
            if locs:
                EXTRA["sitemap_locs"].extend(locs[:200])
            r["parsed"] = {"title": _title(t), "locs": len(locs), "head": t[:300].replace("\n", " ")}
            for u in extract_refs(t):
                if u not in seen:
                    seen.add(u)
                    q.append(u)

    for p in PATHS:
        nm = "p_" + (re.sub(r"[^A-Za-z0-9]", "_", p).strip("_") or "root")
        r = fetch2(nm, "https://artex.io" + p, timeout=20)
        if r.get("_body"):
            t = r["_body"].decode("utf-8", "replace")
            r["parsed"] = {"title": _title(t), "spa_fallback": r.get("sha256") == home_sha.get("https://artex.io"),
                           "head": t[:200].replace("\n", " ") if len(t) < 2000 else None}
            for u in extract_refs(t):
                if u not in seen:
                    seen.add(u)
                    q.append(u)

    fetched = 0
    total_b = 0
    while q and fetched < 70 and total_b < 12_000_000:
        u = q.pop(0)
        r = fetch2("asset_%02d_%s" % (fetched, re.sub(r"[^A-Za-z0-9]", "_", u.split("artex.io/")[-1])[:60]),
                   u, timeout=25)
        fetched += 1
        total_b += r.get("bytes") or 0
        if r.get("_body"):
            t = r["_body"].decode("utf-8", "replace")
            new = 0
            for v in extract_refs(t):
                if v not in seen and len(seen) < 400:
                    seen.add(v)
                    q.append(v)
                    new += 1
            r["parsed"] = {"asset_refs_new": new, "title": _title(t) if u.endswith((".json", ".js")) else None}

    n = 0
    for loc in EXTRA["sitemap_locs"]:
        if n >= 12:
            break
        if "artex.io" not in loc:
            continue
        loc = loc.replace("https://www.artex.io", "https://artex.io")
        r = fetch2("loc_%02d" % n, loc, timeout=20)
        n += 1
        if r.get("_body"):
            t = r["_body"].decode("utf-8", "replace")
            r["parsed"] = {"title": _title(t)}
            for v in extract_refs(t):
                if v not in seen and len(seen) < 500:
                    seen.add(v)
                    q.append(v)

    api_paths = sorted(p for p in EXTRA["paths_in_js"] if p.startswith("/api") or p.startswith("/v1") or p.startswith("/graphql"))
    for i, p in enumerate(api_paths[:25]):
        fetch2("jsapi_%02d" % i, "https://artex.io" + p, timeout=20)
    return {"assets_fetched": fetched, "assets_bytes": total_b,
            "seen_refs": len(seen), "sitemap_locs": len(EXTRA["sitemap_locs"])}


API_PATHS = [
    "/", "/cdn-cgi/trace", "/cdn-cgi/access/get-identity", "/cdn-cgi/access/certs",
    "/cdn-cgi/access/logout", "/cdn-cgi/access/session", "/cdn-cgi/access/authorized",
    "/cdn-cgi/access/refresh",
    "/api", "/api/", "/api/health", "/api/status", "/api/config", "/api/healthz",
    "/api/metrics", "/api/version", "/api/oracle", "/api/signer", "/api/quote", "/api/quotes",
    "/api/v1", "/api/v1/", "/api/v1/health", "/api/v1/status", "/api/v1/config",
    "/api/v1/oracle", "/api/v1/signer", "/api/v1/price", "/api/v1/prices", "/api/v1/feeds",
    "/api/v1/data", "/api/v1/quote", "/api/v1/quotes",
    "/v1", "/v1/", "/v1/health", "/v1/status", "/v1/oracle", "/v1/signer", "/v1/price",
    "/v1/prices", "/v1/feeds", "/v1/data", "/v1/quote", "/v1/quotes",
    "/health", "/healthz", "/status", "/version", "/metrics",
    "/graphql", "/graphiql", "/query",
    "/.well-known/openid-configuration", "/.well-known/jwks.json",
    "/.well-known/security.txt", "/.well-known/terraform.json",
    "/openapi.json", "/swagger.json", "/docs", "/api/docs", "/robots.txt", "/sitemap.xml",
]


def part_b():
    base_url = "https://api.artex.io"
    for i, p in enumerate(API_PATHS):
        nm = "api_" + (re.sub(r"[^A-Za-z0-9]", "_", p).strip("_") or "root")
        r = fetch2(nm, base_url + p, timeout=20, allow_redirects=False)
        loc = r.get("location") or ""
        m = re.search(r"https?://([A-Za-z0-9._\-]+\.cloudflareaccess\.com)", loc)
        if m:
            EXTRA["access_hosts"].add(m.group(1))
        if r.get("_body"):
            t = r["_body"].decode("utf-8", "replace")
            r["parsed"] = {"title": _title(t), "len": len(t),
                           "head": t[:220].replace("\n", " ") if len(t) < 4000 else None}

    fetch2("api_root_jsonaccept", base_url + "/", timeout=20, allow_redirects=False,
           headers={"Accept": "application/json"})
    fetch2("api_root_follow", base_url + "/", timeout=25, allow_redirects=True)

    for p in ("/", "/api", "/api/v1", "/v1", "/graphql", "/health"):
        nm = "opt_" + (re.sub(r"[^A-Za-z0-9]", "_", p).strip("_") or "root")
        fetch2(nm, base_url + p, method="OPTIONS", timeout=20, allow_redirects=False,
               headers={"Origin": "https://artex.io", "Access-Control-Request-Method": "GET"})

    for p in ("/api/v1/health", "/v1/health", "/graphql", "/.well-known/openid-configuration"):
        nm = "apifollow_" + (re.sub(r"[^A-Za-z0-9]", "_", p).strip("_") or "root")
        r = fetch2(nm, base_url + p, timeout=25, allow_redirects=True)
        if r.get("_body"):
            r["parsed"] = {"title": _title(r["_body"].decode("utf-8", "replace"))}

    fetch2("api_http_root", "http://api.artex.io/", timeout=20, allow_redirects=False)

    for ah in list(EXTRA["access_hosts"])[:4]:
        for p in ("/cdn-cgi/trace", "/cdn-cgi/access/certs", "/"):
            nm = "cfa_" + ah.split(".")[0] + re.sub(r"[^A-Za-z0-9]", "_", p)
            r = fetch2(nm, "https://" + ah + p, timeout=20)
            if r.get("_body"):
                r["parsed"] = {"title": _title(r["_body"].decode("utf-8", "replace"))}
    return {"access_hosts": sorted(EXTRA["access_hosts"])}


def part_c():
    dns_items = [
        ("artex.io", "TXT"), ("artex.io", "MX"), ("artex.io", "CAA"),
        ("_hcp.artex.io", "TXT"), ("_hcp-domain-verification.artex.io", "TXT"),
        ("hcp.artex.io", "A"), ("terraform.artex.io", "A"), ("app.artex.io", "A"),
        ("state.artex.io", "A"), ("vault.artex.io", "A"), ("consul.artex.io", "A"),
        ("registry.artex.io", "A"), ("signer.artex.io", "A"), ("oracle-signer.artex.io", "A"),
        ("api.artex.io", "A"), ("www.artex.io", "A"),
    ]
    for name, typ in dns_items:
        r = fetch2("dns_%s_%s" % (name.replace(".", "_").replace("-", "_").replace("_", "-"), typ),
                   "https://dns.google/resolve", params={"name": name, "type": typ}, timeout=20)
        try:
            j = json.loads(r["_body"].decode("utf-8", "replace"))
            ans = [a.get("data") for a in (j.get("Answer") or [])]
            r["parsed"] = {"Status": j.get("Status"), "answers": ans[:8]}
        except Exception:
            pass

    hcp = "https://api.cloud.hashicorp.com"
    urls = [
        hcp + "/",
        hcp + "/iam/2022-12-01/organizations",
        hcp + "/iam/2022-12-01/organizations?name=artex",
        hcp + "/iam/2022-12-01/organizations?name=artex.io",
        hcp + "/iam/2022-12-01/organizations?filter=artex",
        hcp + "/iam/2022-12-01/organizations?q=artex",
        hcp + "/iam/2022-12-01/organizations?pagination.page_size=100",
        hcp + "/iam/2022-12-01/organizations?domain=artex.io",
        hcp + "/iam/2022-12-01/organizations?domain_name=artex.io",
        hcp + "/iam/2022-12-01/domains?domain=artex.io",
        hcp + "/iam/2022-12-01/domains?name=artex.io",
        hcp + "/iam/2022-12-01/domain-verifications?token=85564c5c9ca73781804c3bcabb3b9aac8ef367a3d41bfe7b0e1f91358116b7d6",
        "https://auth.idp.hashicorp.com/.well-known/openid-configuration",
        "https://auth.hashicorp.com/.well-known/openid-configuration",
        "https://portal.cloud.hashicorp.com/",
        "https://portal.cloud.hashicorp.com/sign-in",
        "https://app.terraform.io/.well-known/terraform.json",
        "https://archivist.terraform.io/",
    ]
    orgs = ["artex", "artex-io", "artexio", "artex-io-inc", "artexlabs", "artex-labs",
            "oracle-signer", "artex-signer", "artex-org"]
    for org in orgs:
        urls.append("https://app.terraform.io/api/v2/organizations/" + org)
        urls.append("https://app.terraform.io/api/v2/organizations/" + org + "/workspaces?page[size]=100")
    urls += [
        "https://app.terraform.io/api/v2/workspaces?search[name]=artex",
        "https://app.terraform.io/api/v2/organizations?search[name]=artex",
        "https://registry.terraform.io/v1/modules?limit=20&search=artex",
        "https://registry.terraform.io/v1/modules?limit=20&search=oracle-signer",
        "https://registry.terraform.io/v1/modules?limit=20&search=artex-io",
        "https://registry.terraform.io/v1/providers?limit=20&search=artex",
    ]
    for i, u in enumerate(urls):
        nm = "hcp_%02d_%s" % (i, re.sub(r"[^A-Za-z0-9]", "_", u.split("://")[1])[:70])
        r = fetch2(nm, u, timeout=20, allow_redirects=True,
                   headers={"Accept": "application/json, text/plain, */*"})
        if r.get("_body"):
            t = r["_body"].decode("utf-8", "replace")
            r["parsed"] = {"title": _title(t), "len": len(t), "head": t[:300].replace("\n", " ")}
    return {}


def main():
    started = datetime.now(timezone.utc).isoformat()
    for nm, fn in (("a_nuxt", part_a), ("b_cfaccess", part_b), ("c_hcp", part_c)):
        try:
            print("=== section", nm, flush=True)
            res = fn()
            print("section", nm, "done", res, flush=True)
        except Exception as e:  # noqa
            import traceback
            print("SECTION ERROR", nm, repr(e), flush=True)
            base.RECORDS.append({"name": "SECTION_ERROR_" + nm, "error": traceback.format_exc()[-600:], "status": None})

    for r in base.RECORDS:
        r.pop("_body", None)

    out = {
        "intent": 140755,
        "started": started,
        "finished": datetime.now(timezone.utc).isoformat(),
        "requests": base.REQUEST_COUNT,
        "records": base.RECORDS,
        "hits": {
            "keys": base.HITS["keys"],
            "oracle_vars": base.HITS["oracle_vars"][:500],
            "tokens": base.HITS["tokens"][:500],
            "oprefs": base.HITS["oprefs"][:500],
            "keystore_blocks": base.HITS["keystore_blocks"][:200],
            "aws": base.HITS["aws"][:200],
            "known_addresses_hits": base.HITS["addresses"][:500],
            "key_candidate_count": len(base.HITS["key_candidates"]),
        },
        "extra": {
            "addr40": list(EXTRA["addr40"].values())[:400],
            "hex64_any": list(EXTRA["hex64_any"].values())[:300],
            "hosts": dict(sorted(EXTRA["hosts"].items(), key=lambda kv: -kv[1])[:200]),
            "paths_in_js": sorted(EXTRA["paths_in_js"])[:800],
            "snippets": EXTRA["snippets"][:400],
            "sitemap_locs": EXTRA["sitemap_locs"][:200],
            "access_hosts": sorted(EXTRA["access_hosts"]),
        },
    }
    with open(os.path.join(OUT_DIR, "keyhunt-results-140755.json"), "w") as f:
        json.dump(out, f, indent=1)

    lines = []
    lines.append(f"INTENT 140755 nuxt/cfaccess/hcp sweep started={started} finished={out['finished']} requests={base.REQUEST_COUNT}")
    lines.append(f"records={len(base.RECORDS)} keys_in_context={len(base.HITS['keys'])} oracle_vars={len(base.HITS['oracle_vars'])} "
                 f"tokens={len(base.HITS['tokens'])} oprefs={len(base.HITS['oprefs'])} keystore_blocks={len(base.HITS['keystore_blocks'])} "
                 f"known_addr_hits={len(base.HITS['addresses'])} addr40_unique={len(EXTRA['addr40'])} hex64_unique={len(EXTRA['hex64_any'])}")
    lines.append("")
    lines.append("== KEY-FOUND ==")
    for k in base.HITS["keys"]:
        lines.append(f"KEY-FOUND | {k['key']} | SOURCE={k['source']} | DERIVED={k['derived']} | addr_match={k['addr_match']} | ctx={k['context'][:160]}")
    lines.append("")
    lines.append("== ORACLE_SIGNER_* ==")
    for o in base.HITS["oracle_vars"][:200]:
        lines.append(f"ORACLE | {o.get('assign') or o.get('snippet')} | SOURCE={o['source']}")
    lines.append("== TOKENS ==")
    for t in base.HITS["tokens"][:200]:
        lines.append(f"TOKEN({t['class']}) | {t['token']} | SOURCE={t['source']}")
    lines.append("== AWS SECRET ==")
    for t in base.HITS["aws"][:100]:
        lines.append(f"AWS | {t['match']} | SOURCE={t['source']}")
    lines.append("== OP REFS ==")
    for o in base.HITS["oprefs"][:100]:
        lines.append(f"OPREF | {o['ref']} | SOURCE={o['source']}")
    lines.append("== KEYSTORE BLOCKS ==")
    for k in base.HITS["keystore_blocks"][:60]:
        lines.append(f"KEYSTORE | {k['source']} | {k['snippet'][:200].replace(chr(10), ' ')}")
    lines.append("")
    lines.append("== ADDR40 UNIQUE (all, top 120) ==")
    for a in list(EXTRA["addr40"].values())[:120]:
        lines.append(f"ADDR40 | {a['addr']} | n={a['count']} | SRC={a['src']} | ctx={a['ctx']}")
    lines.append("")
    lines.append("== HEX64 UNIQUE (top 80) ==")
    for h in list(EXTRA["hex64_any"].values())[:80]:
        lines.append(f"HEX64 | {h['v']} | SRC={h['src']} | ctx={h['ctx'][:120]}")
    lines.append("")
    lines.append("== HOSTS MENTIONED (top 60) ==")
    for h, c in sorted(EXTRA["hosts"].items(), key=lambda kv: -kv[1])[:60]:
        lines.append(f"HOST | {h} | n={c}")
    lines.append("")
    lines.append("== PATHS IN JS (api/v1/graphql) ==")
    for p in sorted(EXTRA["paths_in_js"])[:200]:
        lines.append(f"PATHINJS | {p}")
    lines.append("")
    lines.append("== SNIPPETS ==")
    for s in EXTRA["snippets"][:200]:
        lines.append(f"SNIP[{s['term']}] | {s['src']} | {s['ctx'][:180]}")
    lines.append("")
    lines.append("== ACCESS HOSTS ==")
    lines.append(json.dumps(sorted(EXTRA["access_hosts"])))
    lines.append("")
    lines.append("== PER-REQUEST ==")
    for r in base.RECORDS:
        pj = r.get("parsed")
        extra = json.dumps(pj, ensure_ascii=False)[:500] if isinstance(pj, (dict, list)) else ""
        hdr = r.get("headers") or {}
        hshort = {k: hdr[k] for k in ("location", "cf-ray", "cf-mitigated", "www-authenticate", "allow",
                                      "access-control-allow-origin", "access-control-allow-methods",
                                      "set-cookie-names", "x-powered-by") if k in hdr}
        lines.append(f"{r.get('status')} | {r['name']} | {r.get('bytes', 0)}b | {str(r.get('url'))[:180]} | "
                     f"hits={json.dumps(r.get('hits'))[:120] if r.get('hits') else None} | err={r.get('error')} | "
                     f"hdr={json.dumps(hshort)[:260]} | parsed={extra}")

    with open(os.path.join(OUT_DIR, "summary-140755.txt"), "w") as f:
        f.write("\n".join(lines) + "\n")
    print("DONE", out["finished"], "requests", base.REQUEST_COUNT, flush=True)


if __name__ == "__main__":
    main()
