"""Correlation & scoring: API inventory, third parties, attack paths, findings, explainable risk, drift, graph, snapshot."""
from __future__ import annotations

import csv
import json
import re
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .. import config
from ..ai.decisions import band
from ..guardrails.scope import SCOPE
from ..intel.tech import TAKEOVER_SUFFIXES, vendor_for_host

RISKY_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 445: "SMB", 1433: "MSSQL", 1521: "Oracle DB", 3306: "MySQL",
               3389: "RDP", 5432: "PostgreSQL", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB"}
TAKEOVER_FINGERPRINTS = ["NoSuchBucket", "The specified bucket does not exist", "There isn't a GitHub Pages site here",
                         "no-such-app", "404 Web Site not found", "Do you want to register", "project not found",
                         "Repository not found", "The thing you were looking for is no longer here", "Help Center Closed",
                         "Fastly error: unknown domain", "is not a registered InCloud YouTrack"]
TXT_VERIFICATIONS = {
    "google-site-verification": ("Google Workspace / Search Console", "email"), "ms=": ("Microsoft 365", "email"),
    "facebook-domain-verification": ("Meta Business", "analytics"), "atlassian-domain-verification": ("Atlassian", "other"),
    "docusign": ("DocuSign", "other"), "adobe-idp-site-verification": ("Adobe", "identity"), "apple-domain-verification": ("Apple", "other"),
    "zoho-verification": ("Zoho", "email"), "globalsign": ("GlobalSign", "other"), "cisco-ci-domain-verification": ("Cisco Webex", "other"),
    "webexdomainverification": ("Cisco Webex", "other"), "dropbox-domain-verification": ("Dropbox", "cloud"), "zoom": ("Zoom", "other"),
    "hubspot": ("HubSpot", "crm"), "salesforce": ("Salesforce", "crm"), "pardot": ("Salesforce Pardot", "crm"), "stripe": ("Stripe", "payments"),
    "amazonses": ("Amazon SES", "email"), "mailchimp": ("Mailchimp", "email"), "sendinblue": ("Brevo", "email"), "postman": ("Postman", "other"),
    "miro": ("Miro", "other"), "notion": ("Notion", "other"), "smartsheet": ("Smartsheet", "other"), "_github": ("GitHub", "cloud"),
    "knowbe4": ("KnowBe4", "other"), "onetrust": ("OneTrust", "other"), "intercom": ("Intercom", "crm"), "freshworks": ("Freshworks", "crm"),
}


# ------------------------------------------------------------------ helpers
def p_of(a: dict, key: str, default: float = 0.0) -> float:
    d = (a.get("decisions") or {}).get(key) or {}
    return float(d.get("p", default)) if d.get("p") is not None else default


def env_of(a: dict) -> tuple[str, float, str]:
    d = (a.get("decisions") or {}).get("environment") or {}
    return d.get("choice") or "other", float(d.get("confidence") or 0), d.get("source", "baseline")


def score_of(a: dict, key: str) -> float:
    d = (a.get("decisions") or {}).get(key) or {}
    return float(d.get("score") or 0)


def reg_domain(host: str) -> str:
    parts = (host or "").lower().strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "net", "org", "gov", "ac", "bank", "edu") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def live_web(a: dict) -> bool:
    w = a.get("web") or {}
    return bool(w.get("status"))


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def evidence_for_ai(a: dict) -> dict:
    w = a.get("web") or {}
    t = a.get("tls") or {}
    hdr = w.get("headers") or {}
    routes = []
    for j in a.get("js") or []:
        routes += [r["path"] for r in j.get("routes", [])]
    return {
        "host": a["host"], "alias_of": a.get("alias_of"), "discovered_via": a.get("sources"), "only_in_historical_records": a.get("only_historical"),
        "dns": {"ips": a.get("ips", [])[:4], "cname_chain": a.get("cname_chain"), "dangling_cname": a.get("dangling"),
                "asn_holder": a.get("asn_holder"), "prefix": a.get("prefix")},
        "http": {"status": w.get("status"), "final_url": w.get("final_url"), "redirects": w.get("redirects"),
                 "redirect_out_of_scope": w.get("redirect_out_of_scope"), "title": w.get("title"),
                 "server": hdr.get("server"), "x_powered_by": hdr.get("x-powered-by"),
                 "security_headers": {h: (h in hdr) for h in ("strict-transport-security", "content-security-policy",
                                                              "x-frame-options", "x-content-type-options")},
                 "cookie_names": w.get("cookie_names"), "login_form": w.get("has_login_form"),
                 "meta_generator": (w.get("meta") or {}).get("generator"), "body_excerpt": (w.get("body_excerpt") or "")[:400]},
        "tls": {k: t.get(k) for k in ("subject_cn", "subject_org", "issuer_org", "validation", "self_signed", "not_after", "tls_version")}
               | {"sans_sample": (t.get("sans") or [])[:15]},
        "open_ports": a.get("open_ports"),
        "api_docs_found": [p["path"] for p in a.get("api_probes", []) if p.get("found")],
        "api_probe_statuses": {p["path"]: p["status"] for p in a.get("api_probes", [])},
        "js_routes_sample": routes[:20],
        "third_party_hosts": sorted({r["host"] for r in a.get("third_party_resources", [])})[:25],
        "technologies": [f"{t['product']} {t.get('version') or ''}".strip() for t in a.get("techs", [])],
        "analytics_ids": a.get("analytics_ids"),
    }


# ------------------------------------------------------------------ API inventory
def _api_version(path: str) -> str:
    m = re.search(r"/v(\d+(?:\.\d+)?)(/|$)", path)
    return "v" + m.group(1) if m else ""


def _api_type(path: str) -> str:
    if re.search(r"graphql", path, re.I):
        return "graphql"
    if re.search(r"\.asmx|\.svc|wsdl|/soap|/ws/", path, re.I):
        return "soap"
    return "rest"


def build_apis(assets: dict) -> list[dict]:
    rows: dict[tuple, dict] = {}

    def add(host, path, **kw):
        path = path.split("#")[0][:300]
        k = (host, path)
        if k in rows:
            r = rows[k]
            r["sources"] = sorted(set(r["sources"]) | set(kw.get("sources", [])))
            r["evidence"] += kw.get("evidence", [])
            if kw.get("documented"):
                r["documented"] = True
            return
        a = assets.get(host, {})
        env, env_conf, _ = env_of(a) if a else ("other", 0, "")
        rows[k] = {"id": f"api:{host}{path}", "host": host, "path": path, "type": kw.get("type") or _api_type(path),
                   "version": kw.get("version") or _api_version(path), "documented": kw.get("documented", False),
                   "auth": kw.get("auth", "unknown"), "method": kw.get("method", ""), "sources": kw.get("sources", []),
                   "environment": env, "live_host": live_web(a) if a else False, "evidence": kw.get("evidence", []),
                   "spec_title": kw.get("spec_title", ""), "operations": kw.get("operations", 0)}

    for h, a in assets.items():
        for p in a.get("api_probes", []):
            if not p.get("found"):
                continue
            auth = "required" if p["status"] in (401, 403) or p.get("www_authenticate") else "none-observed"
            spec_title, ops, ver = "", 0, ""
            if p["kind"] == "openapi" and p.get("spec"):
                try:
                    spec = json.loads(p["spec"])
                    spec_title = (spec.get("info") or {}).get("title", "")
                    ver = (spec.get("info") or {}).get("version", "")
                    paths = spec.get("paths") or {}
                    ops = sum(len(v) for v in paths.values() if isinstance(v, dict))
                    sec = (spec.get("components") or {}).get("securitySchemes") or spec.get("securityDefinitions") or {}
                    auth = ",".join(sorted({s.get("type", "?") for s in sec.values() if isinstance(s, dict)})) or "none-declared"
                    for sp in list(paths)[:60]:
                        add(h, sp, type="rest", documented=True, auth=auth, sources=["openapi-spec"], version=ver,
                            evidence=[{"source": f"https://{h}{p['path']}", "excerpt": f"OpenAPI path {sp}"}])
                except Exception:
                    pass
            add(h, p["path"], type="graphql" if p["kind"] == "graphql" else "rest", documented=p["kind"] != "graphql",
                auth=auth, sources=[f"probe:{p['kind']}"], spec_title=spec_title, operations=ops, version=ver,
                evidence=[{"source": f"https://{h}{p['path']}", "excerpt": f"HTTP {p['status']} {p.get('content_type', '')} {p.get('excerpt', '')[:160]}"}])
        for j in a.get("js") or []:
            for r in j.get("routes", [])[:80]:
                add(h, r["path"], sources=["js-regex"], evidence=[{"source": r["source"], "excerpt": f"line {r['line']}: \"{r['path']}\""}])
            for r in j.get("ai_routes", []) or []:
                add(h, r["path"], method=r.get("method", ""), type=r.get("type"), auth=r.get("auth_hint", "unknown"),
                    sources=[f"genai:{r.get('extracted_by')}"],
                    evidence=[{"source": r["source"], "excerpt": f"{r.get('method', '')} {r['path']} - {r.get('purpose', '')}"}])
        for r in ((a.get("inline_js") or {}).get("routes") or [])[:40]:
            add(h, r["path"], sources=["inline-js"], evidence=[{"source": r["source"], "excerpt": f"\"{r['path']}\""}])
        for u in a.get("wayback_api_urls") or []:
            path = urlsplit(u if "://" in u else "http://" + u).path or "/"
            add(h, path, sources=["wayback"], evidence=[{"source": "web.archive.org CDX", "excerpt": u[:200]}])
        if re.search(r"(^|[.\-])(api|apis|apigw|gateway|apic|cbapis)", h) and live_web(a):
            w = a["web"]
            add(h, "/", type="rest", sources=["api-host"], auth="required" if w.get("status") in (401, 403) else "unknown",
                evidence=[{"source": w.get("final_url"), "excerpt": f"HTTP {w.get('status')} title='{w.get('title', '')}'"}])
    out = list(rows.values())
    documented_hosts = {r["host"] for r in out if r["documented"]}
    for r in out:
        r["undocumented"] = not r["documented"]
        r["has_spec_on_host"] = r["host"] in documented_hosts
    return out


# ------------------------------------------------------------------ third parties
def build_vendors(assets: dict, apex_info: dict) -> list[dict]:
    V: dict[str, dict] = {}

    def add(domain_host: str, how: str, used_by: str, excerpt: str, sri: bool | None = None, page: str = "", login: bool = False):
        dom = reg_domain(domain_host)
        if not dom or SCOPE.in_scope(domain_host) or dom in ("aubank.in", "bank.in"):
            return
        vh = vendor_for_host(domain_host) or vendor_for_host(dom)
        vkey = vh[0].lower().replace(" ", "-") if vh else dom
        v = V.setdefault(vkey, {"id": f"vendor:{vkey}", "domain": dom, "name": vh[0] if vh else dom,
                               "category": vh[1] if vh else "other", "hosts": set(), "used_by": set(), "how": Counter(),
                               "evidence": [], "scripts_without_sri": 0, "scripts_total": 0, "on_login_pages": set()})
        v["hosts"].add(domain_host)
        if used_by:
            v["used_by"].add(used_by)
        v["how"][how] += 1
        if len(v["evidence"]) < 12:
            v["evidence"].append({"type": how, "asset": used_by, "excerpt": excerpt[:240]})
        if how == "script":
            v["scripts_total"] += 1
            if sri is False:
                v["scripts_without_sri"] += 1
            if login:
                v["on_login_pages"].add(page or used_by)

    for h, a in assets.items():
        login = bool((a.get("web") or {}).get("has_login_form"))
        for r in a.get("third_party_resources", []):
            add(r["host"], r["type"] if r["type"] in ("script", "iframe") else "stylesheet/link", h,
                f"<{r['type']} src=\"{r['url']}\"> on {r.get('page', h)} integrity={'yes' if r.get('integrity') else 'NO'}",
                sri=r.get("integrity"), page=r.get("page", ""), login=login)
        for c in a.get("cname_chain") or []:
            add(c, "cname", h, f"{h} CNAME -> {c}")
        if a.get("asn_holder") and live_web(a):
            holder = a["asn_holder"]
            vh = vendor_for_host(holder.lower().replace(" ", ""))
            if vh:
                add(vh[0].lower().replace(" ", "") + ".asn", "hosting-asn", h, f"{h} IP in AS{a.get('asn')} ({holder})")
        for x in (a.get("inline_js") or {}).get("abs_urls", [])[:60]:
            hh = (urlsplit(x).hostname or "")
            if hh and not SCOPE.in_scope(hh):
                add(hh, "js-reference", h, f"inline JS references {x[:150]}")
    for apex, info in apex_info.items():
        for mx in info.get("mx", []):
            tgt = mx.split()[-1].rstrip(".")
            add(tgt, "mx", apex, f"MX {mx}")
        for ns in info.get("ns", []):
            add(ns.rstrip("."), "ns", apex, f"NS {ns}")
        for txt in info.get("txt", []):
            t = txt.strip('"').lower()
            for m in re.finditer(r"include:([a-z0-9.\-_]+)", t):
                add(m.group(1), "spf-include", apex, f"SPF {txt[:200]}")
            for key, (name, cat) in TXT_VERIFICATIONS.items():
                if t.startswith(key) or key in t.split("=")[0]:
                    dom = name.lower().split()[0].replace("/", "") + ".saas"
                    v = V.setdefault(dom, {"id": f"vendor:{dom}", "domain": dom, "name": name, "category": cat, "hosts": set(),
                                           "used_by": set(), "how": Counter(), "evidence": [], "scripts_without_sri": 0,
                                           "scripts_total": 0, "on_login_pages": set()})
                    v["used_by"].add(apex)
                    v["how"]["txt-verification"] += 1
                    v["evidence"].append({"type": "txt-verification", "asset": apex, "excerpt": f"TXT {txt[:200]}"})
                    break
    out = []
    for v in V.values():
        v["hosts"] = sorted(v["hosts"])[:20]
        v["used_by"] = sorted(v["used_by"])
        v["how"] = dict(v["how"])
        v["on_login_pages"] = sorted(v["on_login_pages"])
        v["usage_count"] = len(v["used_by"])
        out.append(v)
    return sorted(out, key=lambda v: -v["usage_count"])


def attribution_candidates(assets: dict) -> list[dict]:
    C: dict[str, dict] = {}
    for h, a in assets.items():
        t = a.get("tls") or {}
        foreign_n = sum(1 for x in (t.get("sans") or []) if not SCOPE.in_scope(x.lstrip("*.")))
        for s in t.get("sans") or []:
            s = s.lstrip("*.")
            if s and not SCOPE.in_scope(s) and foreign_n >= 10:
                c = C.setdefault(s, {"domain": s, "evidence": [], "signals": set()})
                c["signals"].add("multi-tenant-cert")
                c["evidence"].append(f"co-tenant on shared certificate of {h} ({foreign_n} foreign SANs)")
                continue
            if s and not SCOPE.in_scope(s):
                c = C.setdefault(s, {"domain": s, "evidence": [], "signals": set()})
                c["signals"].add("shared-tls-san")
                c["evidence"].append(f"SAN on certificate of {h} (org: {t.get('subject_org') or 'n/a'})")
                if "au small finance" in (t.get("subject_org") or "").lower():
                    c["signals"].add("cert-org-au")
        for j in a.get("js") or []:
            for x in j.get("hosts", []):
                if not SCOPE.in_scope(x):
                    c = C.setdefault(x, {"domain": x, "evidence": [], "signals": set()})
                    c["signals"].add("js-reference")
                    c["evidence"].append(f"referenced in JS of {h}")
    out = []
    for c in C.values():
        s = c["signals"]
        if "multi-tenant-cert" in s and "cert-org-au" not in s:
            out.append({"domain": c["domain"], "signals": sorted(s), "evidence": c["evidence"][:5], "baseline_p": 0.08,
                        "active_scanning": "blocked (not in authorised scope - passive only)"})
            continue
        p = 0.3 + (0.45 if "cert-org-au" in s else 0) + (0.15 if re.search(r"\bau|aubank|au-?bank|ausfb", c["domain"]) else 0) + \
            (0.1 if "shared-tls-san" in s else 0)
        out.append({"domain": c["domain"], "signals": sorted(s), "evidence": c["evidence"][:5], "baseline_p": round(min(p, 0.95), 2),
                    "active_scanning": "blocked (not in authorised scope - passive only)"})
    return sorted(out, key=lambda x: -x["baseline_p"])[:200]


# ------------------------------------------------------------------ attack paths
def build_paths(assets: dict, vendors: list[dict], apex_info: dict) -> list[dict]:
    paths = []

    def P(kind, title, hops, severity, impact, remediation, evidence, assets_, extra=None):
        paths.append({"id": f"path:{kind}:{len(paths)}", "kind": kind, "title": title, "hops": hops, "severity": severity,
                      "impact": impact, "remediation": remediation, "evidence": evidence[:8], "assets": assets_, **(extra or {})})

    # 1. dangling CNAME / takeover candidates
    for h, a in assets.items():
        chain = a.get("cname_chain") or []
        if not chain:
            continue
        tgt = chain[-1]
        svc = next((v for k, v in TAKEOVER_SUFFIXES.items() if tgt.endswith(k)), None)
        body = (a.get("web") or {}).get("body_excerpt", "")
        fp = next((f for f in TAKEOVER_FINGERPRINTS if f.lower() in body.lower()), None)
        if a.get("dangling") or (svc and fp):
            P("dangling-cname", f"Possible subdomain takeover: {h} -> {tgt}",
              [{"label": f"Unclaimed {svc or 'external'} resource: {tgt}", "type": "vendor"},
               {"label": h, "type": "asset"}, {"label": f"*.{a['apex']} cookies / OAuth redirects / brand trust", "type": "impact"}],
              "critical", "An attacker who registers the dangling resource can serve content on a trusted AU Bank hostname "
                          "(phishing, cookie theft, OAuth redirect abuse).",
              ["Remove or repoint the stale CNAME record", "Reclaim the resource at the provider", "Enforce exact-match OAuth redirect URIs"],
              [{"source": "DNS", "excerpt": f"{h} CNAME {' -> '.join(chain)}; target {'NXDOMAIN' if a.get('dangling') else 'unclaimed fingerprint: ' + str(fp)}"}],
              [h])

    # 2. third-party script without SRI on login / high-value pages
    for h, a in assets.items():
        if a.get("alias_of"):
            continue
        w = a.get("web") or {}
        crit = (a.get("decisions") or {}).get("criticality", {}).get("score", 0) or 0
        if not (w.get("has_login_form") or crit >= 3):
            continue
        csp = (w.get("headers") or {}).get("content-security-policy", "")
        unpinned = [r for r in a.get("third_party_resources", []) if r["type"] == "script" and not r.get("integrity")]
        if not unpinned:
            continue
        hosts = sorted({r["host"] for r in unpinned})
        P("unpinned-script-auth", f"Unpinned third-party JavaScript on {'login' if w.get('has_login_form') else 'high-value'} page {h}",
          [{"label": f"Third-party script host(s): {', '.join(hosts[:4])}", "type": "vendor"},
           {"label": f"{h} ({'login form' if w.get('has_login_form') else 'criticality ' + str(round(crit, 1))})", "type": "asset"},
           {"label": "Customer credentials / session in the browser", "type": "impact"}],
          "critical" if w.get("has_login_form") else "high",
          "If any of these vendors (or their CDN) is compromised, injected JavaScript runs with full access to the page - "
          "Magecart-style credential/OTP skimming.",
          ["Add Subresource Integrity (integrity=) hashes to every third-party <script>",
           "Tighten CSP script-src to an explicit allowlist (no wildcards/unsafe-inline)", "Self-host critical libraries"],
          [{"source": r["page"], "excerpt": f"<script src=\"{r['url']}\"> - no integrity attribute"} for r in unpinned[:5]] +
          [{"source": h, "excerpt": f"CSP: {csp[:200] or 'none'}"}], [h], {"vendors": hosts})

    # 3. vendor / edge concentration
    prod_live = [a for a in assets.values() if live_web(a) and env_of(a)[0] == "production"]
    edges = Counter(a.get("edge") or "none/direct" for a in prod_live)
    for edge, n in edges.items():
        if edge == "none/direct" or not prod_live:
            continue
        share = n / len(prod_live)
        if share >= 0.3 and n >= 5:
            P("vendor-concentration", f"Concentration risk: {edge} fronts {n}/{len(prod_live)} production web assets ({share:.0%})",
              [{"label": f"Shared edge/WAF provider: {edge}", "type": "vendor"},
               {"label": f"{n} production hosts", "type": "asset"}, {"label": "Availability & authentication continuity", "type": "impact"}],
              "high", f"An outage, misconfiguration or account compromise at {edge} would simultaneously affect {share:.0%} of "
                      "internet-facing production services.",
              ["Document an exit/failover plan for the edge provider", "Audit vendor account RBAC/MFA and API tokens",
               "Isolate crown-jewel services (net-banking, UPI) with independent origin protection"],
              [{"source": a["host"], "excerpt": f"edge={edge}"} for a in prod_live if a.get("edge") == edge][:8],
              [a["host"] for a in prod_live if a.get("edge") == edge], {"share": round(share, 3)})

    # 4. exposed non-production with sensitive surface
    for h, a in assets.items():
        if a.get("alias_of"):
            continue
        env, conf, _ = env_of(a)
        if env in ("production", "other") or not live_web(a):
            continue
        w = a["web"]
        docs = [p["path"] for p in a.get("api_probes", []) if p.get("found")]
        if not (w.get("has_login_form") or docs or p_of(a, "exposed_admin") >= 0.5):
            continue
        P("nonprod-exposed", f"Internet-exposed {env.upper()} environment: {h}",
          [{"label": "Internet", "type": "impact"}, {"label": f"{h} ({env}, conf {conf:.2f})", "type": "asset"},
           {"label": f"Shared parent domain {a['apex']} / SSO / backend integrations", "type": "impact"}],
          "high", "Non-production systems are typically less hardened (debug, test data, weaker auth) yet often share "
                  "domains, identity providers or backend connectivity with production.",
          ["Restrict non-production environments to VPN/IP allowlists", "Remove public DNS for internal test hosts",
           "Ensure test environments never use production data or credentials"],
          [{"source": w.get("final_url"), "excerpt": f"HTTP {w.get('status')} title='{w.get('title', '')}' login_form={w.get('has_login_form')} api_docs={docs}"}],
          [h])

    # 5. email spoofing exposure
    for apex, info in apex_info.items():
        dmarc = " ".join(info.get("dmarc", [])).lower()
        spf = [t for t in info.get("txt", []) if "v=spf1" in t.lower()]
        issues = []
        if not dmarc:
            issues.append("no DMARC record")
        elif "p=none" in dmarc:
            issues.append("DMARC policy p=none (monitor only)")
        if not spf:
            issues.append("no SPF record")
        elif any("+all" in s or "?all" in s for s in spf):
            issues.append("permissive SPF (+all/?all)")
        if issues:
            P("email-spoofing", f"Email spoofing exposure on {apex}: {', '.join(issues)}",
              [{"label": "Attacker mail server", "type": "impact"}, {"label": f"Spoofed @{apex} sender", "type": "asset"},
               {"label": "Customer phishing / BEC", "type": "impact"}],
              "high" if "no DMARC record" in issues else "medium",
              "Weak email authentication lets attackers send mail that appears to come from the bank's domain.",
              ["Publish DMARC with p=quarantine/reject after monitoring", "Tighten SPF to -all", "Sign outbound mail with DKIM"],
              [{"source": "DNS", "excerpt": f"DMARC: {dmarc[:200] or 'none'} | SPF: {(spf[0] if spf else 'none')[:200]}"}], [apex])

    # 7. shared multi-tenant certificate -> hosted third-party platform
    seen_cert = set()
    for h, a in assets.items():
        t = a.get("tls") or {}
        foreign = [x for x in (t.get("sans") or []) if not SCOPE.in_scope(x.lstrip("*."))]
        if a.get("alias_of") or len(foreign) < 10 or t.get("cert_sha256") in seen_cert:
            continue
        seen_cert.add(t.get("cert_sha256"))
        regs = sorted({reg_domain(x.lstrip("*.")) for x in foreign})
        P("multi-tenant-platform", f"{h} shares one TLS certificate with {len(regs)} other organisations' domains (multi-tenant third-party platform)",
          [{"label": f"Third-party platform operator (cert issued to '{t.get('subject_org') or t.get('subject_cn')}')", "type": "vendor"},
           {"label": f"{h} + {len(regs)} other tenants ({', '.join(regs[:3])}, ...)", "type": "asset"},
           {"label": "Shared private key / shared infrastructure blast radius", "type": "impact"}],
          "high", "The AU-branded service is served from infrastructure shared with many other companies. A compromise of the platform or its "
                  "shared certificate key affects every tenant at once, and AU has limited visibility into the platform's controls.",
          ["Confirm the vendor relationship and contractual security obligations (RBI outsourcing guidelines)",
           "Request a dedicated certificate / tenant isolation for AU traffic", "Add the platform to third-party risk monitoring"],
          [{"source": f"tls://{h}:443", "excerpt": f"subject={t.get('subject_cn')} org={t.get('subject_org')} SANs={len(t.get('sans') or [])} e.g. {', '.join(foreign[:5])}"}],
          [h], {"tenants": len(regs)})

    # 6. undocumented API surface in production JS
    for h, a in assets.items():
        if a.get("alias_of"):
            continue
        routes = {r["path"] for j in a.get("js") or [] for r in j.get("routes", [])} | {r["path"] for j in a.get("js") or [] for r in (j.get("ai_routes") or [])}
        if len(routes) >= 5 and not any(p.get("found") for p in a.get("api_probes", [])):
            P("undocumented-api", f"{len(routes)} undocumented API routes exposed via JavaScript on {h}",
              [{"label": f"Public JS bundle on {h}", "type": "asset"}, {"label": f"{len(routes)} backend routes (no published spec)", "type": "asset"},
               {"label": "Unreviewed API attack surface", "type": "impact"}],
              "medium", "Backend endpoints referenced only in front-end code are often missing from API inventories and gateway "
                        "policies, so authentication/rate-limit gaps go unnoticed.",
              ["Register these endpoints in the API inventory / gateway", "Verify authN/authZ and rate limits on each",
               "Remove dead/debug routes from production bundles"],
              [{"source": j["url"], "excerpt": ", ".join(r["path"] for r in j.get("routes", [])[:8])} for j in a.get("js") or [] if j.get("routes")][:3],
              [h], {"routes": sorted(routes)[:40]})
    return paths


# ------------------------------------------------------------------ vulnerabilities
def build_vulns(assets: dict, cand: dict) -> list[dict]:
    out = []
    for h, lst in cand.items():
        a = assets[h]
        for c in lst:
            k = ("cve_" + c["id"].replace("-", "_"))[:64]
            d = (a.get("decisions") or {}).get(k) or {}
            b = (a.get("baseline") or {}).get(k) or {}
            p = float(d.get("p", b.get("p", 0.5)))
            out.append({
                "id": f"vuln:{h}:{c['id']}", "cve": c["id"], "host": h, "product": c["product"], "version": c["version"],
                "version_precision": c["version_precision"], "cvss": c.get("cvss"), "cvss_vector": c.get("cvss_vector"),
                "severity": c.get("severity"), "epss": c.get("epss"), "epss_percentile": c.get("epss_pct"), "kev": c["kev"],
                "kev_date": (c.get("kev_meta") or {}).get("dateAdded"), "description": c.get("description", "")[:600],
                "cwes": c.get("cwes"), "p_applies": round(p, 3), "band": band(p), "decision_source": d.get("source", "baseline"),
                "baseline_p": b.get("p"), "baseline_band": band(float(b.get("p", 0.5))),
                "evidence": [{"source": "fingerprint", "excerpt": c["evidence"]},
                             {"source": "NVD", "excerpt": f"{c['id']} CVSS {c.get('cvss')} {c.get('cvss_vector', '')}"},
                             {"source": "FIRST EPSS", "excerpt": f"EPSS {c.get('epss')} (pct {c.get('epss_pct')})"},
                             {"source": "CISA KEV", "excerpt": "listed" if c["kev"] else "not listed"}],
            })
    return out


# ------------------------------------------------------------------ findings
def _f(findings, type_, category, title, asset, conf, E, evidence, remediation, src="rules", mult=None, extra=None):
    findings.append({"id": f"finding:{type_}:{len(findings)}", "type": type_, "category": category, "title": title,
                     "asset": asset, "confidence": round(conf, 3), "band": band(conf), "decision_source": src,
                     "exploitability": round(E, 3), "evidence": evidence, "remediation": remediation,
                     "multipliers": mult or [], **(extra or {})})


def build_findings(assets, apis, vulns, paths, vendors, apex_info, ct_certs) -> list[dict]:
    F: list[dict] = []
    for v in vulns:
        E = 0.5 * ((v["cvss"] or 5) / 10) + 0.3 * (v["epss"] or 0) + 0.2 * (1 if v["kev"] else 0)
        mult = ["CISA KEV"] if v["kev"] else []
        _f(F, "vulnerability", "vulnerability", f"{v['cve']} in {v['product']} {v['version']} on {v['host']}", v["host"],
           v["p_applies"], E, v["evidence"], [f"Upgrade {v['product']} beyond the affected range for {v['cve']}",
                                              "Verify vendor backports / mitigations, then re-scan"],
           src=v["decision_source"], mult=mult, extra={"cve": v["cve"], "cvss": v["cvss"], "epss": v["epss"], "kev": v["kev"],
                                                        "baseline_band": v["baseline_band"]})
    for p in paths:
        E = {"dangling-cname": 0.9, "unpinned-script-auth": 0.6, "vendor-concentration": 0.4, "nonprod-exposed": 0.55,
             "email-spoofing": 0.6, "undocumented-api": 0.45, "multi-tenant-platform": 0.45}.get(p["kind"], 0.5)
        mult = {"dangling-cname": ["Dangling DNS"], "nonprod-exposed": ["Exposed non-prod"]}.get(p["kind"], [])
        _f(F, p["kind"], "supply-chain" if p["kind"] in ("unpinned-script-auth", "vendor-concentration", "dangling-cname", "multi-tenant-platform") else "exposure",
           p["title"], p["assets"][0] if p["assets"] else "", p.get("confidence", 0.6), E, p["evidence"], p["remediation"],
           src=p.get("decision_source", "baseline"), mult=mult, extra={"path_id": p["id"], "impact": p["impact"], "hops": p["hops"]})
    for h, a in assets.items():
        if a.get("alias_of"):
            continue
        w = a.get("web") or {}
        t = a.get("tls") or {}
        live = live_web(a)
        # exposed admin / api docs
        pa = p_of(a, "exposed_admin")
        docs = [p for p in a.get("api_probes", []) if p.get("found")]
        if live and (pa >= 0.5 or docs):
            _f(F, "exposed-admin", "exposure", f"Administrative / developer interface exposed: {h}", h, max(pa, 0.8 if docs else 0), 0.55,
               [{"source": w.get("final_url"), "excerpt": f"title='{w.get('title', '')}'"}] +
               [{"source": f"https://{h}{p['path']}", "excerpt": f"{p['kind']} HTTP {p['status']} {p.get('excerpt', '')[:120]}"} for p in docs[:3]],
               ["Restrict to internal networks / VPN", "Require strong authentication + MFA", "Disable public API docs in production"],
               src=(a.get("decisions") or {}).get("exposed_admin", {}).get("source", "baseline"))
        # shadow
        ps = p_of(a, "is_shadow")
        if ps >= 0.5 and (live or a.get("cname_chain") or (a.get("ips") and a.get("probed"))):
            _f(F, "shadow-asset", "shadow", f"Shadow / unmanaged asset candidate: {h}", h, ps, 0.35,
               [{"source": ",".join(a.get("sources", [])), "excerpt": f"discovered via {a.get('sources')}; title='{w.get('title', '')}'; "
                                                                      f"historical-only={a.get('only_historical')}"}],
               ["Confirm ownership and business purpose", "Decommission or bring under asset management / patching"],
               src=(a.get("decisions") or {}).get("is_shadow", {}).get("source", "baseline"))
        # risky ports
        for port in a.get("open_ports") or []:
            if port in RISKY_PORTS:
                _f(F, "risky-port", "exposure", f"{RISKY_PORTS[port]} (tcp/{port}) reachable from the internet on {h}", h, 0.9,
                   0.7 if port in (23, 445, 3389, 6379, 9200, 27017) else 0.5,
                   [{"source": "tcp-connect", "excerpt": f"{a['ips'][0] if a['ips'] else ''}:{port} open (TCP handshake completed)"}],
                   [f"Close tcp/{port} at the perimeter firewall or restrict to known source IPs", "Put management services behind VPN"])
        # TLS
        if t and not t.get("error"):
            try:
                days = (datetime.fromisoformat(t["not_after"]) - datetime.now(timezone.utc)).days if t.get("not_after") else None
            except Exception:
                days = None
            if days is not None and days < 0:
                _f(F, "tls-expired", "tls", f"Expired TLS certificate on {h} ({-days} days ago)", h, 0.97, 0.35,
                   [{"source": f"tls://{h}:443", "excerpt": f"notAfter={t.get('not_after')} issuer={t.get('issuer_org')}"}], ["Renew the certificate; automate renewal"])
            elif days is not None and days <= 30:
                _f(F, "tls-expiring", "tls", f"TLS certificate on {h} expires in {days} days", h, 0.95, 0.15,
                   [{"source": f"tls://{h}:443", "excerpt": f"notAfter={t.get('not_after')}"}], ["Renew before expiry; monitor certificate lifecycle"])
            if t.get("self_signed"):
                _f(F, "tls-self-signed", "tls", f"Self-signed TLS certificate on {h}", h, 0.95, 0.3,
                   [{"source": f"tls://{h}:443", "excerpt": f"subject=issuer={t.get('issuer_cn')}"}], ["Replace with a CA-issued certificate"])
            if t.get("tls_version") in ("TLSv1", "TLSv1.1"):
                _f(F, "tls-legacy", "tls", f"Legacy {t['tls_version']} negotiated on {h}", h, 0.97, 0.3,
                   [{"source": f"tls://{h}:443", "excerpt": f"{t['tls_version']} {t.get('cipher')}"}], ["Disable TLS 1.0/1.1; require TLS 1.2+"])
            sans = t.get("sans") or []
            if sans and not any(h == s or (s.startswith("*.") and h.endswith(s[1:]) and h.count(".") == s.count(".")) for s in sans):
                _f(F, "tls-mismatch", "tls", f"TLS certificate does not cover {h}", h, 0.85, 0.2,
                   [{"source": f"tls://{h}:443", "excerpt": f"SANs: {', '.join(sans[:6])}"}], ["Issue a certificate that covers this hostname or retire it"])
        # security headers on login pages
        if live and w.get("has_login_form"):
            hdr = w.get("headers") or {}
            missing = [x for x in ("strict-transport-security", "content-security-policy") if x not in hdr]
            if missing:
                _f(F, "missing-security-headers", "exposure", f"Login page {h} missing {', '.join(missing)}", h, 0.9, 0.25,
                   [{"source": w.get("final_url"), "excerpt": f"response headers lack: {missing}"}], ["Add HSTS (preload) and a strict CSP"])
        # version disclosure
        srv = (w.get("headers") or {}).get("server", "") + " " + (w.get("headers") or {}).get("x-powered-by", "")
        if re.search(r"/\d+\.\d+", srv):
            _f(F, "version-disclosure", "exposure", f"Software version disclosed in headers on {h}", h, 0.95, 0.15,
               [{"source": w.get("final_url"), "excerpt": srv.strip()[:160]}], ["Suppress version banners (server_tokens off / removeServerHeader)"])
    # undocumented unauthenticated APIs (grouped per host)
    by_host = defaultdict(list)
    for r in apis:
        if r["undocumented"] and r["live_host"]:
            by_host[r["host"]].append(r)
    for h, rs in by_host.items():
        if len(rs) >= 3:
            _f(F, "undocumented-api-inventory", "api", f"{len(rs)} undocumented API endpoints on {h}", h, 0.75, 0.4,
               [{"source": e["evidence"][0]["source"] if e["evidence"] else "", "excerpt": e["path"]} for e in rs[:6]],
               ["Add to API inventory and gateway policy", "Confirm authentication on every endpoint"],
               mult=["Undocumented API"], extra={"endpoints": [e["path"] for e in rs[:50]]})
    return F


# ------------------------------------------------------------------ explainable risk
W_E, W_X, W_C, W_B = 0.30, 0.25, 0.25, 0.20
MULT = {"CISA KEV": 1.25, "Exposed non-prod": 1.10, "Undocumented API": 1.10, "Dangling DNS": 1.30}


def sev_label(r: float) -> str:
    return "critical" if r >= 75 else "high" if r >= 55 else "medium" if r >= 35 else "low"


def score_all(assets: dict, findings: list[dict], vendors: list[dict]):
    vendor_share = {}
    live_n = max(1, sum(1 for a in assets.values() if live_web(a)))
    for v in vendors:
        vendor_share[v["domain"]] = v["usage_count"] / live_n
    for f in findings:
        a = assets.get(f["asset"]) or {}
        env = env_of(a)[0] if a else "production"
        X = 0.0
        if live_web(a) or f["type"] in ("risky-port", "dangling-cname", "email-spoofing"):
            X += 0.5
        if a and not a.get("edge"):
            X += 0.3
        if env not in ("production", "other"):
            X += 0.2
            if "Exposed non-prod" not in f["multipliers"] and f["type"] in ("vulnerability", "exposed-admin", "undocumented-api-inventory"):
                f["multipliers"].append("Exposed non-prod")
        X = min(X, 1.0)
        C = (score_of(a, "criticality") / 4) if a else 0.5
        B = (score_of(a, "blast_radius") / 4) if a else 0.5
        if f["type"] == "vendor-concentration":
            B = max(B, 0.8)
            C = max(C, 0.75)
        if f["type"] == "email-spoofing":
            C, B = 0.75, 0.75
        base = W_E * f["exploitability"] + W_X * X + W_C * C + W_B * B
        conf_w = 0.4 + 0.6 * f["confidence"]
        m = 1.0
        for k in f["multipliers"]:
            m *= MULT.get(k, 1.0)
        risk = min(99.0, 100 * base * conf_w * m)
        f["risk"] = round(risk, 1)
        f["severity"] = sev_label(risk)
        f["breakdown"] = {"exploitability": round(100 * W_E * f["exploitability"] * conf_w, 1),
                          "exposure": round(100 * W_X * X * conf_w, 1), "criticality": round(100 * W_C * C * conf_w, 1),
                          "blast_radius": round(100 * W_B * B * conf_w, 1), "confidence_weight": round(conf_w, 3),
                          "multiplier": round(m, 3), "multipliers": f["multipliers"]}
    findings.sort(key=lambda f: (f["band"] == "suppressed", -f["risk"]))
    by_asset = defaultdict(list)
    for f in findings:
        if f["band"] != "suppressed":
            by_asset[f["asset"]].append(f["risk"])
    for h, a in assets.items():
        rs = sorted(by_asset.get(h, []), reverse=True)
        a["risk"] = round(min(99, (rs[0] if rs else 0) + 2 * len(rs[1:4])), 1) if rs else 0
        a["finding_count"] = len(rs)
    for v in vendors:
        sri = v["scripts_without_sri"]
        v["risk"] = round(min(99, 20 * min(vendor_share.get(v["domain"], 0) * 3, 1) + 25 * bool(sri) + 30 * bool(v["on_login_pages"])
                              + (15 if v["category"] in ("payments", "identity", "cdn") else 5)), 1)
        v["concentration"] = round(vendor_share.get(v["domain"], 0), 3)


# ------------------------------------------------------------------ store entities + drift
def entities_for_store(assets, apis, vulns, vendors) -> list[tuple[str, str, dict]]:
    ents = []
    for h, a in assets.items():
        w = a.get("web") or {}
        ents.append(("asset", h, {"ips": sorted(a.get("ips", [])), "cname": a.get("cname_chain"), "status": w.get("status"),
                                  "title": w.get("title"), "techs": sorted(f"{t['product']} {t.get('version') or ''}".strip() for t in a.get("techs", [])),
                                  "ports": sorted(a.get("open_ports") or []), "cert": (a.get("tls") or {}).get("cert_sha256"),
                                  "third_party": sorted({r["host"] for r in a.get("third_party_resources", [])}),
                                  "env": env_of(a)[0]}))
    for r in apis:
        ents.append(("api", f"{r['host']}{r['path']}", {"type": r["type"], "documented": r["documented"], "auth": r["auth"]}))
    for v in vulns:
        ents.append(("vuln", f"{v['host']}|{v['cve']}", {"band": v["band"], "kev": v["kev"], "epss": round(v["epss"] or 0, 2)}))
    for v in vendors:
        ents.append(("vendor", v["domain"], {"used_by": v["used_by"], "category": v["category"]}))
    return ents


def build_drift(changes: list[dict], ct_certs: list[dict], assets: dict, prev_id) -> dict:
    feed = []
    W = {"asset": 18, "api": 10, "vuln": 15, "vendor": 8}
    for c in changes[:2000]:
        k = c["kind"]
        title, detail, rd = "", "", W.get(k, 5)
        if c["change"] == "added":
            title = {"asset": "New asset", "api": "New API endpoint", "vuln": "New applicable vulnerability", "vendor": "New third party"}.get(k, "Added")
            detail = json.dumps(c["now"], default=str)[:200]
            if k == "vuln" and c["now"].get("kev"):
                rd += 15
        elif c["change"] == "removed":
            title = {"asset": "Asset no longer observed", "api": "API endpoint removed", "vuln": "Vulnerability no longer present",
                     "vendor": "Third party removed"}.get(k, "Removed")
            rd = -W.get(k, 5) // 2
        else:
            fields = list(c["delta"].keys())
            title = {"asset": "Asset changed", "api": "API changed", "vuln": "Vulnerability status changed", "vendor": "Vendor usage changed"}.get(k, "Changed")
            if k == "asset" and "techs" in fields:
                title = "Technology / version change"
            if k == "asset" and "cert" in fields:
                title = "Certificate rotated"
            if k == "asset" and "third_party" in fields:
                title = "Third-party script set changed"
                rd += 6
            if k == "vuln" and c["delta"].get("kev", {}).get("after"):
                title = "Vulnerability added to CISA KEV"
                rd += 20
            detail = "; ".join(f"{f}: {str(v['before'])[:60]} -> {str(v['after'])[:60]}" for f, v in list(c["delta"].items())[:4])
        feed.append({"source": "scan-diff", "kind": k, "change": c["change"], "entity": c["key"], "title": title, "detail": detail, "risk_delta": rd})
    # Certificate-transparency timeline: genuinely time-stamped external change signals
    cutoff = datetime.utcnow().timestamp() - 30 * 86400
    for cert in ct_certs:
        try:
            nb = datetime.fromisoformat(str(cert.get("not_before"))[:19]).timestamp()
        except Exception:
            continue
        if nb >= cutoff:
            new_names = [s for s in cert.get("sans", []) if s.lstrip("*.") in assets]
            feed.append({"source": "certificate-transparency", "kind": "cert", "change": "issued", "entity": ", ".join(cert.get("sans", [])[:3]),
                         "title": "New certificate issued (CT log)", "detail": f"crt.sh #{cert.get('crtsh_id')} by {cert.get('issuer', '')[:60]} at {cert.get('not_before')}",
                         "risk_delta": 6 if any(re.search(r"uat|dev|qa|test|sit|stg|cug", s) for s in new_names) else 3, "ts": cert.get("not_before")})
    feed.sort(key=lambda x: -abs(x["risk_delta"]))
    return {"previous_scan": prev_id, "changes": feed[:500],
            "counts": dict(Counter(f"{x['kind']}:{x['change']}" for x in feed))}


# ------------------------------------------------------------------ graph
def build_graph(assets, vulns, vendors, paths) -> dict:
    nodes, edges, seen = [], [], set()

    def N(i, label, t, **kw):
        if i not in seen:
            seen.add(i)
            nodes.append({"id": i, "label": label, "type": t, **kw})

    N("org", "AU Small Finance Bank", "org")
    for apex in SCOPE.apex:
        N(f"apex:{apex}", apex, "apex")
        edges.append({"source": "org", "target": f"apex:{apex}", "rel": "owns"})
    show = [a for a in assets.values() if a.get("probed") and (live_web(a) or a.get("finding_count"))]
    show = sorted(show, key=lambda a: -a.get("risk", 0))[:220]
    shown = {a["host"] for a in show}
    for a in show:
        env = env_of(a)[0]
        N(a["id"], a["host"], "asset", risk=a.get("risk", 0), env=env, shadow=p_of(a, "is_shadow") >= 0.5)
        edges.append({"source": f"apex:{a['apex']}", "target": a["id"], "rel": "subdomain"})
        for t in a.get("techs", [])[:8]:
            tid = f"tech:{t['product']}:{t.get('version') or '?'}"
            N(tid, f"{t['product']} {t.get('version') or ''}".strip(), "tech", category=t["category"])
            edges.append({"source": a["id"], "target": tid, "rel": "runs"})
    for v in vulns:
        if v["band"] != "suppressed" and v["host"] in shown:
            vid = f"cve:{v['cve']}"
            N(vid, v["cve"], "cve", kev=v["kev"], cvss=v["cvss"], band=v["band"])
            tid = f"tech:{v['product']}:{v['version'] or '?'}"
            edges.append({"source": tid if tid in seen else f"asset:{v['host']}", "target": vid, "rel": "has_cve"})
    for v in vendors[:60]:
        vid = v["id"]
        N(vid, v["name"], "vendor", category=v["category"], risk=v.get("risk", 0))
        for h in v["used_by"]:
            src = f"asset:{h}" if h in shown else (f"apex:{h}" if h in SCOPE.apex else None)
            if src:
                edges.append({"source": src, "target": vid, "rel": "depends_on"})
    for p in paths:
        pid = p["id"]
        N(pid, p["title"][:60], "path", severity=p["severity"], confidence=p.get("confidence"))
        for h in p["assets"][:12]:
            if f"asset:{h}" in seen:
                edges.append({"source": pid, "target": f"asset:{h}", "rel": "attack_path"})
    return {"nodes": nodes, "edges": edges}


# ------------------------------------------------------------------ evaluation
def build_evaluation(assets, vulns, findings, names, gate) -> dict:
    src_counts = Counter()
    unique = Counter()
    for h, s in names.items():
        if h not in assets:
            continue
        for x in s:
            src_counts[x] += 1
        if len(s) == 1:
            unique[next(iter(s))] += 1
    env_agree = n = 0
    disagreements = []
    belong_agree = 0
    for a in assets.values():
        d, b = a.get("decisions") or {}, a.get("baseline") or {}
        if not d or not b:
            continue
        n += 1
        if d.get("environment", {}).get("choice") == b.get("environment", {}).get("choice"):
            env_agree += 1
        elif len(disagreements) < 25:
            disagreements.append({"host": a["host"], "ai": d.get("environment", {}).get("choice"), "ai_conf": d.get("environment", {}).get("confidence"),
                                  "baseline": b.get("environment", {}).get("choice"), "source": d.get("environment", {}).get("source")})
        if band(d.get("belongs_to_au", {}).get("p", 0)) == band(b.get("belongs_to_au", {}).get("p", 0)):
            belong_agree += 1
    naive = len(vulns)
    base_conf = sum(1 for v in vulns if v["baseline_band"] == "confirmed")
    ai_conf = sum(1 for v in vulns if v["band"] == "confirmed")
    ai_ver = sum(1 for v in vulns if v["band"] == "verify")
    ai_sup = sum(1 for v in vulns if v["band"] == "suppressed")
    labels = _labels_eval(assets)
    return {
        "discovery_by_source": dict(src_counts), "unique_contribution_by_source": dict(unique),
        "cve_triage": {"naive_cpe_matches": naive, "baseline_confirmed": base_conf, "ai_confirmed": ai_conf, "ai_verify": ai_ver,
                       "ai_suppressed": ai_sup, "noise_reduction_vs_naive_pct": round(100 * (1 - ai_conf / naive), 1) if naive else None,
                       "analyst_queue_reduction_pct": round(100 * (1 - (ai_conf + ai_ver) / naive), 1) if naive else None},
        "ai_vs_baseline": {"assets_compared": n, "environment_agreement_pct": round(100 * env_agree / n, 1) if n else None,
                           "attribution_band_agreement_pct": round(100 * belong_agree / n, 1) if n else None,
                           "environment_disagreements_for_review": disagreements},
        "evidence_coverage_pct": round(100 * sum(1 for f in findings if f.get("evidence")) / max(len(findings), 1), 1),
        "confidence_coverage_pct": round(100 * sum(1 for f in findings if f.get("confidence") is not None) / max(len(findings), 1), 1),
        "decision_engine": gate.stats(),
        "labelled_set": labels,
    }


def _labels_eval(assets) -> dict:
    p = config.DATA / "labels.csv"
    if not p.exists():
        return {"available": False, "note": "Add backend/data/labels.csv (host,environment,belongs) to compute precision/recall."}
    rows = list(csv.DictReader(p.open(encoding="utf-8")))
    res = {"available": True, "n": 0, "env_acc_ai": 0, "env_acc_baseline": 0, "belongs_acc_ai": 0, "belongs_acc_baseline": 0}
    for r in rows:
        a = assets.get(r["host"])
        if not a or not a.get("decisions"):
            continue
        res["n"] += 1
        d, b = a["decisions"], a["baseline"]
        res["env_acc_ai"] += d.get("environment", {}).get("choice") == r.get("environment")
        res["env_acc_baseline"] += b.get("environment", {}).get("choice") == r.get("environment")
        truth = r.get("belongs", "1") in ("1", "true", "yes")
        res["belongs_acc_ai"] += (d.get("belongs_to_au", {}).get("p", 0) >= 0.5) == truth
        res["belongs_acc_baseline"] += (b.get("belongs_to_au", {}).get("p", 0) >= 0.5) == truth
    if res["n"]:
        for k in ("env_acc_ai", "env_acc_baseline", "belongs_acc_ai", "belongs_acc_baseline"):
            res[k] = round(100 * res[k] / res["n"], 1)
    return res


# ------------------------------------------------------------------ snapshot
def _asset_row(a: dict) -> dict:
    w = a.get("web") or {}
    t = a.get("tls") or {}
    env, env_conf, env_src = env_of(a)
    d = a.get("decisions") or {}
    return {
        "id": a["id"], "host": a["host"], "apex": a["apex"], "alias_of": a.get("alias_of"), "sources": a.get("sources"), "ips": a.get("ips"), "asn": a.get("asn"),
        "asn_holder": a.get("asn_holder"), "prefix": a.get("prefix"), "cname_chain": a.get("cname_chain"), "dangling": a.get("dangling"),
        "only_historical": a.get("only_historical"), "probed": a.get("probed"), "live": live_web(a),
        "status": w.get("status"), "title": w.get("title"), "final_url": w.get("final_url"), "redirects": w.get("redirects"),
        "redirect_out_of_scope": w.get("redirect_out_of_scope"), "login_form": w.get("has_login_form"), "edge": a.get("edge"),
        "server": (w.get("headers") or {}).get("server"), "headers": w.get("headers"), "cookie_names": w.get("cookie_names"),
        "body_excerpt": (w.get("body_excerpt") or "")[:400], "favicon_mmh3": a.get("favicon_mmh3"), "analytics_ids": a.get("analytics_ids"),
        "tls": {k: t.get(k) for k in ("tls_version", "cipher", "subject_cn", "subject_org", "issuer_org", "issuer_cn", "not_before",
                                      "not_after", "self_signed", "validation", "cert_sha256", "error")} | {"sans": (t.get("sans") or [])[:30]},
        "open_ports": a.get("open_ports"), "ports_scanned": a.get("ports_scanned"), "ports_skip_reason": a.get("ports_skip_reason"),
        "techs": a.get("techs"), "environment": {"label": env, "confidence": round(env_conf, 3), "source": env_src,
                                                 "probabilities": (d.get("environment") or {}).get("probabilities")},
        "belongs": {"p": round(p_of(a, "belongs_to_au"), 3), "band": band(p_of(a, "belongs_to_au")), "source": (d.get("belongs_to_au") or {}).get("source")},
        "shadow": {"p": round(p_of(a, "is_shadow"), 3), "band": band(p_of(a, "is_shadow")), "source": (d.get("is_shadow") or {}).get("source")},
        "exposed_admin": round(p_of(a, "exposed_admin"), 3), "criticality": round(score_of(a, "criticality"), 2),
        "blast_radius": round(score_of(a, "blast_radius"), 2), "risk": a.get("risk", 0), "finding_count": a.get("finding_count", 0),
        "baseline": {k: v for k, v in (a.get("baseline") or {}).items() if not k.startswith("cve_")},
        "api_probes": [{k: v for k, v in p.items() if k != "spec"} for p in a.get("api_probes", [])],
        "js": [{k: j.get(k) for k in ("url", "sha256", "size", "graphql_ops", "soap_hints", "libs")} | {"route_count": len(j.get("routes", [])),
               "ai_route_count": len(j.get("ai_routes") or [])} for j in a.get("js", [])],
        "third_party_resources": a.get("third_party_resources", [])[:40], "meta_files": a.get("meta_files"),
    }


def build_snapshot(**k) -> dict:
    assets, apis, vulns, vendors, paths, findings = k["assets"], k["apis"], k["vulns"], k["vendors"], k["paths"], k["findings"]
    http, gate, gen = k["http"], k["gate"], k["gen"]
    rows = [_asset_row(a) for a in assets.values()]
    live = [r for r in rows if r["live"]]
    active = [f for f in findings if f["band"] != "suppressed"]
    sev = Counter(f["severity"] for f in active)
    ips = defaultdict(lambda: {"hosts": [], "open_ports": set()})
    for r in rows:
        for ip in r["ips"] or []:
            m = k["ip_meta"].get(ip, {})
            e = ips[ip]
            e.update({"ip": ip, "asn": m.get("asn", ""), "holder": m.get("holder", ""), "prefix": m.get("prefix", "")})
            e["hosts"].append(r["host"])
            e["open_ports"] |= set(r["open_ports"] or [])
    ip_rows = [{**v, "open_ports": sorted(v["open_ports"]), "hosts": sorted(v["hosts"])[:30], "host_count": len(v["hosts"])} for v in ips.values()]
    asns = defaultdict(lambda: {"ips": 0, "hosts": set()})
    for v in ip_rows:
        a = asns[v["asn"] or "?"]
        a.update({"asn": v["asn"], "holder": v["holder"]})
        a["ips"] += 1
        a["hosts"] |= set(v["hosts"])
    asn_rows = sorted([{**v, "hosts": len(v["hosts"])} for v in asns.values()], key=lambda x: -x["ips"])
    envs = Counter(r["environment"]["label"] for r in live)
    elapsed = time.time() - k["t0"]
    meta = {"scan_id": k["scan_id"], "generated_at": now_iso(), "duration_s": int(elapsed), "seeds": SCOPE.seeds, "apex": SCOPE.apex,
            "decision_engine": gate.stats(), "genai": gen.stats(), "storage_delta": k["delta"], "killed": k["killed"],
            "kill_reason": k["kill_reason"], "product": "PerimeterZero", "version": "1.0.0"}
    summary = {
        "assets_total": len(rows), "assets_live": len(live), "assets_historical": sum(1 for r in rows if r["only_historical"]),
        "assets_probed": sum(1 for r in rows if r["probed"]), "apis": len(apis), "apis_undocumented": sum(1 for a in apis if a["undocumented"]),
        "vulns_candidates": len(vulns), "vulns_confirmed": sum(1 for v in vulns if v["band"] == "confirmed"),
        "vulns_verify": sum(1 for v in vulns if v["band"] == "verify"), "vulns_suppressed": sum(1 for v in vulns if v["band"] == "suppressed"),
        "kev_applicable": sum(1 for v in vulns if v["kev"] and v["band"] != "suppressed"),
        "vendors": len(vendors), "shadow_assets": sum(1 for r in rows if r["shadow"]["p"] >= 0.5),
        "nonprod_exposed": sum(1 for r in live if r["environment"]["label"] not in ("production", "other")),
        "attack_paths": len(paths), "findings": len(active), "findings_by_severity": dict(sev),
        "environments": dict(envs), "ips": len(ip_rows), "asns": len(asn_rows),
        "certs_ct": len(k["ct_certs"]), "top_risk_score": active[0]["risk"] if active else 0,
        "attribution_candidates": len(k["candidates"]),
    }
    gv = http.gov.stats()
    guard = {
        "scope": SCOPE.summary(),
        "governor": gv,
        "blocked_requests": http.blocked[-200:], "blocked_count": len(http.blocked),
        "blocked_by_reason": dict(Counter(b["reason"].split(":")[0] for b in http.blocked)),
        "audit_verify": k["audit_verify"], "audit_tail": k["audit_tail"],
        "llm": {"decision": gate.stats(), "genai": gen.stats()},
        "kill_switch": {"tripped": k["killed"], "reason": k["kill_reason"]},
        "policies": [
            {"id": "G1", "name": "Authorised scope gate", "status": "enforced", "detail": f"{len(SCOPE.apex)} apex domains; scope sha256 {SCOPE.fingerprint[:16]}..."},
            {"id": "G2", "name": "SSRF / private-network block", "status": "enforced", "detail": "RFC1918, loopback, link-local, 169.254.169.254, CGNAT, ULA - checked per hop"},
            {"id": "G3", "name": "Rate governor + circuit breaker", "status": "enforced", "detail": f"global {gv['global_rps_limit']} rps, per-host {gv['per_host_rps_limit']} rps, concurrency {gv['max_concurrency']}; peak observed {gv['peak_rps_1s_window']} req/s"},
            {"id": "G4", "name": "Non-intrusive method policy", "status": "enforced", "detail": "GET/HEAD only, no bodies, no auth headers, no payloads, fixed path list"},
            {"id": "G5", "name": "Third-party depth limit", "status": "enforced", "detail": "vendors analysed from AU-side evidence only; no port scans on shared CDN edges"},
            {"id": "G6", "name": "Kill switch + dry-run", "status": "armed", "detail": "API /api/kill, CLI `python -m pz stop`, or STOP file"},
            {"id": "G7", "name": "Hash-chained audit log", "status": "verified" if k["audit_verify"].get("ok") else "BROKEN", "detail": f"{k['audit_verify'].get('entries')} entries"},
            {"id": "G8", "name": "LLM data guardrails", "status": "enforced", "detail": "redaction, untrusted-content framing, JSON-schema validation, token/call caps, literal-match check for extracted routes"},
            {"id": "G9", "name": "Minimal retention", "status": "enforced", "detail": "evidence excerpts + hashes only; no full bodies; no training on bank data"},
            {"id": "G10", "name": "Findings are leads", "status": "enforced", "detail": f"<{config.CONFIRM_AT} goes to Verify queue; <{config.SUPPRESS_BELOW} suppressed (kept for audit)"},
        ],
    }
    return {
        "meta": meta, "summary": summary, "assets": sorted(rows, key=lambda r: (-r["risk"], r["host"])), "apis": apis, "vulns": sorted(vulns, key=lambda v: (v["band"] == "suppressed", -(v["p_applies"]), -(v["cvss"] or 0))),
        "vendors": vendors, "paths": paths, "findings": findings,
        "infra": {"ips": sorted(ip_rows, key=lambda x: -x["host_count"]), "asns": asn_rows, "dns": k["apex_info"], "rdap": k["rdap"],
                  "certificates": sorted(k["ct_certs"], key=lambda c: str(c.get("not_before")), reverse=True)[:400],
                  "suppressed_names": k["suppressed"]},
        "attribution_candidates": k["candidates"], "drift": k["drift"], "graph": build_graph(assets, vulns, vendors, paths),
        "guardrails": guard, "evaluation": build_evaluation(assets, vulns, findings, k["names"], gate),
    }
