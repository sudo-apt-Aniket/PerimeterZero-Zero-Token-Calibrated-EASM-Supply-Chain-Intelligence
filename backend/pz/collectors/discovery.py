"""Tier-1 passive discovery: Certificate Transparency, DNS, wildcard detection, RDAP, ASN, Wayback.

None of these send packets to AU Bank infrastructure: CT/RDAP/RIPEstat/Wayback are public
OSINT services and DNS questions go to public recursive resolvers (1.1.1.1 / 8.8.8.8).
"""
from __future__ import annotations

import asyncio
import json
import random
import string
from datetime import datetime
from urllib.parse import urlsplit

import dns.asyncresolver
import dns.resolver

from ..guardrails.audit import AUDIT
from ..guardrails.http import SafeHTTP

# Small, bank-flavoured wordlist (kept deliberately short - passive resolvers, throttled)
WORDLIST = [
    "www", "api", "apis", "apigw", "gateway", "dev", "uat", "qa", "sit", "test", "stg", "staging", "preprod",
    "sandbox", "demo", "beta", "admin", "portal", "login", "sso", "auth", "netbanking", "ib", "mb", "mobile",
    "corp", "cms", "mail", "webmail", "smtp", "vpn", "remote", "owa", "autodiscover", "cdn", "static", "assets",
    "docs", "developer", "swagger", "upi", "cards", "loans", "careers", "support", "help", "crm", "hr", "ftp",
    "old", "legacy", "backup", "uat-api", "dev-api", "uatapi", "devapi", "partner", "partners", "vendor",
]

RESOLVERS = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]


def _resolver() -> dns.asyncresolver.Resolver:
    r = dns.asyncresolver.Resolver(configure=False)
    r.nameservers = RESOLVERS
    r.timeout = 4
    r.lifetime = 8
    return r


# ------------------------------------------------------------------ Certificate Transparency
async def ct_search(http: SafeHTTP, apex: str) -> tuple[set[str], list[dict]]:
    names: set[str] = set()
    certs: list[dict] = []
    r = await http.osint(f"https://crt.sh/?q=%25.{apex}&output=json", purpose="ct-crtsh", timeout=90, retries=3)
    rows = []
    if r.ok and r.status == 200:
        try:
            rows = json.loads(r.text)
        except json.JSONDecodeError:
            rows = []
    if not rows:  # fallback: certspotter
        r2 = await http.osint(f"https://api.certspotter.com/v1/issuances?domain={apex}&include_subdomains=true&expand=dns_names&expand=issuer",
                              purpose="ct-certspotter")
        if r2.ok and r2.status == 200:
            try:
                for it in json.loads(r2.text):
                    rows.append({"id": it.get("id"), "name_value": "\n".join(it.get("dns_names", [])),
                                 "issuer_name": (it.get("issuer") or {}).get("name", ""),
                                 "not_before": it.get("not_before"), "not_after": it.get("not_after")})
            except json.JSONDecodeError:
                pass
    seen_ids = set()
    for row in rows:
        sans = [n.strip().lower() for n in str(row.get("name_value", "")).split("\n") if n.strip()]
        for n in sans:
            if n.startswith("*."):
                n = n[2:]
            if n.endswith(apex) and " " not in n and "@" not in n:
                names.add(n)
        cid = row.get("id")
        if cid in seen_ids:
            continue
        seen_ids.add(cid)
        certs.append({
            "crtsh_id": cid,
            "sans": sans[:50],
            "issuer": row.get("issuer_name", ""),
            "not_before": row.get("not_before"),
            "not_after": row.get("not_after"),
            "common_name": row.get("common_name", ""),
        })
    AUDIT.write("collector.ct", apex, names=len(names), certs=len(certs))
    return names, certs


# ------------------------------------------------------------------ Wayback (historical hosts + URLs)
async def wayback(http: SafeHTTP, apex: str, limit: int = 8000) -> tuple[set[str], list[str]]:
    url = (f"http://web.archive.org/cdx/search/cdx?url=*.{apex}/*&output=json&fl=original&collapse=urlkey"
           f"&limit={limit}")
    r = await http.osint(url, purpose="wayback-cdx", timeout=90, retries=1)
    hosts, urls = set(), []
    if r.ok and r.status == 200:
        try:
            rows = json.loads(r.text)[1:]
        except json.JSONDecodeError:
            rows = []
        for row in rows:
            u = row[0]
            h = (urlsplit(u if "://" in u else "http://" + u).hostname or "").lower()
            if h.endswith(apex):
                hosts.add(h)
                urls.append(u)
    AUDIT.write("collector.wayback", apex, hosts=len(hosts), urls=len(urls))
    return hosts, urls


# ------------------------------------------------------------------ DNS
async def resolve_host(res, host: str) -> dict:
    out = {"host": host, "a": [], "aaaa": [], "cname_chain": [], "nxdomain": False, "dangling": False}
    # CNAME chain
    cur = host
    for _ in range(8):
        try:
            ans = await res.resolve(cur, "CNAME")
            tgt = str(ans[0].target).rstrip(".").lower()
            out["cname_chain"].append(tgt)
            cur = tgt
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
            break
        except Exception:
            break
    for rtype, key in (("A", "a"), ("AAAA", "aaaa")):
        try:
            ans = await res.resolve(host, rtype)
            out[key] = sorted({a.to_text() for a in ans})
        except dns.resolver.NXDOMAIN:
            out["nxdomain"] = True
        except Exception:
            pass
    if out["cname_chain"] and not out["a"] and not out["aaaa"]:
        # CNAME exists but target does not resolve -> potential dangling / takeover candidate
        try:
            await res.resolve(out["cname_chain"][-1], "A")
        except dns.resolver.NXDOMAIN:
            out["dangling"] = True
        except Exception:
            pass
    return out


async def apex_records(apex: str) -> dict:
    res = _resolver()
    rec = {"apex": apex}
    for rtype in ("NS", "MX", "TXT", "CAA", "SOA"):
        try:
            ans = await res.resolve(apex, rtype)
            rec[rtype.lower()] = [a.to_text() for a in ans]
        except Exception:
            rec[rtype.lower()] = []
    try:
        ans = await res.resolve("_dmarc." + apex, "TXT")
        rec["dmarc"] = [a.to_text() for a in ans]
    except Exception:
        rec["dmarc"] = []
    AUDIT.write("collector.dns.apex", apex, records={k: len(v) for k, v in rec.items() if isinstance(v, list)})
    return rec


async def wildcard_check(apex: str) -> list[str]:
    res = _resolver()
    label = "pz-" + "".join(random.choices(string.ascii_lowercase + string.digits, k=14))
    try:
        ans = await res.resolve(f"{label}.{apex}", "A")
        return sorted({a.to_text() for a in ans})
    except Exception:
        return []


async def resolve_many(hosts: list[str], concurrency: int = 20) -> dict[str, dict]:
    res = _resolver()
    sem = asyncio.Semaphore(concurrency)
    out: dict[str, dict] = {}

    async def one(h):
        async with sem:
            out[h] = await resolve_host(res, h)

    await asyncio.gather(*(one(h) for h in hosts))
    AUDIT.write("collector.dns.bulk", f"{len(hosts)} hosts",
                resolved=sum(1 for v in out.values() if v["a"] or v["aaaa"]))
    return out


# ------------------------------------------------------------------ RDAP + ASN
async def rdap_domain(http: SafeHTTP, domain: str) -> dict:
    r = await http.osint(f"https://rdap.org/domain/{domain}", purpose="rdap-domain")
    if not (r.ok and r.status == 200):
        return {"domain": domain, "error": r.error or r.status}
    try:
        d = json.loads(r.text)
    except json.JSONDecodeError:
        return {"domain": domain, "error": "bad-json"}
    out = {"domain": domain, "registrar": "", "registrant_org": "", "events": {}, "nameservers": [], "status": d.get("status", [])}
    for ev in d.get("events", []):
        out["events"][ev.get("eventAction")] = ev.get("eventDate")
    for ns in d.get("nameservers", []):
        out["nameservers"].append(ns.get("ldhName", "").lower())
    for ent in d.get("entities", []):
        roles = ent.get("roles", [])
        vcard = ent.get("vcardArray", [None, []])[1] if ent.get("vcardArray") else []
        fn = next((v[3] for v in vcard if v and v[0] in ("fn", "org")), "")
        if "registrar" in roles:
            out["registrar"] = fn
        if "registrant" in roles:
            out["registrant_org"] = fn
    return out


_ASN_CACHE: dict[str, dict] = {}


async def ip_info(http: SafeHTTP, ip: str) -> dict:
    """RIPEstat network-info + as-overview (holder)."""
    r = await http.osint(f"https://stat.ripe.net/data/network-info/data.json?resource={ip}", purpose="ripestat-ip")
    info = {"ip": ip, "asn": "", "prefix": "", "holder": ""}
    try:
        d = json.loads(r.text)["data"]
        info["asn"] = (d.get("asns") or [""])[0]
        info["prefix"] = d.get("prefix", "")
    except Exception:
        return info
    asn = info["asn"]
    if asn and asn not in _ASN_CACHE:
        r2 = await http.osint(f"https://stat.ripe.net/data/as-overview/data.json?resource=AS{asn}", purpose="ripestat-asn")
        try:
            _ASN_CACHE[asn] = {"holder": json.loads(r2.text)["data"].get("holder", "")}
        except Exception:
            _ASN_CACHE[asn] = {"holder": ""}
    info["holder"] = _ASN_CACHE.get(asn, {}).get("holder", "")
    return info


def cert_days_left(not_after: str | None) -> int | None:
    if not not_after:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%SZ", "%b %d %H:%M:%S %Y %Z"):
        try:
            return (datetime.strptime(not_after, fmt) - datetime.utcnow()).days
        except ValueError:
            continue
    return None
