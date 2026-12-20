"""Deterministic rule baseline.

Two jobs: (1) fallback when no Gemini key is configured, (2) the comparison baseline the roadmap
asks for ("measurable comparison against rule-based baselines"). Deliberately simple and transparent.
"""
from __future__ import annotations

import re

from ..guardrails.scope import SCOPE

ENV_TOKENS = [
    ("development", r"(^|[.\-])(dev|develop|devapi|local)([.\-0-9]|$)"),
    ("uat", r"(^|[.\-])(uat|preprod|pre-prod|stg|stage|staging|beta-preview|pp)([.\-0-9]|$)"),
    ("qa", r"(^|[.\-])(qa|sit|qc)([.\-0-9]|$)"),
    ("testing", r"(^|[.\-])(test|tst|demo|poc|trial)([.\-0-9]|$)"),
    ("sandbox", r"(^|[.\-])(sandbox|sbx|cug|playground)([.\-0-9]|$)"),
]
CRIT_TOKENS = [
    (4, r"netbanking|ibank|internetbanking|mobilebanking|upi|sso|auth|login|payment|pay\b|cards?|cbs|core|treasury|swift|admin"),
    (3, r"api|gateway|loan|los|onboard|kyc|remit|collect|partner|vendor|portal|app\b|apps"),
    (2, r"crm|hr|careers|support|mail|vpn|reports?"),
]


def _host_env(host: str) -> str:
    h = host.lower()
    for env, rx in ENV_TOKENS:
        if re.search(rx, h):
            return env
    return "production"


def host_baseline(asset: dict, cves: list[dict]) -> dict[str, dict]:
    host = asset["host"]
    tls = asset.get("tls") or {}
    web = asset.get("web") or {}
    org = (tls.get("subject_org") or "").lower()
    sans = tls.get("sans") or []

    # attribution: in-scope apex + cert org / SAN evidence
    p_belong = 0.55
    if SCOPE.in_scope(host):
        p_belong = 0.85
    if "au small finance" in org or "au bank" in org:
        p_belong = 0.97
    elif any(s.endswith(("aubank.in", "au.bank.in")) for s in sans):
        p_belong = max(p_belong, 0.9)

    env = _host_env(host)
    shadow = 0.15
    if env != "production":
        shadow += 0.3
    if tls.get("self_signed"):
        shadow += 0.25
    if asset.get("only_historical"):
        shadow += 0.3
    if re.search(r"old|legacy|bkp|backup|temp|tmp|archive", host):
        shadow += 0.25
    title = (web.get("title") or "").lower()
    if re.search(r"index of|it works|welcome to nginx|iis windows server|default page|test page", title):
        shadow += 0.3
    shadow = min(shadow, 0.95)

    admin = 0.1
    if re.search(r"admin|manage|console|dashboard|jenkins|grafana|kibana|swagger|actuator|internal", host + " " + title):
        admin = 0.75
    if any(p.get("found") and p["kind"] in ("openapi", "rest-doc", "graphql") for p in asset.get("api_probes", [])):
        admin = max(admin, 0.8)

    crit = 1
    for lvl, rx in CRIT_TOKENS:
        if re.search(rx, host):
            crit = lvl
            break
    if web.get("has_login_form"):
        crit = max(crit, 3)
    if env != "production":
        crit = max(0, crit - 1)

    blast = 1
    if host.split(".")[0] in ("www", "api", "sso", "auth", "login") or host in SCOPE.apex:
        blast = 3

    out = {
        "belongs_to_au": {"type": "noul", "p": p_belong, "confidence": max(p_belong, 1 - p_belong)},
        "is_shadow": {"type": "noul", "p": round(shadow, 2), "confidence": max(shadow, 1 - shadow)},
        "environment": {"type": "choice", "choice": env, "confidence": 0.8 if env != "production" else 0.6,
                        "probabilities": {env: 0.8 if env != "production" else 0.6}},
        "exposed_admin": {"type": "noul", "p": admin, "confidence": max(admin, 1 - admin)},
        "criticality": {"type": "score", "score": float(crit), "confidence": 0.5},
        "blast_radius": {"type": "score", "score": float(blast), "confidence": 0.5},
    }
    for c in cves:
        out["cve_" + c["id"].replace("-", "_")] = {"type": "noul", "p": cve_baseline(c, asset), "confidence": 0.5}
    return out


def cve_baseline(c: dict, asset: dict) -> float:
    """Naive scanner logic + a few transparent rules. 'Every CPE match is a finding' starts at 0.75."""
    p = 0.75
    rng = c.get("range_check")
    if rng == "out":
        return 0.05          # detected version is outside every NVD affected range
    if rng == "unbounded":
        p = 0.45             # NVD record lists no version bounds - cannot confirm, send to analyst
    prec = c.get("version_precision")
    if prec == "minor":
        p -= 0.15
    elif prec in ("major", "unknown"):
        p -= 0.35
    vec = c.get("cvss_vector") or ""
    if "AV:L" in vec or "AV:P" in vec:
        p -= 0.35
    if "PR:H" in vec:
        p -= 0.1
    if c.get("kev"):
        p += 0.15
    if (c.get("epss") or 0) > 0.1:
        p += 0.05
    return round(min(max(p, 0.02), 0.98), 2)


def vendor_baseline(cat: str) -> dict:
    return {"type": "choice", "choice": cat or "other", "confidence": 0.7, "probabilities": {cat or "other": 0.7}}


def path_baseline(kind: str) -> float:
    return {"dangling-cname": 0.8, "unpinned-script-auth": 0.75, "vendor-concentration": 0.7,
            "nonprod-exposed": 0.65, "email-spoofing": 0.6, "undocumented-api": 0.6, "multi-tenant-platform": 0.75}.get(kind, 0.5)
