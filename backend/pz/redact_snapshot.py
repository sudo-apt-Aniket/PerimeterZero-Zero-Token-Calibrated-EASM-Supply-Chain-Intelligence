"""Redact a snapshot for public display (G9): real subdomains, other organisations' domains and IP addresses are
replaced with stable pseudonyms so the demo shows how the platform works without publishing a target map.

Kept: the two public seed apexes, vendor/product names, counts, scores and structure.
"""
from __future__ import annotations

import hashlib
import json
import re

from .guardrails.scope import SCOPE

SALT = "pz-public-demo"


def _tok(s: str, n: int = 5) -> str:
    return hashlib.sha256((SALT + s.lower()).encode()).hexdigest()[:n]


def redact_snapshot(snap: dict) -> tuple[dict, dict]:
    apexes = sorted(SCOPE.apex, key=len, reverse=True)
    ap_rx = "|".join(re.escape(a) for a in apexes)
    host_rx = re.compile(r"(?<![A-Za-z0-9.-])((?:[A-Za-z0-9_*-]+\.)+)(" + ap_rx + r")(?![A-Za-z0-9-])", re.I)

    # other organisations' domains seen on shared certificates / attribution candidates
    foreign: set[str] = set()
    for c in snap.get("attribution_candidates") or []:
        foreign.add(c["domain"].lower())
    for a in snap.get("assets") or []:
        for s in ((a.get("tls") or {}).get("sans") or []):
            s = s.lstrip("*.").lower()
            if s and not SCOPE.in_scope(s):
                foreign.add(s)
    for cert in ((snap.get("infra") or {}).get("certificates") or []):
        for s in (cert.get("names") or cert.get("sans") or []):
            s = str(s).lstrip("*.").lower()
            if s and "." in s and not SCOPE.in_scope(s):
                foreign.add(s)
    foreign = {f for f in foreign if f.count(".") >= 1}
    for_rx = re.compile(r"(?<![A-Za-z0-9.-])(" + "|".join(re.escape(f) for f in sorted(foreign, key=len, reverse=True)) + r")(?![A-Za-z0-9-])", re.I) if foreign else None
    ip_rx = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])")
    stats = {"hosts": set(), "foreign": 0, "ips": set()}

    def host_sub(m):
        sub = m.group(1)[:-1]
        stats["hosts"].add(sub.lower())
        return f"asset-{_tok(sub)}.{m.group(2)}"

    def for_sub(m):
        stats["foreign"] += 1
        return f"tenant-{_tok(m.group(1))}.example"

    def ip_sub(m):
        if all(int(x) <= 255 for x in m.groups()):
            stats["ips"].add(m.group(0))
            return f"{m.group(1)}.{m.group(2)}.x.x"
        return m.group(0)

    def clean(s: str) -> str:
        s = host_rx.sub(host_sub, s)
        if for_rx:
            s = for_rx.sub(for_sub, s)
        return ip_rx.sub(ip_sub, s)

    def walk(o):
        if isinstance(o, dict):
            return {(clean(k) if isinstance(k, str) else k): walk(v) for k, v in o.items()}
        if isinstance(o, list):
            return [walk(x) for x in o]
        if isinstance(o, str):
            return clean(o)
        return o

    out = walk(json.loads(json.dumps(snap, default=str)))
    # second pass: labels truncated mid-hostname ("0101admin.cug.au.bank.") escape the full-host regex
    subs = sorted((h for h in stats["hosts"] if len(h) >= 2), key=len, reverse=True)
    if subs:
        trunc_rx = re.compile(r"(?<![A-Za-z0-9.-])(" + "|".join(re.escape(h) for h in subs) + r")\.(?=a)", re.I)
        txt = trunc_rx.sub(lambda m: f"asset-{_tok(m.group(1))}.", json.dumps(out))
        out = json.loads(txt)
    out["meta"]["redacted"] = True
    out["meta"]["redaction_note"] = ("Public demo: subdomains, co-tenant domains and IP addresses are pseudonymised. "
                                     "Counts, scores, structure and evidence types are from the real scan.")
    return out, {"hosts": len(stats["hosts"]), "foreign_replacements": stats["foreign"], "ips": len(stats["ips"])}
