"""CVE intelligence: NVD API 2.0 (by CPE virtualMatchString), FIRST EPSS, CISA KEV. All cached on disk."""
from __future__ import annotations

import asyncio
import hashlib
import json
import time
from pathlib import Path
from urllib.parse import quote

from .. import config
from ..guardrails.http import SafeHTTP

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"

# Some products are filed under multiple CPE vendors in NVD
CPE_ALIASES = {
    ("f5", "nginx"): [("f5", "nginx"), ("nginx", "nginx")],
    ("getbootstrap", "bootstrap"): [("getbootstrap", "bootstrap")],
    ("jquery", "jquery"): [("jquery", "jquery")],
    ("vmware", "spring_boot"): [("vmware", "spring_boot")],
}

NO_CVE_PRODUCTS = {"cloudflare", "akamai", "incapsula", "cloudfront", "azure_front_door", "elastic_load_balancing",
                   "java", "apigee", "api_connect", "varnish"}


def _cache_path(kind: str, key: str) -> Path:
    d = config.CACHE / kind
    d.mkdir(parents=True, exist_ok=True)
    return d / (hashlib.sha1(key.encode()).hexdigest() + ".json")


def _cache_get(kind: str, key: str, max_age_h: float):
    p = _cache_path(kind, key)
    if p.exists() and (time.time() - p.stat().st_mtime) < max_age_h * 3600:
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            return None
    return None


def _cache_put(kind: str, key: str, data):
    _cache_path(kind, key).write_text(json.dumps(data), encoding="utf-8")


async def load_kev(http: SafeHTTP) -> dict[str, dict]:
    c = _cache_get("kev", "kev", 24)
    if c is None:
        r = await http.osint(KEV_URL, purpose="cisa-kev")
        try:
            c = json.loads(r.text)
            _cache_put("kev", "kev", c)
        except Exception:
            c = _cache_get("kev", "kev", 24 * 365) or {"vulnerabilities": []}
    return {v["cveID"]: v for v in c.get("vulnerabilities", [])}


async def epss_scores(http: SafeHTTP, cves: list[str]) -> dict[str, dict]:
    out = {}
    todo = []
    for cve in cves:
        c = _cache_get("epss", cve, 24)
        if c is not None:
            out[cve] = c
        else:
            todo.append(cve)
    for i in range(0, len(todo), 80):
        chunk = todo[i:i + 80]
        r = await http.osint(f"{EPSS_URL}?cve={','.join(chunk)}", purpose="epss")
        try:
            for row in json.loads(r.text).get("data", []):
                d = {"epss": float(row["epss"]), "percentile": float(row["percentile"]), "date": row.get("date")}
                out[row["cve"]] = d
                _cache_put("epss", row["cve"], d)
        except Exception:
            pass
    return out


def _parse_nvd_item(item: dict) -> dict:
    cve = item.get("cve", {})
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    metrics = cve.get("metrics", {})
    cvss, vector, sev, version = None, "", "", ""
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            m = metrics[key][0]
            d = m.get("cvssData", {})
            cvss = d.get("baseScore")
            vector = d.get("vectorString", "")
            sev = d.get("baseSeverity") or m.get("baseSeverity", "")
            version = key.replace("cvssMetric", "")
            break
    cwes = sorted({d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", []) if d.get("value", "").startswith("CWE")})
    matches = []
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for cm in node.get("cpeMatch", []):
                if cm.get("vulnerable"):
                    matches.append({k: cm.get(k) for k in ("criteria", "versionStartIncluding", "versionStartExcluding",
                                                          "versionEndIncluding", "versionEndExcluding")})
    return {
        "id": cve.get("id"), "description": desc[:1200], "cvss": cvss, "cvss_vector": vector, "severity": sev,
        "cvss_version": version, "published": cve.get("published"), "cwes": cwes,
        "kev_listed_by_nvd": bool(cve.get("cisaExploitAdd")),
        "cpe_matches": matches[:40],
    }


async def nvd_for_cpe(http: SafeHTTP, vendor: str, product: str, version: str, max_results: int = 200) -> list[dict]:
    """CVEs whose NVD configuration matches vendor:product:version (handles ranges server-side)."""
    if not version or product in NO_CVE_PRODUCTS:
        return []
    results: dict[str, dict] = {}
    for v, p in CPE_ALIASES.get((vendor, product), [(vendor, product)]):
        cpe = f"cpe:2.3:a:{v}:{p}:{version}"
        cached = _cache_get("nvd", cpe, 72)
        if cached is None:
            headers = {"apiKey": config.NVD_API_KEY} if config.NVD_API_KEY else {}
            url = f"{NVD_URL}?virtualMatchString={quote(cpe)}&resultsPerPage={max_results}"
            r = await http.osint(url, headers=headers, purpose="nvd-cpe", retries=3, timeout=60)
            if r.status == 200:
                try:
                    cached = [_parse_nvd_item(i) for i in json.loads(r.text).get("vulnerabilities", [])]
                    _cache_put("nvd", cpe, cached)
                except Exception:
                    cached = []
            else:
                cached = []
            if not config.NVD_API_KEY:
                await asyncio.sleep(6.5)   # public NVD limit: 5 requests / 30 s
        for c in cached:
            results[c["id"]] = c
    return list(results.values())


def _v(x):
    from packaging.version import InvalidVersion, Version
    try:
        return Version(x)
    except (InvalidVersion, TypeError):
        return None


def version_in_range(version: str, product: str, matches: list[dict]) -> str:
    """'in' | 'out' | 'unbounded' | 'unknown' - deterministic check of NVD affected ranges for this product."""
    v = _v(version)
    if v is None:
        return "unknown"
    rel = [m for m in matches if f":{product}:" in (m.get("criteria") or "")] or matches
    if not rel:
        return "unknown"
    verdicts = []
    for m in rel:
        parts = (m.get("criteria") or "").split(":")
        exact = parts[5] if len(parts) > 5 else "*"
        bounds = [m.get(k) for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")]
        if exact not in ("*", "-", ""):
            ev = _v(exact)
            verdicts.append("in" if ev is not None and ev == v else "out")
            continue
        if not any(bounds):
            verdicts.append("unbounded")
            continue
        ok = True
        if m.get("versionStartIncluding") and _v(m["versionStartIncluding"]) and v < _v(m["versionStartIncluding"]): ok = False
        if m.get("versionStartExcluding") and _v(m["versionStartExcluding"]) and v <= _v(m["versionStartExcluding"]): ok = False
        if m.get("versionEndIncluding") and _v(m["versionEndIncluding"]) and v > _v(m["versionEndIncluding"]): ok = False
        if m.get("versionEndExcluding") and _v(m["versionEndExcluding"]) and v >= _v(m["versionEndExcluding"]): ok = False
        verdicts.append("in" if ok else "out")
    if "in" in verdicts:
        return "in"
    if "unbounded" in verdicts:
        return "unbounded"
    return "out"
