"""End-to-end scan orchestration: discover -> fingerprint -> intel -> decide -> correlate -> score -> diff -> snapshot."""
from __future__ import annotations

import asyncio
import json
import re
import time
from collections import defaultdict
from urllib.parse import urlsplit

from .. import config
from ..ai.baseline import host_baseline, path_baseline, vendor_baseline
from ..ai.decisions import VENDOR_CRITERIA, DecisionGate, band, choice, cve_key, host_questions, noul
from ..ai.genai import GenAI
from ..collectors import discovery as disc
from ..collectors.web import probe_host
from ..guardrails import audit as audit_mod
from ..guardrails.audit import AUDIT
from ..guardrails.governor import KILL
from ..guardrails.http import SafeHTTP
from ..guardrails.scope import SCOPE
from ..intel import vulns as vi
from ..intel.tech import TAKEOVER_SUFFIXES, detect, vendor_for_host
from ..store import Store, diff_states
from . import analysis

PRIORITY_RX = [r"^(www\.)?(au\.bank\.in|aubank\.in)$", r"(uat|dev|qa|sit|test|stg|staging|preprod|sandbox|cug|beta|demo)",
               r"(api|gateway|swagger|graphql|admin|portal|login|sso|auth|vpn|mail|owa)", r"."]


def _priority(h: str) -> int:
    for i, rx in enumerate(PRIORITY_RX):
        if re.search(rx, h):
            return i
    return 9


class Progress:
    def __init__(self):
        self.phase = "idle"
        self.detail = ""
        self.pct = 0
        self.log: list[str] = []

    def set(self, phase, detail="", pct=None):
        self.phase, self.detail = phase, detail
        if pct is not None:
            self.pct = pct
        line = f"{time.strftime('%H:%M:%S')} [{phase}] {detail}"
        self.log = (self.log + [line])[-200:]
        print(line, flush=True)


PROGRESS = Progress()


async def run_scan(max_hosts: int | None = None, do_ports: bool = True, use_wayback: bool = True, reuse: bool = False) -> dict:
    t0 = time.time()
    store = Store()
    scan_id = store.new_scan()
    KILL.reset()
    P = PROGRESS
    AUDIT.write("scan.start", ",".join(SCOPE.seeds), scope_sha256=SCOPE.fingerprint, scan_id=scan_id,
                ai_enabled=config.ai_enabled(), decision_model=config.DECISION_MODEL)
    max_hosts = max_hosts or SCOPE.max_hosts

    async with SafeHTTP() as http:
        gate = DecisionGate(http)
        gen = GenAI(http)

        coll_path = config.DATA / "last_collection.json"
        if reuse and coll_path.exists():
            P.set("reuse", "Re-using last collection (zero new packets to the target)", 5)
            C = json.loads(coll_path.read_text(encoding="utf-8"))
            assets, cand, apex_info, rdap, ct_certs, ip_meta, suppressed = (C["assets"], defaultdict(list, C["cand"]), C["apex_info"],
                                                                           C["rdap"], C["ct_certs"], C["ip_meta"], C["suppressed"])
            names = defaultdict(set, {k: set(v) for k, v in C["names"].items()})
            g = C["gov"]
            http.gov.requests, http.gov.peak_rps = g["requests"], g["peak_rps"]
            http.gov.req_per_host.update(g["req_per_host"]); http.gov.tripped_hosts.update(g["tripped_hosts"])
            http.gov.block_hits.update(g["block_hits"]); http.blocked = C["blocked"]
            AUDIT.write("scan.reuse-collection", str(coll_path), collected_at=C.get("collected_at"))
        else:
            # ------------------------------------------------ 1. passive discovery
            names: dict[str, set] = defaultdict(set)
            ct_certs: list[dict] = []
            wb_urls: list[str] = []
            apex_info = {}
            rdap = {}
            for apex in SCOPE.apex:
                P.set("discovery", f"Certificate Transparency for {apex}", 3)
                n, certs = await disc.ct_search(http, apex)
                for h in n:
                    names[h].add("ct")
                ct_certs += certs
                names[apex].add("seed")
                if use_wayback:
                    P.set("discovery", f"Wayback historical URLs for {apex}", 6)
                    wh, wu = await disc.wayback(http, apex)
                    for h in wh:
                        names[h].add("wayback")
                    wb_urls += wu
                P.set("discovery", f"Apex DNS + RDAP for {apex}", 8)
                apex_info[apex] = await disc.apex_records(apex)
                apex_info[apex]["wildcard_ips"] = await disc.wildcard_check(apex)
                rdap[apex] = await disc.rdap_domain(http, apex.split(".", 1)[-1] if apex.count(".") > 1 and apex.endswith("bank.in") else apex)
                for w in disc.WORDLIST:
                    names[f"{w}.{apex}"].add("dns-wordlist")

            all_names = sorted(h for h in names if SCOPE.in_scope(h) and re.fullmatch(r"[a-z0-9.\-_]+", h))
            P.set("dns", f"Resolving {len(all_names)} candidate names via public resolvers", 10)
            dns_map = await disc.resolve_many(all_names)

            # wildcard / hygiene suppression
            wildcard = {apex: set(apex_info[apex].get("wildcard_ips", [])) for apex in SCOPE.apex}
            live, suppressed, historical = [], [], []
            for h in all_names:
                d = dns_map.get(h, {})
                ips = d.get("a", []) + d.get("aaaa", [])
                apex = next((a for a in SCOPE.apex if h == a or h.endswith("." + a)), "")
                if ips:
                    if wildcard.get(apex) and set(d.get("a", [])) <= wildcard[apex] and names[h] == {"dns-wordlist"}:
                        suppressed.append({"host": h, "reason": "wildcard-dns"})
                        continue
                    live.append(h)
                elif d.get("cname_chain"):
                    live.append(h)   # dangling candidates are interesting
                else:
                    if names[h] == {"dns-wordlist"}:
                        continue   # brute-force miss: not an asset
                    historical.append(h)

            # IP / ASN enrichment (passive, RIPEstat)
            ip_set = sorted({ip for h in live for ip in dns_map[h].get("a", [])})
            P.set("infra", f"ASN/holder lookup for {len(ip_set)} IPs", 14)
            ip_meta = {}
            for ip in ip_set[:250]:
                ip_meta[ip] = await disc.ip_info(http, ip)

            # ------------------------------------------------ 2. light active fingerprinting
            targets = sorted([h for h in live if dns_map[h].get("a") or dns_map[h].get("aaaa")], key=lambda h: (_priority(h), h))[:max_hosts]
            P.set("fingerprint", f"Probing {len(targets)} in-scope hosts (throttled, GET/HEAD only)", 18)
            probes: dict[str, dict] = {}
            ports_done_ips: set[str] = set()
            sem = asyncio.Semaphore(config.MAX_CONCURRENCY)
            done_n = 0

            async def one(h):
                nonlocal done_n
                async with sem:
                    if KILL.tripped:
                        return
                    ips = dns_map[h].get("a", []) or dns_map[h].get("aaaa", [])
                    dp = do_ports and ips and ips[0] not in ports_done_ips
                    if dp:
                        ports_done_ips.add(ips[0])
                    probes[h] = await probe_host(http, h, ips, ip_meta, dp, wb_urls)
                    done_n += 1
                    if done_n % 5 == 0:
                        P.set("fingerprint", f"{done_n}/{len(targets)} hosts probed; {http.gov.requests} requests so far",
                              18 + int(50 * done_n / max(len(targets), 1)))

            await asyncio.gather(*(one(h) for h in targets))

            # ------------------------------------------------ 3. assemble assets + tech detection
            P.set("intel", "Technology detection + CPE normalisation", 70)
            assets: dict[str, dict] = {}
            for h in live + historical:
                d = dns_map.get(h, {})
                pr = probes.get(h, {})
                a = {
                    "id": "asset:" + h, "host": h, "apex": next((x for x in SCOPE.apex if h == x or h.endswith("." + x)), ""),
                    "sources": sorted(names[h]), "ips": d.get("a", []) + d.get("aaaa", []), "cname_chain": d.get("cname_chain", []),
                    "dangling": d.get("dangling", False), "nxdomain": d.get("nxdomain", False),
                    "only_historical": h in historical, "probed": h in probes, **{k: pr.get(k) for k in (
                        "web", "tls", "favicon_mmh3", "open_ports", "api_probes", "js", "third_party_resources",
                        "meta_files", "inline_js", "analytics_ids", "ports_scanned", "ports_skip_reason", "wayback_api_urls")},
                }
                a["api_probes"] = a.get("api_probes") or []
                a["js"] = a.get("js") or []
                a["third_party_resources"] = a.get("third_party_resources") or []
                a["open_ports"] = a.get("open_ports") or []
                a["techs"] = detect(a) if pr else []
                ipm = ip_meta.get(a["ips"][0], {}) if a["ips"] else {}
                a["asn"], a["asn_holder"], a["prefix"] = ipm.get("asn", ""), ipm.get("holder", ""), ipm.get("prefix", "")
                a["edge"] = next((t["product"] for t in a["techs"] if t["category"] == "cdn-waf"), "")
                assets[h] = a

            cand = await enrich_cves(http, assets, P)

            coll_path.write_text(json.dumps({
                "collected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "assets": assets, "cand": cand,
                "apex_info": apex_info, "rdap": rdap, "ct_certs": ct_certs, "ip_meta": ip_meta, "suppressed": suppressed,
                "names": {k: sorted(v) for k, v in names.items()}, "blocked": http.blocked,
                "gov": {"requests": http.gov.requests, "peak_rps": http.gov.peak_rps, "req_per_host": dict(http.gov.req_per_host),
                        "tripped_hosts": http.gov.tripped_hosts, "block_hits": dict(http.gov.block_hits)}}, default=str), encoding="utf-8")

        if reuse:   # OSINT-only refresh (NVD/EPSS/KEV) - still zero packets to the target
            cand = await enrich_cves(http, assets, P)
        await wayback_api_enrich(http, assets, P)
        mark_aliases(assets, cand)

        # ------------------------------------------------ 5. Tier-2 decision gate (one batched call per asset)
        P.set("decide", f"Calibrated decisions ({gate.stats()['model']}) for {len(assets)} assets", 80)
        for i, a in enumerate(assets.values()):
            if KILL.tripped:
                break
            evidence = analysis.evidence_for_ai(a)
            qs = host_questions(cand.get(a["host"], []))
            ans = await gate.ask(evidence, qs, lambda a=a: host_baseline(a, cand.get(a["host"], [])), label=a["host"])
            base = host_baseline(a, cand.get(a["host"], []))
            a["decisions"] = ans
            a["baseline"] = base
            if i % 20 == 0:
                P.set("decide", f"{i}/{len(assets)} assets decided", 80 + int(8 * i / max(len(assets), 1)))

        # ------------------------------------------------ 6. Tier-3 selective GenAI JS route mining (novel bundles)
        P.set("genai", "Selective JS route extraction", 88)
        seen_js = set()
        for a in sorted(assets.values(), key=lambda a: _priority(a["host"])):
            for j in a["js"]:
                if not j.get("excerpt_for_ai") or j.get("sha256") in seen_js:
                    continue
                seen_js.add(j.get("sha256"))
                if len(j.get("routes", [])) >= 1 or j.get("graphql_ops") or j.get("soap_hints"):
                    j["ai_routes"] = await gen.mine_routes(j["excerpt_for_ai"], j["url"])

        # ------------------------------------------------ 7. correlate: APIs, vendors, findings, paths, risk
        P.set("correlate", "API inventory, third parties, attack paths, risk", 90)
        apis = analysis.build_apis(assets)
        vendors = analysis.build_vendors(assets, apex_info)
        if vendors:
            vq = {f"vendor_{i}": choice(f"For the third party at index {i} in the input list (domain '{v['domain']}'), which category best describes it?",
                                        VENDOR_CRITERIA) for i, v in enumerate(vendors[:900])}
            vans = await gate.ask([{"index": i, "domain": v["domain"], "name": v["name"], "evidence": v["evidence"][:3]} for i, v in enumerate(vendors[:900])],
                                  vq, lambda: {f"vendor_{i}": vendor_baseline(v["category"]) for i, v in enumerate(vendors[:900])}, label="vendors")
            for i, v in enumerate(vendors[:900]):
                v["category_decision"] = vans.get(f"vendor_{i}")
                if v["category_decision"] and v["category_decision"].get("choice"):
                    v["category"] = v["category_decision"]["choice"]
        candidates = analysis.attribution_candidates(assets)
        if candidates:
            cq = {f"cand_{i}": noul(f"For the domain at index {i} in the input ('{c['domain']}'), given the evidence, is it likely owned or "
                                    "operated by AU Small Finance Bank (an AU asset outside the known apex domains)?")
                  for i, c in enumerate(candidates)}
            cans = await gate.ask([{"index": i, "domain": c["domain"], "signals": c["signals"], "evidence": c["evidence"]}
                                   for i, c in enumerate(candidates)], cq,
                                  lambda: {f"cand_{i}": {"type": "noul", "p": c["baseline_p"], "confidence": 0.5} for i, c in enumerate(candidates)},
                                  label="attribution-candidates")
            for i, c in enumerate(candidates):
                d = cans.get(f"cand_{i}", {})
                c["p_belongs"] = round(float(d.get("p", c["baseline_p"])), 3)
                c["band"] = band(c["p_belongs"])
                c["decision_source"] = d.get("source", "baseline")
        paths = analysis.build_paths(assets, vendors, apex_info)
        if paths:
            pq = {f"path_{i}": noul(f"For attack path index {i} in the input ('{p['title']}'), given its evidence, is this a plausible, "
                                    "realistic supply-chain / external attack path against the bank (not a false positive)?")
                  for i, p in enumerate(paths)}
            pans = await gate.ask([{"index": i, "kind": p["kind"], "title": p["title"], "hops": p["hops"], "evidence": p["evidence"]}
                                   for i, p in enumerate(paths)], pq,
                                  lambda: {f"path_{i}": {"type": "noul", "p": path_baseline(p["kind"]), "confidence": 0.5} for i, p in enumerate(paths)},
                                  label="attack-paths")
            for i, p in enumerate(paths):
                d = pans.get(f"path_{i}", {})
                p["confidence"] = round(d.get("p", path_baseline(p["kind"])), 3)
                p["decision_source"] = d.get("source", "baseline")
                p["band"] = band(p["confidence"])

        vulns = analysis.build_vulns(assets, cand)
        findings = analysis.build_findings(assets, apis, vulns, paths, vendors, apex_info, ct_certs)
        analysis.score_all(assets, findings, vendors)

        # Tier-3 narratives for top confirmed findings
        P.set("genai", "Narratives for top findings", 93)
        for f in [f for f in findings if f["band"] == "confirmed"][:12]:
            nar = await gen.narrate({k: f.get(k) for k in ("id", "type", "title", "asset", "evidence", "risk", "confidence", "remediation")})
            if nar:
                f["narrative"] = nar

        # ------------------------------------------------ 8. bitemporal persistence + drift
        P.set("drift", "Recording entity versions + computing drift", 95)
        entities = analysis.entities_for_store(assets, apis, vulns, vendors)
        delta = store.record_entities(scan_id, entities)
        prev_id = store.previous_scan_id(scan_id)
        drift_changes = []
        if prev_id:
            drift_changes = diff_states(store.entity_state_at(prev_id), store.entity_state_at(scan_id))
        drift = analysis.build_drift(drift_changes, ct_certs, assets, prev_id)

        # ------------------------------------------------ 9. snapshot
        P.set("snapshot", "Building snapshot", 98)
        AUDIT.write("scan.finish", ",".join(SCOPE.seeds), scan_id=scan_id, assets=len(assets), findings=len(findings),
                    requests=http.gov.requests, blocked=len(http.blocked))
        snap = analysis.build_snapshot(
            scan_id=scan_id, t0=t0, assets=assets, apis=apis, vulns=vulns, vendors=vendors, paths=paths, findings=findings,
            drift=drift, apex_info=apex_info, rdap=rdap, ct_certs=ct_certs, ip_meta=ip_meta, candidates=candidates,
            suppressed=suppressed, http=http, gate=gate, gen=gen, delta=delta, names=names,
            audit_verify=audit_mod.verify(), audit_tail=audit_mod.tail(300), killed=KILL.tripped, kill_reason=KILL.reason,
        )
        store.finish_scan(scan_id, snap["meta"], snap, status="done" if not KILL.tripped else "killed")
        P.set("done", f"Scan {scan_id} finished in {int(time.time() - t0)}s - {len(assets)} assets, {len(findings)} findings", 100)
        return snap


async def enrich_cves(http, assets: dict, P) -> dict:
    """Fingerprints -> NVD (CPE ranges) + EPSS + KEV, plus a deterministic version-range verdict per CVE."""
    P.set("intel", "Loading CISA KEV catalogue", 72)
    kev = await vi.load_kev(http)
    prod_versions = {}
    for a in assets.values():
        for t in a.get("techs") or []:
            if t.get("version") and t.get("cpe_product"):
                prod_versions[(t["vendor"], t["cpe_product"], t["version"])] = t
    P.set("intel", f"NVD CPE lookups for {len(prod_versions)} product/version pairs", 74)
    cve_by_pv: dict[tuple, list] = {}
    for i, (key, t) in enumerate(prod_versions.items()):
        if KILL.tripped:
            break
        cve_by_pv[key] = await vi.nvd_for_cpe(http, key[0], key[1], key[2])
        P.set("intel", f"NVD {i + 1}/{len(prod_versions)}: {t['product']} {key[2]} -> {len(cve_by_pv[key])} CVEs")
    all_cves = sorted({c["id"] for lst in cve_by_pv.values() for c in lst})
    P.set("intel", f"EPSS scores for {len(all_cves)} CVEs", 78)
    epss = await vi.epss_scores(http, all_cves)
    cand: dict[str, list] = defaultdict(list)
    for a in assets.values():
        for t in a.get("techs") or []:
            for c in cve_by_pv.get((t["vendor"], t["cpe_product"], t.get("version")), []):
                cand[a["host"]].append({**{k: v for k, v in c.items() if k != "cpe_matches"}, "product": t["product"], "version": t["version"],
                                        "version_precision": t["version_precision"], "evidence": t["evidence"],
                                        "range_check": vi.version_in_range(t["version"], t["cpe_product"], c.get("cpe_matches") or []),
                                        "tech_confidence": t["confidence"], "kev": c["id"] in kev,
                                        "kev_meta": kev.get(c["id"]), "epss": (epss.get(c["id"]) or {}).get("epss"),
                                        "epss_pct": (epss.get(c["id"]) or {}).get("percentile")})
    for h in cand:
        cand[h] = sorted(cand[h], key=lambda c: (not c["kev"], -(c.get("epss") or 0), -(c.get("cvss") or 0)))[:300]
    return cand


API_URL_RX = re.compile(r"/(api|apis|rest|services|graphql|swagger|v\d)/|\.asmx|\.svc|wsdl|openapi", re.I)


async def wayback_api_enrich(http, assets: dict, P):
    """Historical API URLs from the Wayback CDX index (public archive, no packets to the target)."""
    P.set("intel", "Wayback CDX: historical API endpoints", 79)
    for apex in SCOPE.apex:
        url = (f"http://web.archive.org/cdx/search/cdx?url=*.{apex}/*&output=json&fl=original&collapse=urlkey&limit=4000"
               "&filter=original:.*(api|wsdl|graphql|swagger|asmx|svc|openapi|/rest/|/services/).*")
        r = await http.osint(url, purpose="wayback-cdx-api", timeout=90, retries=2)
        try:
            rows = json.loads(r.text)[1:] if r.ok and r.status == 200 else []
        except json.JSONDecodeError:
            rows = []
        n = 0
        for row in rows:
            u = row[0]
            h = (urlsplit(u if "://" in u else "http://" + u).hostname or "").lower()
            if h in assets and API_URL_RX.search(u):
                lst = assets[h].setdefault("wayback_api_urls", []) or []
                if u not in lst and len(lst) < 80:
                    lst.append(u)
                    assets[h]["wayback_api_urls"] = lst
                    n += 1
        AUDIT.write("collector.wayback-api", apex, urls=len(rows), attached=n)


def mark_aliases(assets: dict, cand: dict):
    """aubank.in hosts that redirect to their au.bank.in twin are aliases - keep them in inventory, don't double-count findings."""
    for h, a in assets.items():
        fu = ((a.get("web") or {}).get("final_url") or "")
        fh = (urlsplit(fu).hostname or "").lower()
        if fh and fh != h and fh in assets and assets[fh].get("probed"):
            a["alias_of"] = fh
            cand.pop(h, None)
