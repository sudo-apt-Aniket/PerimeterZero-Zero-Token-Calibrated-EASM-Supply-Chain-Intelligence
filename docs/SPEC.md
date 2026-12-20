# PerimeterZero — Product & Technical Spec Sheet

**AU Bank AUreka Hackathon · Use Case 4 — External Attack Surface & Supply Chain Intelligence**
Team Krypton · v1.0 · 2026-12-20 (submission day)
Repo: `github.com/sudo-apt-Aniket/PerimeterZero-Zero-Token-Calibrated-EASM-Supply-Chain-Intelligence`

---

## 1. One-liner

PerimeterZero starts from AU Bank's seed domains (`aubank.in` and its RBI-mandated successor `au.bank.in`, to which `www.aubank.in` redirects). It continuously discovers, fingerprints, attributes and risk-ranks AU Bank's internet-facing estate and third-party dependencies, and every finding carries evidence and a **calibrated confidence**.

The decision layer is **zero-output-token**: Google's **Gemini Decisions API** (`gemini-decision-2`) answers up to 1,000 batched yes/no, choice and score questions per asset in one call and returns calibrated probabilities instead of prose. No JSON-parsing errors, no hallucinated text. A generative model (`gemini-4-hydrogen`) is called **only selectively**, on redacted public data, to mine JS and write narratives.

It answers five questions: **What is exposed? What do we depend on? What is vulnerable? What changed? Where is the greatest risk?**

## 2. Key decisions (locked)

| Decision | Choice | Why |
|---|---|---|
| Decision AI (Tier 2) | **Gemini Decisions API**, `gemini-decision-2` (configurable to `gemini-decision-1`), `POST /v1beta/decisions`, `google-genai ≥ 3.2`, `GEMINI_API_KEY` | As pitched in the deck. Calibrated probabilities with 0 output tokens at $0.10/1M input tokens. Free tier is 200 RPM / 10k RPD, plenty for one bank. No model training needed. |
| Generative AI (Tier 3) | `gemini-4-hydrogen` (free tier available), same API key | Selective use only (novel JS bundles, confirmed findings). Inputs are redacted. |
| No-key fallback | Deterministic rule baseline | The demo never breaks without a key. The same rules are the **baseline** the AI is benchmarked against, which the roadmap asks for. |
| AWS | **Not used** | Nothing in the design needs it. That removes cost risk and setup time. Mentioned in the deck only as deployment roadmap. |
| Data to AI provider | Only public OSINT (hostnames, headers, public JS, CVE text), redacted first | Answers the webinar's "don't expose bank data to AI providers": we send no private bank data. Use a paid-tier key if possible, because free-tier data may be used by Google. |
| Scan depth | Passive OSINT + **light, throttled active** fingerprinting | Matches the webinar: "fingerprinting OK, throttle it, no DDoS, WAF should not notice you". |
| Scope | AU Bank only (`aubank.in` + attributed assets). Third parties are passive only. | The webinar said "third party secondary, AU Bank is the scope". |
| Out of scope | Dark-web monitoring, exploitation, credential checks, AU Bank MCP server | Dark web: too much for now. Exploitation and credential checks: explicitly forbidden. MCP: kept as future scope in the deck. |
| Guardrails | First-class, demoable module (see §6) | Essential. They are also an evaluation gate ("Safety & governance"). |

## 3. Scope

### In scope (MVP → advanced prototype)
1. Seed-to-asset discovery and attribution (Task 1)
2. Environment classification plus REST/SOAP/GraphQL inventory (Task 2)
3. Technology/version detection and CVE mapping with applicability scoring (Task 3)
4. Third-party discovery and supply-chain attack paths (Task 4)
5. Risk prioritisation and change detection between scans (Task 5)
6. Dashboard, inventories and an interactive attack-surface graph (Task 6)
7. Guardrails and audit (cross-cutting)

### Explicitly out of scope
- Dark-web / leak-site monitoring. Threat intel is limited to CISA KEV + EPSS as "exploited-in-the-wild" context.
- Any exploit payload, fuzzing, brute force, credential testing, login attempts, or POST bodies to bank hosts.
- Active scanning of third-party / vendor infrastructure.
- SIEM/SOAR/ITSM integrations. The JSON export API counts as "integration-ready".
- RBAC / multi-tenant auth. The demo is single-user, and the deck lists RBAC as enterprise roadmap.

## 4. Architecture

```
                 ┌──────────────────────── GUARDRAIL LAYER (wraps everything) ───────────────────────┐
 seed: aubank.in │ Scope Gate → SSRF/Private-IP Block → Rate Governor → Method Allowlist → Kill Switch │
                 │ Hash-chained Audit Log · Redaction before any LLM · Token/cost caps               │
                 └──────────────────────────────────────────────────────────────────────────────────┘
   TIER 1 — Deterministic collectors (0 tokens)
     Passive: crt.sh (CT) · DNS (A/AAAA/CNAME chain/MX/TXT/NS/CAA) · RDAP/WHOIS · ASN (RIPEstat / Cymru)
              · Wayback CDX (historical hosts/URLs) · NVD · EPSS · CISA KEV
     Light active (throttled): HTTP(S) GET/HEAD · TLS handshake + cert · favicon mmh3 · top-N TCP connect
              · robots/sitemap/security.txt · JS bundle fetch · known API-doc paths (openapi.json, /swagger, ?wsdl, /graphql GET)
     Hygiene: wildcard-DNS detection · parked-page suppression · de-duplication
        │
        ▼  observations (evidence) → SQLite bitemporal store → state-hash per asset
   TIER 2 — Calibrated Decision Gate (Gemini Decisions API, gemini-decision-2, 0 output tokens)
     One batched decisions.create call per asset: asset evidence JSON as input, all questions below as a map
     • Attribution: P(belongs_to_AU)          • Shadow: P(not in known inventory / unexpected)
     • Environment: 6-class + Other            • Tech-version confidence
     • CVE applicability: P(applies)           • Vendor category (8 classes) · criticality & blast-radius score
     Triage bands: ≥0.70 Confirm · 0.30–0.70 Analyst Verify queue · <0.30 Suppress (kept, hidden by default)
     Re-scored only when the asset state-hash changes or KEV/EPSS changes  →  O(Δ)
        │
        ▼
   TIER 3 — Selective GenAI (gemini-4-hydrogen, redacted input, capped)
     • JS route mining for undocumented APIs (only novel bundles, deduplicated by hash)
     • Plain-language CVE rationale + supply-chain attack-path narratives (confirmed findings only)
        │
        ▼
   Risk Engine → FastAPI (REST + JSON export) → React dashboard (inventories · graph · drift · evidence)
```

### Tech stack
- **Backend:** Python 3.11, FastAPI, asyncio + httpx, dnspython, cryptography, mmh3, `google-genai` (≥ 3.2, `api_version=v1beta`), SQLite (SQLModel). Scheduler: APScheduler (continuous mode) plus a CLI `pz scan`.
- **Frontend:** React + Vite + TypeScript, Tailwind, Cytoscape.js (graph), Recharts.
- **Packaging:** Docker Compose (api + web) and a plain `pip`/`npm` path.
- **Demo hosting:** static **demo mode** build. The dashboard reads an exported scan snapshot (JSON) and is hosted on GitHub Pages, so it costs $0 and never sends live traffic to the bank. The full live system runs locally via Docker.
- **AI:** Gemini API key only (`GEMINI_API_KEY` in `.env`, never committed). AWS is not used.

## 5. Functional spec by task

Every row lists the evaluation weight it targets.

### Task 1 — Discovery & attribution (15% + 10%)
- **Inputs:** seed domain. Optional: known-inventory CSV, which is how shadow assets are defined.
- **Discovery:** CT subdomains, DNS brute-force from a **small** wordlist (passive resolvers, throttled), CNAME chains, cert SAN pivots, MX/SPF/NS (also feeds third-party detection), RDAP registrant/org, IP → ASN/netblock/cloud/CDN provider, Wayback historical hosts.
- **Attribution evidence sent to the Decision gate:** SAN co-occurrence with the seed, shared favicon mmh3, shared analytics/GTM IDs, RDAP org match, ASN/netblock owned by AU, name similarity to AU brand tokens, CNAME into known AU infra, TLS issuer/org. Output: `P(belongs_to_AU)` plus the top contributing features as an explanation.
- **Shadow assets:** attributed (P ≥ 0.70) but absent from the known-inventory list or the main-site link graph, or forgotten historical hosts that still resolve.
- **Output:** Asset inventory (domain, subdomain, IP, cert, service), each with evidence and confidence.

### Task 2 — Environment classification & API inventory (5% + 10%)
- **Env classifier (6 classes + Other):** hostname tokens (`uat`, `qa`, `dev`, `test`, `sit`, `stg`, `sandbox`, `preprod`), cert type, HSTS/CSP strictness, WAF/CDN presence, debug headers, exposed Swagger, self-signed certs, page title/body hints. Calibrated probabilities. **Exposed non-prod gets highlighted.**
- **API inventory:** REST/SOAP/GraphQL found via (a) doc endpoints (OpenAPI/Swagger JSON, `?wsdl`, GraphQL GET endpoint detection, *no introspection POST*), (b) JS bundle mining (regex first, `gemini-4-hydrogen` for ambiguous bundles), (c) Wayback URLs. Per API: base URL, type, version (from path or doc), documentation present?, auth indicators (401/403, `WWW-Authenticate`, OAuth/JWT hints), environment, exposure, and an *undocumented* flag.

### Task 3 — Technology detection & CVE mapping (10% + 10%)
- **Detection:** headers (`Server`, `X-Powered-By`, cookies), HTML meta and generators, JS library signatures and versions, favicon hash DB, TLS stack, service banners on open ports. Each result records **product, version, evidence string, source, confidence**.
- **Normalisation:** map to CPE 2.3 (vendor/product dictionary) and record the version precision (exact / minor / major-only / unknown).
- **CVE mapping:** NVD API 2.0 by CPE (cached locally), enriched with CVSS v3/v4, EPSS score + percentile, and the CISA KEV flag.
- **Applicability gate** (key differentiator). Evidence sent per CVE: version precision, whether the version is inside the affected range, evidence source (banner vs. inferred), whether the affected component/port is externally reachable, WAF/CDN in front, backport likelihood (distro package versions), whether the CVE needs a non-default config or local access (parsed from the CVSS vector: AV/PR/UI), KEV, EPSS. Output: `P(applies)` → Confirmed / Verify / Suppressed, with a rationale.
- **Version-change tracking:** a version moving between scans raises a "meaningful change" event.
- **Benchmark:** rule-only baseline (every CPE match = alert) vs. the calibrated gate, reporting false-positive reduction on a labelled sample.

### Task 4 — Third-party & supply chain (10%)
- **Sources** (all passive / from AU's own pages): CNAME targets, MX/SPF includes, NS provider, external `<script>`/`<link>` origins, CSP directives, SRI presence, cookies, iframes, payment/CRM/chat/analytics signatures, `security.txt`, JS-referenced external APIs.
- **Vendor categorisation (8):** Cloud/Hosting, CDN/WAF, DNS, Email, Payments, Analytics/Marketing, CRM/Support/Chat, Identity/Other SaaS.
- **Attack-path rules + graph search:**
  1. Dangling CNAME → possible subdomain takeover (NXDOMAIN or known-unclaimed fingerprint; *no claiming*)
  2. Third-party JS without SRI on a login/transaction page with a permissive CSP
  3. Concentration risk: one vendor fronts N% of prod assets (graph centrality)
  4. Exposed non-prod host sharing cookies/domain scope with prod
  5. Email spoofing exposure (SPF/DMARC weaknesses)
- Each path shows a hop list, impact, confidence and remediation. `gemini-4-hydrogen` writes the narrative for confirmed paths.

### Task 5 — Risk prioritisation & continuous monitoring (10% + 5%)
- **Risk score (0–100), decomposed and shown in the UI:**
  `Risk = 100 × (0.30·Exploitability[CVSS,EPSS,KEV] + 0.25·Exposure[internet, no WAF, non-prod] + 0.25·Criticality[asset role, auth/payment pages] + 0.20·BlastRadius[graph degree/vendor centrality]) × (0.4 + 0.6·confidence)`
  (confidence-weighted rather than multiplied outright, so a low-confidence critical lead still surfaces in the Verify queue instead of vanishing)
  Multipliers (capped): KEV, exposed non-prod, undocumented unauthenticated API, dangling DNS.
- **Continuous monitoring:** scheduled scans (interval configurable, default 6 h). A bitemporal store (`valid_from/valid_to` + `recorded_at`) allows a "what changed since the last scan" diff: new or removed assets, technology/version changes, new APIs, new certs and expiries, new third parties, new or changed CVEs (including KEV additions). The drift feed ranks changes by risk delta.

### Task 6 — Dashboard & graph (5%)
- **Pages:** Executive Overview (KPIs, top risks, risk trend, change summary) · Assets · APIs · Infrastructure (IPs/ASNs/cloud/ports/TLS) · Vulnerabilities (with Confirmed/Verify/Suppressed tabs) · Third Parties · Shadow Assets · Attack Paths · Drift · **Guardrails & Audit** · Evaluation.
- **Graph:** Org → assets → technologies → CVEs, and assets ↔ vendors, with attack paths highlighted. Filter by environment and risk. Click any node to open the evidence drawer.
- **Evidence drawer** on every finding: raw evidence excerpt, source, timestamp, collector, confidence, and model explanation (top features).

## 6. Guardrails (essential — demoable module)

| # | Guardrail | Implementation | Demo proof |
|---|---|---|---|
| G1 | **Authorised Scope Gate** | Signed `scope.yaml` (allowlisted apex domains/netblocks). Every outbound request passes `scope.check(target)`. Attributed-but-not-allowlisted assets are inventoried passively but **never actively touched** unless promoted. | A request to a non-scope host is blocked and logged |
| G2 | **SSRF / private-network block** | Resolve-then-check: deny RFC1918, loopback, link-local, `169.254.169.254`, CGNAT, IPv6 ULA. Re-checked after redirects and DNS rebinding. | Unit tests plus a blocked event in the log |
| G3 | **Rate governor** | Global token bucket (default 2 req/s overall, ≤1 req/s per host), jitter, max concurrency 3, exponential backoff on 429/403/503, **circuit breaker** pauses a host after a WAF block page or repeated errors | Live counter on the Guardrails tab |
| G4 | **Non-intrusive method policy** | GET/HEAD only (OPTIONS where needed). No request bodies, no auth headers, no payloads, small fixed path list. TCP connect only on a short port list, with no banner exploitation. | Policy table in the UI |
| G5 | **Third-party depth limit** | Vendor domains are classified only from AU-side evidence (DNS/CSP/HTML). Zero packets to vendor infrastructure beyond what a browser loading AU pages would fetch (JS files). | Request log grouped by target owner |
| G6 | **Kill switch + dry-run** | `pz stop`, a UI button and a sentinel file abort all collectors in under 1 s. `--dry-run` prints the planned requests without sending them. | Click the button live |
| G7 | **Tamper-evident audit log** | Append-only JSONL. Each entry holds SHA-256(prev_hash + entry): who, what, target, policy decision, bytes. `pz audit verify` checks the chain. | Verify passes; editing a line breaks the chain |
| G8 | **LLM data guardrails** | Before any Gemini call: redact secrets/tokens/keys/emails/phone/PAN-like numbers and internal IPs. JS content is wrapped as untrusted data (prompt-injection defence). Output must match a JSON schema or it is discarded. Per-call max_tokens, per-scan token budget and $ cap. All calls logged with token counts. | Redaction diff viewer; token/cost meter |
| G9 | **No-store of sensitive content** | Only evidence excerpts (≤500 chars) and hashes are stored, not full page bodies. Nothing is used for model training except our own labelled features. | Data-handling note in README |
| G10 | **Findings are leads** | Anything below 0.70 is "Verify", never stated as fact. Uncertainty is shown, not hidden. | Verify queue |

## 7. AI/ML spec (10% "innovation" + feeds 4 other criteria)

No model training. All decisions are questions to `gemini-decision-2`, batched in **one call per asset**. The asset's evidence JSON is the `input`, and the questions map below is sent together:

| Question key | Type | Output |
|---|---|---|
| `belongs_to_au` | `noul` | P(asset is owned/operated by AU Bank) |
| `is_shadow` | `noul` | P(asset is unknown/forgotten/unmanaged) |
| `environment` | `choice` (production, uat, qa, development, testing, sandbox, other) | label + probabilities |
| `vendor_category` | `choice` (8 categories + other), for vendor nodes | label + probabilities |
| `cve_<id>_applies` | `noul`, one per candidate CVE (up to ~990 per call) | P(CVE actually applies, given evidence) |
| `criticality` | `score` (low → crown-jewel, 5 levels) | 0–4 |
| `blast_radius` | `score` (5 levels) | 0–4 |

- **Triage bands:** ≥0.70 Confirm · 0.30–0.70 Verify · <0.30 Suppress. Thresholds sit in config and are tuned on our labelled sample, following Google's guidance to recalibrate per model.
- **State-hash cache:** an asset is re-asked only when its evidence hash changes or the KEV/EPSS status of its CVEs changes.
- **Baseline comparison:** the deterministic rule engine (also the no-key fallback) and the Decision gate are scored on the same hand-labelled set: precision, recall, false-positive rate, and Brier score for calibration. That's the "measurable comparison against rule-based baselines" the roadmap asks for.
- **GenAI** (`gemini-4-hydrogen`) never decides. It only extracts (JS → API routes, each validated by finding the literal string in the JS) and explains.
- **Cost:** about 2–5k input tokens per asset × a few hundred assets is roughly $0.10 per full scan, well inside the free tier.

## 8. Data model (SQLite)

- `scan(id, started_at, finished_at, mode, stats_json)`
- `asset(id, kind[domain|subdomain|ip|cert|service|api|tech|vendor|cve], key, attrs_json, state_hash, valid_from, valid_to, recorded_at)`
- `edge(src, dst, rel[resolves_to|serves|uses|depends_on|has_cve|hosted_by|cname_to|loads_script], evidence_id, valid_from, valid_to)`
- `observation(id, asset_id, collector, source_url, observed_at, excerpt, excerpt_sha256)` ← *the evidence*
- `decision(asset_id, model, label, prob, band, features_json, model_version, decided_at)`
- `finding(id, type, title, asset_ids, severity, risk, confidence, band, status, rationale, remediation, evidence_ids)`
- `audit(seq, ts, actor, action, target, policy, detail_json, prev_hash, hash)`

## 9. Evaluation plan (maps to roadmap "evaluation gates")

- Hand-label about 100 discovered assets (belongs? env?) and about 50 CVE mappings (applies?).
- Report: discovery count by source, unique contribution per source, attribution precision/recall, env accuracy, CVE false-positive reduction vs. baseline, duplicate rate, % findings with evidence (target 100%), scan duration, request count and peak rate (proves throttling).
- Everything appears on the Evaluation page and in `docs/EVALUATION.md`.

## 10. Submission deliverables

| Deliverable | Plan |
|---|---|
| Source code zip (required) | `git archive` of the tagged release |
| Repo URL | `sudo-apt-Aniket/PerimeterZero-…` (push only with the sudo-apt-Aniket account) |
| Demo link | GitHub Pages static demo-mode dashboard on a real scan snapshot |
| Run instructions | `README.md`: Docker one-liner + manual path + demo mode + Gemini API key setup |
| Presentation deck | Updated deck (.pptx) aligned with what was actually built; MCP server + dark web listed as future scope |
| Additional files | `docs/SPEC.md`, `docs/GUARDRAILS.md`, `docs/EVALUATION.md`, sample scan export, `scope.yaml` |
| Video (optional) | Only if time remains: a 2–3 min screen recording script is provided for you to record |

## 11. Build order (today, time-boxed)

Each step ships something demoable; if time runs out we stop at a working state.

1. **Skeleton + guardrails core** — repo layout, scope gate, SSRF block, rate governor, audit chain, kill switch.
2. **Tier-1 passive collectors** — CT, DNS, RDAP, ASN, Wayback → assets + evidence in SQLite.
3. **Light active fingerprinting** — HTTP/TLS/favicon/ports/JS/API-doc probes → tech + API inventory + third parties.
4. **CVE pipeline** — CPE normalisation, NVD/EPSS/KEV fetch + cache.
5. **Tier-2 Decision gate** — Gemini Decisions client, question builder, rule baseline/fallback, triage bands; risk engine; attack-path rules.
6. **Dashboard** — overview, inventories, graph, evidence drawer, drift, guardrails, evaluation.
7. **Run a real throttled scan of `aubank.in`**, then export the snapshot → demo mode → GitHub Pages.
8. **Tier-3 `gemini-4-hydrogen`** JS mining + narratives, with template fallback.
9. **Docs, deck, zip, push.**

## 12. Assumptions & open items

- Seeds are **`aubank.in`** and **`au.bank.in`**. `www.aubank.in` 301-redirects to `www.au.bank.in` (RBI `.bank.in` migration); the scope gate first blocked that redirect, and `au.bank.in` was then added to `scope.yaml` explicitly. Main sites sit behind a Cloudflare bot challenge: the scanner keeps its honest User-Agent and the circuit breaker pauses those hosts. No evasion.
- Live scans run from your laptop/ISP. The webinar warned that the ISP may block on aggressive traffic, so the governor defaults are conservative.
- AI needs a **Gemini API key** from Google AI Studio (`GEMINI_API_KEY`). Without one, the rule fallback runs and the dashboard labels decisions "baseline".
- The Decisions API is beta (v1beta). Field names follow the official docs at aistudio.google.com/docs/decisions as of 2026-12-20.
- `gh` CLI is not installed; pushing uses git over HTTPS as **sudo-apt-Aniket** (`aniketdakhole@gmail.com`, confirmed by the user).
- NVD API without a key is slow (5 req/30 s); we cache aggressively and pre-seed for the demo.

## 13. Implementation notes (as built, 2026-12-20)

- Everything in §5–§7 is implemented under `backend/pz/`; the dashboard is under `frontend/`.
- Extra guardrail **G11 – zero-packet re-analysis**: `python -m pz scan --reuse` replays all AI decisions and analysis on the stored collection.
- GraphQL is detected via GET only (no introspection POST), in line with G4.
- TCP checks skip IPs whose ASN holder is a shared CDN/cloud edge (G5).
- AWS is not used. A future-scope deployment would put scheduled scans on Lambda/Fargate in ap-south-1.
