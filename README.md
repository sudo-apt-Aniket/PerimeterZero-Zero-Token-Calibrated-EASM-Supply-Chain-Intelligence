# PerimeterZero — Zero-Token Calibrated EASM & Supply-Chain Intelligence

**AU Bank AUreka Hackathon · Use Case 4 · Team Krypton**

PerimeterZero starts from AU Bank's seed domains (`aubank.in`, `au.bank.in`). It continuously discovers, fingerprints, attributes and risk-ranks the bank's internet-facing estate and its third-party dependencies. Every finding comes with **evidence** and a **calibrated confidence**.

It answers five questions: **what is exposed, what do we depend on, what is vulnerable, what changed, and where is the greatest risk?**

| | |
|---|---|
| **Demo (static snapshot of a real scan)** | https://sudo-apt-Aniket.github.io/PerimeterZero-Zero-Token-Calibrated-EASM-Supply-Chain-Intelligence/ |
| **Spec sheet** | [docs/SPEC.md](docs/SPEC.md) |
| **Guardrails** | [docs/GUARDRAILS.md](docs/GUARDRAILS.md) |
| **Evaluation** | [docs/EVALUATION.md](docs/EVALUATION.md) |

---

## Architecture — three-tier intelligence funnel

```
 seed domains ─► GUARDRAIL CHOKE-POINT (scope · SSRF · rate governor · GET/HEAD only · kill switch · hash-chained audit)
                 │
  TIER 1  Deterministic collectors (0 LLM tokens)
          passive: crt.sh/CertSpotter CT · public-resolver DNS · CNAME chains · RDAP · RIPEstat ASN · Wayback CDX · NVD · EPSS · CISA KEV
          light active (in-scope only, throttled): HTTP(S) landing page · TLS cert · favicon mmh3 · short TCP check (non-CDN IPs)
                 · robots/security.txt · OpenAPI/Swagger/GraphQL/OIDC doc paths · first-party JS bundles
                 │   evidence + state-hash per asset
  TIER 2  Calibrated Decision Gate — Gemini Decisions API (gemini-decision-2), 0 output tokens
          ONE batched call per asset: belongs_to_au · is_shadow · environment(7) · exposed_admin · criticality · blast_radius
          · cve_<id>_applies for every candidate CVE  →  Confirm ≥0.70 · Verify 0.30–0.70 · Suppress <0.30
          (+ batched calls for vendor categories, attack-path plausibility, out-of-scope attribution)
          No key? → transparent rule baseline (also the benchmark the AI is compared against)
                 │
  TIER 3  Selective GenAI — gemini-4-hydrogen (redacted, capped, JSON-schema validated)
          undocumented API route extraction from novel JS (each route must literally exist in the bundle) · SOC narratives
                 │
  Correlate → API inventory · third-party graph · attack paths · explainable risk (0–100) · bitemporal drift
                 │
  FastAPI ─► React dashboard (inventories · interactive graph · evidence drawers · guardrails & audit · evaluation)
```

**Risk score** (shown decomposed for every finding):
`risk = 100 × (0.30·Exploitability[CVSS,EPSS,KEV] + 0.25·Exposure + 0.25·Criticality + 0.20·BlastRadius) × (0.4 + 0.6·confidence) × multipliers`
The multipliers are KEV ×1.25, dangling DNS ×1.30, exposed non-prod ×1.10 and undocumented API ×1.10.

---

## Run it

### Option A — just look at the demo
Open the demo link above. It is the static dashboard running on a snapshot of a real scan.

> **Real-scan data is not committed to this public repo.** `frontend/public/data/snapshot.json`, the deck and the
> screenshots name live AU Bank hosts, so they ship only in the submission zip. From a clone, run a scan (Option B) and
> `python -m pz export` first. The demo then reads the exported file.

Or serve it locally:
```bash
cd frontend && npm install && npm run build && npx vite preview   # then open the printed URL
```

### Option B — full platform (backend + live dashboard)
Requirements: Python 3.11+, Node 18+.

```bash
# 1. backend
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate     macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt

# 2. configuration (repo root)
cp ../.env.example ../.env       # put your GEMINI_API_KEY in .env (optional - rule baseline runs without it)

# 3. scan (respects scope.yaml; passive-first; ~10-15 min at the default 2 req/s)
python -m pz dry-run             # shows exactly what will / will not be contacted - sends nothing
python -m pz scan                # full scan
python -m pz scan --reuse        # re-run the AI decisions on the last collection - ZERO new packets to the target

# 4. dashboard
cd ../frontend && npm install && npm run build
cd ../backend && python -m pz serve      # http://127.0.0.1:8000  (API at /api/*, dashboard at /)
```

Other commands:
```bash
python -m pz stop            # kill switch (also: dashboard button, or create backend/data/STOP)
python -m pz audit-verify    # verify the hash-chained audit log
python -m pz export          # write the latest snapshot to frontend/public/data/snapshot.json (demo mode)
```

Development mode with hot reload: run `python -m pz serve` and, in a second terminal, `cd frontend && npm run dev`. Vite proxies `/api` to the backend.

### Option C — Docker
```bash
docker compose up --build          # dashboard + API on http://localhost:8000
docker compose run --rm pz scan    # run a scan inside the container
```

### Configuration (`.env`)
| Variable | Default | Meaning |
|---|---|---|
| `GEMINI_API_KEY` | – | Google AI Studio key. Enables Tier 2 + Tier 3. |
| `PZ_DECISION_MODEL` | `gemini-decision-2` | or `gemini-decision-1` |
| `PZ_GEN_MODEL` | `gemini-4-hydrogen` | selective synthesis model |
| `NVD_API_KEY` | – | optional; raises the NVD rate limit |
| `PZ_GLOBAL_RPS` / `PZ_PER_HOST_RPS` / `PZ_MAX_CONCURRENCY` | 2 / 1 / 3 | rate governor |

The authorised scope lives in [`scope.yaml`](scope.yaml). Its SHA-256 is written to the audit log at the start of every scan.

---

## Repository layout
```
backend/pz/
  guardrails/   scope gate, SSRF block, rate governor + circuit breaker + kill switch, safe HTTP choke-point, redaction, audit chain
  collectors/   discovery.py (CT, DNS, RDAP, ASN, Wayback) · web.py (HTTP/TLS/favicon/ports/API docs/JS mining)
  intel/        tech.py (fingerprints → CPE, vendor & takeover signatures) · vulns.py (NVD, EPSS, KEV)
  ai/           decisions.py (Gemini Decisions API gate) · baseline.py (rule baseline) · genai.py (gemini-4-hydrogen)
  engine/       pipeline.py (orchestration) · analysis.py (APIs, vendors, attack paths, findings, risk, drift, graph, evaluation)
  store.py      bitemporal SQLite store (versions written only on state-hash change → O(Δ))
  api.py        FastAPI service
frontend/       React + Vite + Cytoscape dashboard (live API or bundled demo snapshot)
docs/           SPEC, GUARDRAILS, EVALUATION, DEMO_SCRIPT
scope.yaml      authorised targets & active-probe policy
```

## Safety statement
PerimeterZero only actively touches hosts under the authorised apex domains in `scope.yaml`, using GET/HEAD requests at ≤1 req/s per host. It sends no payloads, does no brute forcing, never tests credentials and never exploits anything. Third parties are analysed only from AU-side evidence. A host that shows WAF/blocking signals is paused, never pushed through. Only redacted public OSINT is ever sent to the AI provider. See [docs/GUARDRAILS.md](docs/GUARDRAILS.md).

Out of scope for this submission (roadmap): dark-web/leak-site monitoring, an AU Bank MCP server for analyst Q&A, SIEM/SOAR connectors, RBAC.
