# PerimeterZero — Guardrails

Safety is a first-class module, not an afterthought. Every outbound byte goes through one choke-point, [`backend/pz/guardrails/http.py`](../backend/pz/guardrails/http.py), which has three **lanes**:

| Lane | Who it may reach | Controls |
|---|---|---|
| `active()` | AU Bank hosts under the authorised apex domains **only** | G1 scope · G2 SSRF · G3 governor/breaker · G4 method policy · G6 kill switch · G7 audit · per-host request cap · redirects re-checked hop by hop |
| `browser()` | a third-party script/stylesheet **that an in-scope AU page itself references** (what a visitor's browser loads anyway) | G5 · once per URL · GET only · audited |
| `osint()` | public intelligence services (crt.sh, RDAP, RIPEstat, Wayback, NVD, EPSS, KEV, Gemini) | governed per service, kill-switchable, audited (API keys stripped from logs) |

## Controls

| # | Guardrail | Where | How it works |
|---|---|---|---|
| G1 | **Authorised scope gate** | `guardrails/scope.py` | `scope.yaml` lists the apex domains. The file's SHA-256 is written to the audit log at scan start. Attributed assets outside scope are inventoried **passively only**. A redirect that leaves scope is recorded, never followed. |
| G2 | **SSRF / private-network block** | `guardrails/netguard.py` | Resolve-then-check every hop. Denies RFC1918, loopback, link-local (incl. `169.254.169.254`), CGNAT, ULA, multicast and reserved ranges. |
| G3 | **Rate governor + circuit breaker** | `guardrails/governor.py` | Global token bucket (2 req/s), per-host spacing (1 req/s) with jitter, concurrency 3, exponential backoff that honours `Retry-After`. After 3 WAF/block signals (403/406/429/503 or challenge pages) a host is **paused for the rest of the scan**: we never try to push through a WAF. |
| G4 | **Non-intrusive method policy** | `scope.yaml` + `http.py` | GET/HEAD only. No request bodies, no auth headers, no payloads, a fixed short list of documentation paths. GraphQL is detected with GET (no introspection POST). TCP checks are connect-only on a short port list. |
| G5 | **Third-party depth limit** | `http.py`, `collectors/web.py` | Vendors are identified from DNS (CNAME/MX/NS/SPF/TXT), HTML and CSP of AU pages. TCP checks are **skipped on shared CDN/cloud edge IPs** (Cloudflare, Akamai, AWS…), so no third-party infrastructure is ever scanned. |
| G6 | **Kill switch + dry-run** | `governor.py`, `api.py`, CLI | Dashboard button, `POST /api/kill`, `python -m pz stop` or a `backend/data/STOP` file stops all lanes before their next packet. `python -m pz dry-run` prints what *would* be contacted and sends nothing. |
| G7 | **Tamper-evident audit log** | `guardrails/audit.py` | Append-only JSONL. Each entry stores `prev` and `hash = sha256(prev ‖ canonical(entry))`. `python -m pz audit-verify` (or the dashboard button) re-walks the chain: editing, deleting or reordering any line breaks it. |
| G8 | **LLM data guardrails** | `guardrails/redact.py`, `ai/*` | Only public OSINT is sent. Before any Gemini call, text is redacted (JWTs, cloud keys, bearer tokens, secret assignments, emails, Indian phone/PAN/Aadhaar-like and card/account-like numbers, private IPs). Third-party JS is wrapped as *untrusted data* (prompt-injection defence). Generative output must parse as the JSON schema or it is discarded. Every extracted API route must **literally exist** in the source bundle (anti-hallucination). Hard caps: per-scan decision token budget, generative call cap, `max_output_tokens`. Redaction counts and token usage appear on the dashboard. |
| G9 | **Minimal retention** | collectors / store | Only evidence excerpts (≤600 chars) and SHA-256 hashes are kept, never full pages. No bank data is used for model training (none is trained). |
| G10 | **Findings are leads** | `ai/decisions.py` | Calibrated bands: ≥0.70 Confirmed, 0.30–0.70 **Analyst verify**, <0.30 Suppressed (kept for audit). Every decision is labelled with its source (`gemini-decision-2` or `baseline`). |
| G11 | **Zero-packet re-analysis** | `engine/pipeline.py` | `python -m pz scan --reuse` re-runs every AI decision and analysis step on the last collection without sending a single new packet to the target. |

## Explicitly never done
Denial-of-service or load testing · brute force / credential stuffing / login attempts · exploit payloads or fuzzing · claiming dangling resources (takeovers are *detected*, never performed) · active scanning of vendors · purchasing or using leaked data · dark-web access.
