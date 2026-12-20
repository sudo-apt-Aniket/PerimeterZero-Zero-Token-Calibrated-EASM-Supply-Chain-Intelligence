# PerimeterZero — Evaluation (scan #2, 2026-12-20T13:32:32Z)

These numbers come from a real, throttled scan of AU Bank's authorised scope (`aubank.in`, `au.bank.in`). Nothing here is synthetic.

## Coverage
| Metric | Value |
|---|---|
| Assets discovered (all sources) | 870 |
| Live web assets | 125 |
| Historical-only names (CT/Wayback) | 587 |
| Hosts actively fingerprinted | 150 |
| API endpoints / undocumented | 16 / 16 |
| Third parties | 32 |
| Shadow-asset candidates | 26 |
| Exposed non-production | 11 |
| IPs / ASNs | 163 / 14 |
| CT certificates analysed | 5296 |
| Attack paths | 5 |
| Active findings | 19 |
| Out-of-scope attribution candidates | 125 |

## Discovery by source
| Source | Assets | Found only by this source |
|---|---|---|
| ct | 868 | 837 |
| dns-wordlist | 21 | 2 |
| wayback | 16 | 0 |
| seed | 2 | 0 |

## CVE applicability (false-positive reduction)
| Stage | Count |
|---|---|
| Naive CPE/version matches (every match = alert) | 10 |
| Rule baseline confirmed | 0 |
| Decision gate confirmed (≥0.70) | 0 |
| Decision gate analyst-verify (0.30–0.70) | 1 |
| Decision gate suppressed (<0.30) | 9 |
| Alert reduction vs naive | 100.0% |
| Analyst-queue reduction vs naive | 90.0% |

## Decision engine vs rule baseline
- Engine: **rule-baseline (no GEMINI_API_KEY)**, 0 calls, 0 calibrated questions, 0 input tokens, 0 output tokens, est. $0.0
- Environment agreement with baseline: 100.0% over 870 assets
- Attribution band agreement: 100.0%
- Evidence coverage: 100.0% of findings · confidence coverage: 100.0%

Disagreements are listed on the dashboard's Evaluation page for analyst labelling. Put labels in `backend/data/labels.csv` (`host,environment,belongs`) and re-run `python -m pz scan --reuse` to get accuracy for both the AI and the baseline.

## Safety & governance evidence
- Requests (all lanes): 1187 · average 12.097 req/s · peak 1-second window 3.0 req/s (limits: 2.0 global, 1.0 per host, concurrency 3)
- Requests blocked by policy: 233 (circuit-open: 227, per-host-request-cap: 6)
- Hosts paused by circuit breaker (WAF respected): 90
- Audit chain: intact (1194 entries)
- Scope fingerprint: `ced9b35def84c0da0b6aab921d29313fbc9a5ba972afaf334b2433de21af4ad3`
