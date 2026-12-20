# PerimeterZero — Evaluation (scan #3, 2026-12-20T16:01:13Z)

These numbers come from a real, throttled scan of AU Bank's authorised scope (`aubank.in`, `au.bank.in`). Nothing here is synthetic.

## Coverage
| Metric | Value |
|---|---|
| Assets discovered (all sources) | 870 |
| Live web assets | 125 |
| Historical-only names (CT/Wayback) | 587 |
| Hosts actively fingerprinted | 150 |
| API endpoints / undocumented | 9 / 9 |
| Third parties | 32 |
| Shadow-asset candidates | 50 |
| Exposed non-production | 12 |
| IPs / ASNs | 163 / 14 |
| CT certificates analysed | 5296 |
| Attack paths | 3 |
| Active findings | 30 |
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
| Decision gate analyst-verify (0.30–0.70) | 0 |
| Decision gate suppressed (<0.30) | 10 |
| Alert reduction vs naive | 100.0% |
| Analyst-queue reduction vs naive | 100.0% |

## Decision engine vs rule baseline
- Engine: **gemini-decision-2**, 873 calls, 5390 calibrated questions, 1143939 input tokens, 0 output tokens, est. $0.1144
- Environment agreement with baseline: 26.2% over 870 assets
- Attribution band agreement: 32.1%
- Evidence coverage: 100.0% of findings · confidence coverage: 100.0%

Disagreements are listed on the dashboard's Evaluation page for analyst labelling. Put labels in `backend/data/labels.csv` (`host,environment,belongs`) and re-run `python -m pz scan --reuse` to get accuracy for both the AI and the baseline.

## Safety & governance evidence
- Requests (all lanes): 2099 · average 0.975 req/s · peak 1-second window 3.0 req/s (limits: 2.0 global, 1.0 per host, concurrency 3)
- Requests blocked by policy: 233 (circuit-open: 227, per-host-request-cap: 6)
- Hosts paused by circuit breaker (WAF respected): 90
- Audit chain: intact (3006 entries)
- Scope fingerprint: `ced9b35def84c0da0b6aab921d29313fbc9a5ba972afaf334b2433de21af4ad3`
