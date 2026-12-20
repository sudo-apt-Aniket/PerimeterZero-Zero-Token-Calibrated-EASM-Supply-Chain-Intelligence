# Demo video script (2–3 minutes)

Record the screen with OBS, or with Windows + Alt + R (Xbox Game Bar), while the dashboard is open.

| Time | Screen | Say |
|---|---|---|
| 0:00 | Executive overview | "PerimeterZero started from just two AU Bank seed domains and mapped the bank's real internet perimeter: these numbers come from an actual, throttled scan, not mock data." |
| 0:15 | Hover the KPI tiles and the CVE triage funnel | "Raw version matching produced many CVE alerts. Our calibrated decision gate, built on Google's Gemini Decisions API, keeps only those that genuinely apply. Everything between 0.3 and 0.7 goes to an analyst verify queue instead of being stated as fact." |
| 0:35 | Risk leaderboard → click the top finding | "Every finding is decomposed: exploitability, exposure, criticality, blast radius, weighted by confidence. Scroll down for the raw evidence and remediation." |
| 0:55 | Assets → filter Environment = uat / sandbox → open an asset | "Each asset has a calibrated probability that it belongs to AU, a shadow probability, and an environment classification. Here's an exposed non-production host, with its TLS, headers, technologies and evidence." |
| 1:15 | APIs → filter Undocumented | "The API inventory merges published specs, GraphQL detection, JavaScript route mining and Wayback history. These are undocumented endpoints." |
| 1:30 | Third parties → Attack paths | "Vendors come only from AU-side evidence: DNS, CSP, scripts, TXT records. Vendors themselves are never scanned. Attack paths connect them to AU assets, for example unpinned third-party JavaScript on a login page." |
| 1:50 | Attack surface graph → click a node | "The interactive graph links the organisation, assets, technologies, CVEs, vendors and attack paths." |
| 2:05 | Guardrails & audit | "Safety is a module. Every packet passes a scope gate, an SSRF block, a rate governor with a circuit breaker (it paused Cloudflare-protected hosts rather than pushing through), GET/HEAD only, a kill switch, and a hash-chained audit log that you can verify." |
| 2:25 | Evaluation | "We benchmark the AI against a transparent rule baseline. It's also the fallback when there's no API key, and every decision is labelled with its source. Re-analysis with `--reuse` sends zero new packets to the bank." |
| 2:40 | Back to overview | "PerimeterZero answers what's exposed, what we depend on, what's vulnerable, what changed, and where the risk is. Thank you." |
