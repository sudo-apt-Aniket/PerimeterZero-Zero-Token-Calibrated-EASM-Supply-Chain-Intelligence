"""Generate docs/EVALUATION.md from the latest snapshot:  python -m pz.report"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from . import config
from .store import Store


def main(snap_path: str | None = None):
    snap = json.loads(Path(snap_path).read_text(encoding="utf-8")) if snap_path else Store().latest_snapshot()
    m, e, g, de = snap["summary"], snap["evaluation"], snap["guardrails"], snap["meta"]["decision_engine"]
    t, ab = e["cve_triage"], e["ai_vs_baseline"]
    L = [f"# PerimeterZero — Evaluation (scan #{snap['meta']['scan_id']}, {snap['meta']['generated_at']})", "",
         "These numbers come from a real, throttled scan of AU Bank's authorised scope (`aubank.in`, `au.bank.in`). Nothing here is synthetic.", "",
         "## Coverage", "| Metric | Value |", "|---|---|"]
    for k, v in [("Assets discovered (all sources)", m["assets_total"]), ("Live web assets", m["assets_live"]), ("Historical-only names (CT/Wayback)", m["assets_historical"]),
                 ("Hosts actively fingerprinted", m["assets_probed"]), ("API endpoints / undocumented", f"{m['apis']} / {m['apis_undocumented']}"),
                 ("Third parties", m["vendors"]), ("Shadow-asset candidates", m["shadow_assets"]), ("Exposed non-production", m["nonprod_exposed"]),
                 ("IPs / ASNs", f"{m['ips']} / {m['asns']}"), ("CT certificates analysed", m["certs_ct"]), ("Attack paths", m["attack_paths"]),
                 ("Active findings", m["findings"]), ("Out-of-scope attribution candidates", m["attribution_candidates"])]:
        L.append(f"| {k} | {v} |")
    L += ["", "## Discovery by source", "| Source | Assets | Found only by this source |", "|---|---|---|"]
    for k, v in sorted(e["discovery_by_source"].items(), key=lambda x: -x[1]):
        L.append(f"| {k} | {v} | {e['unique_contribution_by_source'].get(k, 0)} |")
    L += ["", "## CVE applicability (false-positive reduction)", "| Stage | Count |", "|---|---|",
          f"| Naive CPE/version matches (every match = alert) | {t['naive_cpe_matches']} |", f"| Rule baseline confirmed | {t['baseline_confirmed']} |",
          f"| Decision gate confirmed (≥0.70) | {t['ai_confirmed']} |", f"| Decision gate analyst-verify (0.30–0.70) | {t['ai_verify']} |",
          f"| Decision gate suppressed (<0.30) | {t['ai_suppressed']} |", f"| Alert reduction vs naive | {t['noise_reduction_vs_naive_pct']}% |",
          f"| Analyst-queue reduction vs naive | {t['analyst_queue_reduction_pct']}% |", "",
          "## Decision engine vs rule baseline", f"- Engine: **{de['model']}**, {de['calls']} calls, {de['questions_asked']} calibrated questions, "
          f"{de['input_tokens']} input tokens, 0 output tokens, est. ${de['est_cost_usd']}",
          f"- Environment agreement with baseline: {ab['environment_agreement_pct']}% over {ab['assets_compared']} assets",
          f"- Attribution band agreement: {ab['attribution_band_agreement_pct']}%",
          f"- Evidence coverage: {e['evidence_coverage_pct']}% of findings · confidence coverage: {e['confidence_coverage_pct']}%", "",
          "Disagreements are listed on the dashboard's Evaluation page for analyst labelling. Put labels in `backend/data/labels.csv` "
          "(`host,environment,belongs`) and re-run `python -m pz scan --reuse` to get accuracy for both the AI and the baseline.", ""]
    if e["labelled_set"].get("available"):
        ls = e["labelled_set"]
        L += [f"Labelled set (n={ls['n']}): environment accuracy AI {ls['env_acc_ai']}% vs baseline {ls['env_acc_baseline']}%; "
              f"attribution accuracy AI {ls['belongs_acc_ai']}% vs baseline {ls['belongs_acc_baseline']}%.", ""]
    gv = g["governor"]
    L += ["## Safety & governance evidence", f"- Requests (all lanes): {gv['requests']} · average {gv['avg_rps']} req/s · peak 1-second window {gv['peak_rps_1s_window']} req/s "
          f"(limits: {gv['global_rps_limit']} global, {gv['per_host_rps_limit']} per host, concurrency {gv['max_concurrency']})",
          f"- Requests blocked by policy: {g['blocked_count']} ({', '.join(f'{k}: {v}' for k, v in g['blocked_by_reason'].items()) or 'none'})",
          f"- Hosts paused by circuit breaker (WAF respected): {len(gv['circuit_open_hosts'])}",
          f"- Audit chain: {'intact' if g['audit_verify']['ok'] else 'BROKEN'} ({g['audit_verify']['entries']} entries)",
          f"- Scope fingerprint: `{g['scope']['fingerprint_sha256']}`", ""]
    out = config.ROOT / "docs" / "EVALUATION.md"
    out.write_text("\n".join(L), encoding="utf-8")
    print("wrote", out)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
