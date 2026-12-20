import cytoscape from "cytoscape";
import React, { useEffect, useRef, useState } from "react";
import { api } from "../data";
import { BarList, Card, Kpi, KV, Prob, Src, Table, fmtTime } from "../ui";

type P = { s: any; live: boolean; openAsset: (h: string) => void; openFinding: (f: any) => void; reload: () => void };

const NODE_COLOR: Record<string, string> = { org: "#efefef", apex: "#9c9c9c", asset: "#338ced", tech: "#00a888", cve: "#dc3c3d", vendor: "#9887ef", path: "#f18a59" };

export function Graph({ s, openAsset, openFinding }: P) {
  const ref = useRef<HTMLDivElement>(null);
  const cyRef = useRef<any>(null);
  const [show, setShow] = useState<Record<string, boolean>>({ tech: true, cve: true, vendor: true, path: true });
  const [sel, setSel] = useState<any>(null);
  useEffect(() => {
    if (!ref.current) return;
    const g = s.graph;
    const nodes = g.nodes.filter((n: any) => show[n.type] !== false);
    const ids = new Set(nodes.map((n: any) => n.id));
    const edges = g.edges.filter((e: any) => ids.has(e.source) && ids.has(e.target));
    const cy = cytoscape({
      container: ref.current,
      elements: [
        ...nodes.map((n: any) => ({ data: { ...n, color: NODE_COLOR[n.type], size: n.type === "org" ? 46 : n.type === "apex" ? 32 : n.type === "asset" ? 12 + Math.min(26, (n.risk || 0) / 3) : n.type === "path" ? 22 : 14 } })),
        ...edges.map((e: any, i: number) => ({ data: { id: "e" + i, ...e } })),
      ],
      style: [
        { selector: "node", style: { "background-color": "data(color)", width: "data(size)", height: "data(size)", label: "data(label)", color: "#9c9c9c", "font-size": 8, "text-valign": "bottom", "text-margin-y": 3, "border-width": 2, "border-color": "#191919", "min-zoomed-font-size": 9 } },
        { selector: "node[type='cve'][?kev]", style: { "border-color": "#fbb315", "border-width": 3 } },
        { selector: "node[type='path']", style: { shape: "diamond" } },
        { selector: "node[type='vendor']", style: { shape: "round-rectangle" } },
        { selector: "node[type='tech']", style: { shape: "hexagon" } },
        { selector: "node[?shadow]", style: { "border-color": "#e24d8b", "border-width": 3 } },
        { selector: "edge", style: { width: 1, "line-color": "#3a3a3a", "curve-style": "haystack", opacity: 0.7 } },
        { selector: "edge[rel='attack_path']", style: { "line-color": "#f18a59", width: 2, "line-style": "dashed", opacity: 1 } },
        { selector: "edge[rel='has_cve']", style: { "line-color": "#6b2a2a" } },
        { selector: ":selected", style: { "border-color": "#efefef", "border-width": 3 } },
        { selector: ".faded", style: { opacity: 0.12 } },
      ] as any,
      layout: { name: "cose", animate: false, nodeRepulsion: () => 9000, idealEdgeLength: () => 60, numIter: 1200 } as any,
      wheelSensitivity: 0.25,
    });
    cy.on("tap", "node", (ev: any) => {
      const n = ev.target;
      cy.elements().addClass("faded");
      n.closedNeighborhood().removeClass("faded");
      setSel(n.data());
    });
    cy.on("tap", (ev: any) => { if (ev.target === cy) { cy.elements().removeClass("faded"); setSel(null); } });
    cyRef.current = cy;
    return () => cy.destroy();
  }, [s, show]);
  return (
    <>
      <div className="row-flex">
        {Object.keys(NODE_COLOR).map((k) => (
          <label key={k} className="pill" style={{ cursor: ["org", "apex", "asset"].includes(k) ? "default" : "pointer" }}>
            {!["org", "apex", "asset"].includes(k) && <input type="checkbox" checked={show[k] !== false} onChange={(e) => setShow({ ...show, [k]: e.target.checked })} />}
            <i style={{ width: 10, height: 10, borderRadius: 2, background: NODE_COLOR[k], display: "inline-block" }} />{k === "path" ? "attack path" : k}
          </label>))}
        <span className="pill"><i style={{ width: 10, height: 10, borderRadius: 5, border: "2px solid #e24d8b", display: "inline-block" }} />shadow asset</span>
        <span className="pill"><i style={{ width: 10, height: 10, borderRadius: 5, border: "2px solid #fbb315", display: "inline-block" }} />CISA KEV</span>
        <button className="btn" onClick={() => cyRef.current?.fit()} style={{ marginLeft: "auto" }}>Fit</button>
      </div>
      <div style={{ position: "relative" }}>
        <div id="cy" ref={ref} />
        {sel && (
          <div className="card" style={{ position: "absolute", top: 12, right: 12, width: 330, maxHeight: "60vh", overflow: "auto" }}>
            <h3>{sel.type}</h3>
            <div className="mono" style={{ wordBreak: "break-all", marginBottom: 8 }}>{sel.label}</div>
            <KV data={[["Risk", sel.risk], ["Environment", sel.env], ["Category", sel.category], ["CVSS", sel.cvss], ["Band", sel.band], ["Severity", sel.severity],
              ["Confidence", sel.confidence != null ? <Prob p={sel.confidence} /> : undefined]]} />
            {sel.type === "asset" && <button className="btn primary" style={{ marginTop: 10 }} onClick={() => openAsset(sel.label)}>Open evidence →</button>}
            {sel.type === "path" && <button className="btn primary" style={{ marginTop: 10 }} onClick={() => { const f = s.findings.find((x: any) => x.path_id === sel.id); f && openFinding(f); }}>Open path →</button>}
          </div>)}
      </div>
      <div className="dim small">Organisation → apex domains → assets (size = risk) → technologies → CVEs; assets ↔ third-party vendors; dashed orange = attack paths. Click a node to isolate its neighbourhood.</div>
    </>
  );
}

export function Guardrails({ s, live, reload }: P) {
  const g = s.guardrails;
  const [verify, setVerify] = useState<any>(g.audit_verify);
  const [status, setStatus] = useState<any>(null);
  useEffect(() => {
    if (!live) return;
    const t = setInterval(async () => setStatus(await api("/api/scan/status")), 2500);
    return () => clearInterval(t);
  }, [live]);
  const gv = g.governor;
  return (
    <>
      <div className="banner info">Every outbound packet passes one choke-point that enforces scope, SSRF protection, rate limits, method policy and the kill switch, and writes a hash-chained audit entry. Passive-first: only in-scope AU hosts ever receive active requests.</div>
      <div className="grid g6">
        <Kpi v={gv.requests} l="Requests (all lanes)" /><Kpi v={gv.peak_rps_1s_window} l="Peak req/s" h={`limit ${gv.global_rps_limit} global · ${gv.per_host_rps_limit}/host`} />
        <Kpi v={g.blocked_count} l="Blocked by policy" /><Kpi v={Object.keys(gv.circuit_open_hosts || {}).length} l="Circuit-breaker trips" h="WAF/blocking respected" />
        <Kpi v={g.audit_verify.entries} l="Audit entries" h={g.audit_verify.ok ? "hash chain intact" : "CHAIN BROKEN"} />
        <Kpi v={(g.llm.decision.redactions && Object.values(g.llm.decision.redactions).reduce((a: any, b: any) => a + b, 0)) || 0} l="Redactions before AI" />
      </div>
      <Card title="Policies">
        <Table rows={g.policies} cols={[
          { k: "id", label: "ID", width: 50 }, { k: "name", label: "Guardrail" },
          { k: "status", label: "Status", render: (p) => <span className={p.status === "BROKEN" ? "chain-bad" : "chain-ok"}>● {p.status}</span> },
          { k: "detail", label: "Detail", render: (p) => <span className="small muted">{p.detail}</span> },
        ]} />
      </Card>
      <div className="grid g2">
        <Card title="Authorised scope" sub={`sha256 ${g.scope.fingerprint_sha256.slice(0, 16)}…`}>
          <KV data={[["Engagement", g.scope.engagement], ["In-scope apex", g.scope.in_scope_apex.join(", ")], ["Methods", g.scope.methods.join(", ")],
            ["TCP ports checked", g.scope.tcp_ports.join(", ")], ["Max hosts", g.scope.max_hosts], ["Max requests / host", g.scope.max_requests_per_host], ["Valid until", g.scope.valid_until]]} />
        </Card>
        <Card title="Control" sub={live ? "live backend" : "demo snapshot (read-only)"}>
          {live ? (<>
            <div className="row-flex">
              <button className="btn danger" onClick={async () => { await api("/api/kill", "POST"); setStatus(await api("/api/scan/status")); }}>■ Kill switch</button>
              <button className="btn" onClick={async () => { await api("/api/kill/reset", "POST"); setStatus(await api("/api/scan/status")); }}>Reset</button>
              <button className="btn primary" onClick={async () => { await api("/api/scan", "POST"); }}>▶ Start scan</button>
              <button className="btn" onClick={async () => setVerify(await api("/api/audit/verify"))}>Verify audit chain</button>
              <button className="btn" onClick={reload}>Reload snapshot</button>
            </div>
            {status && <div className="small" style={{ marginTop: 10 }}><b>{status.phase}</b> {status.detail} {status.running ? `(${status.pct}%)` : ""} · kill switch {status.kill_switch ? <span className="chain-bad">TRIPPED</span> : "armed"}
              <pre className="code" style={{ maxHeight: 160 }}>{(status.log || []).slice(-10).join("\n")}</pre></div>}
          </>) : <div className="muted small">Run <code>python -m pz serve</code> locally to use the kill switch, start scans and verify the audit chain live.</div>}
          <div style={{ marginTop: 10 }}>Audit chain: {verify.ok ? <span className="chain-ok">✔ intact</span> : <span className="chain-bad">✖ broken at #{verify.broken_at}</span>} · {verify.entries} entries · head <code>{(verify.head || "").slice(0, 16)}</code></div>
        </Card>
      </div>
      <div className="grid g2">
        <Card title="Blocked requests by reason"><BarList data={Object.entries(g.blocked_by_reason).map(([k, v]: any) => ({ label: k, value: v, color: "var(--s8)" }))} />
          {!Object.keys(g.blocked_by_reason).length && <div className="dim small">No requests needed blocking.</div>}</Card>
        <Card title="Circuit breaker" sub="hosts paused after WAF/block signals">
          {Object.entries(gv.circuit_open_hosts || {}).map(([h, r]: any) => <div key={h} className="ev"><div className="src">{h}</div><div className="x">{r}</div></div>)}
          {!Object.keys(gv.circuit_open_hosts || {}).length && <div className="dim small">No host tripped the breaker.</div>}
        </Card>
      </div>
      <Card title="LLM guardrails" sub="decision gate + selective generation">
        <div className="grid g2">
          <KV data={Object.entries(g.llm.decision).map(([k, v]) => [k, typeof v === "object" ? JSON.stringify(v) : String(v)]) as any} />
          <KV data={Object.entries(g.llm.genai).map(([k, v]) => [k, typeof v === "object" ? JSON.stringify(v) : String(v)]) as any} />
        </div>
      </Card>
      <Card title="Tamper-evident audit log" sub="last entries · sha256(prev ‖ entry)">
        <Table rows={[...g.audit_tail].reverse()} search={(e) => `${e.action} ${e.target} ${e.policy} ${JSON.stringify(e.detail)}`} cols={[
          { k: "seq", label: "#", width: 50 }, { k: "ts", label: "Time", render: (e) => <span className="mono small">{e.ts?.slice(11, 19)}</span> },
          { k: "action", label: "Action", render: (e) => <span className="tag">{e.action}</span> },
          { k: "policy", label: "Policy", render: (e) => <span style={{ color: e.policy === "deny" ? "var(--critical)" : "var(--good)" }}>{e.policy}</span> },
          { k: "target", label: "Target", render: (e) => <span className="mono small">{String(e.target).slice(0, 70)}</span> },
          { k: "detail", label: "Detail", render: (e) => <span className="mono small dim">{JSON.stringify(e.detail).slice(0, 90)}</span> },
          { k: "hash", label: "Hash", render: (e) => <span className="mono small dim">{e.hash?.slice(0, 10)}</span> },
        ]} />
      </Card>
    </>
  );
}

export function Evaluation({ s }: P) {
  const e = s.evaluation, t = e.cve_triage, ab = e.ai_vs_baseline, de = e.decision_engine;
  return (
    <>
      <div className="grid g4">
        <Kpi v={`${e.evidence_coverage_pct}%`} l="Findings with evidence" /><Kpi v={`${e.confidence_coverage_pct}%`} l="Findings with confidence" />
        <Kpi v={t.noise_reduction_vs_naive_pct != null ? `${t.noise_reduction_vs_naive_pct}%` : "–"} l="CVE alert reduction vs naive" />
        <Kpi v={`$${de.est_cost_usd}`} l="AI cost this scan" h={`${de.input_tokens} input · 0 output tokens`} />
      </div>
      <div className="grid g2">
        <Card title="Discovery by source" sub="assets found per collector"><BarList data={Object.entries(e.discovery_by_source).sort((a: any, b: any) => b[1] - a[1]).map(([k, v]: any) => ({ label: k, value: v, color: "var(--s1)" }))} /></Card>
        <Card title="Unique contribution" sub="assets found ONLY by this source"><BarList data={Object.entries(e.unique_contribution_by_source).sort((a: any, b: any) => b[1] - a[1]).map(([k, v]: any) => ({ label: k, value: v, color: "var(--s3)" }))} /></Card>
      </div>
      <div className="grid g2">
        <Card title="Decision engine vs rule baseline">
          <KV data={[["Engine", <Src s={de.model} />], ["Assets compared", ab.assets_compared], ["Environment agreement", ab.environment_agreement_pct != null ? `${ab.environment_agreement_pct}%` : "–"],
            ["Attribution band agreement", ab.attribution_band_agreement_pct != null ? `${ab.attribution_band_agreement_pct}%` : "–"], ["Decision calls", de.calls], ["Questions answered", de.questions_asked],
            ["Cache hits (O(Δ))", de.cache_hits], ["Failures → baseline fallback", de.failures]]} />
          <div className="dim small" style={{ marginTop: 8 }}>Disagreements are where calibrated AI adds or corrects signal; they are listed for analyst labelling →</div>
        </Card>
        <Card title="Environment disagreements for review">
          <Table rows={ab.environment_disagreements_for_review || []} cols={[{ k: "host", label: "Host", render: (r) => <span className="mono small">{r.host}</span> },
            { k: "ai", label: "AI" }, { k: "ai_conf", label: "Conf", render: (r) => <Prob p={r.ai_conf} /> }, { k: "baseline", label: "Baseline" }]} />
        </Card>
      </div>
      <Card title="CVE applicability triage">
        <KV data={[["Naive CPE matches (every version match = alert)", t.naive_cpe_matches], ["Rule baseline confirmed", t.baseline_confirmed], ["Gate confirmed (≥0.70)", t.ai_confirmed],
          ["Gate analyst-verify (0.30–0.70)", t.ai_verify], ["Gate suppressed (<0.30)", t.ai_suppressed], ["Analyst queue reduction", t.analyst_queue_reduction_pct != null ? `${t.analyst_queue_reduction_pct}%` : "–"]]} />
      </Card>
      <Card title="Labelled-set accuracy" sub="precision/recall hook">
        {e.labelled_set.available ? <KV data={[["Labelled hosts", e.labelled_set.n], ["Environment accuracy — AI", `${e.labelled_set.env_acc_ai}%`], ["Environment accuracy — baseline", `${e.labelled_set.env_acc_baseline}%`],
          ["Attribution accuracy — AI", `${e.labelled_set.belongs_acc_ai}%`], ["Attribution accuracy — baseline", `${e.labelled_set.belongs_acc_baseline}%`]]} />
          : <div className="muted">{e.labelled_set.note}</div>}
      </Card>
    </>
  );
}
