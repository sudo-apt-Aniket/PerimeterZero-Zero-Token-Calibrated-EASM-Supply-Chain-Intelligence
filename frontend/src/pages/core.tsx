import React, { useState } from "react";
import { Hops } from "../components/Details";
import { Band, BarList, Card, CAT_COLOR, Env, ENV_COLOR, Evidence, Kpi, Prob, RiskBar, RiskLegend, SEV_COLOR, Sev, Src, Table, fmtTime } from "../ui";

type P = { s: any; go: (p: string) => void; openAsset: (h: string) => void; openFinding: (f: any) => void };

export function Overview({ s, go, openAsset, openFinding }: P) {
  const m = s.summary, ev = s.evaluation?.cve_triage || {};
  const active = s.findings.filter((f: any) => f.band !== "suppressed");
  const sevOrder = ["critical", "high", "medium", "low"];
  const envs = Object.entries(m.environments || {}).sort((a: any, b: any) => b[1] - a[1]);
  const byCat: Record<string, number> = {};
  active.forEach((f: any) => (byCat[f.category] = (byCat[f.category] || 0) + 1));
  const de = s.meta.decision_engine || {};
  return (
    <>
      {!de.enabled && <div className="banner">Decision engine ran in <b>rule-baseline</b> mode (no GEMINI_API_KEY). Add a key to <code>.env</code> and re-run <code>python -m pz scan --reuse</code> to get calibrated Gemini decisions without re-touching the target.</div>}
      <div className="grid g6">
        <Kpi v={m.assets_total} l="Assets discovered" h={`${m.assets_live} live · ${m.assets_historical} historical`} onClick={() => go("assets")} />
        <Kpi v={m.apis} l="API endpoints" h={`${m.apis_undocumented} undocumented`} onClick={() => go("apis")} />
        <Kpi v={m.vulns_confirmed} l="Applicable CVEs" h={`${m.vulns_candidates} raw matches · ${m.kev_applicable} KEV`} onClick={() => go("vulns")} />
        <Kpi v={m.vendors} l="Third parties" onClick={() => go("vendors")} />
        <Kpi v={m.shadow_assets} l="Shadow candidates" h={`${m.nonprod_exposed} exposed non-prod`} onClick={() => go("shadow")} />
        <Kpi v={m.attack_paths} l="Attack paths" h={`top risk ${m.top_risk_score}`} onClick={() => go("paths")} />
      </div>
      <div className="grid g3">
        <Card title="Findings by severity" sub={`${active.length} active`}>
          <BarList data={sevOrder.map((k) => ({ label: k, value: m.findings_by_severity?.[k] || 0, color: SEV_COLOR[k] }))} onClick={() => go("findings")} />
          <div className="dim small" style={{ marginTop: 10 }}>Suppressed findings are kept for audit and hidden by default.</div>
        </Card>
        <Card title="Live assets by environment" sub="AI-classified">
          <BarList data={envs.map(([k, v]: any) => ({ label: k, value: v, color: ENV_COLOR[k] }))} onClick={() => go("assets")} />
        </Card>
        <Card title="CVE triage funnel" sub="naive matching → calibrated gate">
          <BarList max={ev.naive_cpe_matches || 1} data={[
            { label: "Raw CPE matches", value: ev.naive_cpe_matches || 0, color: "#6f6f6f" },
            { label: "Rule baseline: confirm", value: ev.baseline_confirmed || 0, color: "var(--s7)" },
            { label: "Gate: confirmed", value: ev.ai_confirmed || 0, color: "var(--critical)", hint: "≥ 0.70" },
            { label: "Gate: verify queue", value: ev.ai_verify || 0, color: "var(--warning)", hint: "0.30–0.70" },
            { label: "Gate: suppressed", value: ev.ai_suppressed || 0, color: "#4a4a4a", hint: "< 0.30" },
          ]} />
          {ev.noise_reduction_vs_naive_pct != null && <div className="small muted" style={{ marginTop: 10 }}>{ev.noise_reduction_vs_naive_pct}% fewer alerts than naive version matching.</div>}
        </Card>
      </div>
      <Card title="Where is the greatest risk?" sub="top findings, decomposed" right={<RiskLegend />}>
        <Table rows={active.slice(0, 12)} onRow={openFinding} cols={[
          { k: "risk", label: "Risk", render: (f) => <b>{f.risk}</b>, width: 60 },
          { k: "severity", label: "Severity", render: (f) => <Sev s={f.severity} />, width: 90 },
          { k: "title", label: "Finding" },
          { k: "breakdown", label: "Why", render: (f) => <RiskBar b={f.breakdown} />, width: 160 },
          { k: "confidence", label: "Confidence", render: (f) => <Prob p={f.confidence} />, width: 110 },
          { k: "decision_source", label: "Decided by", render: (f) => <Src s={f.decision_source} />, width: 150 },
        ]} />
      </Card>
      <div className="grid g2">
        <Card title="What changed?" sub={s.drift?.previous_scan ? `vs scan #${s.drift.previous_scan}` : "first scan + CT timeline"} right={<a onClick={() => go("drift")} style={{ cursor: "pointer" }}>all →</a>}>
          {(s.drift?.changes || []).slice(0, 7).map((c: any, i: number) => (
            <div key={i} className="ev" style={{ borderLeftColor: c.risk_delta > 10 ? "var(--critical)" : c.risk_delta > 0 ? "var(--warning)" : "var(--line)" }}>
              <div className="row-flex"><b>{c.title}</b><span className="dim small mono">{c.entity?.slice(0, 60)}</span><span className="mono small" style={{ marginLeft: "auto" }}>{c.risk_delta > 0 ? "+" : ""}{c.risk_delta} risk</span></div>
              <div className="dim small">{c.detail?.slice(0, 160)}</div>
            </div>))}
          {!s.drift?.changes?.length && <div className="dim">No changes recorded yet.</div>}
        </Card>
        <Card title="Guardrails" sub="safety controls enforced this scan" right={<a onClick={() => go("guardrails")} style={{ cursor: "pointer" }}>details →</a>}>
          <div className="grid g2" style={{ gap: 8 }}>
            {s.guardrails.policies.map((p: any) => (
              <div key={p.id} className="small" title={p.detail}><span className="chain-ok">✔</span> <b>{p.id}</b> {p.name} <span className="dim">· {p.status}</span></div>))}
          </div>
          <div className="small muted" style={{ marginTop: 10 }}>{s.guardrails.governor.requests} requests · peak {s.guardrails.governor.peak_rps_1s_window} req/s · {s.guardrails.blocked_count} requests blocked by policy · audit chain {s.guardrails.audit_verify.ok ? <span className="chain-ok">intact</span> : <span className="chain-bad">BROKEN</span>}</div>
        </Card>
      </div>
      <div className="grid g2">
        <Card title="Top risky assets">
          <BarList data={s.assets.filter((a: any) => a.risk > 0).slice(0, 10).map((a: any) => ({ label: a.host, value: a.risk, color: SEV_COLOR[a.risk >= 75 ? "critical" : a.risk >= 55 ? "high" : a.risk >= 35 ? "medium" : "low"] }))} onClick={openAsset} max={100} />
        </Card>
        <Card title="Active findings by category">
          <BarList data={Object.entries(byCat).sort((a: any, b: any) => b[1] - a[1]).map(([k, v]: any) => ({ label: k, value: v, color: "var(--s1)" }))} onClick={() => go("findings")} />
        </Card>
      </div>
    </>
  );
}

export function Findings({ s, openFinding }: P) {
  const [band, setBand] = useState("active");
  const [cat, setCat] = useState("");
  const rows = s.findings.filter((f: any) => (band === "active" ? f.band !== "suppressed" : band === "all" ? true : f.band === band) && (!cat || f.category === cat));
  const cats = Array.from(new Set(s.findings.map((f: any) => f.category))) as string[];
  return (
    <Card title="Risk-prioritised findings" sub="every finding carries evidence + calibrated confidence" right={<RiskLegend />}>
      <Table rows={rows} onRow={openFinding} search={(f) => `${f.title} ${f.asset} ${f.type}`}
        toolbar={<>
          <select className="sel" value={band} onChange={(e) => setBand(e.target.value)}>
            <option value="active">Active (confirmed + verify)</option><option value="confirmed">Confirmed</option><option value="verify">Analyst verify queue</option><option value="suppressed">Suppressed</option><option value="all">All</option>
          </select>
          <select className="sel" value={cat} onChange={(e) => setCat(e.target.value)}><option value="">All categories</option>{cats.map((c) => <option key={c}>{c}</option>)}</select>
        </>}
        cols={[
          { k: "risk", label: "Risk", render: (f) => <b>{f.risk}</b>, width: 60 },
          { k: "severity", label: "Sev", render: (f) => <Sev s={f.severity} />, sort: (f) => f.risk, width: 90 },
          { k: "title", label: "Finding" },
          { k: "category", label: "Category", render: (f) => <span className="tag">{f.category}</span> },
          { k: "breakdown", label: "Risk factors", render: (f) => <RiskBar b={f.breakdown} />, sort: (f) => f.risk, width: 150 },
          { k: "confidence", label: "Confidence", render: (f) => <Prob p={f.confidence} />, width: 110 },
          { k: "band", label: "Band", render: (f) => <Band b={f.band} /> },
          { k: "decision_source", label: "Decided by", render: (f) => <Src s={f.decision_source} /> },
        ]} />
    </Card>
  );
}

export function Assets({ s, openAsset, filter }: P & { filter?: string }) {
  const [env, setEnv] = useState("");
  const [state, setState] = useState(filter || "live");
  const rows = s.assets.filter((a: any) => (!env || a.environment?.label === env) &&
    (state === "all" ? true : state === "live" ? a.live : state === "resolving" ? (a.ips || []).length : state === "historical" ? a.only_historical : true));
  return (
    <Card title="Asset inventory" sub="domains & subdomains with attribution, environment and evidence">
      <Table rows={rows} onRow={(a) => openAsset(a.host)} search={(a) => `${a.host} ${a.title || ""} ${(a.ips || []).join(" ")} ${a.edge || ""} ${(a.techs || []).map((t: any) => t.product).join(" ")}`}
        toolbar={<>
          <select className="sel" value={state} onChange={(e) => setState(e.target.value)}>
            <option value="live">Live web assets</option><option value="resolving">Resolving in DNS</option><option value="historical">Historical only (CT/Wayback)</option><option value="all">All</option>
          </select>
          <select className="sel" value={env} onChange={(e) => setEnv(e.target.value)}><option value="">All environments</option>{Object.keys(ENV_COLOR).map((e) => <option key={e}>{e}</option>)}</select>
        </>}
        cols={[
          { k: "risk", label: "Risk", render: (a) => <b>{a.risk || "–"}</b>, width: 56 },
          { k: "host", label: "Host", render: (a) => <span className="mono">{a.host}</span> },
          { k: "environment", label: "Env", render: (a) => <Env e={a.environment?.label} />, sort: (a) => a.environment?.label },
          { k: "status", label: "HTTP", render: (a) => a.status || <span className="dim">–</span> },
          { k: "title", label: "Title", render: (a) => <span className="small">{(a.title || "").slice(0, 40)}</span> },
          { k: "edge", label: "Edge", render: (a) => <span className="small">{a.edge || ""}</span> },
          { k: "techs", label: "Tech", render: (a) => (a.techs || []).filter((t: any) => t.category !== "cdn-waf").slice(0, 3).map((t: any) => <span key={t.product} className="tag">{t.product}{t.version ? " " + t.version : ""}</span>), sort: (a) => (a.techs || []).length },
          { k: "belongs", label: "P(AU)", render: (a) => <Prob p={a.belongs?.p} />, sort: (a) => a.belongs?.p },
          { k: "shadow", label: "P(shadow)", render: (a) => <Prob p={a.shadow?.p} />, sort: (a) => a.shadow?.p },
          { k: "sources", label: "Found via", render: (a) => (a.sources || []).map((x: string) => <span key={x} className="tag">{x}</span>) },
        ]} />
    </Card>
  );
}

export function Apis({ s, openAsset }: P) {
  const [f, setF] = useState("all");
  const rows = s.apis.filter((a: any) => f === "all" || (f === "undoc" ? a.undocumented : f === "doc" ? a.documented : a.type === f));
  const t: Record<string, number> = {};
  s.apis.forEach((a: any) => (t[a.type] = (t[a.type] || 0) + 1));
  const src: Record<string, number> = {};
  s.apis.forEach((a: any) => a.sources.forEach((x: string) => (src[x.split(":")[0]] = (src[x.split(":")[0]] || 0) + 1)));
  const [sel, setSel] = useState<any>(null);
  return (
    <>
      <div className="grid g4">
        <Kpi v={s.apis.length} l="Endpoints" /><Kpi v={s.apis.filter((a: any) => a.undocumented).length} l="Undocumented" />
        <Kpi v={new Set(s.apis.map((a: any) => a.host)).size} l="API hosts" /><Kpi v={s.apis.filter((a: any) => a.documented).length} l="From published specs / docs" />
      </div>
      <div className="grid g2">
        <Card title="By protocol"><BarList data={Object.entries(t).map(([k, v]) => ({ label: k.toUpperCase(), value: v, color: "var(--s1)" }))} /></Card>
        <Card title="By discovery source"><BarList data={Object.entries(src).sort((a, b) => b[1] - a[1]).map(([k, v]) => ({ label: k, value: v, color: "var(--s3)" }))} /></Card>
      </div>
      <Card title="API inventory" sub="REST · SOAP · GraphQL — documented vs undocumented">
        <Table rows={rows} onRow={setSel} search={(a) => `${a.host} ${a.path} ${a.sources.join(" ")}`}
          toolbar={<select className="sel" value={f} onChange={(e) => setF(e.target.value)}>
            <option value="all">All</option><option value="undoc">Undocumented</option><option value="doc">Documented</option><option value="rest">REST</option><option value="soap">SOAP</option><option value="graphql">GraphQL</option></select>}
          cols={[
            { k: "host", label: "Host", render: (a) => <span className="mono small">{a.host}</span> },
            { k: "path", label: "Path", render: (a) => <span className="mono">{a.path}</span> },
            { k: "type", label: "Type", render: (a) => <span className="tag">{a.type}</span> },
            { k: "version", label: "Ver" },
            { k: "documented", label: "Docs", render: (a) => a.documented ? "yes" : <span style={{ color: "var(--warning)" }}>undocumented</span> },
            { k: "auth", label: "Auth" },
            { k: "environment", label: "Env", render: (a) => <Env e={a.environment} /> },
            { k: "sources", label: "Source", render: (a) => a.sources.map((x: string) => <span key={x} className={`tag ${x.startsWith("genai") ? "ai" : ""}`}>{x}</span>) },
          ]} />
      </Card>
      {sel && <div className="drawer-bg" onClick={() => setSel(null)} />}
      {sel && <div className="drawer"><div style={{ display: "flex", justifyContent: "flex-end" }}><button className="btn" onClick={() => setSel(null)}>Close ✕</button></div>
        <h2 className="mono">{sel.path}</h2><p><a style={{ cursor: "pointer" }} onClick={() => openAsset(sel.host)}>{sel.host}</a> · {sel.type} · {sel.documented ? "documented" : "undocumented"} · auth: {sel.auth}</p>
        <h4>Evidence</h4><Evidence items={sel.evidence} /></div>}
    </>
  );
}

export function Vulns({ s, openAsset }: P) {
  const [tab, setTab] = useState("confirmed");
  const rows = s.vulns.filter((v: any) => v.band === tab);
  const [sel, setSel] = useState<any>(null);
  const changed = s.vulns.filter((v: any) => v.baseline_band !== v.band).length;
  return (
    <>
      <div className="banner info">CPE-normalised fingerprints are matched against NVD (affected version ranges), enriched with FIRST EPSS and CISA KEV, then each CVE is judged for <b>real applicability & reachability</b> by the calibrated decision gate. {changed} of {s.vulns.length} CVE verdicts differ from the naive rule baseline.</div>
      <Card title="Vulnerability inventory">
        <div className="tabs">{["confirmed", "verify", "suppressed"].map((t) => (
          <button key={t} className={tab === t ? "on" : ""} onClick={() => setTab(t)}>{t === "verify" ? "Analyst verify" : t[0].toUpperCase() + t.slice(1)} ({s.vulns.filter((v: any) => v.band === t).length})</button>))}</div>
        <Table rows={rows} onRow={setSel} search={(v) => `${v.cve} ${v.host} ${v.product}`} cols={[
          { k: "cve", label: "CVE", render: (v) => <span className="mono">{v.cve}</span> },
          { k: "host", label: "Asset", render: (v) => <span className="mono small">{v.host}</span> },
          { k: "product", label: "Component", render: (v) => `${v.product} ${v.version}` },
          { k: "cvss", label: "CVSS", render: (v) => v.cvss ?? "–" },
          { k: "epss", label: "EPSS", render: (v) => (v.epss != null ? v.epss.toFixed(3) : "–") },
          { k: "kev", label: "KEV", render: (v) => (v.kev ? <span className="sev critical">KEV</span> : <span className="dim">no</span>) },
          { k: "p_applies", label: "P(applies)", render: (v) => <Prob p={v.p_applies} /> },
          { k: "baseline_band", label: "Naive/baseline", render: (v) => <Band b={v.baseline_band} /> },
          { k: "decision_source", label: "Decided by", render: (v) => <Src s={v.decision_source} /> },
        ]} />
      </Card>
      {sel && <div className="drawer-bg" onClick={() => setSel(null)} />}
      {sel && <div className="drawer"><div style={{ display: "flex", justifyContent: "flex-end" }}><button className="btn" onClick={() => setSel(null)}>Close ✕</button></div>
        <div className="row-flex"><Band b={sel.band} /><Src s={sel.decision_source} />{sel.kev && <span className="sev critical">CISA KEV {sel.kev_date}</span>}</div>
        <h2 className="mono">{sel.cve}</h2>
        <p><a style={{ cursor: "pointer" }} onClick={() => openAsset(sel.host)}>{sel.host}</a> · {sel.product} {sel.version} ({sel.version_precision} version)</p>
        <p className="muted">{sel.description}</p>
        <p>P(applies) <Prob p={sel.p_applies} /> · rule baseline <Prob p={sel.baseline_p} /> · CVSS {sel.cvss} <code>{sel.cvss_vector}</code> · {(sel.cwes || []).join(", ")}</p>
        <h4>Evidence</h4><Evidence items={sel.evidence} /></div>}
    </>
  );
}

export function Vendors({ s, openAsset }: P) {
  const [sel, setSel] = useState<any>(null);
  const cat: Record<string, number> = {};
  s.vendors.forEach((v: any) => (cat[v.category] = (cat[v.category] || 0) + 1));
  return (
    <>
      <div className="grid g2">
        <Card title="Third parties by category" sub="AI-classified (8 categories + other)">
          <BarList data={Object.entries(cat).sort((a, b) => b[1] - a[1]).map(([k, v]) => ({ label: k, value: v, color: CAT_COLOR[k] || "#6f6f6f" }))} />
        </Card>
        <Card title="Most depended-upon vendors" sub="number of AU assets using each">
          <BarList data={s.vendors.slice(0, 10).map((v: any) => ({ label: v.name, value: v.usage_count, color: CAT_COLOR[v.category] || "#6f6f6f", hint: v.category }))} />
        </Card>
      </div>
      <Card title="Third-party & supply-chain inventory" sub="derived only from AU-side evidence (DNS, HTML, CSP, JS) — vendors are never scanned">
        <Table rows={s.vendors} onRow={setSel} search={(v) => `${v.name} ${v.domain} ${v.category} ${v.used_by.join(" ")}`} cols={[
          { k: "risk", label: "Risk", render: (v) => <b>{v.risk}</b>, width: 56 },
          { k: "name", label: "Vendor" },
          { k: "domain", label: "Domain", render: (v) => <span className="mono small">{v.domain}</span> },
          { k: "category", label: "Category", render: (v) => <span className="tag" style={{ color: CAT_COLOR[v.category] }}>{v.category}</span> },
          { k: "usage_count", label: "Used by" },
          { k: "how", label: "Evidence type", render: (v) => Object.keys(v.how).map((h) => <span key={h} className="tag">{h}</span>) },
          { k: "scripts_without_sri", label: "Scripts w/o SRI", render: (v) => v.scripts_without_sri ? <span style={{ color: "var(--serious)" }}>{v.scripts_without_sri}/{v.scripts_total}</span> : <span className="dim">–</span> },
          { k: "on_login_pages", label: "On login pages", render: (v) => v.on_login_pages.length || <span className="dim">–</span>, sort: (v) => v.on_login_pages.length },
          { k: "category_decision", label: "Decided by", render: (v) => <Src s={v.category_decision?.source} /> },
        ]} />
      </Card>
      {sel && <div className="drawer-bg" onClick={() => setSel(null)} />}
      {sel && <div className="drawer"><div style={{ display: "flex", justifyContent: "flex-end" }}><button className="btn" onClick={() => setSel(null)}>Close ✕</button></div>
        <h2>{sel.name}</h2><p className="muted">{sel.domain} · {sel.category} · concentration {(100 * sel.concentration).toFixed(1)}% of live assets</p>
        <h4>Used by ({sel.used_by.length})</h4><div>{sel.used_by.map((h: string) => <a key={h} className="tag" style={{ cursor: "pointer" }} onClick={() => openAsset(h)}>{h}</a>)}</div>
        <h4>Vendor hosts</h4><div>{sel.hosts.map((h: string) => <span key={h} className="tag">{h}</span>)}</div>
        <h4>Evidence</h4><Evidence items={sel.evidence} /></div>}
    </>
  );
}

export function Paths({ s, openFinding }: P) {
  return (
    <>
      <div className="banner info">Supply-chain & external attack paths: relationships traced from third-party services and exposures to AU Bank assets, each confirmed or down-weighted by the decision gate.</div>
      {s.paths.length === 0 && <Card title="Attack paths"><div className="dim">No attack paths identified in this scan.</div></Card>}
      {s.paths.map((p: any) => {
        const f = s.findings.find((x: any) => x.path_id === p.id);
        return (
          <div className="card" key={p.id} style={{ cursor: f ? "pointer" : "default" }} onClick={() => f && openFinding(f)}>
            <div className="row-flex">{f && <Sev s={f.severity} />}<Band b={p.band || "verify"} /><span className="tag">{p.kind}</span><Src s={p.decision_source} /><span style={{ marginLeft: "auto" }}>confidence <Prob p={p.confidence} /></span>{f && <b>risk {f.risk}</b>}</div>
            <h3 style={{ textTransform: "none", letterSpacing: 0, color: "var(--ink)", fontSize: 15, margin: "10px 0 4px" }}>{p.title}</h3>
            <Hops hops={p.hops} />
            <div className="muted small">{p.impact}</div>
            <div className="small" style={{ marginTop: 6 }}><b>Remediation:</b> {p.remediation.join(" · ")}</div>
          </div>
        );
      })}
    </>
  );
}

export function Shadow({ s, openAsset }: P) {
  const rows = s.assets.filter((a: any) => a.shadow?.p >= 0.5).sort((a: any, b: any) => b.shadow.p - a.shadow.p);
  return (
    <>
      <div className="grid g3">
        <Kpi v={rows.length} l="Shadow asset candidates" h="P(shadow) ≥ 0.5" />
        <Kpi v={rows.filter((a: any) => a.live).length} l="…of which live on the web" />
        <Kpi v={(s.attribution_candidates || []).filter((c: any) => (c.p_belongs ?? c.baseline_p) >= 0.7).length} l="Out-of-scope domains attributed to AU" h="passive only — never actively scanned" />
      </div>
      <Card title="Shadow asset inventory" sub="unknown / forgotten / unmanaged exposures">
        <Table rows={rows} onRow={(a) => openAsset(a.host)} search={(a) => `${a.host} ${a.title || ""}`} cols={[
          { k: "shadow", label: "P(shadow)", render: (a) => <Prob p={a.shadow.p} />, sort: (a) => a.shadow.p },
          { k: "host", label: "Host", render: (a) => <span className="mono">{a.host}</span> },
          { k: "environment", label: "Env", render: (a) => <Env e={a.environment?.label} /> },
          { k: "live", label: "State", render: (a) => (a.live ? `live · HTTP ${a.status}` : a.only_historical ? "historical (CT/Wayback only)" : (a.ips || []).length ? "resolves, not probed" : "–") },
          { k: "title", label: "Title", render: (a) => <span className="small">{(a.title || "").slice(0, 50)}</span> },
          { k: "sources", label: "Found via", render: (a) => (a.sources || []).map((x: string) => <span key={x} className="tag">{x}</span>) },
          { k: "src", label: "Decided by", render: (a) => <Src s={a.shadow?.source} /> },
        ]} />
      </Card>
      <Card title="Attribution candidates outside the authorised scope" sub="AI attribution from TLS SANs & JS references — inventory only">
        <Table rows={s.attribution_candidates || []} search={(c) => c.domain} cols={[
          { k: "p_belongs", label: "P(AU)", render: (c) => <Prob p={c.p_belongs ?? c.baseline_p} />, sort: (c) => c.p_belongs ?? c.baseline_p },
          { k: "domain", label: "Domain", render: (c) => <span className="mono">{c.domain}</span> },
          { k: "signals", label: "Signals", render: (c) => c.signals.map((x: string) => <span key={x} className="tag">{x}</span>) },
          { k: "evidence", label: "Evidence", render: (c) => <span className="small dim">{c.evidence[0]}</span> },
          { k: "active_scanning", label: "Active scanning", render: (c) => <span className="small" style={{ color: "var(--warning)" }}>{c.active_scanning}</span> },
          { k: "decision_source", label: "Decided by", render: (c) => <Src s={c.decision_source} /> },
        ]} />
      </Card>
    </>
  );
}

export function Infra({ s }: P) {
  const [tab, setTab] = useState("ips");
  const dns = s.infra.dns || {};
  return (
    <Card title="Infrastructure inventory">
      <div className="tabs">{[["ips", "IP addresses"], ["asns", "ASNs / hosting"], ["certs", "Certificates (CT)"], ["dns", "DNS & registration"]].map(([k, l]) => (
        <button key={k} className={tab === k ? "on" : ""} onClick={() => setTab(k)}>{l}</button>))}</div>
      {tab === "ips" && <Table rows={s.infra.ips} search={(r) => `${r.ip} ${r.holder} ${r.hosts.join(" ")}`} cols={[
        { k: "ip", label: "IP", render: (r) => <span className="mono">{r.ip}</span> },
        { k: "asn", label: "ASN", render: (r) => (r.asn ? `AS${r.asn}` : "–") }, { k: "holder", label: "Holder" }, { k: "prefix", label: "Prefix", render: (r) => <span className="mono small">{r.prefix}</span> },
        { k: "host_count", label: "Hosts" }, { k: "open_ports", label: "Open ports", render: (r) => r.open_ports.join(", ") || <span className="dim">–</span> },
        { k: "hosts", label: "Sample hosts", render: (r) => <span className="small dim">{r.hosts.slice(0, 3).join(", ")}</span> },
      ]} />}
      {tab === "asns" && <BarList data={s.infra.asns.slice(0, 20).map((a: any) => ({ label: `AS${a.asn} ${a.holder}`.slice(0, 40), value: a.ips, color: "var(--s1)", hint: `${a.hosts} hosts` }))} />}
      {tab === "certs" && <Table rows={s.infra.certificates} search={(c) => `${(c.sans || []).join(" ")} ${c.issuer}`} cols={[
        { k: "not_before", label: "Issued", render: (c) => <span className="mono small">{String(c.not_before).slice(0, 10)}</span> },
        { k: "not_after", label: "Expires", render: (c) => <span className="mono small">{String(c.not_after).slice(0, 10)}</span> },
        { k: "sans", label: "Names", render: (c) => <span className="small mono">{(c.sans || []).slice(0, 4).join(", ")}{(c.sans || []).length > 4 ? ` +${c.sans.length - 4}` : ""}</span> },
        { k: "issuer", label: "Issuer", render: (c) => <span className="small">{(c.issuer || "").slice(0, 60)}</span> },
        { k: "crtsh_id", label: "crt.sh", render: (c) => <a href={`https://crt.sh/?id=${c.crtsh_id}`} target="_blank" rel="noreferrer">#{c.crtsh_id}</a> },
      ]} />}
      {tab === "dns" && <div className="grid g2">{Object.entries(dns).map(([apex, d]: any) => (
        <div key={apex} className="card"><h3>{apex}</h3>
          {["ns", "mx", "txt", "dmarc", "caa", "soa", "wildcard_ips"].map((k) => <div key={k} style={{ marginBottom: 8 }}><div className="dim small">{k.toUpperCase()}</div><pre className="code" style={{ margin: 0, maxHeight: 150 }}>{(d[k] || []).join("\n") || "—"}</pre></div>)}
          <div className="dim small">RDAP</div><pre className="code">{JSON.stringify((s.infra.rdap || {})[apex], null, 1)}</pre>
        </div>))}</div>}
    </Card>
  );
}

export function Drift({ s }: P) {
  const ch = s.drift?.changes || [];
  return (
    <Card title="Continuous monitoring — what changed?" sub={s.drift?.previous_scan ? `bitemporal diff vs scan #${s.drift.previous_scan} + CT timeline` : "first baseline scan; CT-log timeline shown"}>
      <Table rows={ch} search={(c) => `${c.title} ${c.entity} ${c.detail}`} cols={[
        { k: "risk_delta", label: "Δ risk", render: (c) => <b style={{ color: c.risk_delta > 10 ? "var(--critical)" : c.risk_delta > 0 ? "var(--warning)" : "var(--ink-3)" }}>{c.risk_delta > 0 ? "+" : ""}{c.risk_delta}</b>, width: 70 },
        { k: "title", label: "Change" }, { k: "kind", label: "Entity type", render: (c) => <span className="tag">{c.kind}</span> },
        { k: "entity", label: "Entity", render: (c) => <span className="mono small">{c.entity}</span> },
        { k: "detail", label: "Detail", render: (c) => <span className="small dim">{c.detail}</span> },
        { k: "source", label: "Signal", render: (c) => <span className="tag">{c.source}</span> },
      ]} />
    </Card>
  );
}
