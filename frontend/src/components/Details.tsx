import React from "react";
import { Band, Env, Evidence, KV, Prob, RiskBar, RiskLegend, Sev, Src } from "../ui";

export function FindingDetail({ f, onAsset }: { f: any; onAsset?: (h: string) => void }) {
  return (
    <div>
      <div className="row-flex"><Sev s={f.severity} /><Band b={f.band} /><Src s={f.decision_source} /><span className="tag">{f.type}</span></div>
      <h2 style={{ marginTop: 10 }}>{f.title}</h2>
      <KV data={[
        ["Asset", f.asset ? <a onClick={() => onAsset?.(f.asset)} style={{ cursor: "pointer" }}>{f.asset}</a> : "–"],
        ["Risk score", <b>{f.risk} / 100</b>],
        ["Confidence", <Prob p={f.confidence} />],
        ["CVE", f.cve], ["CVSS", f.cvss], ["EPSS", f.epss != null ? f.epss.toFixed(3) : undefined],
        ["CISA KEV", f.kev === undefined ? undefined : f.kev ? "YES — known exploited" : "no"],
        ["Rule-baseline band", f.baseline_band],
      ]} />
      <h4>Risk decomposition</h4>
      <RiskBar b={f.breakdown} />
      <div style={{ marginTop: 8 }}><RiskLegend /></div>
      <KV data={[
        ["Exploitability", `+${f.breakdown?.exploitability}`], ["Exposure", `+${f.breakdown?.exposure}`],
        ["Criticality", `+${f.breakdown?.criticality}`], ["Blast radius", `+${f.breakdown?.blast_radius}`],
        ["Confidence weight", f.breakdown?.confidence_weight], ["Multipliers", (f.breakdown?.multipliers || []).join(", ") || "none"],
      ]} />
      {f.hops && <><h4>Attack path</h4><Hops hops={f.hops} /></>}
      {f.impact && <p className="muted">{f.impact}</p>}
      {f.narrative && (
        <div className="card" style={{ marginTop: 12 }}>
          <h3>Analyst brief <span className="sub"><Src s={f.narrative.generated_by} /></span></h3>
          <p>{f.narrative.summary}</p><p className="muted">{f.narrative.impact}</p>
          <ul>{(f.narrative.remediation || []).map((r: string, i: number) => <li key={i}>{r}</li>)}</ul>
          {f.narrative.uncertainty && <p className="dim small">Uncertainty: {f.narrative.uncertainty}</p>}
        </div>
      )}
      <h4>Evidence</h4><Evidence items={f.evidence} />
      <h4>Remediation</h4><ul>{(f.remediation || []).map((r: string, i: number) => <li key={i}>{r}</li>)}</ul>
      {f.endpoints && <><h4>Endpoints</h4><pre className="code">{f.endpoints.join("\n")}</pre></>}
    </div>
  );
}

export function Hops({ hops }: { hops: any[] }) {
  return (
    <div className="hops">
      {hops.map((h, i) => (
        <React.Fragment key={i}>
          {i > 0 && <span className="arrow">→</span>}
          <span className={`hop ${h.type}`}>{h.label}</span>
        </React.Fragment>
      ))}
    </div>
  );
}

export function AssetDetail({ a, findings, onFinding }: { a: any; findings: any[]; onFinding?: (f: any) => void }) {
  const fs = findings.filter((f) => f.asset === a.host && f.band !== "suppressed");
  const probs = a.environment?.probabilities || {};
  return (
    <div>
      <div className="row-flex"><Env e={a.environment?.label} /><Src s={a.environment?.source} />{a.live ? <span className="pill live">live</span> : a.only_historical ? <span className="pill">historical only</span> : <span className="pill">not probed</span>}</div>
      <h2 style={{ marginTop: 10 }}>{a.host}</h2>
      <KV data={[
        ["Risk", <b>{a.risk}</b>], ["Discovered via", (a.sources || []).map((s: string) => <span className="tag" key={s}>{s}</span>)],
        ["Attribution P(AU)", <><Prob p={a.belongs?.p} /> <Band b={a.belongs?.band} /></>],
        ["Shadow P", <Prob p={a.shadow?.p} />], ["Exposed admin P", <Prob p={a.exposed_admin} />],
        ["Criticality (0–4)", a.criticality], ["Blast radius (0–4)", a.blast_radius],
        ["Env probabilities", Object.keys(probs).length ? Object.entries(probs).sort((x: any, y: any) => y[1] - x[1]).slice(0, 4).map(([k, v]: any) => `${k} ${v.toFixed(2)}`).join(" · ") : undefined],
        ["IPs", (a.ips || []).join(", ")], ["ASN", a.asn ? `AS${a.asn} ${a.asn_holder}` : undefined], ["Prefix", a.prefix],
        ["CNAME chain", (a.cname_chain || []).join(" → ")], ["Dangling CNAME", a.dangling ? "YES" : undefined],
        ["HTTP", a.status ? `${a.status} ${a.final_url || ""}` : undefined], ["Redirects", (a.redirects || []).join(" → ")],
        ["Redirect out of scope", a.redirect_out_of_scope], ["Title", a.title], ["Edge / WAF", a.edge], ["Server", a.server],
        ["Login form", a.login_form ? "yes" : undefined], ["Open ports", (a.open_ports || []).join(", ") || (a.ports_scanned ? "none of checked" : a.ports_skip_reason)],
        ["Favicon mmh3", a.favicon_mmh3], ["Analytics IDs", (a.analytics_ids || []).join(", ")],
      ]} />
      {a.tls && !a.tls.error && a.tls.tls_version && (<><h4>TLS</h4><KV data={[
        ["Version / cipher", `${a.tls.tls_version} · ${a.tls.cipher}`], ["Subject", `${a.tls.subject_cn} ${a.tls.subject_org ? "(" + a.tls.subject_org + ")" : ""}`],
        ["Issuer", a.tls.issuer_org || a.tls.issuer_cn], ["Validity", `${a.tls.not_before?.slice(0, 10)} → ${a.tls.not_after?.slice(0, 10)}`],
        ["Validation", a.tls.validation], ["Self-signed", a.tls.self_signed ? "YES" : "no"], ["SANs", (a.tls.sans || []).slice(0, 12).join(", ")],
        ["Cert SHA-256", <code>{a.tls.cert_sha256}</code>],
      ]} /></>)}
      <h4>Technologies</h4>
      {a.techs?.length ? (
        <table className="t"><thead><tr><th>Product</th><th>Version</th><th>Conf.</th><th>Evidence</th></tr></thead><tbody>
          {a.techs.map((t: any, i: number) => <tr key={i}><td>{t.product}</td><td className="mono">{t.version || "?"}</td><td><Prob p={t.confidence} /></td><td className="mono small">{t.evidence}</td></tr>)}
        </tbody></table>) : <div className="dim small">None detected.</div>}
      <h4>Findings ({fs.length})</h4>
      {fs.map((f) => <div key={f.id} className="ev" style={{ cursor: "pointer", borderLeftColor: `var(--${f.severity === "high" ? "serious" : f.severity === "medium" ? "warning" : f.severity === "critical" ? "critical" : "line"})` }} onClick={() => onFinding?.(f)}>
        <div className="row-flex"><Sev s={f.severity} /> <b>{f.risk}</b> {f.title}</div></div>)}
      {a.api_probes?.some((p: any) => p.found) && (<><h4>API documentation probes</h4><Evidence items={a.api_probes.filter((p: any) => p.found).map((p: any) => ({ source: p.path, excerpt: `${p.kind} HTTP ${p.status} ${p.excerpt || ""}` }))} /></>)}
      {a.third_party_resources?.length > 0 && (<><h4>Third-party resources</h4><Evidence items={a.third_party_resources.slice(0, 15).map((r: any) => ({ source: `${r.type} · SRI ${r.integrity ? "yes" : "NO"}`, excerpt: r.url }))} /></>)}
      {a.js?.length > 0 && (<><h4>First-party JS bundles</h4><Evidence items={a.js.map((j: any) => ({ source: j.url, excerpt: `${j.route_count} regex routes, ${j.ai_route_count} AI-extracted routes, libs ${JSON.stringify(j.libs || {})}, sha256 ${(j.sha256 || "").slice(0, 16)}…` }))} /></>)}
      {a.headers && (<><h4>Response headers</h4><pre className="code">{Object.entries(a.headers).map(([k, v]) => `${k}: ${v}`).join("\n")}</pre></>)}
      {a.body_excerpt && (<><h4>Body excerpt</h4><pre className="code">{a.body_excerpt}</pre></>)}
      {a.baseline && (<><h4>Rule-baseline comparison</h4><pre className="code">{JSON.stringify(a.baseline, null, 1)}</pre></>)}
    </div>
  );
}
