import React, { useCallback, useEffect, useState } from "react";
import { AssetDetail, FindingDetail } from "./components/Details";
import { loadSnapshot } from "./data";
import { Apis, Assets, Drift, Findings, Infra, Overview, Paths, Shadow, Vendors, Vulns } from "./pages/core";
import { Evaluation, Graph, Guardrails } from "./pages/more";
import { Drawer, fmtTime } from "./ui";

const NAV: [string, [string, string][]][] = [
  ["Command", [["overview", "Executive overview"], ["findings", "Risk leaderboard"], ["graph", "Attack surface graph"], ["drift", "What changed"]]],
  ["Inventories", [["assets", "Assets"], ["apis", "APIs"], ["infra", "Infrastructure"], ["vulns", "Vulnerabilities"], ["vendors", "Third parties"], ["shadow", "Shadow & attribution"]]],
  ["Intelligence", [["paths", "Attack paths"], ["evaluation", "Evaluation"]]],
  ["Safety", [["guardrails", "Guardrails & audit"]]],
];
const TITLES: Record<string, string> = Object.fromEntries(NAV.flatMap(([, items]) => items));

export default function App() {
  const [snap, setSnap] = useState<any>(null);
  const [live, setLive] = useState(false);
  const [err, setErr] = useState("");
  const [page, setPage] = useState(() => (location.hash.slice(1) || "overview"));
  const [asset, setAsset] = useState<any>(null);
  const [finding, setFinding] = useState<any>(null);

  const load = useCallback(() => {
    loadSnapshot().then(({ snap, live }) => { setSnap(snap); setLive(live); }).catch((e) => setErr(String(e)));
  }, []);
  useEffect(load, [load]);
  useEffect(() => {
    const h = () => setPage(location.hash.slice(1) || "overview");
    window.addEventListener("hashchange", h);
    return () => window.removeEventListener("hashchange", h);
  }, []);
  const go = (p: string) => { location.hash = p; setAsset(null); setFinding(null); };
  const openAsset = (h: string) => { const a = snap.assets.find((x: any) => x.host === h); if (a) { setFinding(null); setAsset(a); } };
  const openFinding = (f: any) => { setAsset(null); setFinding(f); };

  if (err) return <div style={{ padding: 40 }}><h2>PerimeterZero</h2><p className="muted">{err}</p></div>;
  if (!snap) return <div style={{ padding: 40 }} className="muted">Loading attack surface snapshot…</div>;
  const m = snap.summary;
  const counts: Record<string, number> = {
    findings: m.findings, assets: m.assets_total, apis: m.apis, vulns: m.vulns_confirmed + m.vulns_verify, vendors: m.vendors,
    shadow: m.shadow_assets, paths: m.attack_paths, drift: (snap.drift?.changes || []).length,
  };
  const props = { s: snap, go, openAsset, openFinding, live, reload: load };
  const de = snap.meta.decision_engine || {};
  return (
    <div className="app">
      <aside className="side">
        <div className="brand">
          <h1><svg width="22" height="22" viewBox="0 0 32 32"><circle cx="16" cy="16" r="11" fill="none" stroke="#338ced" strokeWidth="3" /><circle cx="16" cy="16" r="4" fill="#f18a59" /></svg>PerimeterZero</h1>
          <small>AI-powered EASM & supply-chain intelligence · AU Bank</small>
        </div>
        <nav className="nav">
          {NAV.map(([g, items]) => (
            <React.Fragment key={g}>
              <div className="grp">{g}</div>
              {items.map(([k, l]) => (
                <button key={k} className={page === k ? "on" : ""} onClick={() => go(k)}>{l}{counts[k] !== undefined && <span className="count">{counts[k]}</span>}</button>
              ))}
            </React.Fragment>
          ))}
        </nav>
        <div className="side-foot">
          Scan #{snap.meta.scan_id} · {fmtTime(snap.meta.generated_at)}<br />
          Seeds: {snap.meta.seeds.join(", ")}<br />Team Krypton · AUreka UC4
        </div>
      </aside>
      <main className="main">
        <div className="top">
          <span className="title">{TITLES[page] || "Overview"}</span>
          <span className={`pill ${live ? "live" : "demo"}`}>{live ? "LIVE backend" : "DEMO snapshot"}</span>
          {(snap.meta as any).redacted && <span className="pill" title={(snap.meta as any).redaction_note}>🔒 hosts &amp; IPs pseudonymised</span>}
          <span className="pill" title="Tier-2 calibrated decision engine">◆ {de.model}</span>
          <span className="pill">{snap.meta.duration_s}s scan · {snap.guardrails.governor.requests} req · peak {snap.guardrails.governor.peak_rps_1s_window} req/s</span>
          <span className="pill" style={{ color: snap.guardrails.audit_verify.ok ? "var(--good)" : "var(--critical)" }}>audit chain {snap.guardrails.audit_verify.ok ? "✔" : "✖"}</span>
        </div>
        <div className="content">
          {page === "overview" && <Overview {...props} />}
          {page === "findings" && <Findings {...props} />}
          {page === "assets" && <Assets {...props} />}
          {page === "apis" && <Apis {...props} />}
          {page === "infra" && <Infra {...props} />}
          {page === "vulns" && <Vulns {...props} />}
          {page === "vendors" && <Vendors {...props} />}
          {page === "shadow" && <Shadow {...props} />}
          {page === "paths" && <Paths {...props} />}
          {page === "graph" && <Graph {...props} />}
          {page === "drift" && <Drift {...props} />}
          {page === "guardrails" && <Guardrails {...props} />}
          {page === "evaluation" && <Evaluation {...props} />}
        </div>
      </main>
      <Drawer open={!!asset} onClose={() => setAsset(null)}>{asset && <AssetDetail a={asset} findings={snap.findings} onFinding={openFinding} />}</Drawer>
      <Drawer open={!!finding} onClose={() => setFinding(null)}>{finding && <FindingDetail f={finding} onAsset={openAsset} />}</Drawer>
    </div>
  );
}
