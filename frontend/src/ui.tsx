import React, { useMemo, useState } from "react";

export const SEV_COLOR: Record<string, string> = { critical: "var(--critical)", high: "var(--serious)", medium: "var(--warning)", low: "#6f6f6f" };
export const ENV_COLOR: Record<string, string> = {
  production: "var(--s1)", uat: "var(--s2)", qa: "var(--s3)", development: "var(--s4)", testing: "var(--s5)", sandbox: "var(--s7)", other: "#6f6f6f",
};
export const CAT_COLOR: Record<string, string> = {
  cdn: "var(--s1)", cloud: "var(--s2)", analytics: "var(--s3)", payments: "var(--s4)", crm: "var(--s5)", identity: "var(--s6)", email: "var(--s7)",
  dns: "var(--s8)", hr: "#b0b0b0", other: "#6f6f6f",
};
export const RISK_PARTS = [
  { k: "exploitability", label: "Exploitability", c: "var(--s2)" },
  { k: "exposure", label: "Exposure", c: "var(--s7)" },
  { k: "criticality", label: "Criticality", c: "var(--s1)" },
  { k: "blast_radius", label: "Blast radius", c: "var(--s3)" },
];

export const Sev = ({ s }: { s: string }) => <span className={`sev ${s}`}>{s}</span>;
export const Band = ({ b }: { b: string }) => <span className={`band ${b}`}>{b}</span>;
export const Env = ({ e }: { e: string }) => (
  <span className="env" style={{ color: ENV_COLOR[e] || "#9c9c9c" }}>{(e || "other").toUpperCase()}</span>
);
export const Src = ({ s }: { s?: string }) => {
  if (!s) return null;
  const ai = s.startsWith("gemini");
  return <span className={`tag ${ai ? "ai" : "base"}`} title={ai ? "Calibrated decision from Gemini Decisions API" : "Deterministic rule baseline"}>{ai ? "◆ " + s : s}</span>;
};

export function Prob({ p, title }: { p?: number | null; title?: string }) {
  if (p === undefined || p === null || isNaN(p)) return <span className="dim">–</span>;
  const c = p >= 0.7 ? "var(--critical)" : p >= 0.3 ? "var(--warning)" : "#6f6f6f";
  return (
    <span className="prob" title={title || `p = ${p.toFixed(3)} (confirm ≥ 0.70, suppress < 0.30)`}>
      <span className="track">
        <span className="fill" style={{ width: `${Math.max(2, p * 100)}%`, background: c }} />
        <span className="tick" style={{ left: "30%" }} /><span className="tick" style={{ left: "70%" }} />
      </span>
      {p.toFixed(2)}
    </span>
  );
}

export function RiskBar({ b }: { b: any }) {
  const [tip, setTip] = useState<any>(null);
  if (!b) return null;
  const total = RISK_PARTS.reduce((s, p) => s + (b[p.k] || 0), 0) || 1;
  return (
    <span className="rbar" onMouseLeave={() => setTip(null)}>
      {RISK_PARTS.map((p) => (
        <span key={p.k} style={{ width: `${(100 * (b[p.k] || 0)) / total}%`, background: p.c }}
          onMouseMove={(e) => setTip({ x: e.clientX, y: e.clientY, t: `${p.label}: +${b[p.k]}` })} />
      ))}
      {tip && <div className="tip" style={{ left: tip.x + 12, top: tip.y + 12 }}>{tip.t}{b.multiplier > 1 ? ` · ×${b.multiplier} (${(b.multipliers || []).join(", ")})` : ""}</div>}
    </span>
  );
}

export const RiskLegend = () => (
  <div className="legend">{RISK_PARTS.map((p) => <span key={p.k}><i style={{ background: p.c }} />{p.label}</span>)}</div>
);

export function Kpi({ v, l, h, onClick }: { v: any; l: string; h?: string; onClick?: () => void }) {
  return (
    <div className={`kpi ${onClick ? "click" : ""}`} onClick={onClick}>
      <div className="v">{v ?? "–"}</div><div className="l">{l}</div>{h && <div className="h">{h}</div>}
    </div>
  );
}

export function Card({ title, sub, children, right }: { title: string; sub?: string; children: React.ReactNode; right?: React.ReactNode }) {
  return (
    <div className="card">
      <h3><span>{title}{sub && <span className="sub"> · {sub}</span>}</span>{right}</h3>
      {children}
    </div>
  );
}

/** Horizontal bar list with per-bar hover tooltip and direct value labels (one series, no legend). */
export function BarList({ data, color, fmt, onClick, max }: {
  data: { label: string; value: number; color?: string; hint?: string }[]; color?: string; fmt?: (v: number) => string;
  onClick?: (label: string) => void; max?: number;
}) {
  const [tip, setTip] = useState<any>(null);
  const m = max || Math.max(1, ...data.map((d) => d.value));
  return (
    <div className="bars" onMouseLeave={() => setTip(null)}>
      {data.map((d) => (
        <div className="b" key={d.label} style={{ cursor: onClick ? "pointer" : "default" }} onClick={() => onClick?.(d.label)}
          onMouseMove={(e) => setTip({ x: e.clientX, y: e.clientY, t: `${d.label}: ${fmt ? fmt(d.value) : d.value}${d.hint ? " — " + d.hint : ""}` })}>
          <span className="lbl" title={d.label}>{d.label}</span>
          <span className="trk"><span style={{ width: `${(100 * d.value) / m}%`, background: d.color || color || "var(--s1)" }} /></span>
          <span className="val">{fmt ? fmt(d.value) : d.value}</span>
        </div>
      ))}
      {tip && <div className="tip" style={{ left: tip.x + 12, top: tip.y + 12 }}>{tip.t}</div>}
    </div>
  );
}

export function Evidence({ items }: { items?: any[] }) {
  if (!items || !items.length) return <div className="dim small">No evidence recorded.</div>;
  return <>{items.map((e, i) => (
    <div className="ev" key={i}>
      <div className="src">{e.source || e.type || e.asset || "evidence"}</div>
      <div className="x">{e.excerpt ?? JSON.stringify(e)}</div>
    </div>
  ))}</>;
}

export function Drawer({ open, onClose, children }: { open: boolean; onClose: () => void; children: React.ReactNode }) {
  if (!open) return null;
  return (
    <>
      <div className="drawer-bg" onClick={onClose} />
      <div className="drawer">
        <div style={{ display: "flex", justifyContent: "flex-end" }}><button className="btn" onClick={onClose}>Close ✕</button></div>
        {children}
      </div>
    </>
  );
}

export type Col<T> = { k: string; label: string; render?: (r: T) => React.ReactNode; sort?: (r: T) => any; width?: number | string };

/** Searchable, sortable table. Filters are rendered by the caller in the toolbar slot. */
export function Table<T extends Record<string, any>>({ rows, cols, onRow, search, toolbar, limit = 500, initialSort }: {
  rows: T[]; cols: Col<T>[]; onRow?: (r: T) => void; search?: (r: T) => string; toolbar?: React.ReactNode; limit?: number;
  initialSort?: { k: string; dir: 1 | -1 };
}) {
  const [q, setQ] = useState("");
  const [sort, setSort] = useState<{ k: string; dir: 1 | -1 } | null>(initialSort || null);
  const view = useMemo(() => {
    let r = rows;
    if (q && search) { const ql = q.toLowerCase(); r = r.filter((x) => search(x).toLowerCase().includes(ql)); }
    if (sort) {
      const c = cols.find((c) => c.k === sort.k);
      const f = c?.sort || ((x: T) => x[sort.k]);
      r = [...r].sort((a, b) => { const A = f(a), B = f(b); return (A > B ? 1 : A < B ? -1 : 0) * sort.dir; });
    }
    return r;
  }, [rows, q, sort, cols, search]);
  return (
    <div>
      <div className="toolbar">
        {search && <input className="search" placeholder="Search…" value={q} onChange={(e) => setQ(e.target.value)} />}
        {toolbar}
        <span className="dim small" style={{ marginLeft: "auto" }}>{view.length} of {rows.length}{view.length > limit ? ` (showing ${limit})` : ""}</span>
      </div>
      <div className="tablewrap">
        <table className="t">
          <thead><tr>{cols.map((c) => (
            <th key={c.k} style={{ width: c.width }} onClick={() => setSort((s) => ({ k: c.k, dir: s?.k === c.k ? (-s.dir as 1 | -1) : -1 }))}>
              {c.label}{sort?.k === c.k ? (sort.dir === 1 ? " ▲" : " ▼") : ""}
            </th>))}</tr></thead>
          <tbody>
            {view.slice(0, limit).map((r, i) => (
              <tr key={i} className={onRow ? "row" : ""} onClick={() => onRow?.(r)}>
                {cols.map((c) => <td key={c.k}>{c.render ? c.render(r) : String(r[c.k] ?? "")}</td>)}
              </tr>
            ))}
          </tbody>
        </table>
        {!view.length && <div className="dim" style={{ padding: 20 }}>Nothing to show.</div>}
      </div>
    </div>
  );
}

export function KV({ data }: { data: [string, React.ReactNode][] }) {
  return <div className="kv">{data.filter(([, v]) => v !== undefined && v !== null && v !== "").map(([k, v]) => (
    <React.Fragment key={k}><div className="k">{k}</div><div className="v">{v}</div></React.Fragment>
  ))}</div>;
}

export const fmtTime = (s?: string) => (s ? s.replace("T", " ").replace("Z", " UTC").slice(0, 23) : "–");
