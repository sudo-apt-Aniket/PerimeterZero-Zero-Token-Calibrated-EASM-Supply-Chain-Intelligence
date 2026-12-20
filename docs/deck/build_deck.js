// Builds docs/PerimeterZero_Deck.pptx from the latest scan snapshot + dashboard screenshots.
// usage: node build_deck.js <snapshot.json> <out.pptx> [screenshotDir]
const fs = require("fs");
const path = require("path");
const pptxgen = require("pptxgenjs");

const [, , SNAP, OUT, SHOTS] = process.argv;
const s = JSON.parse(fs.readFileSync(SNAP, "utf8"));
const m = s.summary, ev = s.evaluation, tri = ev.cve_triage, g = s.guardrails, de = s.meta.decision_engine;

const BG = "0F1729", CARD = "1B2438", CARD2 = "243049", INK = "F1F5F9", MUTED = "A7B3C6", DIM = "6B7A90";
const AMBER = "F5A524", PURPLE = "7C4DDB", CYAN = "38BDF8", RED = "E5484D", GREEN = "2EB67D", ORANGE = "F18A59";

const pres = new pptxgen();
pres.layout = "LAYOUT_WIDE"; // 13.33 x 7.5
pres.title = "PerimeterZero - AU Bank AUreka UC4";
pres.author = "Team Krypton";
pres.theme = { headFontFace: "Calibri", bodyFontFace: "Calibri" };

pres.defineSlideMaster({
  title: "PZ_CONTENT",
  background: { color: BG },
  objects: [
    { text: { text: "PerimeterZero · Team Krypton · AUreka UC4", options: { x: 0.6, y: 7.0, w: 7, h: 0.3, fontSize: 10, color: DIM, fontFace: "Calibri" } } },
  ],
  slideNumber: { x: 12.3, y: 7.0, w: 0.5, h: 0.3, fontSize: 10, color: DIM },
});
pres.defineSlideMaster({ title: "PZ_DARK", background: { color: "0A1020" } });

const T = (slide, text, opts) => slide.addText(text, { isTextBox: true, fontFace: "Calibri", color: INK, margin: 0, ...opts });
function header(slide, kicker, title) {
  T(slide, kicker.toUpperCase(), { x: 0.6, y: 0.4, w: 12, h: 0.3, fontSize: 12, bold: true, color: AMBER, charSpacing: 2 });
  T(slide, title, { x: 0.6, y: 0.72, w: 12.1, h: 0.85, fontSize: 32, bold: true });
}
function card(slide, x, y, w, h, fill = CARD) {
  slide.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w, h, fill: { color: fill }, line: { color: fill }, rectRadius: 0.12 });
}
function stat(slide, x, y, w, value, label, color = INK, sub = "") {
  card(slide, x, y, w, 1.45);
  T(slide, String(value), { x: x + 0.25, y: y + 0.18, w: w - 0.5, h: 0.7, fontSize: 36, bold: true, color });
  T(slide, label, { x: x + 0.25, y: y + 0.88, w: w - 0.5, h: 0.3, fontSize: 13, color: MUTED });
  if (sub) T(slide, sub, { x: x + 0.25, y: y + 1.12, w: w - 0.5, h: 0.25, fontSize: 10.5, color: DIM });
}
function bullets(slide, items, x, y, w, h, size = 15) {
  slide.addText(items.map((t, i) => ({ text: t, options: { bullet: true, breakLine: i < items.length - 1 } })),
    { isTextBox: true, x, y, w, h, fontSize: size, color: INK, fontFace: "Calibri", paraSpaceAfter: 6, valign: "top", margin: 0.05 });
}
const shot = (name) => (SHOTS && fs.existsSync(path.join(SHOTS, name)) ? path.join(SHOTS, name) : null);
const fmt = (n) => (n == null ? "–" : Number(n).toLocaleString("en-IN"));

// 1 — Title
{
  const sl = pres.addSlide({ masterName: "PZ_DARK" });
  T(sl, "AUREKA: HACKATHON BY AU BANK · USE CASE 4", { x: 0.7, y: 0.6, w: 9, h: 0.35, fontSize: 13, bold: true, color: AMBER, charSpacing: 2 });
  T(sl, "PerimeterZero", { x: 0.7, y: 1.4, w: 9, h: 1.1, fontSize: 60, bold: true });
  T(sl, "Zero-token calibrated External Attack Surface & Supply-Chain Intelligence", { x: 0.7, y: 2.55, w: 8.6, h: 0.9, fontSize: 24, color: MUTED });
  T(sl, `Built and run against AU Bank's real perimeter: ${fmt(m.assets_total)} assets discovered, ${fmt(m.apis)} API endpoints, ${fmt(m.vendors)} third parties, every finding evidence-backed.`,
    { x: 0.7, y: 3.6, w: 8.4, h: 0.9, fontSize: 16, color: INK });
  card(sl, 9.7, 1.3, 3.0, 3.6, CARD);
  T(sl, "TEAM KRYPTON", { x: 9.95, y: 1.5, w: 2.6, h: 0.3, fontSize: 12, bold: true, color: AMBER });
  T(sl, "KJ Somaiya College of Engineering", { x: 9.95, y: 1.85, w: 2.6, h: 0.6, fontSize: 14, color: CYAN });
  T(sl, "Lead architect & presenter", { x: 9.95, y: 2.6, w: 2.6, h: 0.3, fontSize: 11, color: DIM });
  T(sl, "Aniket Dakhole", { x: 9.95, y: 2.88, w: 2.6, h: 0.4, fontSize: 18, bold: true });
  T(sl, "PASSIVE-FIRST · AUTHORISED · AUDITED", { x: 9.95, y: 4.3, w: 2.6, h: 0.4, fontSize: 10.5, bold: true, color: PURPLE });
  const chips = [["3-tier", "AI funnel"], ["0", "output tokens per decision"], ["11", "guardrails enforced"], ["100%", "findings with evidence"]];
  chips.forEach(([v, l], i) => { card(sl, 0.7 + i * 3.05, 5.3, 2.85, 1.3); T(sl, v, { x: 0.95 + i * 3.05, y: 5.45, w: 2.4, h: 0.6, fontSize: 30, bold: true, color: [AMBER, PURPLE, CYAN, GREEN][i] }); T(sl, l, { x: 0.95 + i * 3.05, y: 6.05, w: 2.5, h: 0.4, fontSize: 12.5, color: MUTED }); });
  sl.addNotes("PerimeterZero: an EASM and supply-chain intelligence platform, built and executed against AU Bank's real internet perimeter under strict guardrails.");
}

// 2 — Problem
{
  const sl = pres.addSlide({ masterName: "PZ_CONTENT" });
  header(sl, "01 · The mandate", "Five questions a bank must answer continuously");
  const qs = [["What is exposed?", "Domains, subdomains, shadow & non-prod hosts, IPs, TLS, ports"], ["What do we depend on?", "CDN/WAF, cloud, payments, CRM, analytics, email, identity"],
    ["What is vulnerable?", "Fingerprints → CPE → NVD + EPSS + CISA KEV, judged for real applicability"], ["What has changed?", "Bitemporal scan-to-scan diff + Certificate Transparency timeline"],
    ["Where is the greatest risk?", "Explainable 0–100 score and supply-chain attack paths"]];
  qs.forEach(([q, d], i) => {
    const x = 0.6 + i * 2.47;
    card(sl, x, 1.9, 2.3, 3.6);
    T(sl, `0${i + 1}`, { x: x + 0.22, y: 2.1, w: 1, h: 0.4, fontSize: 18, bold: true, color: AMBER });
    T(sl, q, { x: x + 0.22, y: 2.55, w: 1.95, h: 0.9, fontSize: 18, bold: true });
    T(sl, d, { x: x + 0.22, y: 3.5, w: 1.9, h: 1.8, fontSize: 13, color: MUTED, valign: "top" });
  });
  card(sl, 0.6, 5.8, 12.1, 0.95, CARD2);
  T(sl, "Constraint from the brief: only authorised targets, passive-first, throttled, no DoS / credential attacks / exploitation, and no bank data handed to AI providers.",
    { x: 0.85, y: 5.9, w: 11.6, h: 0.75, fontSize: 14, color: INK, valign: "middle" });
}

// 3 — Architecture
{
  const sl = pres.addSlide({ masterName: "PZ_CONTENT" });
  header(sl, "02 · Architecture", "Deterministic → calibrated decisions → selective GenAI");
  const tiers = [
    ["TIER 1 · 0 LLM TOKENS", "Deterministic collectors", ["CT logs (crt.sh / CertSpotter), public-resolver DNS, CNAME chains", "RDAP, RIPEstat ASN, Wayback CDX", "Light active, in-scope only: HTTP/TLS, favicon mmh3, API-doc paths, JS bundles", "NVD (CPE ranges) · FIRST EPSS · CISA KEV"], CYAN],
    ["TIER 2 · 0 OUTPUT TOKENS", "Gemini Decisions API", ["gemini-decision-2: ONE batched call per asset", "noul: belongs_to_au, is_shadow, exposed_admin, cve_*_applies", "choice: 7-class environment, vendor category", "score: criticality, blast radius → Confirm ≥0.70 · Verify · Suppress <0.30"], PURPLE],
    ["TIER 3 · SELECTIVE", "gemini-4-hydrogen synthesis", ["Only novel JS bundles + confirmed findings", "Undocumented REST/SOAP/GraphQL route extraction", "Every route must literally exist in the bundle", "Plain-language SOC briefs"], AMBER],
  ];
  tiers.forEach(([k, t, b, c], i) => {
    const x = 0.6 + i * 4.1;
    card(sl, x, 1.85, 3.8, 3.9);
    T(sl, k, { x: x + 0.25, y: 2.0, w: 3.4, h: 0.3, fontSize: 11.5, bold: true, color: c });
    T(sl, t, { x: x + 0.25, y: 2.32, w: 3.4, h: 0.5, fontSize: 20, bold: true });
    bullets(sl, b, x + 0.2, 2.95, 3.45, 2.7, 13);
    if (i < 2) T(sl, "→", { x: x + 3.82, y: 3.4, w: 0.3, h: 0.5, fontSize: 26, color: AMBER, bold: true });
  });
  card(sl, 0.6, 5.95, 12.1, 0.8, PURPLE);
  T(sl, "Guardrail choke-point wraps every packet (scope · SSRF · rate governor · GET/HEAD · kill switch · hash-chained audit). State-hash caching + `--reuse` re-runs all AI with zero new packets to the bank.",
    { x: 0.85, y: 6.0, w: 11.6, h: 0.7, fontSize: 13.5, color: "FFFFFF", valign: "middle" });
}

// 4 — Real results
{
  const sl = pres.addSlide({ masterName: "PZ_CONTENT" });
  header(sl, "03 · Real scan results", `AU Bank's external attack surface, scan #${s.meta.scan_id}`);
  const st = [[fmt(m.assets_total), "assets discovered", CYAN, `${fmt(m.assets_live)} live web · ${fmt(m.assets_historical)} historical`],
    [fmt(m.apis), "API endpoints", PURPLE, `${fmt(m.apis_undocumented)} undocumented`], [fmt(m.vendors), "third parties mapped", AMBER, "from AU-side evidence only"],
    [fmt(m.shadow_assets), "shadow candidates", ORANGE, `${fmt(m.nonprod_exposed)} exposed non-prod`],
    [fmt(m.findings), "active findings", RED, Object.entries(m.findings_by_severity || {}).map(([k, v]) => `${v} ${k}`).join(" · ")],
    [tri.analyst_queue_reduction_pct != null ? `${tri.analyst_queue_reduction_pct}%` : "–", "raw CVE matches ruled out", GREEN, `${fmt(tri.naive_cpe_matches)} raw → ${fmt(tri.ai_confirmed)} confirmed · ${fmt(tri.ai_verify)} verify`],
    [fmt(m.ips), "IPs across " + fmt(m.asns) + " ASNs", CYAN, "RIPEstat attribution"], [fmt(m.certs_ct), "CT certificates analysed", PURPLE, "historical + newly issued"]];
  st.forEach(([v, l, c, sub], i) => stat(sl, 0.6 + (i % 4) * 3.05, 1.85 + Math.floor(i / 4) * 1.7, 2.85, v, l, c, sub));
  T(sl, `Collected in ~18 min · ${fmt(g.governor.requests)} requests in total incl. OSINT and AI API calls, peak ${g.governor.peak_rps_1s_window} req/s, ${Object.keys(g.governor.circuit_open_hosts || {}).length} WAF-protected hosts respected by the circuit breaker, ${fmt(g.blocked_count)} requests blocked by policy.`,
    { x: 0.6, y: 5.45, w: 12.1, h: 0.6, fontSize: 14, color: MUTED });
  T(sl, `Decision engine: ${de.model} · ${fmt(de.questions_asked)} calibrated questions · est. AI cost $${de.est_cost_usd}`, { x: 0.6, y: 6.1, w: 12.1, h: 0.4, fontSize: 13, color: DIM });
}

// 5 — Discovery / env / API
{
  const sl = pres.addSlide({ masterName: "PZ_CONTENT" });
  header(sl, "04 · Tasks 1 & 2", "Discovery, attribution, environments and APIs");
  const src = Object.entries(ev.discovery_by_source).sort((a, b) => b[1] - a[1]).slice(0, 6);
  sl.addChart(pres.charts.BAR, [{ name: "Assets", labels: src.map((x) => x[0]), values: src.map((x) => x[1]) }], {
    x: 0.6, y: 1.8, w: 5.9, h: 3.4, barDir: "bar", catAxisOrientation: "maxMin", chartColors: [CYAN], showValue: true, dataLabelPosition: "outEnd", dataLabelColor: INK, dataLabelFontSize: 11,
    catAxisLabelColor: MUTED, valAxisLabelColor: MUTED, catAxisLabelFontSize: 11, valAxisHidden: true, valGridLine: { style: "none" }, catGridLine: { style: "none" },
    showTitle: true, title: "Assets found per source", titleColor: INK, titleFontSize: 13, showLegend: false, catAxisLabelFontFace: "Calibri", titleFontFace: "Calibri",
  });
  const envs = Object.entries(m.environments || {}).sort((a, b) => b[1] - a[1]);
  sl.addChart(pres.charts.BAR, [{ name: "Live assets", labels: envs.map((x) => x[0]), values: envs.map((x) => x[1]) }], {
    x: 6.8, y: 1.8, w: 5.9, h: 3.4, barDir: "bar", catAxisOrientation: "maxMin", chartColors: [PURPLE], showValue: true, dataLabelPosition: "outEnd", dataLabelColor: INK, dataLabelFontSize: 11,
    catAxisLabelColor: MUTED, valAxisHidden: true, valGridLine: { style: "none" }, catGridLine: { style: "none" }, catAxisLabelFontSize: 11,
    showTitle: true, title: "Live assets by AI-classified environment", titleColor: INK, titleFontSize: 13, showLegend: false, catAxisLabelFontFace: "Calibri", titleFontFace: "Calibri",
  });
  bullets(sl, [
    `Attribution: each asset gets calibrated P(belongs to AU) from TLS org/SANs, CNAME, ASN holder, analytics IDs; ${fmt(m.attribution_candidates)} out-of-scope domains attributed passively, never scanned.`,
    `Environment: 6 classes + other (prod / UAT / QA / dev / testing / sandbox); ${fmt(m.nonprod_exposed)} non-production hosts are reachable from the internet.`,
    `API inventory: OpenAPI/Swagger, GraphQL, OIDC probes + JS route mining + Wayback → ${fmt(m.apis)} endpoints, ${fmt(m.apis_undocumented)} undocumented.`,
  ], 0.6, 5.35, 12.1, 1.5, 13.5);
}

// 6 — CVE gate
{
  const sl = pres.addSlide({ masterName: "PZ_CONTENT" });
  header(sl, "05 · Task 3", "From version matches to applicable, exploitable CVEs");
  const lab = ["Raw CPE matches", "Rule baseline", "Gate: confirmed", "Gate: verify", "Gate: suppressed"];
  const val = [tri.naive_cpe_matches, tri.baseline_confirmed, tri.ai_confirmed, tri.ai_verify, tri.ai_suppressed].map((x) => x || 0);
  sl.addChart(pres.charts.BAR, [{ name: "CVEs", labels: lab, values: val }], {
    x: 0.6, y: 1.8, w: 6.2, h: 4.4, barDir: "bar", catAxisOrientation: "maxMin", chartColors: ["6B7A90", PURPLE, RED, AMBER, "3B465C"], showValue: true, dataLabelPosition: "outEnd", dataLabelColor: INK,
    dataLabelFontSize: 12, catAxisLabelColor: MUTED, catAxisLabelFontSize: 12, valAxisHidden: true, valGridLine: { style: "none" }, catGridLine: { style: "none" },
    showLegend: false, showTitle: true, title: "CVE triage funnel (this scan)", titleColor: INK, titleFontSize: 13, catAxisLabelFontFace: "Calibri", titleFontFace: "Calibri",
  });
  card(sl, 7.1, 1.8, 5.6, 4.4);
  T(sl, "How applicability is judged", { x: 7.35, y: 1.95, w: 5.1, h: 0.4, fontSize: 18, bold: true });
  bullets(sl, [
    "Fingerprints carry product, version, evidence string and confidence; normalised to CPE 2.3",
    "NVD virtualMatchString resolves affected version ranges server-side",
    "Each CVE becomes a noul question with its CVSS vector, description, version precision and exposure context (WAF, open ports, client- vs server-side)",
    "Calibrated P(applies) → Confirmed / Analyst-verify / Suppressed; suppressed stays auditable",
    "EPSS + KEV feed exploitability; KEV adds a ×1.25 risk multiplier",
  ], 7.3, 2.45, 5.2, 3.6, 13.5);
}

// 7 — Supply chain
{
  const sl = pres.addSlide({ masterName: "PZ_CONTENT" });
  header(sl, "06 · Task 4", "Third-party dependencies and supply-chain attack paths");
  const top = s.vendors.slice(0, 8);
  sl.addChart(pres.charts.BAR, [{ name: "AU assets using vendor", labels: top.map((v) => v.name.slice(0, 26)), values: top.map((v) => v.usage_count) }], {
    x: 0.6, y: 1.8, w: 5.4, h: 4.6, barDir: "bar", catAxisOrientation: "maxMin", chartColors: [AMBER], showValue: true, dataLabelPosition: "outEnd", dataLabelColor: INK, dataLabelFontSize: 11,
    catAxisLabelColor: MUTED, catAxisLabelFontSize: 11, valAxisHidden: true, valGridLine: { style: "none" }, catGridLine: { style: "none" }, showLegend: false,
    showTitle: true, title: "Most depended-upon third parties", titleColor: INK, titleFontSize: 13, catAxisLabelFontFace: "Calibri", titleFontFace: "Calibri",
  });
  const ps = [...s.paths].sort((a, b) => (b.confidence || 0) - (a.confidence || 0)).slice(0, 4);
  ps.forEach((p, i) => {
    const y = 1.8 + i * 1.17;
    card(sl, 6.3, y, 6.4, 1.05);
    T(sl, `${(p.severity || "").toUpperCase()} · conf ${(p.confidence || 0).toFixed(2)}`, { x: 6.5, y: y + 0.1, w: 6, h: 0.25, fontSize: 10.5, bold: true, color: p.severity === "critical" ? RED : ORANGE });
    T(sl, p.title.replace(/\s*\(.*\)\s*$/, ""), { x: 6.5, y: y + 0.36, w: 6.05, h: 0.62, fontSize: 13, valign: "top" });
  });
  if (!ps.length) T(sl, "No attack paths in this scan.", { x: 6.4, y: 2, w: 6, h: 0.5, fontSize: 14, color: MUTED });
  T(sl, "Path types: dangling-CNAME takeover · unpinned third-party JS on login pages · CDN/IdP concentration · exposed non-prod · multi-tenant shared certificates · email spoofing · undocumented API surface",
    { x: 0.6, y: 6.5, w: 12.1, h: 0.4, fontSize: 12, color: DIM });
}

// 8 — Risk + drift
{
  const sl = pres.addSlide({ masterName: "PZ_CONTENT" });
  header(sl, "07 · Task 5", "Explainable risk and continuous drift monitoring");
  const f = s.findings.find((x) => x.band !== "suppressed") || s.findings[0];
  card(sl, 0.6, 1.8, 5.9, 4.6);
  T(sl, "Decomposed risk (top finding)", { x: 0.85, y: 1.95, w: 5.4, h: 0.35, fontSize: 13, bold: true, color: AMBER });
  T(sl, `${f ? f.risk : "–"}`, { x: 0.85, y: 2.3, w: 2, h: 0.9, fontSize: 54, bold: true });
  T(sl, "/ 100", { x: 2.6, y: 2.75, w: 1.2, h: 0.4, fontSize: 16, color: MUTED });
  T(sl, f ? f.title.slice(0, 90) : "", { x: 0.85, y: 3.25, w: 5.4, h: 0.6, fontSize: 12.5, color: MUTED });
  const parts = [["Exploitability · 30%", "exploitability", AMBER], ["Exposure · 25%", "exposure", PURPLE], ["Criticality · 25%", "criticality", CYAN], ["Blast radius · 20%", "blast_radius", "8894AA"]];
  parts.forEach(([l, k, c], i) => {
    const y = 3.95 + i * 0.62, v = f ? f.breakdown[k] : 0;
    T(sl, l, { x: 0.85, y, w: 3.4, h: 0.3, fontSize: 12.5 });
    T(sl, `+${v}`, { x: 5.4, y, w: 0.8, h: 0.3, fontSize: 12.5, bold: true, color: c, align: "right" });
    sl.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 0.85, y: y + 0.32, w: 5.35, h: 0.12, fill: { color: CARD2 }, line: { color: CARD2 }, rectRadius: 0.05 });
    sl.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 0.85, y: y + 0.32, w: Math.max(0.08, 5.35 * Math.min(1, v / 30)), h: 0.12, fill: { color: c }, line: { color: c }, rectRadius: 0.05 });
  });
  card(sl, 6.8, 1.8, 5.9, 4.6);
  T(sl, "What changed? (drift feed)", { x: 7.05, y: 1.95, w: 5.4, h: 0.35, fontSize: 13, bold: true, color: CYAN });
  const allc = s.drift.changes || [], seenT = new Set(), pick = [];
  allc.forEach((c) => { if (!seenT.has(c.title)) { seenT.add(c.title); pick.push(c); } });
  allc.forEach((c) => { if (pick.length < 6 && !pick.includes(c)) pick.push(c); });
  pick.slice(0, 6).forEach((c, i) => {
    const y = 2.4 + i * 0.7;
    T(sl, c.title, { x: 7.05, y, w: 4.3, h: 0.3, fontSize: 13, bold: true });
    T(sl, `${c.risk_delta > 0 ? "+" : ""}${c.risk_delta}`, { x: 11.4, y, w: 1.1, h: 0.3, fontSize: 13, bold: true, color: c.risk_delta > 10 ? RED : AMBER, align: "right" });
    T(sl, String(c.entity || "").slice(0, 70), { x: 7.05, y: y + 0.3, w: 5.4, h: 0.3, fontSize: 11, color: DIM });
  });
  T(sl, "Bitemporal store writes a new version only when an entity's state-hash changes (O(Δ)); KEV/EPSS changes re-trigger scoring.", { x: 0.6, y: 6.55, w: 12.1, h: 0.35, fontSize: 11.5, color: DIM });
}

// 9 — Dashboard screenshots
{
  const sl = pres.addSlide({ masterName: "PZ_CONTENT" });
  header(sl, "08 · Task 6", "Single pane: inventories, graph, evidence on every finding");
  const a = shot("overview.jpg"), b = shot("graph.jpg");
  if (a) sl.addImage({ path: a, x: 0.6, y: 1.8, w: 6.0, h: 3.6, sizing: { type: "contain", w: 6.0, h: 3.6 } }); else card(sl, 0.6, 1.8, 6.0, 3.6, CARD2);
  if (b) sl.addImage({ path: b, x: 6.75, y: 1.8, w: 6.0, h: 3.6, sizing: { type: "contain", w: 6.0, h: 3.6 } }); else card(sl, 6.75, 1.8, 6.0, 3.6, CARD2);
  T(sl, "Executive overview", { x: 0.6, y: 5.5, w: 6, h: 0.3, fontSize: 12, color: MUTED });
  T(sl, "Interactive attack-surface graph", { x: 6.75, y: 5.5, w: 6, h: 0.3, fontSize: 12, color: MUTED });
  T(sl, "Six inventories (assets, APIs, infrastructure, vulnerabilities, third parties, shadow) · risk leaderboard · attack paths · drift · guardrails & audit · evaluation. Live mode via FastAPI, static demo mode on GitHub Pages.",
    { x: 0.6, y: 5.95, w: 12.1, h: 0.7, fontSize: 13.5 });
}

// 10 — Guardrails
{
  const sl = pres.addSlide({ masterName: "PZ_CONTENT" });
  header(sl, "09 · Guardrails", "Safety is a module, not a footnote");
  const pol = g.policies.concat([{ id: "G11", name: "Zero-packet re-analysis", detail: "--reuse re-runs every AI decision on stored evidence" }]);
  pol.slice(0, 12).forEach((p, i) => {
    const x = 0.6 + (i % 3) * 4.1, y = 1.8 + Math.floor(i / 3) * 1.18;
    card(sl, x, y, 3.9, 1.05);
    T(sl, p.id, { x: x + 0.2, y: y + 0.12, w: 0.7, h: 0.35, fontSize: 15, bold: true, color: GREEN });
    T(sl, p.name, { x: x + 0.85, y: y + 0.12, w: 2.95, h: 0.35, fontSize: 13.5, bold: true });
    T(sl, p.detail.slice(0, 118), { x: x + 0.2, y: y + 0.5, w: 3.55, h: 0.5, fontSize: 10.5, color: MUTED, valign: "top" });
  });
  T(sl, `This scan: ${fmt(g.governor.requests)} requests · peak ${g.governor.peak_rps_1s_window} req/s · ${fmt(g.blocked_count)} blocked by policy · ${Object.keys(g.governor.circuit_open_hosts || {}).length} hosts paused by circuit breaker · audit chain ${g.audit_verify.ok ? "intact" : "BROKEN"} (${fmt(g.audit_verify.entries)} entries)`,
    { x: 0.6, y: 6.55, w: 12.1, h: 0.35, fontSize: 12, color: AMBER });
}

// 11 — AI design + evaluation
{
  const sl = pres.addSlide({ masterName: "PZ_CONTENT" });
  header(sl, "10 · AI/ML innovation", "Calibrated probabilities instead of free-text guesses");
  const cols = [
    ["Why a decision model", ["Probabilities, not prose: no JSON parsing errors, no hallucinated verdicts", "Up to 1,000 questions share one evidence input → one call per asset", "$0.10 / 1M input tokens, 0 output tokens", "Confidence bands route uncertainty to analysts instead of hiding it"], PURPLE],
    ["Honest by construction", ["Every decision labelled with its source (gemini-decision-2 or rule baseline)", "Rule baseline is both the no-key fallback and the benchmark", "Disagreements surfaced for analyst labelling", "labels.csv hook computes accuracy vs ground truth"], CYAN],
    ["Privacy for a bank", ["Only public OSINT leaves the box, after redaction", "Third-party JS framed as untrusted data", "GenAI extraction validated against source text", "No training on bank data; nothing is fine-tuned"], AMBER],
  ];
  cols.forEach(([t, b, c], i) => {
    const x = 0.6 + i * 4.1;
    card(sl, x, 1.8, 3.9, 3.3);
    T(sl, t, { x: x + 0.25, y: 1.95, w: 3.4, h: 0.4, fontSize: 18, bold: true, color: c });
    bullets(sl, b, x + 0.2, 2.5, 3.5, 2.5, 13);
  });
  const ab = ev.ai_vs_baseline;
  const aiOn = !String(de.model).startsWith("rule-baseline");
  stat(sl, 0.6, 5.35, 3.9, `${ev.evidence_coverage_pct}%`, "findings with evidence", GREEN);
  if (aiOn) stat(sl, 4.7, 5.35, 3.9, fmt(de.questions_asked), "calibrated questions answered", PURPLE, `${fmt(de.calls)} batched calls`);
  else stat(sl, 4.7, 5.35, 3.9, "0", "new packets to re-run all AI", PURPLE, "python -m pz scan --reuse");
  stat(sl, 8.8, 5.35, 3.9, `$${de.est_cost_usd}`, "AI cost for this full scan", AMBER);
}

// 12 — Criteria
{
  const sl = pres.addSlide({ masterName: "PZ_CONTENT" });
  header(sl, "11 · Evaluation alignment", "Every UC4 criterion maps to working code");
  const rows = [["External asset discovery", "15%", "CT + DNS + Wayback + wordlist + SAN pivots", "collectors/discovery.py"],
    ["Asset attribution", "10%", "belongs_to_au noul + out-of-scope candidates", "ai/decisions.py"], ["Website / API inventory", "10%", "doc probes + JS mining + Wayback", "engine/analysis.py"],
    ["Environment classification", "5%", "7-way choice question + baseline", "ai/decisions.py"], ["Technology & version detection", "10%", "51 fingerprints + 127 vendor domains, evidence, CPE", "intel/tech.py"],
    ["CVE mapping accuracy", "10%", "NVD ranges + EPSS + KEV + applicability gate", "intel/vulns.py"], ["Third-party discovery", "10%", "DNS/HTML/CSP/TXT evidence, 10 categories", "engine/analysis.py"],
    ["Risk prioritisation", "10%", "decomposed 0–100 score with multipliers", "engine/analysis.py"], ["AI/ML innovation", "10%", "Decisions API gate + selective GenAI", "ai/*"],
    ["Continuous monitoring", "5%", "bitemporal store, drift feed, scheduler/API", "store.py"], ["Dashboard & visualisation", "5%", "13 views, Cytoscape graph, evidence drawers", "frontend/"]];
  sl.addTable([[{ text: "Criterion", options: { bold: true, color: AMBER } }, { text: "Weight", options: { bold: true, color: AMBER } }, { text: "How PerimeterZero delivers it", options: { bold: true, color: AMBER } }, { text: "Where", options: { bold: true, color: AMBER } }],
    ...rows.map((r) => r.map((c, j) => ({ text: c, options: { color: j === 3 ? CYAN : INK, fontFace: j === 3 ? "Courier New" : "Calibri" } })))],
  { x: 0.6, y: 1.75, w: 12.1, colW: [3.1, 1.0, 5.3, 2.7], fontSize: 12, fill: { color: CARD }, border: { type: "solid", color: BG, pt: 2 }, rowH: 0.4, fontFace: "Calibri", color: INK });
}

// 13 — Roadmap
{
  const sl = pres.addSlide({ masterName: "PZ_CONTENT" });
  header(sl, "12 · Roadmap", "Built today, and what comes next");
  const done = ["Working platform: CLI, API, dashboard, Docker", "Real throttled scan of AU Bank scope", "Gemini Decisions gate + rule baseline", "11 guardrails, hash-chained audit"];
  const next = ["Lawful dark-web / leak-site monitoring with provenance (IOC enrichment)", "AU Bank MCP server: analysts ask \"what changed on prod since Monday?\" over the inventory, read-only, guardrailed",
    "Scheduled continuous runs on AWS (Lambda/Fargate, ap-south-1) + SIEM/SOAR/ITSM webhooks", "RBAC, ownership workflows, labelled-set threshold calibration per question"];
  card(sl, 0.6, 1.8, 5.9, 4.8); card(sl, 6.8, 1.8, 5.9, 4.8);
  T(sl, "Delivered", { x: 0.85, y: 1.95, w: 5.4, h: 0.4, fontSize: 20, bold: true, color: GREEN });
  T(sl, "Next (future scope)", { x: 7.05, y: 1.95, w: 5.4, h: 0.4, fontSize: 20, bold: true, color: AMBER });
  bullets(sl, done, 0.8, 2.55, 5.5, 3.9, 15);
  bullets(sl, next, 7.0, 2.55, 5.5, 3.9, 15);
}

// 14 — Close
{
  const sl = pres.addSlide({ masterName: "PZ_DARK" });
  T(sl, "Thank you", { x: 0.7, y: 1.6, w: 12, h: 1.0, fontSize: 54, bold: true });
  T(sl, "PerimeterZero · Team Krypton · KJ Somaiya College of Engineering", { x: 0.7, y: 2.7, w: 12, h: 0.5, fontSize: 20, color: MUTED });
  card(sl, 0.7, 3.7, 11.9, 2.2);
  T(sl, "Repository", { x: 1.0, y: 3.9, w: 3, h: 0.35, fontSize: 13, color: AMBER, bold: true });
  T(sl, "github.com/sudo-apt-Aniket/PerimeterZero-Zero-Token-Calibrated-EASM-Supply-Chain-Intelligence", { x: 1.0, y: 4.25, w: 11.3, h: 0.4, fontSize: 15, color: CYAN });
  T(sl, "Live demo (static snapshot of a real scan)", { x: 1.0, y: 4.85, w: 6, h: 0.35, fontSize: 13, color: AMBER, bold: true });
  T(sl, "sudo-apt-aniket.github.io/PerimeterZero-Zero-Token-Calibrated-EASM-Supply-Chain-Intelligence", { x: 1.0, y: 5.2, w: 11.3, h: 0.4, fontSize: 15, color: CYAN });
}

pres.writeFile({ fileName: OUT }).then(() => console.log("wrote", OUT));
