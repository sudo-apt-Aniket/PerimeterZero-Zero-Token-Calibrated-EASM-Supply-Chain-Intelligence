// Loads the scan snapshot: live API first (python -m pz serve), else the bundled demo snapshot (GitHub Pages).
export type Snap = any;

export async function loadSnapshot(): Promise<{ snap: Snap; live: boolean }> {
  try {
    const r = await fetch("/api/snapshot", { cache: "no-store" });
    if (r.ok && (r.headers.get("content-type") || "").includes("json")) {
      return { snap: await r.json(), live: true };
    }
  } catch { /* fall through to demo */ }
  const r = await fetch("./data/snapshot.json", { cache: "no-store" });
  if (!r.ok) throw new Error("No snapshot available. Run a scan (python -m pz scan) and export it.");
  return { snap: await r.json(), live: false };
}

export async function api(path: string, method = "GET") {
  const r = await fetch(path, { method });
  return r.json();
}
