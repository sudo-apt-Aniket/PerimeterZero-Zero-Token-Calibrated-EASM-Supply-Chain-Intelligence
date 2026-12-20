"""FastAPI service: snapshot + inventories + scan control + guardrails. Also serves the built dashboard."""
from __future__ import annotations

import asyncio
import json

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import config
from .guardrails import audit
from .guardrails.governor import KILL
from .guardrails.scope import SCOPE
from .store import Store

app = FastAPI(title="PerimeterZero EASM API", version="1.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"], allow_methods=["GET", "POST"],
                   allow_headers=["*"])
_scan_task: asyncio.Task | None = None


def _snap() -> dict:
    s = Store().latest_snapshot()
    if not s:
        demo = config.ROOT / "frontend" / "public" / "data" / "snapshot.json"
        if demo.exists():
            return json.loads(demo.read_text(encoding="utf-8"))
        raise HTTPException(404, "no scan yet - POST /api/scan or run `python -m pz scan`")
    return s


@app.get("/api/health")
def health():
    return {"ok": True, "ai_enabled": config.ai_enabled(), "decision_model": config.DECISION_MODEL, "gen_model": config.GEN_MODEL}


@app.get("/api/snapshot")
def snapshot():
    s = _snap()
    s.setdefault("meta", {})["mode"] = "live"
    return JSONResponse(s)


@app.get("/api/{section}")
def section(section: str):
    s = _snap()
    if section not in s:
        raise HTTPException(404, f"unknown section; one of {sorted(s)}")
    return JSONResponse(s[section])


@app.post("/api/scan")
async def start_scan(max_hosts: int | None = None):
    global _scan_task
    if _scan_task and not _scan_task.done():
        raise HTTPException(409, "scan already running")
    from .engine.pipeline import run_scan
    _scan_task = asyncio.create_task(run_scan(max_hosts=max_hosts))
    audit.AUDIT.write("scan.requested", ",".join(SCOPE.seeds), actor="api")
    return {"started": True}


@app.get("/api/scan/status")
def scan_status():
    from .engine.pipeline import PROGRESS
    return {"running": bool(_scan_task and not _scan_task.done()), "phase": PROGRESS.phase, "detail": PROGRESS.detail,
            "pct": PROGRESS.pct, "log": PROGRESS.log[-40:], "kill_switch": KILL.tripped, "scans": Store().scans()}


@app.post("/api/kill")
def kill():
    KILL.trip("api")
    audit.AUDIT.write("killswitch.trip", "all", actor="api")
    return {"tripped": True}


@app.post("/api/kill/reset")
def kill_reset():
    KILL.reset()
    audit.AUDIT.write("killswitch.reset", "all", actor="api")
    return {"tripped": False}


@app.get("/api/audit/verify")
def audit_verify():
    return audit.verify()


DIST = config.ROOT / "frontend" / "dist"
if DIST.exists():
    app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="assets")

    @app.get("/{path:path}")
    def spa(path: str):
        f = DIST / path
        if path and f.is_file():
            return FileResponse(f)
        return FileResponse(DIST / "index.html")
