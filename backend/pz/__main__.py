"""PerimeterZero CLI.

  python -m pz scan [--max-hosts N] [--no-ports] [--no-wayback]   run a full scan
  python -m pz export [path] [--redact]                            write latest snapshot JSON (for demo mode)
  python -m pz serve [--port 8000]                                 start the API + dashboard
  python -m pz stop                                                trip the kill switch
  python -m pz audit-verify                                        verify the hash-chained audit log
  python -m pz dry-run                                             show scope + what would be contacted (no packets)
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from . import config


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pz")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("--max-hosts", type=int, default=None)
    s.add_argument("--no-ports", action="store_true")
    s.add_argument("--no-wayback", action="store_true")
    s.add_argument("--reuse", action="store_true", help="re-run AI/analysis on the last collection (no new packets)")
    e = sub.add_parser("export")
    e.add_argument("path", nargs="?", default=str(config.ROOT / "frontend" / "public" / "data" / "snapshot.json"))
    e.add_argument("--redact", action="store_true", help="pseudonymise hosts, co-tenant domains and IPs (public demo)")
    sv = sub.add_parser("serve")
    sv.add_argument("--port", type=int, default=8000)
    sv.add_argument("--host", default="127.0.0.1")
    sub.add_parser("stop")
    sub.add_parser("audit-verify")
    sub.add_parser("dry-run")
    a = ap.parse_args(argv)

    if a.cmd == "scan":
        from .engine.pipeline import run_scan
        snap = asyncio.run(run_scan(max_hosts=a.max_hosts, do_ports=not a.no_ports, use_wayback=not a.no_wayback, reuse=a.reuse))
        print(json.dumps(snap["summary"], indent=2))
    elif a.cmd == "export":
        from .store import Store
        snap = Store().latest_snapshot()
        if not snap:
            sys.exit("no completed scan yet - run `python -m pz scan` first")
        snap["meta"]["mode"] = "demo-snapshot"
        if a.redact:
            from .redact_snapshot import redact_snapshot
            snap, st = redact_snapshot(snap)
            print(f"redacted: {st['hosts']} subdomains, {st['foreign_replacements']} co-tenant domain mentions, {st['ips']} IPs")
        p = Path(a.path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(snap, default=str), encoding="utf-8")
        print(f"wrote {p} ({p.stat().st_size // 1024} KiB)")
    elif a.cmd == "serve":
        import uvicorn
        uvicorn.run("pz.api:app", host=a.host, port=a.port)
    elif a.cmd == "stop":
        from .guardrails.governor import KILL
        KILL.trip("cli")
        print("kill switch tripped (backend/data/STOP created)")
    elif a.cmd == "audit-verify":
        from .guardrails.audit import verify
        print(json.dumps(verify(), indent=2))
    elif a.cmd == "dry-run":
        from .guardrails.scope import SCOPE
        print(json.dumps({"scope": SCOPE.summary(), "would_contact": {
            "osint (passive)": ["crt.sh", "api.certspotter.com", "web.archive.org", "rdap.org", "stat.ripe.net",
                                "services.nvd.nist.gov", "api.first.org", "www.cisa.gov", "public DNS 1.1.1.1/8.8.8.8/9.9.9.9"],
            "active (in-scope only, GET/HEAD, throttled)": [f"*.{x}" for x in SCOPE.apex],
            "ai": ["generativelanguage.googleapis.com (only if GEMINI_API_KEY set; redacted public evidence)"],
        }}, indent=2))


if __name__ == "__main__":
    main()
