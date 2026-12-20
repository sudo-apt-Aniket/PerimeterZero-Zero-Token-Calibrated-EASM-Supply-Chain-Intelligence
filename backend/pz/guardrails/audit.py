"""G7 - Tamper-evident, hash-chained, append-only audit log.

Each line: {"seq", "ts", "actor", "action", "target", "policy", "detail", "prev", "hash"}
hash = sha256(prev + canonical_json(entry_without_hash)). Editing/removing any line breaks the chain.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from collections import Counter
from pathlib import Path

from .. import config

GENESIS = "0" * 64
_lock = threading.Lock()


def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


class AuditLog:
    def __init__(self, path: Path = config.AUDIT_PATH):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._seq, self._prev = self._tail()
        self.counters: Counter = Counter()

    def _tail(self):
        if not self.path.exists():
            return 0, GENESIS
        last = None
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last = line
        if not last:
            return 0, GENESIS
        e = json.loads(last)
        return e["seq"], e["hash"]

    def write(self, action: str, target: str = "", policy: str = "allow", actor: str = "pz-engine", **detail) -> dict:
        with _lock:
            self._seq += 1
            entry = {
                "seq": self._seq,
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "actor": actor,
                "action": action,
                "target": target,
                "policy": policy,
                "detail": detail,
                "prev": self._prev,
            }
            entry["hash"] = hashlib.sha256((self._prev + _canon(entry)).encode()).hexdigest()
            self._prev = entry["hash"]
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(_canon(entry) + "\n")
            self.counters[f"{action}:{policy}"] += 1
            return entry


def verify(path: Path = config.AUDIT_PATH) -> dict:
    """Re-walk the chain. Returns {"ok": bool, "entries": n, "broken_at": seq|None}."""
    if not path.exists():
        return {"ok": True, "entries": 0, "broken_at": None}
    prev = GENESIS
    n = 0
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            n += 1
            e = json.loads(line)
            h = e.pop("hash", None)
            if e.get("prev") != prev:
                return {"ok": False, "entries": n, "broken_at": e.get("seq")}
            calc = hashlib.sha256((prev + _canon(e)).encode()).hexdigest()
            if calc != h:
                return {"ok": False, "entries": n, "broken_at": e.get("seq")}
            prev = h
    return {"ok": True, "entries": n, "broken_at": None, "head": prev}


def tail(n: int = 200, path: Path = config.AUDIT_PATH) -> list[dict]:
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8") as fh:
        lines = [l for l in fh if l.strip()]
    return [json.loads(l) for l in lines[-n:]]


AUDIT = AuditLog()
