"""Bitemporal SQLite store.

* `scans`            - one row per scan (transaction time) + the full exported snapshot.
* `entity_versions`  - a new row ONLY when an entity's state-hash changes (O(Δ) storage); each row
                       carries valid_from_scan (when the fact became true) and recorded_at (when we learned it).
* `entities`         - current pointer: first_seen / last_seen scan per entity.
Drift = set/hash comparison between the entity states of two scans.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY AUTOINCREMENT, started_at TEXT, finished_at TEXT,
  status TEXT, stats_json TEXT, snapshot_json TEXT);
CREATE TABLE IF NOT EXISTS entities (kind TEXT, key TEXT, first_seen INTEGER, last_seen INTEGER, state_hash TEXT,
  PRIMARY KEY (kind, key));
CREATE TABLE IF NOT EXISTS entity_versions (kind TEXT, key TEXT, valid_from_scan INTEGER, recorded_at TEXT,
  state_hash TEXT, data_json TEXT);
CREATE INDEX IF NOT EXISTS ev_idx ON entity_versions(kind, key, valid_from_scan);
"""


def state_hash(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:24]


class Store:
    def __init__(self, path=config.DB_PATH):
        self.db = sqlite3.connect(str(path))
        self.db.executescript(SCHEMA)

    def new_scan(self) -> int:
        cur = self.db.execute("INSERT INTO scans(started_at, status) VALUES (?, 'running')",
                              (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),))
        self.db.commit()
        return cur.lastrowid

    def finish_scan(self, scan_id: int, stats: dict, snapshot: dict, status: str = "done"):
        self.db.execute("UPDATE scans SET finished_at=?, status=?, stats_json=?, snapshot_json=? WHERE id=?",
                        (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), status, json.dumps(stats),
                         json.dumps(snapshot, default=str), scan_id))
        self.db.commit()

    def previous_scan_id(self, scan_id: int) -> int | None:
        r = self.db.execute("SELECT id FROM scans WHERE id < ? AND status='done' ORDER BY id DESC LIMIT 1", (scan_id,)).fetchone()
        return r[0] if r else None

    def latest_snapshot(self) -> dict | None:
        r = self.db.execute("SELECT snapshot_json FROM scans WHERE status='done' AND snapshot_json IS NOT NULL ORDER BY id DESC LIMIT 1").fetchone()
        return json.loads(r[0]) if r else None

    def scans(self) -> list[dict]:
        return [{"id": r[0], "started_at": r[1], "finished_at": r[2], "status": r[3]}
                for r in self.db.execute("SELECT id, started_at, finished_at, status FROM scans ORDER BY id DESC LIMIT 50")]

    def entity_state_at(self, scan_id: int) -> dict[tuple, tuple]:
        """{(kind,key): (hash, data)} for entities seen in `scan_id`."""
        rows = self.db.execute("""
            SELECT e.kind, e.key, v.state_hash, v.data_json FROM entities e
            JOIN entity_versions v ON v.kind=e.kind AND v.key=e.key
            WHERE e.first_seen <= ? AND e.last_seen >= ? AND v.valid_from_scan = (
                SELECT MAX(valid_from_scan) FROM entity_versions v2 WHERE v2.kind=e.kind AND v2.key=e.key AND v2.valid_from_scan <= ?)
        """, (scan_id, scan_id, scan_id)).fetchall()
        return {(k, key): (h, json.loads(d)) for k, key, h, d in rows}

    def record_entities(self, scan_id: int, entities: list[tuple[str, str, dict]]) -> dict:
        """Upsert entity states; returns {"inserted_versions": n, "unchanged": m}."""
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        ins = unchanged = 0
        for kind, key, data in entities:
            h = state_hash(data)
            row = self.db.execute("SELECT state_hash FROM entities WHERE kind=? AND key=?", (kind, key)).fetchone()
            if row is None:
                self.db.execute("INSERT INTO entities VALUES (?,?,?,?,?)", (kind, key, scan_id, scan_id, h))
                self.db.execute("INSERT INTO entity_versions VALUES (?,?,?,?,?,?)", (kind, key, scan_id, now, h, json.dumps(data, default=str)))
                ins += 1
            else:
                self.db.execute("UPDATE entities SET last_seen=?, state_hash=? WHERE kind=? AND key=?", (scan_id, h, kind, key))
                if row[0] != h:
                    self.db.execute("INSERT INTO entity_versions VALUES (?,?,?,?,?,?)", (kind, key, scan_id, now, h, json.dumps(data, default=str)))
                    ins += 1
                else:
                    unchanged += 1
        self.db.commit()
        return {"inserted_versions": ins, "unchanged": unchanged}


def diff_states(prev: dict, cur: dict) -> list[dict]:
    changes = []
    for k, (h, d) in cur.items():
        if k not in prev:
            changes.append({"change": "added", "kind": k[0], "key": k[1], "now": d})
        elif prev[k][0] != h:
            before = prev[k][1]
            delta = {f: {"before": before.get(f), "after": d.get(f)} for f in set(before) | set(d) if before.get(f) != d.get(f)}
            changes.append({"change": "modified", "kind": k[0], "key": k[1], "delta": delta, "now": d})
    for k, (h, d) in prev.items():
        if k not in cur:
            changes.append({"change": "removed", "kind": k[0], "key": k[1], "before": d})
    return changes
