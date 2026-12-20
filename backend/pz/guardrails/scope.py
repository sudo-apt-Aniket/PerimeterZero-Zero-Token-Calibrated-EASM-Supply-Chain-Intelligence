"""G1 - Authorised Scope Gate.

Every active packet must pass `SCOPE.allows_active(host)`. The scope file is fingerprinted
(SHA-256) and the fingerprint is written to the audit log at scan start, so any change to the
authorised scope is visible and attributable.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

import yaml

from .. import config


@dataclass
class Scope:
    engagement: str = ""
    seeds: list[str] = field(default_factory=list)
    apex: list[str] = field(default_factory=list)
    exclude: set[str] = field(default_factory=set)
    active_enabled: bool = True
    methods: tuple[str, ...] = ("GET", "HEAD")
    tcp_ports: list[int] = field(default_factory=list)
    max_hosts: int = 150
    max_requests_per_host: int = 25
    valid_until: str = ""
    fingerprint: str = ""

    @classmethod
    def load(cls, path=config.SCOPE_FILE) -> "Scope":
        raw = path.read_bytes()
        d = yaml.safe_load(raw) or {}
        act = d.get("active", {}) or {}
        return cls(
            engagement=d.get("engagement", ""),
            seeds=[s.lower().strip(".") for s in d.get("seed_domains", [])],
            apex=[s.lower().strip(".") for s in d.get("in_scope_apex", [])],
            exclude={s.lower() for s in d.get("exclude_hosts", []) or []},
            active_enabled=bool(act.get("enabled", True)),
            methods=tuple(m.upper() for m in act.get("methods", ["GET", "HEAD"])),
            tcp_ports=[int(p) for p in act.get("tcp_ports", [])],
            max_hosts=int(act.get("max_hosts", 150)),
            max_requests_per_host=int(act.get("max_requests_per_host", 25)),
            valid_until=str(d.get("valid_until", "")),
            fingerprint=hashlib.sha256(raw).hexdigest(),
        )

    def in_scope(self, host: str) -> bool:
        """True if host is an authorised apex or a subdomain of one."""
        h = (host or "").lower().strip(".")
        if not h or h in self.exclude:
            return False
        return any(h == a or h.endswith("." + a) for a in self.apex)

    def allows_active(self, host: str) -> bool:
        return self.active_enabled and self.in_scope(host)

    def summary(self) -> dict:
        return {
            "engagement": self.engagement,
            "seeds": self.seeds,
            "in_scope_apex": self.apex,
            "exclude_hosts": sorted(self.exclude),
            "active_enabled": self.active_enabled,
            "methods": list(self.methods),
            "tcp_ports": self.tcp_ports,
            "max_hosts": self.max_hosts,
            "max_requests_per_host": self.max_requests_per_host,
            "valid_until": self.valid_until,
            "fingerprint_sha256": self.fingerprint,
        }


SCOPE = Scope.load()
