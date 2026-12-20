"""G3 - Rate governor + circuit breaker, and G6 - kill switch.

* Global token bucket (PZ_GLOBAL_RPS) + per-host minimum spacing (PZ_PER_HOST_RPS) + jitter.
* Bounded concurrency (PZ_MAX_CONCURRENCY).
* Exponential backoff on 429/503 (honours Retry-After, capped).
* Circuit breaker: a host that returns WAF/blocking signals repeatedly is paused for the rest
  of the scan - we never try to "push through" a WAF.
* Kill switch: `KILL.trip()` or creating backend/data/STOP aborts all outbound work.
"""
from __future__ import annotations

import asyncio
import random
import time
from collections import defaultdict

from .. import config


class KillSwitch:
    def __init__(self):
        self._tripped = False
        self.reason = ""

    def trip(self, reason: str = "manual"):
        self._tripped = True
        self.reason = reason
        try:
            config.STOP_FILE.write_text(reason)
        except OSError:
            pass

    def reset(self):
        self._tripped = False
        self.reason = ""
        if config.STOP_FILE.exists():
            config.STOP_FILE.unlink()

    @property
    def tripped(self) -> bool:
        if not self._tripped and config.STOP_FILE.exists():
            self._tripped = True
            self.reason = config.STOP_FILE.read_text(errors="ignore") or "stop-file"
        return self._tripped


class KillSwitchTripped(RuntimeError):
    pass


class Governor:
    BLOCK_STATUSES = {403, 406, 429, 503}

    def __init__(self, global_rps=config.GLOBAL_RPS, per_host_rps=config.PER_HOST_RPS,
                 concurrency=config.MAX_CONCURRENCY):
        self.global_interval = 1.0 / max(global_rps, 0.1)
        self.host_interval = 1.0 / max(per_host_rps, 0.05)
        self.sem = asyncio.Semaphore(concurrency) if concurrency else None
        self._concurrency = concurrency
        self._g_next = 0.0
        self._h_next: dict[str, float] = defaultdict(float)
        self._lock = asyncio.Lock()
        self.block_hits: dict[str, int] = defaultdict(int)
        self.tripped_hosts: dict[str, str] = {}
        self.requests = 0
        self.req_per_host: dict[str, int] = defaultdict(int)
        self.started = time.time()
        self.peak_rps = 0.0
        self._window: list[float] = []

    def _sem(self):
        if self.sem is None:
            self.sem = asyncio.Semaphore(self._concurrency)
        return self.sem

    async def acquire(self, host: str):
        if KILL.tripped:
            raise KillSwitchTripped(KILL.reason)
        async with self._lock:
            now = time.monotonic()
            t = max(now, self._g_next, self._h_next[host])
            jitter = random.uniform(0.05, 0.35)
            self._g_next = t + self.global_interval
            self._h_next[host] = t + self.host_interval + jitter
        delay = t - time.monotonic()
        if delay > 0:
            await asyncio.sleep(delay)
        if KILL.tripped:
            raise KillSwitchTripped(KILL.reason)
        self.requests += 1
        self.req_per_host[host] += 1
        now = time.time()
        self._window = [x for x in self._window if now - x < 1.0] + [now]
        self.peak_rps = max(self.peak_rps, float(len(self._window)))

    def record_status(self, host: str, status: int, waf_signal: bool = False):
        if status in self.BLOCK_STATUSES or waf_signal:
            self.block_hits[host] += 1
            if self.block_hits[host] >= 3 and host not in self.tripped_hosts:
                self.tripped_hosts[host] = f"circuit-open after {self.block_hits[host]} block signals (last {status})"
        elif 200 <= status < 400:
            self.block_hits[host] = max(0, self.block_hits[host] - 1)

    def host_open(self, host: str) -> bool:
        return host not in self.tripped_hosts

    async def backoff(self, attempt: int, retry_after: str | None = None):
        try:
            ra = float(retry_after) if retry_after else 0.0
        except ValueError:
            ra = 0.0
        await asyncio.sleep(min(30.0, max(ra, 2 ** attempt + random.random())))

    def stats(self) -> dict:
        el = max(time.time() - self.started, 1e-6)
        return {
            "requests": self.requests,
            "avg_rps": round(self.requests / el, 3),
            "peak_rps_1s_window": self.peak_rps,
            "global_rps_limit": round(1 / self.global_interval, 2),
            "per_host_rps_limit": round(1 / self.host_interval, 2),
            "max_concurrency": self._concurrency,
            "hosts_contacted": len(self.req_per_host),
            "circuit_open_hosts": self.tripped_hosts,
            "block_signals": dict(self.block_hits),
            "top_hosts": sorted(self.req_per_host.items(), key=lambda x: -x[1])[:15],
        }


KILL = KillSwitch()
