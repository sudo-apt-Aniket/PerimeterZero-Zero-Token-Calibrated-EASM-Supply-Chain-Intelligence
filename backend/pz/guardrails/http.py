"""Single choke-point for ALL outbound HTTP.

Three lanes, each enforced and audited:
  * active()   - requests to AU Bank assets. Scope gate (G1) + SSRF block (G2) + governor (G3)
                 + method allowlist / no bodies / no auth (G4) + kill switch (G6) + audit (G7).
                 Redirects are followed manually and every hop is re-checked.
  * browser()  - G5: fetch of a third-party *script/stylesheet* that an in-scope AU page itself
                 references (exactly what a visitor's browser would load). GET only, once per URL.
  * osint()    - public intelligence APIs (crt.sh, RDAP, RIPEstat, Wayback, NVD, EPSS, KEV, Gemini).
                 Not targets; still governed, kill-switchable and audited.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import httpx

from .. import config
from .audit import AUDIT
from .governor import KILL, Governor, KillSwitchTripped
from .netguard import resolve_public
from .scope import SCOPE

WAF_MARKERS = ("cf-chl", "attention required! | cloudflare", "access denied</title>", "request unsuccessful. incapsula",
               "the requested url was rejected", "akamai reference", "_incapsula_resource", "sucuri website firewall")


@dataclass
class Resp:
    url: str
    final_url: str
    status: int
    headers: dict = field(default_factory=dict)
    text: str = ""
    body_bytes: bytes = b""
    redirects: list = field(default_factory=list)
    error: str = ""
    blocked_by: str = ""
    elapsed_ms: int = 0

    @property
    def ok(self) -> bool:
        return not self.error and not self.blocked_by and self.status > 0


class SafeHTTP:
    def __init__(self, governor: Governor | None = None):
        self.gov = governor or Governor()
        self._client: httpx.AsyncClient | None = None
        self._osint_client: httpx.AsyncClient | None = None
        self._browser_seen: set[str] = set()
        self.blocked: list[dict] = []

    async def __aenter__(self):
        headers = {"User-Agent": config.USER_AGENT, "Accept": "*/*"}
        self._client = httpx.AsyncClient(headers=headers, verify=False, follow_redirects=False,
                                         timeout=httpx.Timeout(12.0, connect=8.0), http2=False)
        self._osint_client = httpx.AsyncClient(headers=headers, follow_redirects=True,
                                               timeout=httpx.Timeout(60.0, connect=15.0))
        return self

    async def __aexit__(self, *exc):
        if self._client:
            await self._client.aclose()
        if self._osint_client:
            await self._osint_client.aclose()

    # ---------------------------------------------------------------- helpers
    def _block(self, lane: str, url: str, reason: str) -> Resp:
        AUDIT.write("http." + lane, url, policy="deny", reason=reason)
        self.blocked.append({"lane": lane, "url": url, "reason": reason})
        return Resp(url=url, final_url=url, status=0, blocked_by=reason)

    async def _fetch(self, client, method, url, max_bytes, extra_headers=None):
        req_headers = dict(extra_headers or {})
        async with client.stream(method, url, headers=req_headers) as r:
            buf = bytearray()
            if method != "HEAD":
                async for chunk in r.aiter_bytes():
                    buf.extend(chunk)
                    if len(buf) >= max_bytes:
                        break
            return r, bytes(buf[:max_bytes])

    # ---------------------------------------------------------------- active lane
    async def active(self, url: str, method: str = "GET", max_bytes: int = 1_500_000,
                     max_redirects: int = 4, purpose: str = "") -> Resp:
        method = method.upper()
        if method not in SCOPE.methods:
            return self._block("active", url, f"method-not-allowed:{method}")
        hops: list[str] = []
        cur = url
        for _ in range(max_redirects + 1):
            host = (urlsplit(cur).hostname or "").lower()
            if not SCOPE.allows_active(host):
                if hops:   # redirected out of scope: record, do not follow
                    return Resp(url=url, final_url=cur, status=0, redirects=hops, blocked_by="redirect-out-of-scope")
                return self._block("active", cur, "out-of-scope")
            if not self.gov.host_open(host):
                return self._block("active", cur, "circuit-open")
            if self.gov.req_per_host[host] >= SCOPE.max_requests_per_host:
                return self._block("active", cur, "per-host-request-cap")
            ok, ips, why = await asyncio.to_thread(resolve_public, host)
            if not ok:
                return self._block("active", cur, why)
            try:
                await self.gov.acquire(host)
            except KillSwitchTripped as e:
                return self._block("active", cur, f"kill-switch:{e}")
            try:
                async with self.gov._sem():
                    r, body = await self._fetch(self._client, method, cur, max_bytes)
            except httpx.HTTPError as e:
                AUDIT.write("http.active", cur, policy="allow", method=method, error=type(e).__name__, purpose=purpose)
                return Resp(url=url, final_url=cur, status=0, redirects=hops, error=type(e).__name__)
            text = body.decode(r.encoding or "utf-8", errors="replace") if body else ""
            low = text[:5000].lower()
            waf = any(m in low for m in WAF_MARKERS)
            self.gov.record_status(host, r.status_code, waf)
            AUDIT.write("http.active", cur, policy="allow", method=method, status=r.status_code,
                        bytes=len(body), ip=ips[0] if ips else "", waf_signal=waf, purpose=purpose)
            if r.status_code in (429, 503):
                await self.gov.backoff(1, r.headers.get("retry-after"))
            if r.status_code in (301, 302, 303, 307, 308) and "location" in r.headers:
                hops.append(cur)
                cur = urljoin(cur, r.headers["location"])
                method = "GET" if method != "HEAD" else "HEAD"
                continue
            return Resp(url=url, final_url=cur, status=r.status_code, headers={k.lower(): v for k, v in r.headers.items()},
                        text=text, body_bytes=body, redirects=hops,
                        elapsed_ms=int(r.elapsed.total_seconds() * 1000) if r.elapsed else 0)
        return Resp(url=url, final_url=cur, status=0, redirects=hops, error="too-many-redirects")

    # ---------------------------------------------------------------- browser-equivalent lane
    async def browser(self, url: str, referer_host: str, max_bytes: int = 2_500_000) -> Resp:
        """G5 - fetch a resource an in-scope page references; never anything else on vendor infra."""
        if not SCOPE.in_scope(referer_host):
            return self._block("browser", url, "referer-not-in-scope")
        if url in self._browser_seen:
            return self._block("browser", url, "already-fetched")
        self._browser_seen.add(url)
        host = (urlsplit(url).hostname or "").lower()
        ok, ips, why = await asyncio.to_thread(resolve_public, host)
        if not ok:
            return self._block("browser", url, why)
        try:
            await self.gov.acquire(host)
            async with self.gov._sem():
                r, body = await self._fetch(self._osint_client, "GET", url, max_bytes,
                                            {"Referer": f"https://{referer_host}/"})
        except KillSwitchTripped as e:
            return self._block("browser", url, f"kill-switch:{e}")
        except httpx.HTTPError as e:
            return Resp(url=url, final_url=url, status=0, error=type(e).__name__)
        AUDIT.write("http.browser", url, policy="allow", status=r.status_code, bytes=len(body), referer=referer_host)
        return Resp(url=url, final_url=str(r.url), status=r.status_code,
                    headers={k.lower(): v for k, v in r.headers.items()},
                    text=body.decode("utf-8", errors="replace"), body_bytes=body)

    # ---------------------------------------------------------------- OSINT lane
    async def osint(self, url: str, method: str = "GET", json_body=None, headers=None,
                    max_bytes: int = 30_000_000, purpose: str = "", retries: int = 2,
                    timeout: float | None = None) -> Resp:
        host = (urlsplit(url).hostname or "").lower()
        for attempt in range(retries + 1):
            try:
                await self.gov.acquire("osint:" + host)
            except KillSwitchTripped as e:
                return self._block("osint", url, f"kill-switch:{e}")
            try:
                kw = {"headers": headers or {}}
                if timeout:
                    kw["timeout"] = timeout
                if method == "POST":
                    r = await self._osint_client.post(url, json=json_body, **kw)
                else:
                    r = await self._osint_client.get(url, **kw)
            except httpx.HTTPError as e:
                AUDIT.write("http.osint", _strip_key(url), policy="allow", error=type(e).__name__, purpose=purpose)
                if attempt < retries:
                    await self.gov.backoff(attempt)
                    continue
                return Resp(url=url, final_url=url, status=0, error=type(e).__name__)
            AUDIT.write("http.osint", _strip_key(url), policy="allow", status=r.status_code,
                        bytes=len(r.content), purpose=purpose)
            if r.status_code in (429, 500, 502, 503, 504) and attempt < retries:
                await self.gov.backoff(attempt + 1, r.headers.get("retry-after"))
                continue
            return Resp(url=url, final_url=str(r.url), status=r.status_code,
                        headers={k.lower(): v for k, v in r.headers.items()},
                        text=r.text[:max_bytes], body_bytes=r.content[:max_bytes])
        return Resp(url=url, final_url=url, status=0, error="retries-exhausted")


def _strip_key(url: str) -> str:
    return url.split("?key=")[0]
