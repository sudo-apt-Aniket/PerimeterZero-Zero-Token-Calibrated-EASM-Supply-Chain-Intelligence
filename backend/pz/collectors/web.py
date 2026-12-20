"""Tier-1 light-active fingerprinting of IN-SCOPE hosts only (every packet passes the guardrails).

HTTP(S) GET of the landing page, TLS handshake/certificate, favicon MurmurHash3, short TCP-connect
port check (non-CDN IPs only), a handful of well-known API-documentation paths, robots/security.txt
and first-party JS bundles for undocumented-route mining. GET/HEAD only, no bodies, no payloads.
"""
from __future__ import annotations

import asyncio
import base64
import codecs
import hashlib
import re
import socket
import ssl
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import mmh3

from ..guardrails.audit import AUDIT
from ..guardrails.governor import KillSwitchTripped
from ..guardrails.http import SafeHTTP
from ..guardrails.netguard import resolve_public
from ..guardrails.scope import SCOPE

API_DOC_PATHS = [
    ("/swagger-ui.html", "rest-doc"), ("/swagger/index.html", "rest-doc"), ("/v3/api-docs", "openapi"),
    ("/v2/api-docs", "openapi"), ("/openapi.json", "openapi"), ("/swagger.json", "openapi"),
    ("/graphql", "graphql"), ("/.well-known/openid-configuration", "oidc"),
]
META_PATHS = ["/robots.txt", "/.well-known/security.txt"]

CDN_ASN_HOLDERS = ("cloudflare", "akamai", "amazon", "google", "fastly", "microsoft", "incapsula", "imperva",
                   "edgecast", "limelight", "stackpath", "cdn77", "tata communications")


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = ""
        self._in_title = False
        self.scripts: list[dict] = []
        self.links: list[dict] = []
        self.iframes: list[str] = []
        self.forms: list[dict] = []
        self.meta: dict[str, str] = {}
        self.anchors: list[str] = []
        self.has_password = False
        self.inline_scripts: list[str] = []
        self._in_script = False
        self._buf = []

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "title":
            self._in_title = True
        elif tag == "script":
            if a.get("src"):
                self.scripts.append({"src": a["src"], "integrity": a.get("integrity", ""), "crossorigin": a.get("crossorigin", "")})
            else:
                self._in_script = True
                self._buf = []
        elif tag == "link" and a.get("href"):
            self.links.append({"href": a["href"], "rel": a.get("rel", ""), "integrity": a.get("integrity", "")})
        elif tag == "iframe" and a.get("src"):
            self.iframes.append(a["src"])
        elif tag == "form":
            self.forms.append({"action": a.get("action", ""), "method": a.get("method", "get").lower()})
        elif tag == "input" and a.get("type", "").lower() == "password":
            self.has_password = True
        elif tag == "meta":
            k = (a.get("name") or a.get("property") or a.get("http-equiv") or "").lower()
            if k:
                self.meta[k] = a.get("content", "")[:300]
        elif tag == "a" and a.get("href"):
            if len(self.anchors) < 400:
                self.anchors.append(a["href"])
        if tag in ("app-root",) or "ng-version" in a:
            self.meta["ng-version"] = a.get("ng-version", "")

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        if tag == "script" and self._in_script:
            self._in_script = False
            js = "".join(self._buf)
            if len(self.inline_scripts) < 30:
                self.inline_scripts.append(js[:20000])

    def handle_data(self, data):
        if self._in_title and len(self.title) < 200:
            self.title += data.strip()
        if self._in_script:
            self._buf.append(data)


def parse_html(text: str) -> _PageParser:
    p = _PageParser()
    try:
        p.feed(text[:1_500_000])
    except Exception:
        pass
    return p


# ------------------------------------------------------------------ TLS
def _tls_handshake(host: str, ip: str, port: int = 443) -> dict:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    out = {"port": port}
    with socket.create_connection((ip, port), timeout=6) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ss:
            der = ss.getpeercert(binary_form=True)
            out["tls_version"] = ss.version()
            c = ss.cipher()
            out["cipher"] = c[0] if c else ""
            out["alpn"] = ss.selected_alpn_protocol()
    out["cert_sha256"] = hashlib.sha256(der).hexdigest()
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID, ExtensionOID
        cert = x509.load_der_x509_certificate(der)
        out["subject_cn"] = ", ".join(a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME))
        out["subject_org"] = ", ".join(a.value for a in cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME))
        out["issuer_cn"] = ", ".join(a.value for a in cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME))
        out["issuer_org"] = ", ".join(a.value for a in cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME))
        out["not_before"] = cert.not_valid_before_utc.isoformat()
        out["not_after"] = cert.not_valid_after_utc.isoformat()
        out["self_signed"] = cert.issuer == cert.subject
        try:
            san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            out["sans"] = [str(n.value).lower() for n in san.value][:100]
        except Exception:
            out["sans"] = []
        try:
            pol = cert.extensions.get_extension_for_oid(ExtensionOID.CERTIFICATE_POLICIES)
            oids = [p.policy_identifier.dotted_string for p in pol.value]
            out["validation"] = "EV" if "2.23.140.1.1" in oids else "OV" if "2.23.140.1.2.2" in oids else "DV" if "2.23.140.1.2.1" in oids else "unknown"
        except Exception:
            out["validation"] = "unknown"
    except Exception as e:
        out["parse_error"] = type(e).__name__
    return out


async def tls_info(http: SafeHTTP, host: str, ip: str) -> dict:
    if not SCOPE.allows_active(host):
        return {"error": "out-of-scope"}
    try:
        await http.gov.acquire(host)
    except KillSwitchTripped:
        return {"error": "kill-switch"}
    try:
        res = await asyncio.to_thread(_tls_handshake, host, ip)
        AUDIT.write("tls.handshake", f"{host}:443", ip=ip, tls=res.get("tls_version"))
        return res
    except Exception as e:
        AUDIT.write("tls.handshake", f"{host}:443", ip=ip, error=type(e).__name__)
        return {"error": type(e).__name__}


# ------------------------------------------------------------------ TCP connect (non-CDN IPs only)
async def tcp_ports(http: SafeHTTP, host: str, ip: str, ports: list[int]) -> list[int]:
    ok, _, _ = await asyncio.to_thread(resolve_public, ip)
    if not ok or not SCOPE.allows_active(host):
        return []
    open_ports = []
    for p in ports:
        try:
            await http.gov.acquire(ip)
        except KillSwitchTripped:
            break
        try:
            fut = asyncio.open_connection(ip, p)
            r, w = await asyncio.wait_for(fut, timeout=2.5)
            open_ports.append(p)
            w.close()
        except Exception:
            pass
    AUDIT.write("tcp.connect", ip, host=host, ports_checked=len(ports), open=open_ports)
    return open_ports


def favicon_hash(body: bytes) -> int:
    """Shodan-compatible favicon hash: mmh3 of base64 (with newlines every 76 chars)."""
    b64 = codecs.encode(body, "base64")
    return mmh3.hash(b64)


# ------------------------------------------------------------------ JS route mining (regex tier)
ROUTE_RE = re.compile(r"""["'`](/(?:api|apis|rest|services|service|v\d|graphql|gateway|auth|oauth|soap|ws|wsdl|svc|internal|admin|mobile|partner|public|private)[A-Za-z0-9_\-./{}:]*)["'`]""")
ABS_URL_RE = re.compile(r"""["'`](https?://[A-Za-z0-9.\-]+(?::\d+)?/[A-Za-z0-9_\-./{}:?=&%]*)["'`]""")
HOST_RE = re.compile(r"""["'`/]([a-z0-9][a-z0-9\-.]*\.(?:au\.bank\.in|aubank\.in))\b""")
GQL_RE = re.compile(r"\b(query|mutation)\s+[A-Za-z_][A-Za-z0-9_]*\s*[({]")
SOAP_RE = re.compile(r"(\.asmx|\.svc|\?wsdl|soapenv:|SOAPAction)", re.I)
VERSION_IN_JS = [
    ("jquery", re.compile(r"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)")),
    ("bootstrap", re.compile(r"Bootstrap v(\d+\.\d+\.\d+)")),
    ("angularjs", re.compile(r"AngularJS v(\d+\.\d+\.\d+)")),
    ("angular", re.compile(r"""VERSION\s*=\s*new\s+\w+\(["'](\d+\.\d+\.\d+)""")),
    ("react", re.compile(r"""react(?:-dom)?\.production\.min\.js.*?(\d+\.\d+\.\d+)|ReactVersion\s*=\s*["'](\d+\.\d+\.\d+)""")),
    ("vue", re.compile(r"Vue\.js v(\d+\.\d+\.\d+)")),
    ("lodash", re.compile(r"lodash.*?VERSION\s*=\s*['\"](\d+\.\d+\.\d+)|@license\s+Lodash\s+(\d+\.\d+\.\d+)")),
    ("moment", re.compile(r"moment\.version\s*=\s*['\"](\d+\.\d+\.\d+)|//! version : (\d+\.\d+\.\d+)")),
    ("core-js", re.compile(r"core-js.*?version:\s*['\"](\d+\.\d+\.\d+)")),
]


def mine_js(js: str, source: str) -> dict:
    routes = {}
    for m in ROUTE_RE.finditer(js):
        r = m.group(1)
        if len(r) < 4 or r.endswith((".js", ".css", ".png", ".svg", ".jpg", ".woff", ".woff2")):
            continue
        if r not in routes:
            line = js.count("\n", 0, m.start()) + 1
            routes[r] = {"path": r, "source": source, "line": line, "offset": m.start()}
    abs_urls = sorted({m.group(1) for m in ABS_URL_RE.finditer(js)})[:200]
    hosts = sorted({m.group(1).lower() for m in HOST_RE.finditer(js)})
    libs = {}
    for name, rx in VERSION_IN_JS:
        m = rx.search(js)
        if m:
            v = next((g for g in m.groups() if g), None)
            if v:
                libs[name] = v
    return {
        "routes": list(routes.values())[:300],
        "abs_urls": abs_urls,
        "hosts": hosts,
        "graphql_ops": len(GQL_RE.findall(js)),
        "soap_hints": len(SOAP_RE.findall(js)),
        "libs": libs,
        "sha256": hashlib.sha256(js.encode("utf-8", "ignore")).hexdigest(),
        "size": len(js),
    }


# ------------------------------------------------------------------ main per-host probe
async def probe_host(http: SafeHTTP, host: str, ips: list[str], ip_meta: dict[str, dict],
                     do_ports: bool, wayback_urls: list[str]) -> dict:
    out: dict = {"host": host, "web": None, "tls": None, "favicon_mmh3": None, "open_ports": [],
                 "api_probes": [], "js": [], "third_party_resources": [], "meta_files": {}}
    if not ips:
        return out
    ip = ips[0]

    # 1. landing page (https first, then http)
    resp = None
    for scheme in ("https", "http"):
        r = await http.active(f"{scheme}://{host}/", purpose="landing")
        if r.ok and r.status:
            resp = r
            break
        if r.blocked_by and r.blocked_by != "redirect-out-of-scope":
            if r.blocked_by.startswith(("kill-switch", "circuit-open", "per-host")):
                break
        if r.blocked_by == "redirect-out-of-scope":
            out["web"] = {"status": 0, "redirect_out_of_scope": r.final_url, "redirects": r.redirects}
            break
    if resp:
        page = parse_html(resp.text) if "html" in resp.headers.get("content-type", "") or resp.text.lstrip().startswith("<") else None
        cookies = resp.headers.get("set-cookie", "")
        out["web"] = {
            "url": resp.url, "final_url": resp.final_url, "status": resp.status, "redirects": resp.redirects,
            "headers": {k: v[:300] for k, v in resp.headers.items() if k not in ("set-cookie",)},
            "cookie_names": sorted({c.split("=")[0].strip() for c in re.split(r",(?=[^ ;]+=)", cookies) if "=" in c})[:30],
            "title": page.title[:200] if page else "",
            "meta": page.meta if page else {},
            "has_login_form": bool(page and page.has_password),
            "forms": page.forms[:10] if page else [],
            "body_sha256": hashlib.sha256(resp.body_bytes).hexdigest(),
            "body_len": len(resp.body_bytes),
            "body_excerpt": re.sub(r"\s+", " ", resp.text[:600]),
            "elapsed_ms": resp.elapsed_ms,
        }
        final_host = (urlsplit(resp.final_url).hostname or host).lower()
        if page:
            # resources: first-party vs third-party
            for s in page.scripts:
                u = urljoin(resp.final_url, s["src"])
                h = (urlsplit(u).hostname or "").lower()
                if SCOPE.in_scope(h):
                    if len(out["js"]) < 4:
                        out["js"].append({"url": u, "integrity": s["integrity"]})
                else:
                    out["third_party_resources"].append({"type": "script", "url": u, "host": h,
                                                         "integrity": bool(s["integrity"]), "page": resp.final_url})
            for l in page.links:
                u = urljoin(resp.final_url, l["href"])
                h = (urlsplit(u).hostname or "").lower()
                if h and not SCOPE.in_scope(h) and any(x in l["rel"] for x in ("stylesheet", "preconnect", "dns-prefetch", "icon")):
                    out["third_party_resources"].append({"type": l["rel"] or "link", "url": u, "host": h,
                                                         "integrity": bool(l["integrity"]), "page": resp.final_url})
            for f in page.iframes:
                u = urljoin(resp.final_url, f)
                h = (urlsplit(u).hostname or "").lower()
                if h and not SCOPE.in_scope(h):
                    out["third_party_resources"].append({"type": "iframe", "url": u, "host": h, "integrity": False, "page": resp.final_url})
            inline = "\n".join(page.inline_scripts)
            if inline:
                mi = mine_js(inline, resp.final_url + "#inline")
                out["inline_js"] = {k: mi[k] for k in ("routes", "hosts", "libs", "abs_urls")}
                out["analytics_ids"] = sorted(set(re.findall(r"\b(GTM-[A-Z0-9]{4,8}|G-[A-Z0-9]{6,12}|UA-\d{4,10}-\d{1,3})\b", inline)))[:10]

        # 2. favicon
        fr = await http.active(f"{urlsplit(resp.final_url).scheme}://{final_host}/favicon.ico", purpose="favicon", max_bytes=200_000)
        if fr.ok and fr.status == 200 and fr.body_bytes and not fr.text.lstrip().startswith("<"):
            out["favicon_mmh3"] = favicon_hash(fr.body_bytes)

        # 3. robots / security.txt
        for p in META_PATHS:
            mr = await http.active(f"{urlsplit(resp.final_url).scheme}://{final_host}{p}", purpose="meta", max_bytes=50_000)
            if mr.ok and mr.status == 200 and not mr.text.lstrip().lower().startswith(("<!doctype", "<html")):
                out["meta_files"][p] = mr.text[:3000]

        # 4. API documentation probes (GET only; GraphQL endpoint detection without introspection)
        base = f"{urlsplit(resp.final_url).scheme}://{final_host}"
        for path, kind in API_DOC_PATHS:
            ar = await http.active(base + path, purpose="api-doc-probe", max_bytes=400_000)
            if not ar.ok:
                if ar.blocked_by:
                    break
                continue
            body = ar.text[:400_000]
            ct = ar.headers.get("content-type", "")
            found = False
            if kind == "openapi" and ar.status == 200 and ('"openapi"' in body or '"swagger"' in body):
                found = True
            elif kind == "rest-doc" and ar.status == 200 and "swagger" in body.lower():
                found = True
            elif kind == "graphql" and ar.status in (200, 400, 405) and ("graphql" in body.lower() or "must provide query" in body.lower()
                                                                       or "errors" in body[:200]) and "json" in ct:
                found = True
            elif kind == "oidc" and ar.status == 200 and '"issuer"' in body:
                found = True
            out["api_probes"].append({
                "path": path, "kind": kind, "status": ar.status, "found": found, "content_type": ct[:80],
                "www_authenticate": ar.headers.get("www-authenticate", "")[:200],
                "excerpt": body[:300] if found else "",
                "spec": body if found and kind == "openapi" else "",
            })

        # 5. first-party JS bundles
        for j in out["js"]:
            jr = await http.active(j["url"], purpose="js-bundle", max_bytes=3_000_000)
            if jr.ok and jr.status == 200 and jr.text:
                j.update(mine_js(jr.text, j["url"]))
                j["excerpt_for_ai"] = jr.text[:60000]

    # 6. TLS
    out["tls"] = await tls_info(http, host, ip)

    # 7. ports - only on non-CDN, non-shared IPs (never scan third-party edge infrastructure)
    holder = (ip_meta.get(ip, {}).get("holder") or "").lower()
    if do_ports and not any(c in holder for c in CDN_ASN_HOLDERS):
        out["open_ports"] = await tcp_ports(http, host, ip, SCOPE.tcp_ports)
        out["ports_scanned"] = True
    else:
        out["ports_scanned"] = False
        out["ports_skip_reason"] = f"shared CDN/cloud edge ({holder})" if holder else "not selected"

    # 8. Historical API-looking URLs from Wayback (passive)
    out["wayback_api_urls"] = [u for u in wayback_urls if host in u and re.search(r"/(api|rest|services|graphql|v\d)/|\.asmx|\.svc|wsdl", u, re.I)][:50]
    return out
