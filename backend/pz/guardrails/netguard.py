"""G2 - SSRF / private-network block.

Resolve-then-check: a hostname is only contacted if *every* address it resolves to is public.
Blocks RFC1918, loopback, link-local (incl. cloud metadata 169.254.169.254), CGNAT, multicast,
reserved, unspecified, IPv6 ULA / link-local. Redirect targets are re-checked by the HTTP client.
"""
from __future__ import annotations

import ipaddress
import socket

_EXTRA_BLOCK = [
    ipaddress.ip_network("100.64.0.0/10"),     # CGNAT
    ipaddress.ip_network("169.254.0.0/16"),    # link-local + metadata
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),     # benchmarking
    ipaddress.ip_network("fc00::/7"),          # ULA
    ipaddress.ip_network("fe80::/10"),
]


def ip_is_public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast
            or a.is_reserved or a.is_unspecified):
        return False
    return not any(a in n for n in _EXTRA_BLOCK)


def resolve_public(host: str) -> tuple[bool, list[str], str]:
    """Returns (ok, ips, reason)."""
    try:
        ipaddress.ip_address(host)
        ips = [host]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None)
        except socket.gaierror as e:
            return False, [], f"dns-fail:{e.errno}"
        ips = sorted({i[4][0] for i in infos})
    bad = [ip for ip in ips if not ip_is_public(ip)]
    if bad:
        return False, ips, f"non-public-address:{','.join(bad)}"
    return True, ips, "ok"
