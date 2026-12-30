"""Historical URL discovery via Wayback CDX (and gau if installed).
Everything is scope-filtered immediately."""
from __future__ import annotations

import ipaddress
import shutil
import subprocess
from urllib.parse import urlparse

import httpx

from core.config import RunContext

CDX = "https://web.archive.org/cdx/search/cdx"


def _from_cdx(domain: str, limit: int = 5000) -> set[str]:
    urls: set[str] = set()
    params = {
        "url": f"{domain}/*", "output": "text", "fl": "original",
        "collapse": "urlkey", "limit": str(limit),
    }
    try:
        r = httpx.get(CDX, params=params, timeout=60.0)
        if r.status_code == 200:
            urls.update(line.strip() for line in r.text.splitlines() if line.strip())
    except Exception:
        pass
    return urls


def _from_gau(domain: str) -> set[str]:
    if not shutil.which("gau"):
        return set()
    try:
        out = subprocess.run(["gau", "--subs", domain], capture_output=True,
                             text=True, timeout=180)
        return {l.strip() for l in out.stdout.splitlines() if l.strip()}
    except Exception:
        return set()


def _is_non_public_host(domain: str) -> bool:
    host = (domain or "").strip().lower().split(":", 1)[0]
    if not host or host in ("localhost",) or host.endswith((".local", ".internal", ".test", ".example", ".localhost")):
        return True
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        return ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_link_local
    except ValueError:
        return False


def gather(ctx: RunContext, domains: list[str]) -> list[str]:
    """Collect historical URLs for public in-scope domains only."""
    found: set[str] = set()
    for d in domains:
        if _is_non_public_host(d):
            continue
        if not ctx.scope.allowed(d):
            ctx.audit.record("scope_drop", d, reason="wayback domain out of scope")
            continue
        found |= _from_cdx(d)
        found |= _from_gau(d)
    # scope-filter every resulting URL's host
    kept = []
    for u in found:
        host = urlparse(u).hostname or ""
        if ctx.scope.allowed(host):
            kept.append(u)
    return sorted(set(kept))
