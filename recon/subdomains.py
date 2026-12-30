"""Subdomain, Certificate Transparency (crt.sh), and Third-Party Trust Origin mapper.

Always scope-gated:
  - Passive mode mines captured flows, CSP/CORS/Location headers, JS full_urls,
    and OIDC/cloud URLs without making external network requests.
  - Active mode optionally queries public CT logs (`crt.sh`) or `subfinder` ONLY
    for public (non-loopback / non-private / non-RFC2606) domains, and keeps
    discovered sibling subdomains split cleanly between `in_scope_subdomains` and
    `out_of_scope_related`.
"""
from __future__ import annotations

import ipaddress
import json
import re
import shutil
import subprocess
from typing import Any
from urllib.parse import urlparse

import httpx

from core.config import RunContext
from core.models import FlowRecord

_HIGH_VALUE_SUB_RE = re.compile(
    r"(?i)(^|\.)(dev|staging|stage|uat|sandbox|qa|test|internal|admin|api|auth|sso|login|beta|preprod|corp|vpn|portal)\."
)
_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _root_domain(host: str) -> str:
    h = (host or "").strip().lower().split(":", 1)[0].rstrip(".")
    if not h or _IP_RE.match(h) or "." not in h:
        return h
    parts = h.split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "gov", "ac") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _is_non_public_host(domain: str) -> bool:
    host = (domain or "").strip().lower().split(":", 1)[0]
    if not host or host in ("localhost",) or host.endswith((".local", ".internal", ".test", ".example", ".localhost")):
        return True
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        return ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_link_local
    except ValueError:
        return False


def _query_crtsh(domain: str) -> set[str]:
    found: set[str] = set()
    try:
        r = httpx.get(
            "https://crt.sh/",
            params={"q": f"%.{domain}", "output": "json"},
            timeout=15.0,
        )
        if r.status_code != 200 or not (r.text or "").lstrip().startswith("["):
            return found
        rows = json.loads(r.text)
        for row in rows[:400]:
            if not isinstance(row, dict):
                continue
            for entry in str(row.get("name_value") or "").splitlines():
                h = entry.strip().lower().lstrip("*.")
                if h and "." in h and (h == domain or h.endswith("." + domain)):
                    found.add(h)
    except Exception:
        pass
    return found


def _query_subfinder(domain: str) -> set[str]:
    if not shutil.which("subfinder"):
        return set()
    try:
        out = subprocess.run(
            ["subfinder", "-d", domain, "-silent"],
            capture_output=True, text=True, timeout=90,
        )
        return {l.strip().lower() for l in out.stdout.splitlines() if l.strip()}
    except Exception:
        return set()


def _extract_host(val: str) -> str:
    if not val:
        return ""
    if "://" in val:
        return (urlparse(val).hostname or "").lower()
    clean = val.strip().lower().lstrip("*.").split("/", 1)[0].split(":", 1)[0]
    return clean if "." in clean else ""


def extract_from_artifacts(
    ctx: RunContext,
    flows: list[FlowRecord],
    *,
    tech_profile: dict[str, Any] | None = None,
    js_analysis: dict[str, Any] | None = None,
    base_url: str = "",
) -> dict[str, Any]:
    """Passively classify observed subdomains, related out-of-scope subdomains, and external trust origins."""
    candidates: set[str] = set()
    root_domains: set[str] = set()

    if base_url:
        bh = (urlparse(base_url).hostname or "").lower()
        if bh:
            candidates.add(bh)
            root_domains.add(_root_domain(bh))

    for fr in flows:
        if fr.host:
            h = fr.host.lower().split(":", 1)[0]
            candidates.add(h)
            if ctx.scope.allowed(h):
                root_domains.add(_root_domain(h))
        rh = {k.lower(): v for k, v in (fr.resp_headers or {}).items()}
        for hk in ("location", "access-control-allow-origin"):
            eh = _extract_host(rh.get(hk, ""))
            if eh:
                candidates.add(eh)

    for ext_o in (tech_profile or {}).get("external_origins") or []:
        eh = _extract_host(str(ext_o))
        if eh:
            candidates.add(eh)

    for u in (js_analysis or {}).get("endpoints") or []:
        if isinstance(u, str) and u.startswith(("http://", "https://")):
            eh = (urlparse(u).hostname or "").lower()
            if eh:
                candidates.add(eh)

    in_scope: set[str] = set()
    related_out_of_scope: set[str] = set()
    third_party: set[str] = set()
    for h in candidates:
        if not h:
            continue
        is_related = any(h == rd or h.endswith("." + rd) for rd in root_domains if rd)
        if ctx.scope.allowed(h):
            in_scope.add(h)
        elif is_related:
            related_out_of_scope.add(h)
        else:
            third_party.add(h)

    interesting = sorted(h for h in (in_scope | related_out_of_scope) if _HIGH_VALUE_SUB_RE.search(h))
    return {
        "root_domains": sorted(rd for rd in root_domains if rd),
        "in_scope_subdomains": sorted(in_scope),
        "out_of_scope_related": sorted(related_out_of_scope)[:50],
        "interesting_subdomains": interesting[:25],
        "third_party_origins": sorted(third_party)[:40],
    }


def discover(
    ctx: RunContext,
    flows: list[FlowRecord],
    *,
    tech_profile: dict[str, Any] | None = None,
    js_analysis: dict[str, Any] | None = None,
    base_url: str = "",
    passive: bool = False,
) -> dict[str, Any]:
    """Run passive artifact mining plus optional public CT-log/subfinder discovery when active."""
    res = extract_from_artifacts(
        ctx, flows, tech_profile=tech_profile, js_analysis=js_analysis, base_url=base_url
    )
    rcfg = ctx.settings.get("recon", {})
    if passive or not rcfg.get("enable_subdomains", True) or not rcfg.get("enable_ct_logs", True):
        return res

    extra_in: set[str] = set(res["in_scope_subdomains"])
    extra_rel: set[str] = set(res["out_of_scope_related"])
    for rd in res["root_domains"]:
        if _is_non_public_host(rd):
            continue
        if not ctx.scope.allowed(rd):
            continue
        discovered = _query_crtsh(rd) | _query_subfinder(rd)
        for h in discovered:
            if ctx.scope.allowed(h):
                extra_in.add(h)
            else:
                extra_rel.add(h)

    interesting = sorted(h for h in (extra_in | extra_rel) if _HIGH_VALUE_SUB_RE.search(h))
    res["in_scope_subdomains"] = sorted(extra_in)[:80]
    res["out_of_scope_related"] = sorted(extra_rel)[:50]
    res["interesting_subdomains"] = interesting[:25]
    return res

