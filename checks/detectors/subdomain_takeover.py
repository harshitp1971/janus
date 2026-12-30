"""Subdomain Takeover detector (passive fingerprints + active scoped host verification).

Integrates with:
  - Captured flows & `dnsx.jsonl` CNAME/NXDOMAIN records.
  - Recon `attack_surface.json` / `js_analysis.json` (`cloud_assets` & discovered subdomains).
  - Expanded Can-I-Take-Over-XYZ provider error fingerprints (`run_active` via SafeClient).
"""
from __future__ import annotations

import json
import os
import re
import socket
from typing import Any
from urllib.parse import urlparse

from checks.base import CheckInput
from checks.common import build_evidence, collect_flows, load_attack_surface, make_finding
from core.http import SafeClient
from core.models import Confidence, Finding, Severity

_PROVIDER_FINGERPRINTS: list[tuple[str, str, str]] = [
    ("AWS S3", "NoSuchBucket", "The specified bucket does not exist"),
    ("DigitalOcean Spaces", "The specified bucket does not exist", "<Code>NoSuchBucket</Code>"),
    ("GitHub Pages", "There isn't a GitHub Pages site here.", ""),
    ("Heroku", "No such app", "herokucdn.com/error-pages"),
    ("Azure Web Apps", "404 Web Site not found", ""),
    ("Fastly", "Fastly error: unknown domain", ""),
    ("Shopify", "Sorry, this shop is currently unavailable", ""),
    ("Zendesk", "Help Center Closed", "Oops, this help center no longer exists"),
    ("Readme.io", "Project doesnt exist... yet!", ""),
    ("Netlify", "Not Found - Request ID:", ""),
    ("Ghost", "The thing you were looking for is no longer here", ""),
    ("Surge.sh", "project not found", ""),
    ("Pantheon", "404 error unknown site!", ""),
    ("Vercel", "The deployment could not be found", "DEPLOYMENT_NOT_FOUND"),
    ("Bitbucket", "Repository not found", ""),
    ("WordPress.com", "Do you want to register", ""),
    ("Webflow", "The page you are looking for doesn't exist", ""),
    ("Help Scout Docs", "No settings were found for this company", ""),
    ("Cargo Collective", "If you're moving your domain away from Cargo", ""),
    ("Fly.io", "no active machine", "fly-request-id"),
    ("Campaign Monitor", "Trying to access your account", ""),
    ("Unbounce", "The requested URL was not found on this server", ""),
]

_RISKY_CNAME_RE = re.compile(
    r"(?i)(s3\.amazonaws\.com|digitaloceanspaces\.com|github\.io|herokudns\.com|herokuapp\.com|"
    r"azurewebsites\.net|cloudapp\.azure\.com|trafficmanager\.net|cloudfront\.net|fastly\.net|"
    r"netlify\.app|ghost\.io|surge\.sh|vercel\.app|bitbucket\.io|helpscoutdocs\.com|"
    r"readme\.io|webflow\.io|fly\.dev)"
)
_ROOT_COOKIE_SCOPE_RE = re.compile(r"(?i)\bdomain=\s*\.?([a-z0-9.-]+\.[a-z]{2,})")


def _match_fingerprint(body: str, headers: dict[str, str] | None = None) -> str | None:
    if not body:
        return None
    hdrs_low = {k.lower(): str(v).lower() for k, v in (headers or {}).items()}
    for provider, sig1, sig2 in _PROVIDER_FINGERPRINTS:
        if provider == "Fly.io":
            if "no active machine" in body.lower() and "fly-request-id" in hdrs_low:
                return provider
            continue
        if provider == "DigitalOcean Spaces":
            if "digitaloceanspaces" in body.lower() and "nosuchbucket" in body.lower():
                return provider
            continue
        if sig1 and sig1 in body:
            return provider
        if sig2 and sig2 in body:
            return provider
    return None


def _takeover_finding(
    ci: CheckInput,
    *,
    fid: str,
    title: str,
    severity: str,
    confidence: str,
    endpoint: str,
    classification: str,
    methodology: str,
    extra: dict[str, Any] | None = None,
    poc: str = "",
    notes: str = "",
) -> Finding:
    ev = build_evidence(
        classification=classification,
        methodology=methodology,
        target=endpoint,
        remediation=(
            "Remove stale CNAME/A/NS DNS records before deprovisioning third-party cloud resources, and avoid wildcard cookie Domain scopes across subdomains."
        ),
        extra=extra,
    )
    return make_finding(
        ci.signature,
        fid=fid,
        title=title,
        category="subdomain-takeover",
        severity=severity,
        confidence=confidence,
        endpoint=endpoint,
        default_ref="OWASP WSTG-CONF-10",
        evidence=ev,
        poc=poc,
        notes=notes,
    )


def _escalation_context(flows: list[Any], host: str) -> dict[str, Any]:
    """Note cookie Domain scoping / parent relationship that increases takeover impact."""
    parent_cookie_domains: set[str] = set()
    for fr in flows:
        sc = ((fr.resp_headers or {}).get("set-cookie") or (fr.resp_headers or {}).get("Set-Cookie") or "")
        for m in _ROOT_COOKIE_SCOPE_RE.finditer(sc):
            dom = m.group(1).lstrip(".").lower()
            if host == dom or host.endswith(f".{dom}"):
                parent_cookie_domains.add(dom)
    return {"shared_parent_cookie_domains": sorted(parent_cookie_domains)}


def _dnsx_records(run_dir: str) -> list[dict[str, Any]]:
    dnsx_path = os.path.join(run_dir, "dnsx.jsonl")
    if not os.path.isfile(dnsx_path):
        return []
    rows: list[dict[str, Any]] = []
    with open(dnsx_path) as fh:
        for line in fh:
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    rows.append(obj)
            except Exception:
                continue
    return rows


def run_passive(ci: CheckInput) -> list[Finding]:
    """Detect provider unclaimed signatures and dangling CNAMEs from flows, dnsx, and recon."""
    out: list[Finding] = []
    seen: set[str] = set()
    flows = collect_flows(ci)

    # 1) Inspect captured flows for provider unclaimed fingerprints
    for fr in flows:
        host = (fr.host or urlparse(fr.url).hostname or "").lower()
        if not host or host in seen:
            continue
        prov = _match_fingerprint(fr.resp_body or "", fr.resp_headers)
        if prov:
            seen.add(host)
            esc = _escalation_context(flows, host)
            out.append(_takeover_finding(
                ci,
                fid="subdomain_takeover_fingerprint",
                title=f"Subdomain takeover fingerprint ({prov}) on {host}",
                severity=Severity.HIGH.value,
                confidence=Confidence.HIGH.value,
                endpoint=host,
                classification=f"Unclaimed Provider Fingerprint ({prov})",
                methodology="passive_response_provider_fingerprint",
                extra={"host": host, "provider": prov, "status": fr.status, **esc},
                notes=f"Response matches unclaimed {prov} error fingerprint — verify CNAME and claimability.",
            ))

    # 2) Inspect dnsx.jsonl CNAME + NXDOMAIN artifacts in run_dir
    for obj in _dnsx_records(ci.ctx.run_dir):
        host = (obj.get("host") or "").lower()
        if not host or host in seen:
            continue
        cnames = obj.get("cname") or []
        if isinstance(cnames, str):
            cnames = [cnames]
        a_recs = obj.get("a") or []
        dns_status = str(obj.get("status_code") or "").upper()
        is_nx = dns_status in ("NXDOMAIN", "SERVFAIL") or (bool(cnames) and isinstance(a_recs, list) and len(a_recs) == 0 and "status_code" in obj)

        for cn in cnames:
            if _RISKY_CNAME_RE.search(cn) or is_nx:
                seen.add(host)
                esc = _escalation_context(flows, host)
                out.append(_takeover_finding(
                    ci,
                    fid="subdomain_dangling_cname_candidate",
                    title=f"Third-party/dangling CNAME target on {host} -> {cn}",
                    severity=Severity.HIGH.value if is_nx else Severity.MEDIUM.value,
                    confidence=Confidence.HIGH.value if is_nx else Confidence.MEDIUM.value,
                    endpoint=host,
                    classification="Dangling NXDOMAIN CNAME" if is_nx else "Third-Party Service CNAME",
                    methodology="passive_dnsx_cname_audit",
                    extra={"host": host, "cname": cn, "nxdomain_or_no_a": is_nx, **esc},
                    notes="Verify whether the third-party CNAME resource is unclaimed/NXDOMAIN.",
                ))
                break
    return out


def resolve_dns_posture(host: str) -> dict[str, Any]:
    """Perform a lightweight DNS lookup (or DoH fallback skipped cleanly offline) to detect NXDOMAIN/dangling hosts."""
    h = (host or "").strip().lower().split(":")[0]
    if not h or h in ("localhost", "127.0.0.1", "::1"):
        return {"host": h, "resolved": True, "ips": ["127.0.0.1"]}
    try:
        infos = socket.getaddrinfo(h, None, proto=socket.IPPROTO_TCP)
        ips = sorted({str(row[4][0]) for row in infos if row and len(row) >= 5})
        return {"host": h, "resolved": bool(ips), "ips": ips[:6]}
    except socket.gaierror as exc:
        return {"host": h, "resolved": False, "ips": [], "dns_error": str(exc)[:120]}
    except Exception:
        return {"host": h, "resolved": True, "ips": []}


def run_active(ci: CheckInput) -> list[Finding]:
    """Verify live provider error fingerprints and dangling DNS across scoped captured, recon, and dnsx hosts."""
    out: list[Finding] = []
    hosts: list[str] = []
    flows = collect_flows(ci)

    def _add_host(h: str) -> None:
        h_clean = (h or "").strip().lower().split(":")[0]
        if h_clean and h_clean not in hosts:
            hosts.append(h_clean)

    for fr in flows:
        _add_host(fr.host or urlparse(fr.url).hostname or "")
    for ep in ci.endpoints or []:
        u = getattr(ep, "url_template", "") or (ep.get("url_template", "") if isinstance(ep, dict) else "")
        ex = (getattr(ep, "seen_values", {}) or {}).get("example", "") if not isinstance(ep, dict) else (ep.get("seen_values", {}) or {}).get("example", "")
        for cand in (u, ex):
            if "://" in str(cand):
                _add_host(urlparse(str(cand)).hostname or "")
    for obj in _dnsx_records(ci.ctx.run_dir):
        _add_host(str(obj.get("host") or ""))
    surface = load_attack_surface(ci)
    for asset_u in (surface.get("tech_profile") or {}).get("cloud_assets") or []:
        if "://" in str(asset_u):
            _add_host(urlparse(str(asset_u)).hostname or "")
    for sub_h in (surface.get("subdomains") or {}).get("in_scope_subdomains") or []:
        _add_host(str(sub_h))

    if not hosts:
        return out

    client = SafeClient(ci.ctx)
    try:
        for h in hosts[:12]:
            if not ci.ctx.scope.allowed(h):
                continue
            dns_info = resolve_dns_posture(h)
            matched_http = False
            for scheme in ("https", "http"):
                url = f"{scheme}://{h}/"
                try:
                    r = client.get(url, reason="subdomain_takeover:probe")
                except Exception:
                    continue
                if r is None:
                    continue
                prov = _match_fingerprint(r.text or "", dict(getattr(r, "headers", {}) or {}))
                if prov:
                    matched_http = True
                    esc = _escalation_context(flows, h)
                    out.append(_takeover_finding(
                        ci,
                        fid="subdomain_takeover_confirmed",
                        title=f"Subdomain takeover fingerprint ({prov}) confirmed on {h}",
                        severity=Severity.HIGH.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=h,
                        classification=f"Confirmed Subdomain Takeover ({prov})",
                        methodology="active_provider_fingerprint_probe",
                        extra={"host": h, "url": url, "provider": prov, "status": r.status_code, "dns": dns_info, **esc},
                        poc=f"Verify GET {url} returns unclaimed {prov} response.",
                        notes=f"Host {h} served unclaimed {prov} signature.",
                    ))
                    break
            if not matched_http and not dns_info.get("resolved", True) and dns_info.get("dns_error"):
                # Flag unresolved in-scope subdomain when DNS error indicates NXDOMAIN/dangling record
                if "." in h and not h.endswith(".invalid"):
                    esc = _escalation_context(flows, h)
                    out.append(_takeover_finding(
                        ci,
                        fid="subdomain_takeover_nxdomain_lead",
                        title=f"In-scope subdomain failed DNS resolution (`{dns_info['dns_error']}`): {h}",
                        severity=Severity.MEDIUM.value,
                        confidence=Confidence.MEDIUM.value,
                        endpoint=h,
                        classification="Dangling / Unresolved Subdomain DNS Record",
                        methodology="active_dns_resolution_audit",
                        extra={"host": h, "dns": dns_info, **esc},
                        notes="Verify CNAME/NS delegation for dangling cloud-service takeover.",
                    ))
    finally:
        client.close()
    return out


def run(ci: CheckInput) -> list[Finding]:
    if ci.signature.get("detector_fn") == "active":
        return run_active(ci)
    return run_passive(ci)
