"""Anti-hallucination grounding gate for findings.

Every finding produced by detectors, YAML probes, recon, or LLM-assisted
reasoning must pass evidence and scope checks before reaching the final report.
"""
from __future__ import annotations

from typing import Optional
from urllib.parse import urlparse

from core.models import Confidence, Finding, FlowRecord, Severity


def _known_paths(flows: list[FlowRecord], endpoints: list) -> set[str]:
    paths: set[str] = set()
    for fr in flows:
        if fr.path:
            paths.add(fr.path.split("?", 1)[0].lower())
        if fr.url:
            paths.add(urlparse(fr.url).path.lower())
    for ep in endpoints or []:
        u = getattr(ep, "url_template", "") or (ep.get("url_template", "") if isinstance(ep, dict) else "")
        if u:
            clean = urlparse(u).path.lower() if "://" in u else u.split("?", 1)[0].lower()
            paths.add(clean)
            if "{" in clean:
                paths.add(clean.split("{", 1)[0].rstrip("/"))
    return {p for p in paths if p}


def verify_finding(
    finding: Finding,
    flows: list[FlowRecord],
    endpoints: list | None = None,
    base_url: Optional[str] = None,
    scope=None,
) -> tuple[bool, str]:
    """Validate that a finding is grounded in observed traffic/recon/evidence."""
    if not finding.title or not finding.category:
        return False, "missing title or category"

    ev = finding.evidence or {}
    # 1) Scope check if a concrete URL is cited in evidence or endpoint
    for candidate_url in (ev.get("url"), ev.get("bypass_url"), ev.get("probe_url"), finding.endpoint):
        if isinstance(candidate_url, str) and candidate_url.startswith(("http://", "https://")):
            if scope is not None and not scope.allowed(candidate_url):
                return False, f"out-of-scope url: {candidate_url}"

    # 2) High/Critical findings must carry concrete evidence (never empty dict)
    if finding.severity in (Severity.CRITICAL.value, Severity.HIGH.value) and not ev:
        return False, "high/critical finding lacks supporting evidence"

    # 3) If flows/endpoints exist and finding cites a specific path endpoint, verify it
    #    relates to captured/recon surface or allowed synthetic client/JWKS/attack-chain sources
    known = _known_paths(flows, endpoints or [])
    ep = (finding.endpoint or "").split("?", 1)[0].lower()
    if ep.startswith(("http://", "https://")):
        ep = urlparse(ep).path.lower()
    if known and ep and ep.startswith("/") and ep not in ("/", "/.well-known/jwks.json", "/jwks.json"):
        if not any(ep == kp or kp in ep or ep in kp for kp in known):
            if not any(
                k in ev
                for k in (
                    "where",
                    "store",
                    "jwks_url",
                    "device_auth_url",
                    "components",
                    "cname",
                    "sourcemap",
                    "discovered_spec",
                    "probe_url",
                    "bypass_url",
                    "mutated_url",
                    "dns_record",
                    "shadow_route",
                    "oob_callback",
                    "cracked_secret",
                    "bucket_url",
                    "source_url",
                    "write_endpoint",
                    "read_endpoint",
                    "injected_header",
                    "upload_endpoint",
                    "served_url",
                    "registration_endpoint",
                    "supporting",
                )
            ):
                return False, f"endpoint '{finding.endpoint}' not grounded in captured flows/endpoints"

    # 4) Active probe hits marked high confidence must have non-error HTTP status if present
    #    (except subdomain takeovers & intentional error-cache probes where 404/403 is the proof)
    status = ev.get("status") or ev.get("mutated_status") or ev.get("ne_status")
    is_error_as_proof = (
        finding.category in ("subdomain-takeover", "command-surface")
        or "takeover" in (finding.id or "").lower()
        or "error_cache" in (finding.id or "").lower()
        or "error_leak" in (finding.id or "").lower()
    )
    if not is_error_as_proof and status in (401, 403, 404) and finding.confidence == Confidence.HIGH.value:
        return False, f"high-confidence finding has blocked status {status}"

    return True, "grounded"


def filter_grounded(
    findings: list[Finding],
    flows: list[FlowRecord],
    endpoints: list | None = None,
    base_url: Optional[str] = None,
    scope=None,
    audit=None,
) -> tuple[list[Finding], list[tuple[Finding, str]]]:
    verified: list[Finding] = []
    rejected: list[tuple[Finding, str]] = []
    for f in findings:
        ok, reason = verify_finding(f, flows, endpoints, base_url, scope)
        if ok:
            verified.append(f)
        else:
            rejected.append((f, reason))
            if audit is not None:
                audit.record(
                    "grounding_reject",
                    f.endpoint or f.id,
                    reason=reason,
                    title=f.title,
                    category=f.category,
                )
    return verified, rejected
