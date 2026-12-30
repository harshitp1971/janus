"""OAuth Scope Escalation & Consent Bypass checks (passive).

  scope_escalation : granted token/claim scope exceeds requested scope
  prompt_none      : silent auth (`prompt=none`) / missing explicit consent verification
"""
from __future__ import annotations

import json
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from checks.base import CheckInput
from checks.common import build_evidence, collect_flows, hdr_map, make_finding
from core.http import SafeClient
from core.models import Confidence, Finding, Severity

_PRIVILEGED_SCOPES = frozenset({"admin", "root", "superuser", "write:all", "*", "offline_access"})


def _f(sig, fid: str, title: str, sev: str, conf: str, ev: dict, endpoint: str = "", poc: str = "", notes: str = "") -> Finding:
    return make_finding(
        sig,
        fid=fid or sig.get("id", "scope"),
        title=title,
        category=sig.get("category", "oauth-scope"),
        severity=sev,
        confidence=conf,
        endpoint=endpoint,
        default_ref="RFC 6749 §3.3 / RFC 9700",
        evidence=ev,
        poc=poc,
        notes=notes,
    )


def _extract_granted_scopes(ci: CheckInput) -> set[str]:
    f = ci.oauth_a
    granted: set[str] = set()
    tok_path = urlparse(f.token_url or "").path if f.token_url else ""
    for fr in collect_flows(ci, include_b=True):
        ep = (fr.path or "").split("?", 1)[0]
        if not ((f.token_url and fr.url == f.token_url) or (tok_path and ep == tok_path) or "/token" in ep):
            continue
        if not (fr.resp_body or "").lstrip().startswith("{"):
            continue
        try:
            data = json.loads(fr.resp_body)
            if isinstance(data, dict) and isinstance(data.get("scope"), str):
                granted.update(s for s in data["scope"].split() if s)
        except Exception:
            pass
    # Also inspect JWT access/ID token `scope` / `scp` / `permissions` claims if present
    for item in getattr(f, "bearer_jwts", []) or []:
        c = item.get("claims") or {}
        if isinstance(c.get("scope"), str):
            granted.update(c["scope"].split())
        for list_key in ("scp", "permissions"):
            if isinstance(c.get(list_key), list):
                granted.update(str(x) for x in c[list_key])
    return granted


def check_scope_escalation(ci: CheckInput) -> list[Finding]:
    f = ci.oauth_a
    requested = {s for s in (f.scope or "").split() if s}
    granted = _extract_granted_scopes(ci)
    extra = sorted(granted - requested)
    if requested and extra:
        priv_hit = [s for s in extra if s.lower() in _PRIVILEGED_SCOPES or "admin" in s.lower()]
        sev = Severity.CRITICAL.value if priv_hit else Severity.HIGH.value
        ev = build_evidence(
            classification="OAuth Scope Escalation Beyond Requested Scopes",
            methodology="passive_requested_vs_granted_scope_diff",
            target=f.token_url or "",
            remediation="Enforce strict per-client scope allowlists and grant at most the intersection of client policy and user-consented scopes.",
            extra={"requested": sorted(requested), "granted": sorted(granted), "extra": extra, "privileged_extra": priv_hit},
        )
        return [_f(
            ci.signature,
            ci.signature.get("id", "scope_escalation"),
            "Granted scope wider than requested (scope escalation)",
            sev,
            Confidence.HIGH.value if priv_hit else Confidence.MEDIUM.value,
            ev,
            endpoint=f.token_url or "",
            notes="Authorization server granted unrequested scopes outside client's authorization request.",
        )]
    return []


def check_prompt_none(ci: CheckInput) -> list[Finding]:
    f = ci.oauth_a
    if not f.authorize_url:
        return []
    silent_observed = "prompt=none" in f.authorize_url.lower()
    ev = build_evidence(
        classification="OAuth Silent Authentication / Consent Bypass Surface",
        methodology="passive_prompt_none_consent_surface",
        target=urlparse(f.authorize_url).path,
        remediation="Enforce stored explicit user consent records per `(user, client_id, scope_set)` before allowing `prompt=none`.",
        extra={"authorize_url": f.authorize_url[:100], "prompt_none_observed": silent_observed},
    )
    return [_f(
        ci.signature,
        ci.signature.get("id", "prompt_none"),
        "Silent authentication (`prompt=none`) issued without fresh consent check"
        if silent_observed
        else "Test silent auth / consent bypass (prompt=none)",
        Severity.MEDIUM.value,
        Confidence.MEDIUM.value if silent_observed else Confidence.LOW.value,
        ev,
        endpoint=urlparse(f.authorize_url).path,
        poc="Replay /authorize with `prompt=none` using unconsented or elevated scopes to verify explicit consent enforcement.",
        notes="Silent authentication must fail with `consent_required` unless the exact requested scopes were already consented.",
    )]


def check_active_scope_and_consent(ci: CheckInput) -> list[Finding]:
    """Actively test `/authorize` for scope privilege escalation & silent `prompt=none` consent bypass."""
    f = ci.oauth_a
    if not f.authorize_url:
        return []
    out: list[Finding] = []
    client = SafeClient(ci.ctx)
    parsed = urlparse(f.authorize_url)
    qs = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True)]
    base_scopes = f.scope or "openid profile"

    try:
        # 1) Active scope elevation probe (`admin offline_access`)
        elev_qs = [(k, f"{base_scopes} admin" if k == "scope" else v) for k, v in qs]
        if not any(k == "scope" for k, _ in elev_qs):
            elev_qs.append(("scope", f"{base_scopes} admin"))
        elev_url = urlunparse(parsed._replace(query=urlencode(elev_qs)))
        try:
            r_sc = client.get(elev_url, reason="oauth_scope_escalation_active")
        except Exception:
            r_sc = None
        if r_sc is not None:
            loc = hdr_map(r_sc.headers).get("location", "")
            loc_low = loc.lower()
            if r_sc.status_code in (301, 302, 303, 307, 308) and ("code=" in loc_low or "access_token=" in loc_low or "id_token=" in loc_low) and "error=" not in loc_low:
                ev = build_evidence(
                    classification="Active OAuth Scope Escalation Confirmed",
                    methodology="active_authorize_admin_scope_probe",
                    target=parsed.path,
                    param="scope",
                    remediation="Enforce strict per-client allowlisted scopes on `/authorize` and reject unrecognized elevated scopes with `invalid_scope`.",
                    extra={"requested_scope": f"{base_scopes} admin", "location": loc[:120], "status": r_sc.status_code, "probe_url": elev_url},
                )
                out.append(_f(
                    ci.signature,
                    "scope_escalation_active",
                    f"Authorization server granted escalated `admin` scope at {parsed.path}",
                    Severity.CRITICAL.value,
                    Confidence.HIGH.value,
                    ev,
                    endpoint=parsed.path,
                    poc=f"GET `{elev_url}` redirected with token/code instead of `error=invalid_scope`.",
                ))

        # 2) Active `prompt=none` silent consent bypass check
        pnone_qs = [(k, v) for k, v in qs if k != "prompt"] + [("prompt", "none")]
        if not any(k == "scope" for k, _ in pnone_qs):
            pnone_qs.append(("scope", base_scopes))
        pnone_url = urlunparse(parsed._replace(query=urlencode(pnone_qs)))
        try:
            r_pn = client.get(pnone_url, reason="oauth_prompt_none_active")
        except Exception:
            r_pn = None
        if r_pn is not None:
            loc = hdr_map(r_pn.headers).get("location", "")
            loc_low = loc.lower()
            if r_pn.status_code in (301, 302, 303, 307, 308) and ("code=" in loc_low or "id_token=" in loc_low or "access_token=" in loc_low) and "consent_required" not in loc_low and "login_required" not in loc_low:
                ev = build_evidence(
                    classification="Active Silent Consent Bypass (`prompt=none`)",
                    methodology="active_authorize_prompt_none_probe",
                    target=parsed.path,
                    param="prompt",
                    remediation="Require explicit consent records or return `error=consent_required` when `prompt=none` cannot verify prior consent.",
                    extra={"location": loc[:120], "status": r_pn.status_code, "probe_url": pnone_url},
                )
                out.append(_f(
                    ci.signature,
                    "prompt_none_active_bypass",
                    f"`prompt=none` silently issued auth code/token without interactive consent at {parsed.path}",
                    Severity.HIGH.value,
                    Confidence.HIGH.value,
                    ev,
                    endpoint=parsed.path,
                    poc=f"GET `{pnone_url}` returned `{loc[:100]}` directly.",
                ))
    finally:
        client.close()
    return out


DISPATCH = {
    "scope_escalation": check_scope_escalation,
    "prompt_none": check_prompt_none,
    "active": check_active_scope_and_consent,
}


def run(ci: CheckInput) -> list[Finding]:
    which = ci.signature.get("detector_fn")
    if which in DISPATCH:
        return DISPATCH[which](ci)
    return check_scope_escalation(ci) + check_prompt_none(ci)
