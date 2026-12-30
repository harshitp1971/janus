"""OAuth/OIDC authorization-code & token lifecycle checks (passive + active replay).

  code_replay : passive duplicate-code exchange detection, missing JWT expiry / long lifetime,
                and captured single-use code replay surface
  active      : replays captured POST /token exchange with negative control to confirm code reuse
"""
from __future__ import annotations

from urllib.parse import parse_qsl, urlencode, urlparse

from checks.base import CheckInput
from checks.common import build_evidence, clean_req_headers, collect_flows, make_finding, responses_near_identical
from core.http import SafeClient
from core.models import Confidence, Finding, Severity
from engine.diff import _is_error_body

_MAX_REASONABLE_TTL = 86400  # 24h for ID tokens per RFC 9700 hardening guidance


def _f(sig, fid: str, title: str, sev: str, conf: str, ev: dict, endpoint: str = "", notes: str = "") -> Finding:
    return make_finding(
        sig,
        fid=fid or sig.get("id", "code_replay"),
        title=title,
        category=sig.get("category", "oauth-code"),
        severity=sev,
        confidence=conf,
        endpoint=endpoint,
        default_ref="RFC 9700 §4.2",
        evidence=ev,
        notes=notes,
    )


def check_code_replay(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    f = ci.oauth_a

    # 1) Detect if exact same authorization code was exchanged >= 2 times with HTTP 200 in capture
    code_exchanges: dict[str, list[str]] = {}
    for fr in collect_flows(ci, include_b=True):
        if fr.method.upper() != "POST":
            continue
        ep = (fr.path or "").split("?", 1)[0]
        if "/token" not in ep.lower():
            continue
        pairs = dict(parse_qsl(fr.req_body or "", keep_blank_values=True))
        c = pairs.get("code", "")
        if c and (fr.status or 0) == 200 and "access_token" in (fr.resp_body or ""):
            code_exchanges.setdefault(c, []).append(ep)

    confirmed_passive_replay = False
    for code_val, eps in code_exchanges.items():
        if len(eps) >= 2:
            confirmed_passive_replay = True
            ev = build_evidence(
                classification="Authorization Code Replayed Successfully in Traffic Capture",
                methodology="passive_duplicate_token_exchange_correlation",
                target=eps[0],
                remediation="Enforce strict single-use authorization code invalidation and revoke all issued tokens on reuse (RFC 6749 §4.1.2 / RFC 9700 §4.2).",
                extra={"code_prefix": code_val[:8] + "...", "successful_exchanges": len(eps)},
            )
            out.append(_f(
                ci.signature,
                ci.signature.get("id", "oauth_code_replay"),
                f"Authorization code exchanged {len(eps)} times with 200 OK in captured traffic",
                Severity.HIGH.value,
                Confidence.HIGH.value,
                ev,
                endpoint=eps[0],
                notes="Same authorization code issued access tokens multiple times cleanly indicating missing single-use invalidation.",
            ))
            break

    # 2) ID token lifetime / missing `exp` claim audit (when id_token captured)
    claims = f.id_token_claims or {}
    if claims:
        if "exp" not in claims:
            ev_exp = build_evidence(
                classification="OIDC id_token Missing Expiration (`exp`) Claim",
                methodology="passive_id_token_lifetime_audit",
                target=f.token_url or "",
                remediation="Always set bounded short `exp` timestamps on all issued ID and JWT access tokens.",
                extra={"claims_keys": sorted(claims.keys())},
            )
            out.append(_f(
                ci.signature,
                "oauth_token_no_expiry",
                "OIDC id_token missing `exp` expiration claim",
                Severity.HIGH.value,
                Confidence.HIGH.value,
                ev_exp,
                endpoint=urlparse(f.token_url or "").path,
                notes="Tokens without `exp` remain valid indefinitely if accepted without revocation lists.",
            ))
        elif isinstance(claims.get("exp"), (int, float)) and isinstance(claims.get("iat"), (int, float)):
            ttl = claims["exp"] - claims["iat"]
            if ttl > _MAX_REASONABLE_TTL:
                ev_ttl = build_evidence(
                    classification="Excessive OIDC Token Lifetime (>24h)",
                    methodology="passive_id_token_lifetime_audit",
                    target=f.token_url or "",
                    remediation="Issue short-lived ID/access tokens (minutes to a few hours) and rotate refresh tokens.",
                    extra={"ttl_seconds": ttl},
                )
                out.append(_f(
                    ci.signature,
                    "oauth_token_long_lifetime",
                    f"OIDC id_token lifetime exceeds 24 hours ({int(ttl)}s)",
                    Severity.LOW.value,
                    Confidence.HIGH.value,
                    ev_ttl,
                    endpoint=urlparse(f.token_url or "").path,
                    notes="Long token lifetimes expand window of abuse after token leakage or user logout.",
                ))

    # 3) Flag captured single-use code for replay verification if not already confirmed
    if f.code and not confirmed_passive_replay:
        ev = build_evidence(
            classification="Authorization Code Replay Surface",
            methodology="passive_authorization_code_surface_check",
            target=f.token_url or "",
            remediation="Invalidate authorization codes immediately after first use and revoke downstream tokens on replay attempts.",
            extra={"code_prefix": f.code[:8] + "...", "token_url": f.token_url},
        )
        out.append(_f(
            ci.signature,
            ci.signature.get("id", "oauth_code_replay"),
            "Authorization code captured — test single-use / replay",
            Severity.MEDIUM.value,
            Confidence.LOW.value,
            ev,
            endpoint=urlparse(f.token_url or "").path,
            notes="Re-submit this code to /token; a second 200 OK means code replay is possible.",
        ))
    return out


def run_active(ci: CheckInput) -> list[Finding]:
    """ACTIVE: Replay captured POST /token code exchange alongside an invalid-code negative control."""
    out: list[Finding] = []
    client = SafeClient(ci.ctx)
    try:
        seen_eps: set[str] = set()
        for fr in collect_flows(ci):
            if fr.method.upper() != "POST":
                continue
            ep = (fr.path or "").split("?", 1)[0]
            if "/token" not in ep.lower() or ep in seen_eps:
                continue
            pairs = parse_qsl(fr.req_body or "", keep_blank_values=True)
            code_val = next((v for k, v in pairs if k == "code"), "")
            if not code_val or (fr.status or 0) != 200:
                continue
            seen_eps.add(ep)
            hdrs = clean_req_headers(fr.req_headers)

            # Negative control: invalid code must be rejected before trusting replay
            bad_pairs = [(k, "invalid-ar-code-ctrl" if k == "code" else v) for k, v in pairs]
            try:
                if hasattr(client, "post"):
                    r_ctrl = client.post(fr.url, headers=hdrs, content=urlencode(bad_pairs).encode(), reason="lifecycle:bad_code_ctrl")
                    r_rep = client.post(fr.url, headers=hdrs, content=(fr.req_body or "").encode(), reason="lifecycle:code_replay")
                else:
                    r_ctrl = client.request("POST", fr.url, headers=hdrs, content=urlencode(bad_pairs).encode(), reason="lifecycle:bad_code_ctrl")
                    r_rep = client.request("POST", fr.url, headers=hdrs, content=(fr.req_body or "").encode(), reason="lifecycle:code_replay")
            except Exception:
                continue

            if (
                r_rep is not None
                and r_rep.status_code == 200
                and "access_token" in (r_rep.text or "")
                and not _is_error_body(r_rep.text or "")
                and not responses_near_identical(r_rep, r_ctrl)
            ):
                ev = build_evidence(
                    classification="Confirmed Authorization Code Replay Vulnerability",
                    methodology="active_token_code_replay_with_invalid_code_control",
                    target=ep,
                    remediation="Invalidate authorization codes atomically on first exchange and revoke previously issued tokens if reused (RFC 9700 §4.2).",
                    extra={
                        "endpoint": ep,
                        "replay_status": r_rep.status_code,
                        "control_status": r_ctrl.status_code if r_ctrl else None,
                    },
                )
                out.append(_f(
                    ci.signature,
                    "oauth_code_replay_confirmed",
                    f"Authorization code replay accepted at {ep} (code not single-use)",
                    Severity.HIGH.value,
                    Confidence.HIGH.value,
                    ev,
                    endpoint=ep,
                    notes="Token endpoint exchanged a previously used authorization code again for fresh tokens.",
                ))
    finally:
        client.close()
    return out


DISPATCH = {
    "code_replay": check_code_replay,
    "active": run_active,
}


def run(ci: CheckInput) -> list[Finding]:
    which = ci.signature.get("detector_fn")
    if which in DISPATCH:
        return DISPATCH[which](ci)
    return check_code_replay(ci)
