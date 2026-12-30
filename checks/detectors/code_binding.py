"""Authorization-code binding & client confusion checks (RFC 9700 §4.2 / CVE-2026-32245 class).

  code_injection   : auth code exchanged without client_secret/PKCE verifier or missing state [passive]
  client_confusion : id_token 'aud'/'azp' disagrees with authorize client_id across A/B/JWTs [passive]
"""
from __future__ import annotations

from urllib.parse import parse_qsl, urlencode, urlparse

from checks.base import CheckInput
from checks.common import build_evidence, clean_req_headers, collect_flows, make_finding
from core.http import SafeClient
from core.models import Confidence, Finding, Severity


def _f(sig, fid: str, title: str, sev: str, conf: str, ev: dict, endpoint: str = "", poc: str = "", notes: str = "") -> Finding:
    return make_finding(
        sig,
        fid=fid or sig.get("id", "code_binding"),
        title=title,
        category=sig.get("category", "oauth-code"),
        severity=sev,
        confidence=conf,
        endpoint=endpoint,
        default_ref="RFC 9700 §4.2",
        evidence=ev,
        poc=poc,
        notes=notes,
    )


def _token_binding_signals(ci: CheckInput) -> tuple[bool, bool, bool]:
    """Return `(has_client_secret_or_assertion, has_pkce_verifier, same_code_seen_twice)`."""
    has_secret = False
    has_verifier = bool(ci.oauth_a.code_challenge)
    code_hits = 0
    for fr in collect_flows(ci, include_b=True):
        body = fr.req_body or ""
        if not body and "=" not in body:
            continue
        pairs = dict(parse_qsl(body, keep_blank_values=True))
        if pairs.get("client_secret") or pairs.get("client_assertion"):
            has_secret = True
        if pairs.get("code_verifier"):
            has_verifier = True
        if ci.oauth_a.code and pairs.get("code") == ci.oauth_a.code:
            code_hits += 1
    return has_secret, has_verifier, code_hits > 1


def check_code_injection(ci: CheckInput) -> list[Finding]:
    f = ci.oauth_a
    if not f.code:
        return []
    has_secret, has_verifier, replayed = _token_binding_signals(ci)
    unprotected_code = not has_secret and not has_verifier
    missing_state = not bool(f.state)
    conf = Confidence.MEDIUM.value if (unprotected_code or missing_state) else Confidence.LOW.value
    ev = build_evidence(
        classification="OAuth Authorization Code Client/Session Binding Audit",
        methodology="passive_token_exchange_binding_analysis",
        target=f.token_url or "",
        remediation="Bind authorization codes to `client_id`, `redirect_uri`, `code_challenge` (PKCE S256), and session `state` with strict single-use enforcement.",
        extra={
            "code_prefix": f.code[:8] + "...",
            "client_id": f.client_id,
            "has_client_secret_or_assertion": has_secret,
            "has_pkce": has_verifier,
            "has_state": bool(f.state),
            "code_seen_multiple_exchanges": replayed,
        },
    )
    return [_f(
        ci.signature,
        ci.signature.get("id", "code_injection"),
        "Authorization code exchanged without client secret/PKCE binding (injection risk)"
        if unprotected_code
        else "Authorization code — test cross-client / cross-session injection",
        Severity.HIGH.value,
        conf,
        ev,
        endpoint=f.token_url or "",
        poc="Exchange captured code at /token with a different client_id or inject into another browser session without matching state/PKCE.",
        notes="If /token does not bind codes to client identity, PKCE verifier, and user session, attackers can inject victim/attacker codes (CVE-2026-32245).",
    )]


def check_client_confusion(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    f = ci.oauth_a
    tokens: list[tuple[str, dict]] = []
    if f.id_token_claims:
        tokens.append(("id_token_a", f.id_token_claims))
    ob = getattr(ci, "oauth_b", None)
    if ob and ob.id_token_claims:
        tokens.append(("id_token_b", ob.id_token_claims))

    for label, claims in tokens:
        expected_client = (ob.client_id if label == "id_token_b" and ob else None) or f.client_id
        if not expected_client or not claims:
            continue
        aud = claims.get("aud")
        azp = claims.get("azp")
        aud_list = [str(x) for x in aud] if isinstance(aud, list) else ([str(aud)] if aud else [])
        if aud_list and expected_client not in aud_list:
            ev = build_evidence(
                classification="OIDC Token Audience (`aud`) Mismatch / Cross-Client Confusion",
                methodology="passive_id_token_aud_azp_validation",
                target=f.token_url or "",
                remediation="Enforce strict `aud` (containing only trusted `client_id`) and `azp` verification on all ID/access tokens.",
                extra={"token": label, "aud": aud, "azp": azp, "expected_client_id": expected_client},
            )
            out.append(_f(
                ci.signature,
                ci.signature.get("id", "client_confusion"),
                "id_token 'aud' != authorize client_id (client confusion)",
                Severity.HIGH.value,
                Confidence.MEDIUM.value,
                ev,
                endpoint=f.token_url or "",
                notes="Token minted for a different audience (`aud`) was received by this client — cross-client/cross-tenant confusion.",
            ))
            break
        if len(aud_list) > 1 and (not azp or str(azp) != expected_client):
            ev = build_evidence(
                classification="Multi-Audience ID Token Missing Matching `azp`",
                methodology="passive_id_token_azp_validation",
                target=f.token_url or "",
                remediation="Per OIDC Core §3.1.3.7, verify `azp` equals our `client_id` whenever `aud` contains multiple audiences.",
                extra={"token": label, "aud": aud_list, "azp": azp, "expected_client_id": expected_client},
            )
            out.append(_f(
                ci.signature,
                ci.signature.get("id", "client_confusion"),
                "Multi-audience id_token lacks matching `azp` authorized party claim",
                Severity.MEDIUM.value,
                Confidence.MEDIUM.value,
                ev,
                endpoint=f.token_url or "",
                notes="Multi-audience tokens without strict `azp` validation enable token substitution across OAuth clients.",
            ))
            break
    # OIDC Hybrid/Code response_type binding claims (`c_hash` / `s_hash` / `at_hash`)
    rt_vals = (getattr(f, "response_type", "") or "").lower()
    if claims and ("code" in rt_vals or "id_token" in rt_vals) and "token" in rt_vals:
        missing_hashes = [h for h in ("at_hash", "c_hash") if h in (("at_hash" if "token" in rt_vals else ""), ("c_hash" if "code" in rt_vals else "")) and h not in claims]
        if missing_hashes:
            out.append(_f(
                ci.signature,
                "oidc_missing_binding_hashes",
                f"OIDC hybrid `id_token` omits {', '.join(missing_hashes)} binding claim(s)",
                Severity.MEDIUM.value,
                Confidence.MEDIUM.value,
                build_evidence(
                    classification="Missing OIDC Hash Binding Claims (`c_hash`/`at_hash`)",
                    methodology="passive_hybrid_id_token_hash_audit",
                    target=f.token_url or urlparse(f.authorize_url or "").path,
                    remediation="Include cryptographically bound `at_hash` and `c_hash` claims in hybrid/implicit OIDC ID tokens (OIDC Core §3.3.2).",
                    extra={"missing_claims": missing_hashes, "response_type": rt_vals},
                ),
                endpoint=f.token_url or urlparse(f.authorize_url or "").path,
            ))
    return out


def check_active_code_binding(ci: CheckInput) -> list[Finding]:
    """Actively verify whether `/token` enforces client_id & PKCE code_verifier binding."""
    f = ci.oauth_a
    if not f.token_url or not f.code:
        return []
    tok_flow = None
    tok_path = urlparse(f.token_url).path
    for fr in collect_flows(ci):
        if fr.method.upper() == "POST" and (fr.path or "").split("?")[0] == tok_path and f.code in (fr.req_body or ""):
            tok_flow = fr
            break
    if tok_flow is None:
        return []

    out: list[Finding] = []
    client = SafeClient(ci.ctx)
    hdrs = clean_req_headers(tok_flow.req_headers)
    hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
    base_pairs = dict(parse_qsl(tok_flow.req_body or "", keep_blank_values=True))

    try:
        # Probe 1: swap client_id to wrong client with original code
        if f.client_id:
            mut1 = dict(base_pairs)
            mut1["client_id"] = "ar_wrong_client_9x"
            try:
                r1 = client.post(tok_flow.url, headers=hdrs, content=urlencode(mut1).encode(), reason="code_binding_client_swap")
            except Exception:
                r1 = None
            if r1 is not None and r1.status_code == 200 and ("access_token" in (r1.text or "") or "id_token" in (r1.text or "")):
                out.append(_f(
                    ci.signature,
                    "oauth_code_client_binding_bypass",
                    "Authorization code exchanged under mismatched `client_id` (cross-client injection)",
                    Severity.CRITICAL.value,
                    Confidence.HIGH.value,
                    build_evidence(
                        classification="Authorization Code Not Bound to client_id",
                        methodology="active_token_client_id_swap",
                        target=tok_path,
                        param="client_id",
                        remediation="Bind issued authorization codes strictly to `client_id` and `redirect_uri` inside `/token` exchange.",
                        extra={"swapped_client_id": "ar_wrong_client_9x", "status": r1.status_code, "probe_url": tok_flow.url},
                    ),
                    endpoint=tok_path,
                ))

        # Probe 2: strip or corrupt code_verifier when PKCE used
        if "code_verifier" in base_pairs:
            mut2 = dict(base_pairs)
            mut2["code_verifier"] = "ar_wrong_pkce_verifier_999999999999999999999"
            try:
                r2 = client.post(tok_flow.url, headers=hdrs, content=urlencode(mut2).encode(), reason="code_binding_pkce_verifier")
            except Exception:
                r2 = None
            if r2 is not None and r2.status_code == 200 and ("access_token" in (r2.text or "") or "id_token" in (r2.text or "")):
                out.append(_f(
                    ci.signature,
                    "oauth_pkce_verifier_ignored",
                    "PKCE `code_verifier` mismatch still issued tokens at `/token`",
                    Severity.CRITICAL.value,
                    Confidence.HIGH.value,
                    build_evidence(
                        classification="PKCE Verification Bypass at /token",
                        methodology="active_pkce_wrong_verifier_probe",
                        target=tok_path,
                        param="code_verifier",
                        remediation="Recompute S256(code_verifier) and enforce constant-time equality with stored `code_challenge`.",
                        extra={"status": r2.status_code, "probe_url": tok_flow.url},
                    ),
                    endpoint=tok_path,
                ))
    finally:
        client.close()
    return out


DISPATCH = {
    "code_injection": check_code_injection,
    "client_confusion": check_client_confusion,
    "active": check_active_code_binding,
}


def run(ci: CheckInput) -> list[Finding]:
    which = ci.signature.get("detector_fn")
    if which in DISPATCH:
        return DISPATCH[which](ci)
    return check_code_injection(ci) + check_client_confusion(ci)
