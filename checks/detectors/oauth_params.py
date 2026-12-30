"""OAuth/OIDC parameter security checks (passive + optional active PKCE/state probes):
  - state    : missing state, weak/low-entropy state, or cross-user state reuse (CSRF)
  - pkce     : missing code_challenge, 'plain' / omitted code_challenge_method downgrade
  - implicit : Implicit/Hybrid response_type token exposure, Location #fragment tokens, missing nonce
  - noauth   : unverified email/upn claim in ID/bearer tokens (nOAuth pre-ATO)
  - mixup    : missing 'iss' in id_token or callback response (RFC 9207 mix-up surface)
  - active   : live /authorize state/PKCE strip verification (when detector_fn == 'active')
"""
from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from checks.base import CheckInput
from checks.common import build_evidence, collect_flows, hdr_map, make_finding
from core.http import SafeClient
from core.models import Confidence, Finding, Severity

_FRAG_TOK_RE = re.compile(r"#[^\s]*(?:access_token|id_token)=")


def _f(sig, title, sev, conf, ev, endpoint="", notes="", fid=None):
    return make_finding(
        sig,
        fid=fid or sig.get("id", "oauth"),
        title=title,
        category=sig.get("category", "oauth"),
        severity=sev,
        confidence=conf,
        endpoint=endpoint,
        default_ref="RFC 9700",
        evidence=ev,
        notes=notes,
    )


def _shannon(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in c.values())


def check_state(ci: CheckInput) -> list[Finding]:
    f = ci.oauth_a
    if not f.authorize_url:
        return []
    out: list[Finding] = []
    if not f.state:
        ev = build_evidence(
            classification="Missing OAuth State Parameter (Login CSRF)",
            methodology="passive_authorize_url_state_audit",
            target=urlparse(f.authorize_url).path,
            param="state",
            remediation="Generate a cryptographically random >=128-bit single-use `state` tied to the browser session before redirecting to /authorize.",
            extra={"authorize_url": f.authorize_url},
        )
        out.append(_f(
            ci.signature, "OAuth 'state' missing — CSRF / login-CSRF possible",
            Severity.HIGH.value, Confidence.MEDIUM.value, ev,
            endpoint=urlparse(f.authorize_url).path,
            notes="No state param observed; authorization response is vulnerable to CSRF / account linking CSRF.",
        ))
        return out

    # Check entropy / predictability / cross-user reuse of state
    st = f.state
    ob = getattr(ci, "oauth_b", None)
    if ob and ob.state and ob.state == st:
        ev = build_evidence(
            classification="Static / Reused OAuth State Across Distinct Users",
            methodology="passive_cross_user_state_comparison",
            target=urlparse(f.authorize_url).path,
            param="state",
            remediation="Bind unique per-flow random state values to each user's HTTP-only session.",
            extra={"shared_state_prefix": st[:8] + "..."},
        )
        out.append(_f(
            ci.signature, "OAuth 'state' identical across User A and User B (CSRF fixation)",
            Severity.HIGH.value, Confidence.HIGH.value, ev,
            endpoint=urlparse(f.authorize_url).path,
            notes="Predictable or constant state parameter does not protect against Login CSRF.",
        ))
    elif len(st) < 10 or st.isdigit() or _shannon(st) < 2.5:
        ev = build_evidence(
            classification="Weak / Low-Entropy OAuth State Parameter",
            methodology="passive_state_entropy_analysis",
            target=urlparse(f.authorize_url).path,
            param="state",
            remediation="Use >=128 bits of CSPRNG output for OAuth state.",
            extra={"state_len": len(st), "entropy": round(_shannon(st), 2)},
        )
        out.append(_f(
            ci.signature, "OAuth 'state' has low entropy / predictable structure",
            Severity.MEDIUM.value, Confidence.MEDIUM.value, ev,
            endpoint=urlparse(f.authorize_url).path,
            notes="Weak state values may be guessed or forged in CSRF attacks.",
        ))
    return out


def check_pkce(ci: CheckInput) -> list[Finding]:
    f = ci.oauth_a
    if not f.authorize_url:
        return []
    rt = (f.response_type or "").lower()
    out: list[Finding] = []
    if rt == "code" and not f.code_challenge:
        ev = build_evidence(
            classification="PKCE Omitted on Authorization-Code Flow",
            methodology="passive_authorize_pkce_audit",
            target=urlparse(f.authorize_url).path,
            param="code_challenge",
            remediation="Require S256 PKCE (`code_challenge` + `code_challenge_method=S256`) on all OAuth clients (RFC 9700 §2.1.1).",
            extra={"authorize_url": f.authorize_url, "response_type": f.response_type},
        )
        out.append(_f(
            ci.signature, "PKCE not used on an authorization-code flow",
            Severity.HIGH.value, Confidence.MEDIUM.value, ev,
            endpoint=urlparse(f.authorize_url).path,
            notes="No code_challenge — code interception possible; also test PKCE downgrade.",
        ))
    elif f.code_challenge:
        qs = dict(parse_qsl(urlparse(f.authorize_url).query, keep_blank_values=True))
        method = (qs.get("code_challenge_method") or "").lower()
        if not method or method == "plain":
            ev = build_evidence(
                classification="Weak PKCE Challenge Method ('plain' or Omitted)",
                methodology="passive_pkce_method_audit",
                target=urlparse(f.authorize_url).path,
                param="code_challenge_method",
                remediation="Enforce `code_challenge_method=S256` and reject `plain` or missing challenge methods.",
                extra={"code_challenge_method": method or "<omitted>"},
            )
            out.append(_f(
                ci.signature, "PKCE uses weak 'plain' code_challenge_method (downgrade risk)",
                Severity.MEDIUM.value, Confidence.HIGH.value, ev,
                endpoint=urlparse(f.authorize_url).path,
                notes="With method=plain, an attacker observing code_challenge can replay it directly as code_verifier.",
            ))
    return out


def check_implicit(ci: CheckInput) -> list[Finding]:
    f = ci.oauth_a
    rt = (f.response_type or "").lower()
    out: list[Finding] = []
    if "token" in rt or "id_token" in rt:
        qs = dict(parse_qsl(urlparse(f.authorize_url or "").query, keep_blank_values=True))
        has_nonce = bool(qs.get("nonce"))
        ev = build_evidence(
            classification="OAuth Implicit / Hybrid Front-Channel Token Exposure",
            methodology="passive_response_type_implicit_check",
            target=urlparse(f.authorize_url or "").path,
            param="response_type",
            remediation="Migrate to Authorization Code flow with PKCE (`response_type=code`); require `nonce` if `id_token` is issued.",
            extra={"response_type": f.response_type, "has_nonce": has_nonce},
        )
        out.append(_f(
            ci.signature, "Implicit flow in use (token in URL)",
            Severity.MEDIUM.value, Confidence.MEDIUM.value, ev,
            endpoint=urlparse(f.authorize_url or "").path,
            notes="Implicit flow exposes tokens in URL fragment/browser history; prefer code+PKCE."
                  + (" Also missing `nonce` replay parameter." if not has_nonce else ""),
        ))
        return out

    # Also catch Location URL fragment tokens in captured responses even if authorize flow was partial
    for fr in collect_flows(ci):
        loc = hdr_map(fr.resp_headers).get("location", "")
        if _FRAG_TOK_RE.search(loc):
            ev = build_evidence(
                classification="Bearer / ID Token Returned in URL Fragment",
                methodology="passive_redirect_fragment_token_check",
                target=fr.path,
                remediation="Use authorization code + PKCE instead of front-channel URL fragments.",
                extra={"location": loc[:120]},
            )
            out.append(_f(
                ci.signature, "OAuth token exposed in redirect URL fragment (Implicit flow)",
                Severity.MEDIUM.value, Confidence.HIGH.value, ev,
                endpoint=fr.path,
                notes="Redirect returned access_token/id_token directly in URL fragment.",
            ))
            break
    return out


def check_noauth(ci: CheckInput) -> list[Finding]:
    """nOAuth class: OIDC id_token carries an email with email_verified falsy or missing."""
    claim_sources: list[tuple[str, dict]] = []
    if ci.oauth_a.id_token_claims:
        claim_sources.append(("id_token", ci.oauth_a.id_token_claims))
    ob = getattr(ci, "oauth_b", None)
    if ob and ob.id_token_claims:
        claim_sources.append(("id_token_b", ob.id_token_claims))

    for src, claims in claim_sources:
        if "email" not in claims:
            continue
        verified = claims.get("email_verified")
        if verified in (False, "false", "0", 0, None):
            ev = build_evidence(
                classification="nOAuth Unverified Email Claim Risk",
                methodology="passive_token_claim_verification_check",
                target=src,
                param="email_verified",
                remediation="Do not link/authenticate accounts solely by unverified `email`; require immutable `sub`/`oid` or verified `email_verified=true`.",
                extra={"source": src, "email": claims.get("email"), "email_verified": verified},
            )
            return [_f(
                ci.signature, "nOAuth risk: email claim not marked verified",
                Severity.CRITICAL.value, Confidence.LOW.value, ev,
                endpoint=src if src.startswith(("http", "/")) else "",
                notes="If the app links/identifies accounts by this unverified email, "
                      "pre-account-takeover (nOAuth) is possible. Confirm linking behaviour.",
            )]
    return []


def check_mixup(ci: CheckInput) -> list[Finding]:
    """Mix-up (RFC 9207): missing 'iss' in id_token or callback parameters."""
    f = ci.oauth_a
    claims = f.id_token_claims
    if claims and not claims.get("iss"):
        ev = build_evidence(
            classification="OAuth/OIDC Mix-Up Surface (Missing iss Claim)",
            methodology="passive_id_token_iss_check",
            target=urlparse(f.token_url or f.authorize_url or "").path,
            param="iss",
            remediation="Validate strict `iss` claim and callback `iss` parameter (RFC 9207) on multi-IdP integrations.",
            extra={"claims_keys": sorted(claims.keys())},
        )
        return [_f(
            ci.signature, "No 'iss' in id_token — mix-up / confused-deputy surface",
            Severity.MEDIUM.value, Confidence.LOW.value, ev,
            notes="Validate iss (RFC 9207) when multiple IdPs are supported.",
        )]

    # Check if authorize callback returned ?code= without RFC 9207 `iss` parameter
    for fr in collect_flows(ci):
        qs = dict(parse_qsl(urlparse(fr.url or "").query, keep_blank_values=True))
        if "code" in qs and ("state" in qs or "callback" in (fr.path or "").lower()) and "iss" not in qs:
            ev = build_evidence(
                classification="OAuth Authorization Callback Lacks RFC 9207 'iss' Parameter",
                methodology="passive_callback_rfc9207_iss_check",
                target=fr.path,
                remediation="Return RFC 9207 `iss` parameter on authorization responses and bind callback per-IdP state.",
                extra={"callback_path": fr.path, "params": sorted(qs.keys())},
            )
            return [_f(
                ci.signature, "OAuth callback omits RFC 9207 'iss' parameter (mix-up defense missing)",
                Severity.LOW.value, Confidence.LOW.value, ev, endpoint=fr.path,
                notes="Without RFC 9207 `iss` verification, multi-IdP flows rely exclusively on per-IdP redirect URIs/state binding.",
            )]
    return []


def run_active(ci: CheckInput) -> list[Finding]:
    """ACTIVE: Probe whether AS allows stripping PKCE (`code_challenge`) or `state` from /authorize."""
    f = ci.oauth_a
    if not f.authorize_url:
        return []
    out: list[Finding] = []
    parsed = urlparse(f.authorize_url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    client = SafeClient(ci.ctx)
    try:
        if f.code_challenge:
            stripped_qs = [(k, v) for k, v in pairs if k not in ("code_challenge", "code_challenge_method")]
            probe_url = urlunparse(parsed._replace(query=urlencode(stripped_qs)))
            try:
                r = client.get(probe_url, reason="oauth_params:pkce_strip")
            except Exception:
                r = None
            if r is not None and r.status_code in (301, 302, 303, 307):
                loc = hdr_map(r.headers).get("location", "")
                if "code=" in loc and "error=" not in loc:
                    ev = build_evidence(
                        classification="PKCE Downgrade / Stripping Accepted",
                        methodology="active_pkce_strip_authorize_probe",
                        target=parsed.path,
                        param="code_challenge",
                        remediation="Require PKCE on /authorize for this client and reject requests omitting code_challenge.",
                        extra={"probe_url": probe_url, "location": loc[:120], "status": r.status_code},
                    )
                    out.append(_f(
                        ci.signature, "PKCE enforcement bypassed when code_challenge omitted",
                        Severity.HIGH.value, Confidence.HIGH.value, ev,
                        endpoint=parsed.path, fid="oauth_pkce_downgrade_confirmed",
                        notes="Authorization server issued authorization code even after stripping PKCE parameters.",
                    ))
        if f.state:
            stripped_st = [(k, v) for k, v in pairs if k != "state"]
            probe_url = urlunparse(parsed._replace(query=urlencode(stripped_st)))
            try:
                r = client.get(probe_url, reason="oauth_params:state_strip")
            except Exception:
                r = None
            if r is not None and r.status_code in (301, 302, 303, 307):
                loc = hdr_map(r.headers).get("location", "")
                if ("code=" in loc or "access_token=" in loc) and "error=" not in loc:
                    ev = build_evidence(
                        classification="OAuth State Parameter Optional on /authorize",
                        methodology="active_state_strip_authorize_probe",
                        target=parsed.path,
                        param="state",
                        remediation="Require a non-empty `state` parameter at /authorize or enforce strict client-side state binding.",
                        extra={"probe_url": probe_url, "location": loc[:120]},
                    )
                    out.append(_f(
                        ci.signature, "Authorization server issued grant even when `state` parameter stripped",
                        Severity.MEDIUM.value, Confidence.HIGH.value, ev,
                        endpoint=parsed.path, fid="oauth_state_optional_confirmed",
                        notes="AS does not require `state` parameter on authorization requests.",
                    ))
    finally:
        client.close()
    return out


    return []


def check_modern_grants(ci: CheckInput) -> list[Finding]:
    """Audit RFC 8693 Token Exchange, CIBA backchannel auth, and FAPI 2.0 posture."""
    out: list[Finding] = []
    seen: set[str] = set()
    for fr in collect_flows(ci):
        ep = (fr.path or "").split("?")[0]
        body = fr.req_body or ""
        low = body.lower()
        if "token-exchange" in low and "token_exchange" not in seen:
            seen.add("token_exchange")
            qs = dict(parse_qsl(body, keep_blank_values=True))
            has_aud = bool(qs.get("audience") or qs.get("resource"))
            has_actor = bool(qs.get("actor_token"))
            if not has_aud:
                ev = build_evidence(
                    classification="OAuth 2.0 Token Exchange (RFC 8693) Missing Audience/Resource Pinning",
                    methodology="passive_rfc8693_token_exchange_audit",
                    target=ep,
                    param="audience",
                    remediation="Enforce explicit `audience` / `resource` target binding and validate `actor_token` delegation policies on RFC 8693 token exchange.",
                    extra={"has_actor_token": has_actor, "status": fr.status},
                )
                out.append(_f(
                    ci.signature,
                    "RFC 8693 Token Exchange request omits `audience`/`resource` scoping",
                    Severity.HIGH.value if fr.status == 200 else Severity.MEDIUM.value,
                    Confidence.HIGH.value,
                    ev,
                    endpoint=ep,
                    fid="oauth_token_exchange_unscoped",
                ))

        if ("bc-authorize" in ep.lower() or "auth_req_id" in (fr.resp_body or "").lower()) and "ciba" not in seen:
            seen.add("ciba")
            qs = dict(parse_qsl(body, keep_blank_values=True))
            if not qs.get("binding_message") and not qs.get("user_code"):
                ev = build_evidence(
                    classification="OIDC CIBA Backchannel Request Lacks Binding Message / User Code",
                    methodology="passive_ciba_binding_audit",
                    target=ep,
                    param="binding_message",
                    remediation="Require a visible `binding_message` or `user_code` on CIBA backchannel requests to prevent unsolicited push-prompt MFA fatigue.",
                    extra={"status": fr.status},
                )
                out.append(_f(
                    ci.signature,
                    "OIDC CIBA backchannel request omits `binding_message`/`user_code`",
                    Severity.MEDIUM.value,
                    Confidence.HIGH.value,
                    ev,
                    endpoint=ep,
                    fid="oauth_ciba_missing_binding_message",
                ))

    f = ci.oauth_a
    if (f.par_url or f.dpop_proofs) and f.authorize_url:
        alg = str((f.id_token_header or {}).get("alg") or "").upper()
        if alg.startswith("HS") or not f.code_challenge:
            ev = build_evidence(
                classification="FAPI 2.0 Security Profile Posture Gap",
                methodology="passive_fapi2_profile_audit",
                target=urlparse(f.authorize_url).path,
                remediation="FAPI 2.0 requires PAR + S256 PKCE + sender-constrained tokens (DPoP/mTLS) and asymmetric signatures (PS256/ES256/EdDSA).",
                extra={"id_token_alg": alg or "none", "has_pkce": bool(f.code_challenge), "has_dpop": bool(f.dpop_proofs)},
            )
            out.append(_f(
                ci.signature,
                "FAPI 2.0 profile gap: missing S256 PKCE or symmetric token algorithm alongside PAR/DPoP",
                Severity.MEDIUM.value,
                Confidence.HIGH.value,
                ev,
                endpoint=urlparse(f.authorize_url).path,
                fid="oauth_fapi2_profile_gap",
            ))
    return out


DISPATCH = {
    "state": check_state,
    "pkce": check_pkce,
    "implicit": check_implicit,
    "noauth": check_noauth,
    "mixup": check_mixup,
    "modern_grants": check_modern_grants,
    "active": run_active,
}


def run(ci: CheckInput) -> list[Finding]:
    which = ci.signature.get("detector_fn")
    if which and which in DISPATCH:
        return DISPATCH[which](ci)
    out = []
    for k in ("state", "pkce", "implicit", "noauth", "mixup", "modern_grants"):
        out += DISPATCH[k](ci)
    return out
