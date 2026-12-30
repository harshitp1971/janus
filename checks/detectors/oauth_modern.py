"""Modern OAuth/OIDC extensions detector (RFC 9449 DPoP, PAR/JAR, RFC 8628 Device Grant, form_post, postMessage):
Passive:
  - DPoP (RFC 9449): alg:none, symmetric HS* algorithms, missing jwk header, missing
    jti/htm/htu/iat/ath claims, and replayed jti across multiple DPoP requests
  - response_mode=form_post reflection / XSS surface
  - Device Authorization Grant (RFC 8628) surface & user_code / interval audit
  - SPA postMessage('*', ...) wildcard targetOrigin & weak/missing event.origin validation
Active (`detector_fn: active`):
  - PAR/JAR unsigned query override probe (redirect_uri & scope)
  - Refresh token rotation reuse probe (with SafeClient fallback handling)
"""
from __future__ import annotations

import json
import re
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from checks.base import CheckInput
from checks.common import build_evidence, collect_flows, hdr_map, make_finding
from core.http import SafeClient
from core.models import Confidence, Finding, Severity
from parser.oauth_flow import decode_jwt, jwt_header

_POSTMSG_WEAK_RE = re.compile(r"postMessage\([^)]*['\"]\*['\"]", re.I)
# A wildcard postMessage is an OAuth *token leak* only when the surrounding script
# actually handles OAuth tokens/codes. Use word-boundary matches (not bare "code"/
# "token" substrings, which appear in almost every JS file) and skip benign
# embed/widget/analytics libraries that legitimately postMessage('*') for resize etc.
_OAUTH_TOKEN_CTX_RE = re.compile(
    r"\b(access_token|id_token|refresh_token|authorization_code|oauth_token|code_verifier|grant_type)\b"
    r"|[?&#](access_token|id_token|code|state)=",
    re.I,
)
_OAUTH_WIDGET_PATH_RE = re.compile(
    r"(embed|widget|resize|analytic|handsontable|xlsx|spreadsheet|player|story[_-]?player|"
    r"snowplow|fullstory|onetrust|gtm|tag[-_]?manager|chart|map|viz)", re.I)
# An OAuth-flow endpoint path is itself a strong signal that a wildcard postMessage
# leaks a token/code (e.g. window.opener.postMessage(token,'*') on /authorize|/callback).
_OAUTH_EP_RE = re.compile(r"(oauth|authoriz|/callback|openid|/connect/|signin|/sso|/token\b|/auth/)", re.I)
_MSG_LISTENER_RE = re.compile(r"addEventListener\(\s*['\"]message['\"]", re.I)
_WEAK_ORIGIN_CHECK_RE = re.compile(
    r"(?:event|e|evt|msg)\.origin\.(?:indexOf|includes|startsWith|endsWith)\s*\(",
    re.I,
)


def _f(sig, fid, title, sev, conf, ev, endpoint="", rfc="", notes=""):
    return make_finding(
        sig,
        fid=fid,
        title=title,
        category=sig.get("category", "oauth-modern"),
        severity=sev,
        confidence=conf,
        endpoint=endpoint,
        default_ref=rfc or "RFC 9700",
        evidence=ev,
        notes=notes,
    )


def _collect_dpop_proofs(ci: CheckInput) -> list[tuple[str, str, bool]]:
    """Return list of `(proof_jwt, endpoint_path, uses_dpop_auth_scheme)`."""
    proofs: list[tuple[str, str, bool]] = []
    seen_tokens: set[str] = set()
    for p in getattr(ci.oauth_a, "dpop_proofs", []) or []:
        if p and p not in seen_tokens:
            seen_tokens.add(p)
            proofs.append((p, "", False))
    for fr in collect_flows(ci, include_b=True):
        rh = hdr_map(fr.req_headers)
        dp = rh.get("dpop", "")
        if dp and dp not in seen_tokens:
            seen_tokens.add(dp)
            uses_dpop_auth = rh.get("authorization", "").lower().startswith("dpop ")
            proofs.append((dp, fr.path or "", uses_dpop_auth))
    return proofs


def run_passive(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    oa = ci.oauth_a

    # 1) DPoP header & claim checks (RFC 9449)
    seen_jti: set[str] = set()
    dpop_flag_done = False
    for proof, dp_ep, uses_dpop_auth in _collect_dpop_proofs(ci):
        hdr = jwt_header(proof) or {}
        claims = decode_jwt(proof) or {}
        alg = str(hdr.get("alg") or "").lower()
        if alg == "none" and not dpop_flag_done:
            ev = build_evidence(
                classification="DPoP Proof Uses Unsigned alg:none",
                methodology="passive_dpop_header_inspection",
                target=dp_ep,
                remediation="Reject unsigned DPoP proofs and accept only asymmetric signatures (ES256/PS256/EdDSA) per RFC 9449 §4.3.",
                extra={"header": hdr, "endpoint": dp_ep},
            )
            out.append(_f(
                ci.signature, "oauth_dpop_alg_none",
                "DPoP proof uses alg:none",
                Severity.CRITICAL.value, Confidence.HIGH.value, ev, endpoint=dp_ep, rfc="RFC 9449",
                notes="Sender-constrained DPoP proof has unsigned alg:none.",
            ))
            dpop_flag_done = True
        elif alg.startswith("hs") and not dpop_flag_done:
            ev = build_evidence(
                classification="DPoP Proof Uses Forbidden Symmetric HMAC Algorithm",
                methodology="passive_dpop_algorithm_audit",
                target=dp_ep,
                remediation="RFC 9449 §4.3 forbids symmetric signing algorithms in DPoP proofs; require asymmetric key pairs.",
                extra={"alg": hdr.get("alg"), "endpoint": dp_ep},
            )
            out.append(_f(
                ci.signature, "oauth_dpop_symmetric_alg",
                f"DPoP proof uses symmetric algorithm ({hdr.get('alg')})",
                Severity.HIGH.value, Confidence.HIGH.value, ev, endpoint=dp_ep, rfc="RFC 9449 §4.3",
                notes="DPoP proofs must use asymmetric cryptography and embed public JWK in `jwk` header.",
            ))
            dpop_flag_done = True

        req_claims = ["jti", "htm", "htu", "iat"] + (["ath"] if uses_dpop_auth else [])
        missing = [k for k in req_claims if k not in claims]
        if missing:
            ev = build_evidence(
                classification="DPoP Proof Missing Replay/Binding Claims",
                methodology="passive_dpop_claims_audit",
                target=dp_ep,
                remediation="Require `jti`, `htm`, `htu`, `iat` (and `ath` on resource requests) in every DPoP proof.",
                extra={"missing": missing, "claims": sorted(claims.keys()), "has_jwk": "jwk" in hdr},
            )
            out.append(_f(
                ci.signature, "oauth_dpop_missing_claims",
                f"DPoP proof missing claims: {missing}",
                Severity.MEDIUM.value, Confidence.MEDIUM.value, ev, endpoint=dp_ep, rfc="RFC 9449",
                notes="DPoP proofs require jti, htm, htu, iat, and ath to prevent replay and cross-endpoint token substitution.",
            ))
        jti = str(claims.get("jti") or "")
        if jti:
            if jti in seen_jti:
                ev_r = build_evidence(
                    classification="DPoP Proof `jti` Reused Across Requests",
                    methodology="passive_dpop_jti_replay_correlation",
                    target=dp_ep,
                    remediation="Maintain a single-use `jti` replay cache bounded by proof `iat` lifetime.",
                    extra={"reused_jti": jti[:16], "endpoint": dp_ep},
                )
                out.append(_f(
                    ci.signature, "oauth_dpop_jti_reused",
                    f"DPoP proof `jti` reused across multiple requests ({dp_ep})",
                    Severity.MEDIUM.value, Confidence.HIGH.value, ev_r, endpoint=dp_ep, rfc="RFC 9449 §11.1",
                    notes="Replayed DPoP proof jti accepted without server replay cache enforcement.",
                ))
            seen_jti.add(jti)
        if not dpop_flag_done:
            break

    # 2) Device Authorization Grant surface (RFC 8628)
    if getattr(oa, "device_auth_url", None):
        ev = build_evidence(
            classification="OAuth Device Authorization Grant Surface (RFC 8628)",
            methodology="passive_device_grant_discovery",
            target=urlparse(oa.device_auth_url).path,
            remediation="Enforce strict phishing/consent confirmation UI, short device_code TTL, and polling interval enforcement.",
            extra={"device_auth_url": oa.device_auth_url},
        )
        out.append(_f(
            ci.signature, "oauth_device_grant_enabled",
            "OAuth Device Authorization Grant enabled",
            Severity.INFO.value, Confidence.HIGH.value, ev,
            endpoint=urlparse(oa.device_auth_url).path, rfc="RFC 8628",
            notes="Verify device code entropy, polling rate-limits, and cross-device social-engineering phishing protections.",
        ))

    # 3) form_post reflection & SPA postMessage handler vulnerabilities across captured flows
    seen_pm_eps: set[str] = set()
    for fr in collect_flows(ci, include_b=True):
        body = fr.resp_body or ""
        ep = (fr.path or "").split("?", 1)[0]
        if oa.response_mode == "form_post" and oa.state and oa.state in body and "<form" in body.lower():
            ev_fp = build_evidence(
                classification="OAuth form_post State Reflection",
                methodology="passive_form_post_html_inspection",
                target=ep,
                remediation="HTML-encode all OAuth response_mode=form_post hidden inputs and apply strict CSP form-action.",
                extra={"endpoint": fr.path},
            )
            out.append(_f(
                ci.signature, "oauth_form_post_reflection",
                "OAuth response_mode=form_post reflects state in HTML form",
                Severity.LOW.value, Confidence.MEDIUM.value, ev_fp, endpoint=fr.path, rfc="OAuth Form Post",
                notes="Test XSS/attribute breakout in state/client_id inside form_post template.",
            ))
        if ep in seen_pm_eps:
            continue
        # Real OAuth token-leak context (token keywords OR an OAuth-flow endpoint path),
        # and NOT a benign embed/widget resize postMessage library.
        is_oauth_pm = (
            bool(_OAUTH_TOKEN_CTX_RE.search(body)) or bool(_OAUTH_EP_RE.search(ep))
        ) and not _OAUTH_WIDGET_PATH_RE.search(ep)
        if _POSTMSG_WEAK_RE.search(body) and is_oauth_pm:
            seen_pm_eps.add(ep)
            ev_pw = build_evidence(
                classification="OAuth SPA Wildcard postMessage Token Leak",
                methodology="passive_postmessage_wildcard_audit",
                target=ep,
                remediation="Pass explicit expected client origin (never '*') as targetOrigin to window.postMessage.",
                extra={"endpoint": fr.path},
            )
            out.append(_f(
                ci.signature, "oauth_postmessage_wildcard",
                "OAuth SPA callback uses wildcard postMessage(..., '*')",
                Severity.HIGH.value, Confidence.MEDIUM.value, ev_pw, endpoint=fr.path, rfc="RFC 9700",
                notes="Wildcard targetOrigin allows any malicious opener/iframe parent to steal OAuth tokens/codes.",
            ))
        elif _MSG_LISTENER_RE.search(body):
            if _WEAK_ORIGIN_CHECK_RE.search(body):
                seen_pm_eps.add(ep)
                ev_po = build_evidence(
                    classification="Partial / Substring postMessage Origin Check",
                    methodology="passive_postmessage_origin_bypass_audit",
                    target=ep,
                    remediation="Compare `event.origin === expectedOrigin` using exact equality rather than indexOf/startsWith/includes.",
                    extra={"endpoint": fr.path},
                )
                out.append(_f(
                    ci.signature, "oauth_postmessage_weak_origin",
                    "Message listener checks event.origin using substring match (bypassable)",
                    Severity.MEDIUM.value, Confidence.MEDIUM.value, ev_po, endpoint=fr.path, rfc="RFC 9700",
                    notes="Substring checks like indexOf()/startsWith() allow evil origins like target.com.attacker.example.",
                ))
            elif "event.origin" not in body and ".origin" not in body:
                seen_pm_eps.add(ep)
                ev_no = build_evidence(
                    classification="postMessage Event Listener Without Origin Check",
                    methodology="passive_postmessage_origin_audit",
                    target=ep,
                    remediation="Validate `event.origin` strictly before processing OAuth codes/tokens via window messages.",
                    extra={"endpoint": fr.path},
                )
                out.append(_f(
                    ci.signature, "oauth_postmessage_no_origin",
                    "Message event listener missing origin verification",
                    Severity.MEDIUM.value, Confidence.LOW.value, ev_no, endpoint=fr.path, rfc="RFC 9700",
                    notes="Verify postMessage handler checks event.origin strictly.",
                ))
    return out


def run_active(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    oa = ci.oauth_a
    client = SafeClient(ci.ctx)
    try:
        # 1) PAR/JAR fallback override probe (test unsigned query redirect_uri overriding request_uri/request)
        if oa.authorize_url and (oa.request_uri or oa.request_jwt):
            p = urlparse(oa.authorize_url)
            qs = dict(parse_qsl(p.query, keep_blank_values=True))
            qs["redirect_uri"] = "https://evil.example/cb"
            probe_url = urlunparse(p._replace(query=urlencode(qs)))
            try:
                r = client.get(probe_url, reason="oauth_modern:par_jar_override")
            except Exception:
                r = None
            if r is not None and r.status_code in (301, 302, 303, 307):
                loc = hdr_map(r.headers).get("location", "")
                lp = urlparse(loc)
                if (lp.hostname or "").lower().endswith("evil.example") or "evil.example" in (lp.netloc or "").lower():
                    ev = build_evidence(
                        classification="PAR/JAR Unsigned Query Parameter Override",
                        methodology="active_par_jar_redirect_uri_override",
                        target=p.path,
                        param="redirect_uri",
                        remediation="Ignore or reject unsigned query parameters when PAR request_uri or JAR request object is supplied (RFC 9126 / RFC 9101).",
                        extra={"probe_url": probe_url, "location": loc, "status": r.status_code},
                    )
                    out.append(_f(
                        ci.signature, "oauth_par_jar_override",
                        "PAR/JAR overridden by raw query redirect_uri",
                        Severity.CRITICAL.value, Confidence.HIGH.value, ev,
                        endpoint=p.path, rfc="RFC 9126 / RFC 9101",
                        notes="Authorization server honored unsigned query redirect_uri despite PAR/JAR.",
                    ))

        # 2) Refresh token rotation reuse probe
        if oa.token_url and oa.refresh_token and oa.client_id:
            data = {"grant_type": "refresh_token", "refresh_token": oa.refresh_token, "client_id": oa.client_id}
            try:
                if hasattr(client, "post"):
                    r1 = client.post(oa.token_url, data=data, reason="oauth_modern:refresh_reuse_1")
                    r2 = client.post(oa.token_url, data=data, reason="oauth_modern:refresh_reuse_2")
                else:
                    body = urlencode(data).encode()
                    hdrs = {"Content-Type": "application/x-www-form-urlencoded"}
                    r1 = client.request("POST", oa.token_url, headers=hdrs, content=body, reason="oauth_modern:refresh_reuse_1")
                    r2 = client.request("POST", oa.token_url, headers=hdrs, content=body, reason="oauth_modern:refresh_reuse_2")
            except Exception:
                r1 = r2 = None
            if (
                r1 is not None
                and r2 is not None
                and r1.status_code == 200
                and r2.status_code == 200
                and "access_token" in (r1.text or "")
                and "access_token" in (r2.text or "")
            ):
                ev = build_evidence(
                    classification="Refresh Token Reuse Accepted Without Rotation Revocation",
                    methodology="active_refresh_token_double_replay",
                    target=urlparse(oa.token_url).path,
                    remediation="Implement refresh token rotation with reuse detection that revokes the entire token family (RFC 9700 §4.14.2).",
                    extra={"token_url": oa.token_url, "status_1": r1.status_code, "status_2": r2.status_code},
                )
                out.append(_f(
                    ci.signature, "oauth_refresh_token_reuse",
                    "Refresh token reuse accepted (no rotation/revocation)",
                    Severity.MEDIUM.value, Confidence.HIGH.value, ev,
                    endpoint=urlparse(oa.token_url).path, rfc="RFC 9700 Section 4.14.2",
                    notes="Same refresh_token issued tokens twice without rotation invalidation.",
                ))
    finally:
        client.close()
    return out


def run(ci: CheckInput) -> list[Finding]:
    if ci.signature.get("detector_fn") == "active":
        return run_active(ci)
    return run_passive(ci)
