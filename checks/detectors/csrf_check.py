"""Cross-Site Request Forgery (CSRF) detector (passive + active).

Passive (`detector_fn: passive` or default):
  - State-changing GET routes reachable with cookie authentication.
  - Cookie-authenticated POST/PUT/PATCH/DELETE lacking anti-CSRF tokens or custom
    preflight headers, correlated with Set-Cookie SameSite posture.
  - Implicit SameSite=Lax posture risks (omitted SameSite attribute / 2-minute Lax+POST window).
  - Weak, low-entropy, URL-leaked, or cross-user static CSRF tokens.
  - Naive double-submit cookie patterns (token matches non-HttpOnly cookie verbatim).
  - Unprotected form-urlencoded login POST issuing session cookies (Login CSRF surface).

Active (`detector_fn: active`, gated to non-destructive flows via SafeClient):
  - Token omission & invalid-token differential verification (`csrf_token_not_validated`).
  - Cross-session token binding verification using User B token under User A session
    (`csrf_token_not_bound_to_session`).
  - JSON -> text/plain CORS simple-request Content-Type downgrade (`csrf_content_type_text_plain`).
  - Origin / Sec-Fetch-Site cross-site rejection check (`csrf_cross_origin_accepted`).
  - _method override middleware bypass check on PUT/PATCH flows (`csrf_method_override_bypass`).
"""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from checks.base import CheckInput
from checks.common import (
    build_evidence,
    clean_req_headers,
    collect_flows,
    extract_flow_inputs,
    hdr_map,
    make_finding,
    parse_cookie_pairs,
    responses_near_identical,
)
from core.http import SafeClient
from core.models import Confidence, Finding, FlowRecord, Severity
from engine.diff import _is_error_body

_CSRF_HDRS = frozenset({
    "x-csrf-token", "x-xsrf-token", "x-csrftoken", "csrf-token",
    "x-csrf", "x-xsrf", "anti-csrf-token", "requestverificationtoken",
})
_CORS_CUSTOM_HDRS = _CSRF_HDRS | frozenset({
    "x-requested-with", "x-api-key", "x-auth-token", "x-custom-header",
})
_CSRF_PARAM_RE = re.compile(
    r"(?i)^(?:csrf_?token|_csrf|csrf|_token|authenticity_token|xsrf|xsrf_?token|"
    r"__RequestVerificationToken|anti_?csrf(?:_?token)?)$"
)
_CSRF_BODY_TEXT_RE = re.compile(
    r"(?i)\b(csrf_?token|_token|authenticity_token|xsrf|__RequestVerificationToken|anti_?csrf)\b"
)
_GET_MUTATE_RE = re.compile(
    r"(?i)(/delete|/remove|/logout|/approve|/transfer|/disable|/update-email|"
    r"/activate|/deactivate|/revoke|/cancel-subscription)"
)
_GET_MUTATE_QUERY_RE = re.compile(
    r"(?i)\b(?:action|cmd|op|do)=(?:delete|remove|logout|approve|transfer|disable|revoke)\b"
)
_NOISE_PATH_RE = re.compile(r"(?i)(^/cdn-cgi/|/telemetry|/metrics|/analytics|/beacon|/log-event)")
_DESTRUCTIVE_PATH_RE = re.compile(
    r"(?i)(?:^|[/_-])(delete|remove|destroy|drop|logout|signout|revoke|transfer|pay|"
    r"checkout|purchase|deactivate|terminate|reset[-_]?password|close[-_]?account)(?:$|[/_-])"
)
_OAUTH_NOISE_RE = re.compile(r"(?i)(/oauth/|/oidc/|/token$|/jwks|/userinfo|/\.well-known)")
_LOGIN_PATH_RE = re.compile(r"(?i)(^|/)(login|signin|sign-in|log-in)(/|$)")
_STATE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_SPLIT_SET_COOKIE_RE = re.compile(r"(?:\r?\n|,(?=\s*[!#$%&'*+\-.^_`|~0-9A-Za-z]+=))")
_SESSION_COOKIE_HINT_RE = re.compile(r"(?i)(sess|sid|auth|token|jwt|user|account|csrf|xsrf)")


def _parse_set_cookies(resp_headers: dict[str, str] | None) -> list[dict[str, Any]]:
    """Parse Set-Cookie attributes safely without splitting Expires timestamps."""
    raw = hdr_map(resp_headers).get("set-cookie", "")
    if not raw:
        return []
    parsed: list[dict[str, Any]] = []
    for item in _SPLIT_SET_COOKIE_RE.split(raw):
        parts = [p.strip() for p in item.split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name, value = parts[0].split("=", 1)
        name = name.strip()
        if not name:
            continue
        attrs_low = [p.lower() for p in parts[1:]]
        samesite = "missing"
        for a in attrs_low:
            if a.startswith("samesite="):
                val = a.split("=", 1)[1].strip()
                samesite = val if val in ("none", "lax", "strict") else "missing"
        parsed.append({
            "name": name,
            "value": value.strip(),
            "samesite": samesite,
            "httponly": "httponly" in attrs_low,
            "secure": "secure" in attrs_low,
            "has_domain": any(a.startswith("domain=") for a in attrs_low),
        })
    return parsed


def _collect_cookie_posture(flows: list[FlowRecord]) -> dict[str, Any]:
    """Summarize SameSite, HttpOnly, and Secure posture across observed Set-Cookie headers."""
    samesite_weak = False
    implicit_lax: list[str] = []
    none_cookies: list[str] = []
    non_httponly: set[str] = set()
    details: list[dict[str, Any]] = []
    seen_names: set[str] = set()

    for fr in flows:
        for ck in _parse_set_cookies(fr.resp_headers):
            low = ck["name"].lower()
            if ck["samesite"] in ("none", "missing"):
                samesite_weak = True
            if ck["samesite"] == "missing" and ck["name"] not in implicit_lax:
                implicit_lax.append(ck["name"])
            if ck["samesite"] == "none" and ck["name"] not in none_cookies:
                none_cookies.append(ck["name"])
            if not ck["httponly"]:
                non_httponly.add(low)
            if low not in seen_names and len(details) < 12:
                seen_names.add(low)
                details.append({
                    "name": ck["name"],
                    "samesite": ck["samesite"],
                    "httponly": ck["httponly"],
                    "secure": ck["secure"],
                })

    return {
        "samesite_weak": samesite_weak,
        "implicit_lax_cookies": implicit_lax,
        "samesite_none_cookies": none_cookies,
        "non_httponly_cookies": non_httponly,
        "cookies": details,
    }


def _extract_csrf_tokens(fr: FlowRecord) -> list[tuple[str, str, str]]:
    """Collect candidate `(surface, key, value)` anti-CSRF tokens from a flow."""
    tokens: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    for surface, key, val in extract_flow_inputs(fr):
        val_s = (val or "").strip()
        if not val_s:
            continue
        leaf = key.rsplit(".", 1)[-1].split("[", 1)[0]
        if surface == "header" and key.lower() in _CSRF_HDRS:
            item = ("header", key, val_s)
        elif surface in ("query", "post_form", "post_json") and _CSRF_PARAM_RE.match(leaf):
            item = (surface, key, val_s)
        else:
            continue
        if item not in seen:
            seen.add(item)
            tokens.append(item)

    # Multipart or custom raw body fallback (e.g., Content-Disposition name="_token")
    if not any(s in ("post_form", "post_json", "raw_body") for s, _, _ in tokens):
        body = fr.req_body or ""
        if _CSRF_BODY_TEXT_RE.search(body):
            m = re.search(
                r'(?is)name="([^"]*(?:csrf|xsrf|_token|authenticity_token|VerificationToken)[^"]*)"'
                r'\s*\r?\n\r?\n([^\r\n]+)',
                body,
            )
            if m:
                tokens.append(("raw_body", m.group(1), m.group(2).strip()))
            else:
                tokens.append(("raw_body", "csrf_param", "present"))
    return tokens


def _is_low_entropy_token(tok: str) -> str | None:
    """Return weakness reason if non-empty CSRF token looks short or predictable."""
    val = tok.strip()
    if not val or val == "present":
        return None
    if val.lower() in {"true", "false", "1", "0", "null", "undefined", "test", "csrf", "token"}:
        return "placeholder/constant string value"
    if val.isdigit():
        return "numeric-only predictable token"
    if len(val) < 12:
        return f"short token length ({len(val)} chars < 12)"
    if re.fullmatch(r"[0-9a-f]{1,8}", val, re.I):
        return "short 32-bit hex token"
    return None


def _defense_profile(
    reqh: dict[str, str],
    tokens: list[tuple[str, str, str]],
    posture: dict[str, Any],
) -> dict[str, Any]:
    """Build structured CSRF defense summary for Finding evidence."""
    custom_hdrs = sorted(h for h in _CORS_CUSTOM_HDRS if h in reqh)
    return {
        "samesite_weak": posture["samesite_weak"],
        "implicit_lax_cookies": posture["implicit_lax_cookies"],
        "samesite_none_cookies": posture["samesite_none_cookies"],
        "csrf_tokens_present": [f"{s}:{k}" for s, k, _ in tokens],
        "custom_cors_headers": custom_hdrs,
        "content_type": reqh.get("content-type", ""),
        "origin_sent": "origin" in reqh,
        "referer_sent": "referer" in reqh,
        "sec_fetch_site": reqh.get("sec-fetch-site", ""),
    }


def _csrf_finding(
    ci: CheckInput,
    *,
    fid: str,
    title: str,
    severity: str,
    confidence: str,
    endpoint: str,
    classification: str,
    methodology: str,
    profile: dict[str, Any],
    param: str = "",
    false_positive_assessment: str = "",
    reproduction_steps: str = "",
    remediation: str = "",
    extra: dict[str, Any] | None = None,
    poc: str = "",
    notes: str = "",
) -> Finding:
    ev = build_evidence(
        classification=classification,
        methodology=methodology,
        target=endpoint,
        param=param,
        defense_profile=profile,
        false_positive_assessment=false_positive_assessment,
        reproduction_steps=reproduction_steps,
        remediation=remediation,
        extra=extra,
    )
    return make_finding(
        ci.signature,
        fid=fid,
        title=title,
        category="csrf",
        severity=severity,
        confidence=confidence,
        endpoint=endpoint,
        default_ref="OWASP WSTG-SESS-05",
        evidence=ev,
        poc=poc,
        notes=notes,
    )


def run_passive(ci: CheckInput) -> list[Finding]:
    """Passive CSRF audit covering GET mutations, missing/weak tokens, SameSite, and double-submit."""
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    flows_a = collect_flows(ci)
    flows_b = list(ci.store.iter_flows("B")) if ci.identities and "B" in ci.identities else []
    posture = _collect_cookie_posture(flows_a + flows_b)
    samesite_weak = posture["samesite_weak"]

    user_b_tokens: set[str] = set()
    for fb in flows_b:
        for _, _, tv in _extract_csrf_tokens(fb):
            if tv and tv != "present":
                user_b_tokens.add(tv)

    for fr in flows_a:
        ep = (fr.path or "").split("?")[0]
        if fr.status not in (200, 201, 204, 302) or _NOISE_PATH_RE.search(ep):
            continue

        reqh = hdr_map(fr.req_headers)
        resph = hdr_map(fr.resp_headers)
        resp_ct = resph.get("content-type", "").lower()
        req_ct = reqh.get("content-type", "").lower()
        has_cookie = bool(reqh.get("cookie"))
        has_bearer = "bearer " in reqh.get("authorization", "").lower()
        method = fr.method.upper()
        tokens = _extract_csrf_tokens(fr)
        profile = _defense_profile(reqh, tokens, posture)

        # 1) State-changing GET action exposed with cookie authentication
        if method == "GET" and has_cookie and not has_bearer and (
            _GET_MUTATE_RE.search(ep) or _GET_MUTATE_QUERY_RE.search(fr.url or "")
        ):
            if ("get_csrf", ep) not in seen:
                seen.add(("get_csrf", ep))
                out.append(_csrf_finding(
                    ci,
                    fid="csrf_get_state_change",
                    title=f"State-changing action exposed via GET ({ep})",
                    severity=Severity.MEDIUM.value,
                    confidence=Confidence.MEDIUM.value,
                    endpoint=ep,
                    classification="State-Changing GET Request",
                    methodology="passive_http_method_semantics",
                    profile=profile,
                    false_positive_assessment=(
                        "Verify whether the GET route performs a durable state mutation rather than a read-only view."
                    ),
                    reproduction_steps=f"Replay GET {ep} with session cookie; confirm state changes without POST + CSRF token.",
                    remediation="Move state-changing operations to POST/PUT/DELETE protected by session-bound anti-CSRF tokens.",
                    extra={"method": "GET", "endpoint": ep, "status": fr.status},
                    notes="Top-level cross-site GET navigations carry cookies even under SameSite=Lax.",
                ))
            continue

        # 2) Unauthenticated form-urlencoded Login POST setting session cookie without CSRF protection
        if method == "POST" and not has_cookie and not has_bearer and _LOGIN_PATH_RE.search(ep):
            issued_cookies = _parse_set_cookies(fr.resp_headers)
            has_non_strict_session = any(
                ck["samesite"] != "strict" and _SESSION_COOKIE_HINT_RE.search(ck["name"])
                for ck in issued_cookies
            )
            has_preflight = any(h in reqh for h in _CORS_CUSTOM_HDRS)
            is_form = "x-www-form-urlencoded" in req_ct or "multipart/form-data" in req_ct
            if is_form and has_non_strict_session and not tokens and not has_preflight:
                if ("login_csrf", ep) not in seen:
                    seen.add(("login_csrf", ep))
                    out.append(_csrf_finding(
                        ci,
                        fid="csrf_login_form_unprotected",
                        title=f"Form login endpoint lacks anti-CSRF token ({ep})",
                        severity=Severity.LOW.value,
                        confidence=Confidence.MEDIUM.value,
                        endpoint=ep,
                        classification="Login CSRF Surface",
                        methodology="passive_login_form_audit",
                        profile=profile,
                        false_positive_assessment="Applies to pre-auth form POSTs that issue non-Strict session cookies.",
                        remediation="Bind an unpredictable pre-session CSRF token to the login form and require SameSite=Lax/Strict.",
                        extra={"method": method, "issued_cookies": [c["name"] for c in issued_cookies]},
                        notes="Unprotected form login enables forcing a victim into an attacker-controlled session.",
                    ))
            continue

        if method not in _STATE_METHODS:
            continue
        if not has_cookie or has_bearer or "text/html" in resp_ct:
            continue

        # 3) Missing anti-CSRF token / custom header on cookie-authenticated state change
        if not tokens:
            if ("post_csrf", ep) not in seen:
                seen.add(("post_csrf", ep))
                sev = Severity.HIGH.value if samesite_weak else Severity.MEDIUM.value
                is_json = "application/json" in req_ct
                has_custom_hdr = bool(profile["custom_cors_headers"])
                note = (
                    "JSON Content-Type alone without custom preflight headers can be bypassed if the server also parses text/plain."
                    if is_json and not has_custom_hdr
                    else "Cookie-authenticated state change without an unpredictable anti-CSRF token."
                )
                out.append(_csrf_finding(
                    ci,
                    fid="csrf_missing_token",
                    title=f"Cookie-authenticated {method} lacks anti-CSRF token ({ep})",
                    severity=sev,
                    confidence=Confidence.MEDIUM.value,
                    endpoint=ep,
                    classification=(
                        "JSON Simple-Request CSRF Surface" if is_json and not has_custom_hdr else "Missing Anti-CSRF Token"
                    ),
                    methodology="passive_token_and_cookie_audit",
                    profile=profile,
                    false_positive_assessment=(
                        "Server may rely on Origin/Sec-Fetch-Site validation or strict JSON Content-Type rejection; verify in active phase."
                    ),
                    reproduction_steps=(
                        f"Verify {method} {ep} with a valid session cookie and cross-site Origin/Sec-Fetch-Site headers without anti-CSRF tokens."
                    ),
                    remediation=(
                        "Require a session-bound synchronizer CSRF token (or custom header paired with strict Content-Type + Origin/Sec-Fetch-Site validation) and set SameSite=Lax/Strict explicitly."
                    ),
                    extra={
                        "method": method,
                        "samesite_weak": samesite_weak,
                        "has_cookie": True,
                        "json_without_custom_header": is_json and not has_custom_hdr,
                    },
                    poc=f"Verify {method} {ep} from a cross-site request without anti-CSRF headers/tokens.",
                    notes=note,
                ))
        else:
            # 4) Analyze quality & leakage of present CSRF tokens
            cookie_pairs = {ck.lower(): cv for ck, cv in parse_cookie_pairs(reqh.get("cookie", ""))}
            for loc, key, val in tokens:
                if loc == "query" and ("url_token", ep) not in seen:
                    seen.add(("url_token", ep))
                    out.append(_csrf_finding(
                        ci,
                        fid="csrf_weak_or_static_token",
                        title=f"Anti-CSRF token transmitted in URL query string ({ep})",
                        severity=Severity.MEDIUM.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        param=key,
                        classification="CSRF Token Leakage via URL Query",
                        methodology="passive_token_location_audit",
                        profile=profile,
                        remediation="Transmit CSRF tokens in custom HTTP headers or POST request bodies rather than URL query parameters.",
                        extra={"reason": "token_in_query_string", "token_location": loc},
                        notes="Query-string tokens leak through Referer headers, browser history, and proxy logs.",
                    ))
                weak_reason = _is_low_entropy_token(val)
                if weak_reason and ("weak_token", ep) not in seen:
                    seen.add(("weak_token", ep))
                    out.append(_csrf_finding(
                        ci,
                        fid="csrf_weak_or_static_token",
                        title=f"Weak anti-CSRF token pattern ({weak_reason}) on {ep}",
                        severity=Severity.MEDIUM.value,
                        confidence=Confidence.MEDIUM.value,
                        endpoint=ep,
                        param=key,
                        classification="Weak CSRF Token Entropy",
                        methodology="passive_token_entropy_audit",
                        profile=profile,
                        remediation="Generate at least 128 bits of CSPRNG entropy per session/request bound to the user session.",
                        extra={"reason": weak_reason, "token_location": loc},
                        notes=f"Observed anti-CSRF token exhibits weakness: {weak_reason}.",
                    ))
                if val in user_b_tokens and val != "present" and ("static_token", ep) not in seen:
                    seen.add(("static_token", ep))
                    out.append(_csrf_finding(
                        ci,
                        fid="csrf_weak_or_static_token",
                        title=f"Anti-CSRF token identical across User A and User B sessions ({ep})",
                        severity=Severity.HIGH.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        param=key,
                        classification="Cross-User Static CSRF Token",
                        methodology="passive_cross_user_token_comparison",
                        profile=profile,
                        remediation="Cryptographically bind CSRF tokens to each user's authenticated session ID.",
                        extra={"reason": "identical_across_users", "token_location": loc},
                        notes="User A and User B share the identical CSRF token value.",
                    ))

                # 5) Naive Double-Submit Cookie detection
                if len(val) >= 6:
                    matched_cookie = next((ck for ck, cv in cookie_pairs.items() if cv == val), None)
                    if matched_cookie and ("double_submit", ep) not in seen:
                        non_http = matched_cookie in posture["non_httponly_cookies"]
                        if non_http or samesite_weak or not matched_cookie.startswith("__host-"):
                            seen.add(("double_submit", ep))
                            out.append(_csrf_finding(
                                ci,
                                fid="csrf_double_submit_cookie_weakness",
                                title=f"Double-submit CSRF token mirrors cookie '{matched_cookie}' ({ep})",
                                severity=Severity.MEDIUM.value if (samesite_weak or non_http) else Severity.LOW.value,
                                confidence=Confidence.MEDIUM.value,
                                endpoint=ep,
                                param=f"{key} == Cookie:{matched_cookie}",
                                classification="Naive Double-Submit Cookie Surface",
                                methodology="passive_double_submit_correlation",
                                profile=profile,
                                false_positive_assessment=(
                                    "Safe only if the cookie uses __Host- prefix and the value is HMAC-signed with the user session."
                                ),
                                remediation="Use signed double-submit tokens HMAC-bound to the session with __Host- cookie prefix.",
                                extra={"matched_cookie": matched_cookie, "non_httponly_observed": non_http},
                                notes="Unsigned double-submit cookies can be weakened by sibling-subdomain cookie tossing.",
                            ))

        # 6) Explicit SameSite omitted -> Chrome 2-minute Lax+POST carve-out surface
        if posture["implicit_lax_cookies"] and ("implicit_lax", "session") not in seen:
            seen.add(("implicit_lax", "session"))
            out.append(_csrf_finding(
                ci,
                fid="csrf_samesite_implicit_lax_window",
                title="Session cookie omits explicit SameSite attribute (2-minute Lax+POST window)",
                severity=Severity.LOW.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                param=", ".join(posture["implicit_lax_cookies"][:5]),
                classification="Implicit SameSite Default / Lax+POST Window",
                methodology="passive_set_cookie_attribute_audit",
                profile=profile,
                remediation="Set SameSite=Lax (or SameSite=Strict) explicitly on all session cookies in Set-Cookie.",
                extra={"cookies_missing_samesite": posture["implicit_lax_cookies"]},
                notes=(
                    "Cookies lacking an explicit SameSite attribute remain exposed to top-level cross-site POSTs during Chromium's 2-minute Lax+POST carve-out and in non-default browsers."
                ),
            ))

        if len(out) >= 20:
            break
    return out


def _strip_json_csrf(obj: Any) -> tuple[Any, int]:
    """Recursively strip anti-CSRF keys from parsed JSON data."""
    removed = 0
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            if _CSRF_PARAM_RE.match(str(k)):
                removed += 1
                continue
            nv, r = _strip_json_csrf(v)
            cleaned[k] = nv
            removed += r
        return cleaned, removed
    if isinstance(obj, list):
        out_list = []
        for item in obj:
            ni, r = _strip_json_csrf(item)
            out_list.append(ni)
            removed += r
        return out_list, removed
    return obj, 0


def _replace_json_csrf(obj: Any, new_val: str) -> tuple[Any, int]:
    """Recursively replace anti-CSRF scalar keys in parsed JSON data."""
    replaced = 0
    if isinstance(obj, dict):
        updated: dict[str, Any] = {}
        for k, v in obj.items():
            if _CSRF_PARAM_RE.match(str(k)) and isinstance(v, (str, int, float)):
                updated[k] = new_val
                replaced += 1
            else:
                nv, r = _replace_json_csrf(v, new_val)
                updated[k] = nv
                replaced += r
        return updated, replaced
    if isinstance(obj, list):
        out_list = []
        for item in obj:
            ni, r = _replace_json_csrf(item, new_val)
            out_list.append(ni)
            replaced += r
        return out_list, replaced
    return obj, 0


def _mutate_csrf_in_flow(
    fr: FlowRecord,
    *,
    mode: str,
    replacement: str = "",
) -> tuple[str, dict[str, str], bytes | None, int]:
    """Return `(url, headers, body_bytes, changes)` after stripping or replacing CSRF tokens."""
    changes = 0
    drop_hdrs = _CSRF_HDRS if mode == "strip" else frozenset()
    headers = clean_req_headers(fr.req_headers, extra_drop=drop_hdrs)

    if mode == "replace":
        for hk in list(headers.keys()):
            if hk.lower() in _CSRF_HDRS:
                headers[hk] = replacement
                changes += 1
    elif mode == "strip":
        for hk in list((fr.req_headers or {}).keys()):
            if hk.lower() in _CSRF_HDRS:
                changes += 1

    # Query params
    p = urlparse(fr.url)
    new_qs: list[tuple[str, str]] = []
    for k, v in parse_qsl(p.query, keep_blank_values=True):
        if _CSRF_PARAM_RE.match(k):
            changes += 1
            if mode == "replace":
                new_qs.append((k, replacement))
            continue
        new_qs.append((k, v))
    mutated_url = urlunparse(p._replace(query=urlencode(new_qs)))

    # Body
    req_ct = hdr_map(fr.req_headers).get("content-type", "").lower()
    raw_body = fr.req_body or ""
    out_body: bytes | None = raw_body.encode() if raw_body else None
    if raw_body:
        if "json" in req_ct or raw_body.lstrip().startswith(("{", "[")):
            try:
                parsed = json.loads(raw_body)
                if mode == "strip":
                    mutated_obj, c = _strip_json_csrf(parsed)
                else:
                    mutated_obj, c = _replace_json_csrf(parsed, replacement)
                if c:
                    changes += c
                    out_body = json.dumps(mutated_obj).encode()
            except Exception:
                pass
        elif "x-www-form-urlencoded" in req_ct or ("=" in raw_body and "<" not in raw_body[:20]):
            pairs = parse_qsl(raw_body, keep_blank_values=True)
            new_pairs: list[tuple[str, str]] = []
            body_changed = 0
            for k, v in pairs:
                if _CSRF_PARAM_RE.match(k):
                    body_changed += 1
                    if mode == "replace":
                        new_pairs.append((k, replacement))
                    continue
                new_pairs.append((k, v))
            if body_changed:
                changes += body_changed
                out_body = urlencode(new_pairs).encode()

    return mutated_url, headers, out_body, changes


def _send_probe(
    client: SafeClient,
    method: str,
    url: str,
    *,
    headers: dict[str, str],
    content: bytes | None,
    reason: str,
):
    """Execute bounded HTTP probe supporting mocks with .request or .post."""
    try:
        if hasattr(client, "request"):
            return client.request(method, url, headers=headers, content=content, reason=reason)
        if method.upper() == "POST" and hasattr(client, "post"):
            return client.post(url, headers=headers, content=content, reason=reason)
    except Exception:
        return None
    return None


def _is_success_non_error(resp) -> bool:
    return (
        resp is not None
        and resp.status_code in (200, 201, 204)
        and not _is_error_body(resp.text or "")
    )


def _first_user_b_token(ci: CheckInput) -> str | None:
    """Return a non-empty CSRF token captured under User B if available."""
    if not ci.identities or "B" not in ci.identities:
        return None
    for fb in ci.store.iter_flows("B"):
        for _, _, tv in _extract_csrf_tokens(fb):
            if tv and tv != "present":
                return tv
    return None


def run_active(ci: CheckInput) -> list[Finding]:
    """Safely validate CSRF protections on non-destructive cookie-authenticated endpoints."""
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    flows_a = collect_flows(ci)
    flows_b = list(ci.store.iter_flows("B")) if ci.identities and "B" in ci.identities else []
    posture = _collect_cookie_posture(flows_a + flows_b)
    b_token = _first_user_b_token(ci)

    client = SafeClient(ci.ctx)
    probed = 0
    try:
        for fr in flows_a:
            if probed >= 6:
                break
            method = fr.method.upper()
            ep = (fr.path or "").split("?")[0]
            if method not in _STATE_METHODS or fr.status not in (200, 201, 204):
                continue
            if _NOISE_PATH_RE.search(ep) or _DESTRUCTIVE_PATH_RE.search(ep) or _OAUTH_NOISE_RE.search(ep):
                continue

            reqh = hdr_map(fr.req_headers)
            resph = hdr_map(fr.resp_headers)
            if "text/html" in resph.get("content-type", "").lower():
                continue
            if not reqh.get("cookie") or "bearer " in reqh.get("authorization", "").lower():
                continue

            tokens = _extract_csrf_tokens(fr)
            profile = _defense_profile(reqh, tokens, posture)
            req_ct = reqh.get("content-type", "").lower()

            if ("ep", ep) in seen:
                continue
            seen.add(("ep", ep))
            probed += 1

            base_hdrs = clean_req_headers(fr.req_headers)
            base_body = (fr.req_body or "").encode() if fr.req_body else None
            baseline = _send_probe(client, method, fr.url, headers=base_hdrs, content=base_body, reason="csrf:baseline")
            if not _is_success_non_error(baseline):
                continue

            # Negative control: ensure endpoint actually enforces Cookie auth
            unauth_hdrs = clean_req_headers(fr.req_headers, strip_auth=True)
            unauth = _send_probe(client, method, fr.url, headers=unauth_hdrs, content=base_body, reason="csrf:unauth_ctrl")
            if unauth is not None and responses_near_identical(baseline, unauth):
                # Endpoint returns identical 2xx without session cookie -> not cookie-session gated
                continue

            # Probe 1: Token validation tests when baseline sends a CSRF token
            if tokens:
                s_url, s_hdrs, s_body, s_cnt = _mutate_csrf_in_flow(fr, mode="strip")
                d_url, d_hdrs, d_body, d_cnt = _mutate_csrf_in_flow(
                    fr, mode="replace", replacement="ar7k9z_invalid_csrf_token_0000"
                )
                r_strip = _send_probe(client, method, s_url, headers=s_hdrs, content=s_body, reason="csrf:strip_token") if s_cnt else None
                r_dummy = _send_probe(client, method, d_url, headers=d_hdrs, content=d_body, reason="csrf:dummy_token") if d_cnt else None

                accepted_without = _is_success_non_error(r_strip) and responses_near_identical(baseline, r_strip, len_tol=120)
                accepted_invalid = _is_success_non_error(r_dummy) and responses_near_identical(baseline, r_dummy, len_tol=120)

                if accepted_without or accepted_invalid:
                    out.append(_csrf_finding(
                        ci,
                        fid="csrf_token_not_validated",
                        title=f"Anti-CSRF token ignored by server ({method} {ep})",
                        severity=Severity.HIGH.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        param=", ".join(f"{s}:{k}" for s, k, _ in tokens),
                        classification="Broken CSRF Token Validation",
                        methodology="active_token_omission_and_mutation_diff",
                        profile=profile,
                        false_positive_assessment=(
                            "Verified against authenticated baseline vs unauthenticated control (401/403); server accepted stripped or invalid token with matching 2xx response."
                        ),
                        reproduction_steps=(
                            f"Replay authenticated {method} {ep} after omitting or modifying the anti-CSRF token parameter/header."
                        ),
                        remediation="Strictly require and verify a non-empty, session-bound CSRF token before processing any state change.",
                        extra={
                            "accepted_stripped_token": accepted_without,
                            "accepted_invalid_token": accepted_invalid,
                            "baseline_status": baseline.status_code,
                        },
                        notes="Server processed state-changing request cleanly despite omitting/corrupting the anti-CSRF token.",
                    ))
                else:
                    # Probe 2: Cross-session token binding (User A cookie + User B token)
                    a_vals = {tv for _, _, tv in tokens if tv and tv != "present"}
                    if b_token and b_token not in a_vals:
                        b_url, b_hdrs, b_body, b_cnt = _mutate_csrf_in_flow(fr, mode="replace", replacement=b_token)
                        r_swap = _send_probe(client, method, b_url, headers=b_hdrs, content=b_body, reason="csrf:swap_b_token") if b_cnt else None
                        if _is_success_non_error(r_swap) and responses_near_identical(baseline, r_swap, len_tol=120):
                            out.append(_csrf_finding(
                                ci,
                                fid="csrf_token_not_bound_to_session",
                                title=f"Anti-CSRF token not bound to user session ({method} {ep})",
                                severity=Severity.HIGH.value,
                                confidence=Confidence.HIGH.value,
                                endpoint=ep,
                                param=", ".join(f"{s}:{k}" for s, k, _ in tokens),
                                classification="Unbound Global/Pool CSRF Token",
                                methodology="active_cross_session_token_swap",
                                profile=profile,
                                false_positive_assessment=(
                                    "Invalid dummy token was rejected while User B's CSRF token succeeded under User A's session cookie."
                                ),
                                reproduction_steps=(
                                    f"Send {method} {ep} using User A's Cookie session with User B's CSRF token."
                                ),
                                remediation="Tie every CSRF token cryptographically (e.g., HMAC-SHA256) to the authenticated session ID.",
                                extra={"baseline_status": baseline.status_code, "swapped_status": r_swap.status_code},
                                notes="CSRF token from User B's session was accepted under User A's session cookie.",
                            ))

                    # Probe 3: _method override bypass on validated PUT/PATCH routes
                    if method in ("PUT", "PATCH"):
                        ov_hdrs = {k: v for k, v in s_hdrs.items()}
                        p_ov = urlparse(s_url)
                        qs_ov = parse_qsl(p_ov.query, keep_blank_values=True)
                        qs_ov.append(("_method", method))
                        ov_url = urlunparse(p_ov._replace(query=urlencode(qs_ov)))
                        r_ov = _send_probe(client, "POST", ov_url, headers=ov_hdrs, content=s_body, reason="csrf:method_override")
                        if _is_success_non_error(r_ov) and responses_near_identical(baseline, r_ov, len_tol=120):
                            out.append(_csrf_finding(
                                ci,
                                fid="csrf_method_override_bypass",
                                title=f"POST _method={method} override bypasses CSRF token enforcement ({ep})",
                                severity=Severity.HIGH.value,
                                confidence=Confidence.HIGH.value,
                                endpoint=ep,
                                param=f"_method={method}",
                                classification="Method Override CSRF Bypass",
                                methodology="active_method_override_probe",
                                profile=profile,
                                reproduction_steps=f"Send POST {ep}?_method={method} without anti-CSRF token while keeping session cookie.",
                                remediation="Disable framework HTTP method override middleware on authenticated APIs or validate CSRF tokens identically post-override.",
                                extra={"original_method": method, "override_status": r_ov.status_code},
                                notes="Dispatched state change via POST+_method override after omitting the CSRF token.",
                            ))

            # Probe 4: JSON -> text/plain CORS simple-request Content-Type downgrade
            is_json_body = "json" in req_ct or (fr.req_body or "").lstrip().startswith(("{", "["))
            if method == "POST" and is_json_body and not profile["custom_cors_headers"]:
                tp_hdrs = clean_req_headers(fr.req_headers, extra_drop=frozenset({"content-type"}) | _CORS_CUSTOM_HDRS)
                tp_hdrs["Content-Type"] = "text/plain; charset=utf-8"
                tp_hdrs["Origin"] = "https://evil.example"
                r_tp = _send_probe(client, "POST", fr.url, headers=tp_hdrs, content=base_body, reason="csrf:text_plain")
                if _is_success_non_error(r_tp) and responses_near_identical(baseline, r_tp, len_tol=120):
                    out.append(_csrf_finding(
                        ci,
                        fid="csrf_content_type_text_plain",
                        title=f"JSON endpoint accepts Content-Type: text/plain without preflight ({ep})",
                        severity=Severity.HIGH.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        param="Content-Type",
                        classification="CORS Simple-Request JSON CSRF",
                        methodology="active_content_type_downgrade",
                        profile=profile,
                        false_positive_assessment=(
                            "Authenticated baseline passed, unauthenticated control failed, and identical body succeeded with Content-Type: text/plain and cross-origin Origin header."
                        ),
                        reproduction_steps=f"Replay POST {ep} with Cookie session, Origin: https://evil.example, and Content-Type: text/plain.",
                        remediation="Strictly reject non-application/json Content-Types with HTTP 415 and enforce a custom CSRF header or Origin check.",
                        extra={"probe_content_type": "text/plain; charset=utf-8", "status": r_tp.status_code},
                        notes="Browsers permit cross-origin POST with Content-Type: text/plain without a CORS preflight request.",
                    ))

            # Probe 5: Cross-origin Origin / Sec-Fetch-Site rejection check on tokenless endpoints
            if not tokens:
                xo_hdrs = clean_req_headers(fr.req_headers)
                xo_hdrs["Origin"] = "https://evil.example"
                xo_hdrs["Referer"] = "https://evil.example/check"
                xo_hdrs["Sec-Fetch-Site"] = "cross-site"
                r_xo = _send_probe(client, method, fr.url, headers=xo_hdrs, content=base_body, reason="csrf:cross_origin_check")
                if _is_success_non_error(r_xo) and responses_near_identical(baseline, r_xo, len_tol=120):
                    out.append(_csrf_finding(
                        ci,
                        fid="csrf_cross_origin_accepted",
                        title=f"Cookie-auth {method} accepts cross-site Origin and Sec-Fetch-Site headers ({ep})",
                        severity=Severity.HIGH.value if posture["samesite_weak"] else Severity.MEDIUM.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        param="Origin / Sec-Fetch-Site",
                        classification="Missing Origin and Fetch-Metadata CSRF Validation",
                        methodology="active_cross_origin_header_probe",
                        profile=profile,
                        false_positive_assessment=(
                            "Unauthenticated replay was rejected while cross-site Origin and Sec-Fetch-Site: cross-site headers were accepted identically to baseline."
                        ),
                        reproduction_steps=(
                            f"Send {method} {ep} with session Cookie plus Origin: https://evil.example and Sec-Fetch-Site: cross-site."
                        ),
                        remediation="Enforce Sec-Fetch-Site == same-origin/same-site and Origin allowlist checks alongside anti-CSRF tokens.",
                        extra={"origin_tested": "https://evil.example", "sec_fetch_site": "cross-site", "status": r_xo.status_code},
                        notes="Server lacks both anti-CSRF token validation and Origin/Fetch-Metadata defense-in-depth checks.",
                    ))
    finally:
        client.close()
    return out


def run(ci: CheckInput) -> list[Finding]:
    if ci.signature.get("detector_fn") == "active":
        return run_active(ci)
    return run_passive(ci)
