"""Authentication Bypass & Broken Authentication detector (passive + active).

Covers OWASP API2:2023 + Descope nOAuth + PortSwigger Auth Research:
  - nOAuth / implicit client-asserted identity trust (`id + token` claim mismatch & swap).
  - Unicode homoglyph (`İ`/`K`) and case-folding email collision bypasses.
  - Token-omission / unverified assertion bypass on SSO & token-exchange routes.
  - Login JSON credential/password type confusion (`true`, `null`, `""`, `[wrong]`, `0`, omitted).
  - Spoofable proxy identity headers (`X-Authenticated-User`, `X-User-Email`, `Remote-User`).
  - Login username/email enumeration diffs, missing lockout headers, & `429` XFF rate-limit resets.
"""
from __future__ import annotations

import base64
import json
import re
from urllib.parse import parse_qsl

from checks.base import CheckInput
from checks.common import (
    build_evidence,
    clean_req_headers,
    collect_flows,
    flatten_json_strings,
    hdr_map,
    make_finding,
    responses_near_identical,
)
from core.http import SafeClient
from core.models import Confidence, Finding, Severity
from engine.diff import _is_error_body

AUTHN_PATH = re.compile(
    r"(?i)(/authenticate|/auth\b|/(?:[\w-]*[-_])?(?:login|signin|sign-in|session|"
    r"connect|sso|oauth|social|callback|token-exchange))"
)
_EMAIL_FALLBACK_RE = re.compile(r'"(?:email|username|user|login)"\s*:\s*"([^"]+)"')
_TOKEN_FALLBACK_RE = re.compile(r'"(?:token|access_token|id_token|jwt|assertion)"\s*:\s*"([^"]+)"')
_IDENTITY_KEYS = frozenset({
    "email", "e-mail", "username", "user", "login", "sub",
    "user_id", "userid", "account_id", "phone", "upn", "preferred_username",
})
_TOKEN_KEYS = frozenset({
    "token", "access_token", "id_token", "jwt", "oauth_token",
    "credential", "assertion", "code",
})
_CREDENTIAL_KEYS = frozenset({"password", "passwd", "pass", "pwd", "secret", "passcode", "pin"})
_PROXY_IDENTITY_HEADERS = ("X-Authenticated-User", "X-User-Email", "X-Forwarded-User", "Remote-User")
_WRONG_PW_CTRL = "__ar_wrong_pw_ctrl_9x__"


def _decode_jwt_claims(tok: str) -> dict:
    if not tok or tok.count(".") != 2 or not tok.startswith("eyJ"):
        return {}
    try:
        p1 = tok.split(".", 2)[1]
        data = json.loads(base64.urlsafe_b64decode(p1 + "=" * (-len(p1) % 4)))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _unicode_collision_variants(email: str) -> list[tuple[str, str]]:
    """Build Unicode homoglyph / case-folding email variations (Turkish İ, Kelvin K, uppercase)."""
    if "@" not in email:
        return []
    local, domain = email.split("@", 1)
    out: list[tuple[str, str]] = []
    if "i" in local.lower():
        out.append(("unicode_turkish_cap_dot_i", f"{local.replace('i', '\u0130', 1).replace('I', '\u0130', 1)}@{domain}"))
    if "k" in local.lower():
        out.append(("unicode_kelvin_k", f"{local.replace('k', '\u212a', 1).replace('K', '\u212a', 1)}@{domain}"))
    if local != local.upper():
        out.append(("uppercase_local", f"{local.upper()}@{domain}"))
    out.append(("whitespace_padded", f" {email} "))
    return out


def _extract_assertion_pairs(fr) -> list[tuple[str, str, str, str, dict]]:
    """Return `(id_key, id_val, tok_key, tok_val, parsed_json_or_empty)` from POST body."""
    body = fr.req_body or ""
    if not body:
        return []
    req_ct = hdr_map(fr.req_headers).get("content-type", "").lower()
    pairs_map: dict[str, str] = {}
    parsed_json: dict = {}

    if "json" in req_ct or body.lstrip().startswith("{"):
        try:
            obj = json.loads(body)
            if isinstance(obj, dict):
                parsed_json = obj
                for k, v in flatten_json_strings(obj):
                    leaf = k.rsplit(".", 1)[-1].split("[", 1)[0].lower()
                    if leaf not in pairs_map and v:
                        pairs_map[leaf] = v
        except Exception:
            pass

    if not pairs_map and ("form" in req_ct or ("=" in body and "<" not in body[:20])):
        for k, v in parse_qsl(body, keep_blank_values=True):
            kl = k.lower()
            if kl not in pairs_map and v:
                pairs_map[kl] = v

    if not pairs_map:
        m_id = _EMAIL_FALLBACK_RE.search(body)
        m_tok = _TOKEN_FALLBACK_RE.search(body)
        if m_id and m_tok:
            return [("email", m_id.group(1), "token", m_tok.group(1), {})]
        return []

    id_hits = [(k, v) for k, v in pairs_map.items() if k in _IDENTITY_KEYS]
    tok_hits = [(k, v) for k, v in pairs_map.items() if k in _TOKEN_KEYS]
    if not id_hits or not tok_hits:
        return []
    idk, idv = id_hits[0]
    tk, tv = tok_hits[0]
    return [(idk, idv, tk, tv, parsed_json)]


def _login_succeeded(resp) -> bool:
    if resp is None or resp.status_code not in (200, 302, 303, 307):
        return False
    if _is_error_body(resp.text or ""):
        return False
    txt = (resp.text or "").lower()
    if any(bad in txt for bad in ('"authenticated":false', '"success":false', "invalid credentials", "wrong password")):
        return False
    hdrs = hdr_map(dict(resp.headers or {}))
    return (
        "set-cookie" in hdrs
        or "access_token" in txt
        or "id_token" in txt
        or '"token"' in txt
        or '"session"' in txt
        or resp.status_code in (302, 303, 307)
    )


def run_passive(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    seen_eps: set[str] = set()
    login_diffs: list[tuple[str, str, int, int]] = []

    idp_email = ""
    if ci.identities and "A" in ci.identities:
        idp_email = (ci.identities["A"].email or "").lower()
    if not idp_email and ci.oauth_a:
        idp_email = str((ci.oauth_a.id_token_claims or {}).get("email") or "").lower()

    flows = collect_flows(ci, include_b=True)
    for fr in flows:
        if fr.method.upper() not in ("POST", "PUT", "PATCH") or not AUTHN_PATH.search(fr.path or ""):
            continue
        ep = (fr.path or "").split("?", 1)[0]

        # Track ONLY failed login attempts (>=400) across different identities for passive user-enum diff
        body = fr.req_body or ""
        if (fr.status or 0) >= 400 and body.lstrip().startswith("{"):
            try:
                j = json.loads(body)
                if isinstance(j, dict):
                    ident_val = next((str(j[k]).lower() for k in j if k.lower() in _IDENTITY_KEYS and isinstance(j[k], str)), "")
                    has_cred = any(k.lower() in _CREDENTIAL_KEYS for k in j)
                    if ident_val and has_cred:
                        login_diffs.append((ep, ident_val, fr.status or 0, len(fr.resp_body or "")))
            except Exception:
                pass

        if ep in seen_eps:
            continue
        pairs = _extract_assertion_pairs(fr)
        if not pairs:
            continue
        seen_eps.add(ep)
        id_key, id_val, tok_key, tok_val, _ = pairs[0]
        claims = _decode_jwt_claims(tok_val)
        claim_email = str(claims.get("email") or claims.get("upn") or "").lower()
        email_verified = claims.get("email_verified")

        matches_idp = bool(idp_email and id_val.lower() == idp_email)
        claim_mismatch = bool(claim_email and claim_email != id_val.lower())
        high_conf = matches_idp or claim_mismatch or email_verified is False

        ev = build_evidence(
            classification="Client-Asserted Identity Trust / nOAuth Bypass Surface",
            methodology="passive_identity_assertion_correlation",
            target=ep,
            param=id_key,
            remediation=(
                "Derive the authenticated user identity strictly from verified IdP claims (`sub` / "
                "immutable `oid`, or verified `email` with `email_verified=true`), never from "
                "client-supplied request body parameters."
            ),
            extra={
                "endpoint": fr.path,
                "identity_field": id_key,
                "email_field": id_val,
                "token_field": tok_key,
                "has_token": True,
                "matches_idp_identity": matches_idp,
                "jwt_claim_mismatch": claim_mismatch,
                "jwt_email_verified": email_verified,
            },
        )
        out.append(make_finding(
            ci.signature,
            fid=ci.signature.get("id", "oauth_authn_bypass"),
            title="OAuth identity-assertion endpoint trusts client-supplied email"
            if id_key == "email"
            else f"Identity-assertion endpoint accepts client-supplied '{id_key}' alongside token",
            category="account-linking",
            severity=Severity.CRITICAL.value,
            confidence=Confidence.HIGH.value if high_conf else Confidence.MEDIUM.value,
            endpoint=fr.url,
            default_ref="OIDC Core §3.1.3.7 / GHSA-g38m-r43w-p2q7",
            evidence=ev,
            poc=(
                f"Replay `{fr.method} {fr.path}` changing `{id_key}` from `{id_val}` to victim's "
                f"identifier with an attacker-controlled `{tok_key}` to test identity binding."
            ),
            notes=(
                "Endpoint submits both an assertion token and a mutable client-controlled user "
                "identifier; if the backend keys session creation on that field rather than the "
                "verified token subject, any account can be impersonated (nOAuth / implicit bypass)."
            ),
        ))

    # Compare multi-account login attempts for username/email enumeration
    by_ep_ident: dict[str, dict[str, tuple[int, int]]] = {}
    for ep, iv, st, blen in login_diffs:
        by_ep_ident.setdefault(ep, {})[iv] = (st, blen)
    for ep, id_map in by_ep_ident.items():
        if len(id_map) >= 2:
            vals = list(id_map.values())
            statuses = {v[0] for v in vals}
            lens = [v[1] for v in vals]
            if len(statuses) > 1 or (max(lens) - min(lens) > 35):
                ev_en = build_evidence(
                    classification="Authentication Username/Email Enumeration Observable",
                    methodology="passive_multi_account_login_response_diff",
                    target=ep,
                    remediation="Return identical status codes, constant-time hashing, and uniform generic error messages across valid and invalid accounts.",
                    extra={"endpoint": ep, "statuses": list(statuses), "body_lengths": lens},
                )
                out.append(make_finding(
                    ci.signature,
                    fid="authn_login_user_enumeration",
                    title=f"Login endpoint reveals account existence via response differential ({ep})",
                    category="account-linking",
                    severity=Severity.LOW.value,
                    confidence=Confidence.MEDIUM.value,
                    endpoint=ep,
                    default_ref="OWASP WSTG-IDNT-04",
                    evidence=ev_en,
                    notes="Different status or message length across login accounts leaks valid usernames/emails.",
                ))
    return out


def _replace_body_field(fr, key: str, new_val, parsed_json: dict, *, omit: bool = False) -> bytes:
    if parsed_json:
        mut = json.loads(json.dumps(parsed_json))
        for k in list(mut.keys()):
            if k.lower() == key.lower():
                if omit:
                    del mut[k]
                else:
                    mut[k] = new_val
                return json.dumps(mut).encode()
        for k, v in list(mut.items()):
            if isinstance(v, dict):
                for nk in list(v.keys()):
                    if nk.lower() == key.lower():
                        if omit:
                            del v[nk]
                        else:
                            v[nk] = new_val
                        return json.dumps(mut).encode()
        if not omit:
            mut[key] = new_val
        return json.dumps(mut).encode()
    body = fr.req_body or ""
    if omit:
        pairs = [(pk, pv) for pk, pv in parse_qsl(body, keep_blank_values=True) if pk.lower() != key.lower()]
        from urllib.parse import urlencode
        return urlencode(pairs).encode()
    return re.sub(
        rf"(?i)(\b{re.escape(key)}\b=)[^&]*",
        rf"\g<1>{new_val}",
        body,
    ).encode()


def _probe_login_json_type_confusion(
    ci: CheckInput, client: SafeClient, fr, ep: str, probe_target: str,
) -> Finding | None:
    """Test JSON password/credential type juggling (`true`, `null`, `""`, `[wrong]`, `0`, omitted)."""
    raw = (fr.req_body or "").strip()
    if not raw.startswith("{"):
        return None
    try:
        orig = json.loads(raw)
    except Exception:
        return None
    if not isinstance(orig, dict):
        return None
    cred_key = next((k for k in orig if k.lower() in _CREDENTIAL_KEYS and isinstance(orig[k], str)), "")
    id_key = next((k for k in orig if k.lower() in _IDENTITY_KEYS and isinstance(orig[k], str)), "")
    if not cred_key or not id_key:
        return None

    hdrs = clean_req_headers(fr.req_headers)
    # 1) Negative control MUST fail when bogus wrong password string is submitted
    wrong_body = _replace_body_field(fr, cred_key, _WRONG_PW_CTRL, orig)
    try:
        r_ctrl = client.request(fr.method, fr.url, headers=hdrs, content=wrong_body, reason="authn:pw_wrong_ctrl")
    except Exception:
        return None
    if _login_succeeded(r_ctrl):
        return None

    for label, alt_val, omit_key in (
        ("bool_true", True, False),
        ("null", None, False),
        ("empty_str", "", False),
        ("int_zero", 0, False),
        ("array_wrong", [_WRONG_PW_CTRL], False),
        ("omitted", None, True),
    ):
        mut_body = _replace_body_field(fr, cred_key, alt_val, orig, omit=omit_key)
        try:
            r = client.request(fr.method, fr.url, headers=hdrs, content=mut_body, reason=f"authn:pw_type_{label}")
        except Exception:
            continue
        if _login_succeeded(r) and not responses_near_identical(r, r_ctrl):
            ev = build_evidence(
                classification="JSON Credential Type-Confusion Authentication Bypass",
                methodology=f"active_json_credential_type_{label}",
                target=ep,
                param=cred_key,
                remediation="Validate JSON request schemas strictly (reject non-string/null/array/missing password values before verification) and use constant-time hash comparisons.",
                extra={
                    "endpoint": fr.path,
                    "credential_field": cred_key,
                    "variant": label,
                    "ctrl_status": r_ctrl.status_code if r_ctrl else None,
                    "bypass_status": r.status_code,
                },
            )
            return make_finding(
                ci.signature,
                fid="authn_json_password_type_confusion",
                title=f"Login authentication bypass via JSON `{cred_key}` type confusion ({label}) at {ep}",
                category="account-linking",
                severity=Severity.CRITICAL.value,
                confidence=Confidence.HIGH.value,
                endpoint=fr.url,
                default_ref="OWASP API2:2023",
                evidence=ev,
                poc=f"{fr.method} {fr.path} with `{cred_key}`={json.dumps(alt_val) if not omit_key else '<omitted>'} returned {r.status_code}.",
                notes=f"Wrong string password failed ({r_ctrl.status_code if r_ctrl else 'err'}), while non-string/missing `{cred_key}` authenticated.",
            )
    return None


def _probe_auth_identity_headers(
    ci: CheckInput, client: SafeClient, fr, ep: str, victim_id: str,
) -> Finding | None:
    """Test spoofable upstream identity headers (`X-Authenticated-User`, `X-User-Email`, `Remote-User`)."""
    if not victim_id:
        return None
    hdrs = clean_req_headers(fr.req_headers, strip_auth=True)
    # Negative control: nonexistent bogus user must NOT leak victim
    bogus_h = dict(hdrs, **{"X-Authenticated-User": "__ar_bogus_user_999__@invalid.example"})
    try:
        r_ctrl = client.request(fr.method, fr.url, headers=bogus_h, content=(fr.req_body or "").encode(), reason="authn:proxy_id_ctrl")
    except Exception:
        r_ctrl = None

    for hname in _PROXY_IDENTITY_HEADERS:
        h = dict(hdrs)
        h[hname] = victim_id
        try:
            r = client.request(fr.method, fr.url, headers=h, content=(fr.req_body or "").encode(), reason=f"authn:proxy_id_{hname}")
        except Exception:
            continue
        if r is not None and r.status_code in (200, 302, 303) and not _is_error_body(r.text or ""):
            if victim_id.lower() in (r.text or "").lower() and (r_ctrl is None or victim_id.lower() not in (r_ctrl.text or "").lower()):
                ev = build_evidence(
                    classification="Trusted Upstream Identity Header Auth Bypass",
                    methodology="active_spoofed_proxy_identity_header",
                    target=ep,
                    param=hname,
                    remediation="Strip client-supplied X-Authenticated-User / X-User-Email / Remote-User headers at the edge and verify cryptographic upstream mTLS/JWT assertions.",
                    extra={"header": hname, "victim": victim_id, "status": r.status_code},
                )
                return make_finding(
                    ci.signature,
                    fid="authn_trusted_proxy_identity_header",
                    title=f"Authentication bypass via spoofable `{hname}` header at {ep}",
                    category="account-linking",
                    severity=Severity.CRITICAL.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=fr.url,
                    default_ref="OWASP API2:2023",
                    evidence=ev,
                    poc=f"{fr.method} {fr.url} with `{hname}: {victim_id}` returned session/identity for victim.",
                    notes="Auth endpoint blindly trusted client-spoofable reverse-proxy identity assertion header.",
                )
    return None


def run_active(ci: CheckInput) -> list[Finding]:
    """ACTIVE: nOAuth swap, Unicode/case collision, token omission, JSON type confusion, header trust, & 429 XFF."""
    out: list[Finding] = []
    flows = collect_flows(ci)
    victim_email = ""
    if ci.identities and "B" in ci.identities:
        victim_email = ci.identities["B"].email or ci.identities["B"].user_id or ci.identities["B"].account_id or ""
    probe_target = victim_email or "ar-victim-probe@invalid.example"

    client = SafeClient(ci.ctx)
    try:
        seen_swap_eps: set[str] = set()
        seen_login_eps: set[str] = set()
        seen_hdr_eps: set[str] = set()
        seen_429_eps: set[str] = set()

        for fr in flows:
            if fr.method.upper() not in ("POST", "PUT", "PATCH") or not AUTHN_PATH.search(fr.path or ""):
                continue
            ep = (fr.path or "").split("?", 1)[0]
            hdrs = clean_req_headers(fr.req_headers)

            # 1) Active `429` rate-limit XFF bypass on captured lockout flow
            if fr.status == 429 and ep not in seen_429_eps:
                seen_429_eps.add(ep)
                for hname, hval in (
                    ("X-Forwarded-For", "127.0.0.77"),
                    ("X-Real-IP", "127.0.0.77"),
                    ("True-Client-IP", "127.0.0.77"),
                    ("CF-Connecting-IP", "127.0.0.77"),
                    ("Fastly-Client-IP", "127.0.0.77"),
                    ("X-Client-IP", "127.0.0.77"),
                    ("X-Cluster-Client-IP", "127.0.0.77"),
                    ("X-Originating-IP", "127.0.0.77"),
                    ("X-Azure-ClientIP", "127.0.0.77"),
                    ("Forwarded", "for=127.0.0.77"),
                    ("Connection", "close, X-Forwarded-For"),
                ):
                    hx = dict(hdrs)
                    hx[hname] = hval
                    try:
                        rx = client.request(fr.method, fr.url, headers=hx, content=(fr.req_body or "").encode(), reason="authn:429_xff")
                    except Exception:
                        rx = None
                    if rx is not None and rx.status_code != 429:
                        if hname == "Connection":
                            hc = dict(hdrs)
                            hc["Connection"] = "close, X-AR-Bogus-Ctrl-9x"
                            try:
                                rc = client.request(fr.method, fr.url, headers=hc, content=(fr.req_body or "").encode(), reason="authn:429_hbh_ctrl")
                            except Exception:
                                rc = None
                            if rc is not None and rc.status_code != 429:
                                continue
                        ev_r = build_evidence(
                            classification="Login Lockout Bypass via Client IP Spoofing",
                            methodology="active_login_429_ip_header_bypass",
                            target=ep,
                            remediation="Track brute-force rate limits server-side per account identifier; ignore untrusted XFF headers.",
                            extra={"header": hname, "bypass_status": rx.status_code},
                        )
                        out.append(make_finding(
                            ci.signature,
                            fid="authn_login_ratelimit_xff_bypass",
                            title=f"Login brute-force 429 rate-limit bypassed via `{hname}` at {ep}",
                            category="account-linking",
                            severity=Severity.HIGH.value,
                            confidence=Confidence.HIGH.value,
                            endpoint=fr.url,
                            default_ref="OWASP API2:2023",
                            evidence=ev_r,
                            poc=f"Replay 429 request `{fr.method} {fr.path}` with `{hname}: {hval}`.",
                            notes="Login lockout reset when client IP header was spoofed.",
                        ))
                        break

            # 2) Login JSON password type confusion
            if ep not in seen_login_eps:
                seen_login_eps.add(ep)
                tc_hit = _probe_login_json_type_confusion(ci, client, fr, ep, probe_target)
                if tc_hit is not None:
                    out.append(tc_hit)

            # 3) Spoofed proxy identity header check on auth routes
            if victim_email and ep not in seen_hdr_eps:
                seen_hdr_eps.add(ep)
                hdr_hit = _probe_auth_identity_headers(ci, client, fr, ep, victim_email)
                if hdr_hit is not None:
                    out.append(hdr_hit)

            # 4) nOAuth client-asserted identity swap, Unicode collision, & token omission
            if ep in seen_swap_eps:
                continue
            pairs = _extract_assertion_pairs(fr)
            if not pairs:
                continue
            seen_swap_eps.add(ep)
            id_key, id_val, tok_key, _, parsed_json = pairs[0]
            if id_val.lower() == probe_target.lower():
                continue

            bad_tok_body = _replace_body_field(fr, tok_key, "ar-invalid-token-control-000", parsed_json)
            try:
                r_bad = client.request(fr.method, fr.url, headers=hdrs, content=bad_tok_body,
                                       reason="authn_bypass:bad_token_ctrl")
            except Exception:
                r_bad = None

            swap_body = _replace_body_field(fr, id_key, probe_target, parsed_json)
            try:
                r_swap = client.request(fr.method, fr.url, headers=hdrs, content=swap_body,
                                        reason="authn_bypass:identity_swap")
            except Exception:
                r_swap = None

            ctrl_rejected = (
                r_bad is None
                or r_bad.status_code in (400, 401, 403)
                or _is_error_body(r_bad.text or "")
                or (r_swap is not None and not responses_near_identical(r_swap, r_bad))
            )

            direct_swapped = False
            if r_swap is not None and r_swap.status_code in (200, 302, 303) and not _is_error_body(r_swap.text or ""):
                victim_leaked = bool(victim_email and victim_email.lower() in (r_swap.text or "").lower())
                set_cookie = any(k.lower() == "set-cookie" for k in (r_swap.headers or {}))
                if ctrl_rejected and (victim_leaked or set_cookie or victim_email):
                    direct_swapped = True
                    ev = build_evidence(
                        classification="Confirmed Client-Asserted Identity Authentication Bypass",
                        methodology="active_identity_swap_with_token_negative_control",
                        target=ep,
                        param=id_key,
                        remediation="Bind session creation strictly to verified cryptographic token claims (`sub`).",
                        extra={
                            "endpoint": fr.path,
                            "swapped_field": id_key,
                            "swapped_to": probe_target,
                            "swap_status": r_swap.status_code,
                            "bad_token_control_status": r_bad.status_code if r_bad else None,
                            "victim_reflected_in_session": victim_leaked,
                            "issued_session_cookie": set_cookie,
                        },
                    )
                    out.append(make_finding(
                        ci.signature,
                        fid="oauth_authn_bypass_confirmed",
                        title=f"Confirmed authentication bypass via '{id_key}' swap at {ep}",
                        category="account-linking",
                        severity=Severity.CRITICAL.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=fr.url,
                        default_ref="OIDC Core §3.1.3.7",
                        evidence=ev,
                        poc=f"{fr.method} {fr.path} accepted swapped {id_key}={probe_target} with status {r_swap.status_code}.",
                        notes="Endpoint accepted a tampered client identity parameter alongside User A's token while rejecting bad-token control.",
                    ))

            # 4b) If exact victim email blocked, probe Unicode/case collision & empty/omitted token
            if not direct_swapped and "@" in probe_target:
                for ulabel, uval in _unicode_collision_variants(probe_target):
                    ubody = _replace_body_field(fr, id_key, uval, parsed_json)
                    try:
                        ru = client.request(fr.method, fr.url, headers=hdrs, content=ubody, reason=f"authn:{ulabel}")
                    except Exception:
                        continue
                    if ru is not None and ru.status_code in (200, 302, 303) and not _is_error_body(ru.text or "") and ctrl_rejected:
                        ev_u = build_evidence(
                            classification="Unicode / Case Normalization Identity Collision Bypass",
                            methodology=f"active_{ulabel}_collision_probe",
                            target=ep,
                            param=id_key,
                            remediation="Apply canonical Unicode NFKC normalization and ASCII lowercasing before both ACL comparison and identity lookup.",
                            extra={"variant": ulabel, "payload_value": uval, "status": ru.status_code},
                        )
                        out.append(make_finding(
                            ci.signature,
                            fid="oauth_authn_unicode_or_case_bypass",
                            title=f"Authentication bypass via Unicode/case email collision ({ulabel}) at {ep}",
                            category="account-linking",
                            severity=Severity.CRITICAL.value,
                            confidence=Confidence.HIGH.value,
                            endpoint=fr.url,
                            default_ref="OWASP API2:2023",
                            evidence=ev_u,
                            poc=f"{fr.method} {fr.path} accepted `{id_key}={uval}` while rejecting exact match.",
                            notes="Validation rejected raw email match while Unicode/case normalization collided onto victim account.",
                        ))
                        break

                omit_tok_body = _replace_body_field(fr, tok_key, "", parsed_json, omit=True)
                try:
                    ro = client.request(fr.method, fr.url, headers=hdrs, content=omit_tok_body, reason="authn:omit_token")
                except Exception:
                    ro = None
                if ro is not None and _login_succeeded(ro) and ctrl_rejected and (r_bad is None or not responses_near_identical(ro, r_bad)):
                    ev_o = build_evidence(
                        classification="Missing Assertion Token Authentication Bypass",
                        methodology="active_omitted_assertion_token_probe",
                        target=ep,
                        param=tok_key,
                        remediation="Fail closed whenever assertion tokens/codes are missing or empty rather than skipping verification.",
                        extra={"omitted_field": tok_key, "status": ro.status_code},
                    )
                    out.append(make_finding(
                        ci.signature,
                        fid="oauth_authn_token_omission_bypass",
                        title=f"Auth bypass when `{tok_key}` assertion field is omitted at {ep}",
                        category="account-linking",
                        severity=Severity.CRITICAL.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=fr.url,
                        default_ref="OWASP API2:2023",
                        evidence=ev_o,
                        poc=f"Replay `{fr.method} {fr.path}` omitting `{tok_key}` completely.",
                        notes="Server rejected invalid token strings cleanly yet skipped verification when token field was omitted.",
                    ))
    finally:
        client.close()
    return out


DISPATCH = {
    "passive": run_passive,
    "active": run_active,
}


def run(ci: CheckInput) -> list[Finding]:
    which = ci.signature.get("detector_fn")
    if which in DISPATCH:
        return DISPATCH[which](ci)
    return run_passive(ci)
