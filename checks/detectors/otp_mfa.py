"""OTP / MFA detectors (passive + safe active bypass checks).

Passive:
  - otp_leak    : OTP/TOTP secret/backup codes leaked in HTTP response body/headers
  - otp_in_url  : OTP passed in URL query string or redirect headers
  - mfa_present : MFA/2FA surface, client-verdict boolean & param-splitting checks
  - step_skip   : Post-MFA route reachable or full session cookie pre-MFA
Active (`detector_fn: active`):
  - Active MFA step-skip (replay pre-MFA session against authenticated endpoint)
  - OTP empty / null / boolean / array / omitted type-confusion (with wrong-code control)
  - Cross-user parameter-splitting check (when User B captured & user_id/email present)
  - Missing rate-limit & X-Forwarded-For / X-Real-IP / True-Client-IP lockout bypass probes
"""
from __future__ import annotations

import json
import re
from urllib.parse import parse_qsl, urlencode, urlparse

from checks.base import CheckInput
from checks.common import (
    build_evidence,
    clean_req_headers,
    collect_flows,
    flatten_json_strings,
    hdr_map,
    make_finding,
)
from core.http import SafeClient
from core.models import Confidence, Finding, Severity
from engine.diff import _is_error_body
from mailbox.otp_extract import analyze_otp_security

OTP_PATH = re.compile(
    r"(?i)(otp|2fa|mfa|verify|verification|totp|one-?time|challenge|backup[_-]?code)"
)
OTP_IN_BODY = re.compile(r'(?i)"?(otp|code|pin|token|verification_code|mfa_code)"?\s*[:=]\s*"?(\d{4,8})\b')
OTP_SECRET_RE = re.compile(r"(?i)(otpauth://totp/[^\s\"'<>]+|totp_secret\"?\s*[:=]\s*\"?([A-Z2-7]{16,}))")
BACKUP_CODES_RE = re.compile(r'(?i)"?(backup_codes|recovery_codes)"?\s*:\s*\[[^\]]+\]')
OTP_IN_URL = re.compile(r"(?i)(?:[?&]|^)(otp|code|pin|mfa_code|totp)=(\d{4,8})\b")
USER_BIND_RE = re.compile(r"(?i)\b(user_?id|account_?id|email|phone|mobile|username|challenge_id)\b")
POST_MFA_PATH = re.compile(r"(?i)(/profile|/account|/dashboard|/api/me|/settings|/users/)")
_STATIC_ASSET_RE = re.compile(r"(?i)(\.(js|css|svg|png|jpe?g|gif|webp|woff2?|ico|map)$|^/_next/|^/assets/)")
_OTP_PARAM_KEYS = frozenset({"otp", "code", "pin", "token", "mfa_code", "totp", "verification_code"})
_USER_BIND_KEYS = frozenset({"user_id", "userid", "account_id", "email", "phone", "mobile", "username"})
_CLIENT_VERDICT_RE = re.compile(r'(?i)"(?:verified|mfa_passed|2fa_passed|valid|requires_2fa)"\s*:\s*(?:false|true)')
_MFA_MGMT_PATH_RE = re.compile(r"(?i)/(?:mfa|2fa|totp)/(?:disable|remove|delete|deactivate|backup[-_]?codes|recovery[-_]?codes)")


def _f(sig, fid, title, sev, conf, ev, endpoint="", poc="", notes=""):
    return make_finding(
        sig,
        fid=fid or sig.get("id", "otp"),
        title=title,
        category=sig.get("category", "mfa"),
        severity=sev,
        confidence=conf,
        endpoint=endpoint,
        default_ref="OWASP WSTG-ATHN-11",
        evidence=ev,
        poc=poc,
        notes=notes,
    )


def _send_post(client, url: str, headers: dict, body: bytes, reason: str):
    if hasattr(client, "post"):
        return client.post(url, headers=headers, content=body, reason=reason)
    return client.request("POST", url, headers=headers, content=body, reason=reason)


def _send_get(client, url: str, headers: dict, reason: str):
    if hasattr(client, "get"):
        return client.get(url, headers=headers, reason=reason)
    return client.request("GET", url, headers=headers, reason=reason)


def check_otp_leak(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    for fr in collect_flows(ci):
        ep = (fr.path or "").split("?", 1)[0]
        if _STATIC_ASSET_RE.search(ep) or not OTP_PATH.search(ep):
            continue
        body = fr.resp_body or ""
        rh = hdr_map(fr.resp_headers)

        # Header OTP leak (X-OTP, X-Verification-Code, etc.)
        for hk in ("x-otp", "x-verification-code", "x-mfa-code", "x-debug-code"):
            if rh.get(hk):
                ev = build_evidence(
                    classification="OTP Leaked in HTTP Response Header",
                    methodology="passive_response_header_inspection",
                    target=ep,
                    remediation="Never expose generated OTP codes in HTTP responses or debug headers.",
                    extra={"endpoint": fr.path, "header": hk},
                )
                out.append(_f(
                    ci.signature, "otp_leak",
                    f"OTP / verification code leaked in response header ({hk})",
                    Severity.CRITICAL.value, Confidence.HIGH.value, ev, endpoint=fr.path,
                    notes="One-time code returned in response header allows bypassing verification.",
                ))
                return out

        m = OTP_IN_BODY.search(body)
        if m:
            weaknesses = analyze_otp_security(m.group(2))
            ev = build_evidence(
                classification="OTP Leaked in HTTP Response Body",
                methodology="passive_response_body_otp_extraction",
                target=ep,
                remediation="Deliver OTP codes strictly via out-of-band channel; never return in HTTP API response.",
                extra={"endpoint": fr.path, "param": m.group(1), "otp_weaknesses": weaknesses},
            )
            out.append(_f(
                ci.signature, "otp_leak",
                "OTP / verification code leaked in HTTP response",
                Severity.CRITICAL.value, Confidence.HIGH.value, ev, endpoint=fr.path,
                notes="The one-time code is returned to the client — MFA is bypassable by reading the response.",
            ))
            break

        if ("verify" in ep.lower() or "challenge" in ep.lower()) and (
            OTP_SECRET_RE.search(body) or BACKUP_CODES_RE.search(body)
        ):
            ev = build_evidence(
                classification="MFA Secret / Backup Codes Exposed During Verification",
                methodology="passive_totp_secret_leak_check",
                target=ep,
                remediation="Only display TOTP secrets/backup codes once during authenticated MFA setup after re-auth.",
                extra={"endpoint": fr.path},
            )
            out.append(_f(
                ci.signature, "otp_leak",
                "TOTP seed or recovery backup codes exposed in MFA verification response",
                Severity.HIGH.value, Confidence.HIGH.value, ev, endpoint=fr.path,
                notes="MFA secret material returned outside secure provisioning defeats second-factor protection.",
            ))
            break
    return out


def check_otp_in_url(ci: CheckInput) -> list[Finding]:
    for fr in collect_flows(ci):
        ep = (fr.path or "").split("?", 1)[0]
        if _STATIC_ASSET_RE.search(ep):
            continue
        parsed = urlparse(fr.url or "")
        for k, v in parse_qsl(parsed.query, keep_blank_values=True):
            if k.lower() in _OTP_PARAM_KEYS and v.isdigit() and 4 <= len(v) <= 8:
                ev = build_evidence(
                    classification="OTP Transmitted in URL Query String",
                    methodology="passive_url_query_otp_check",
                    target=ep,
                    param=k,
                    remediation="Submit OTP codes inside POST request bodies over HTTPS rather than URL query parameters.",
                    extra={"endpoint": fr.path, "param": k},
                )
                return [_f(
                    ci.signature, "otp_in_url", "OTP passed in URL",
                    Severity.MEDIUM.value, Confidence.MEDIUM.value, ev,
                    endpoint=fr.path, notes="OTP in URL leaks via Referer, browser history, and proxy logs.",
                )]
        rh = hdr_map(fr.resp_headers)
        loc = rh.get("location", "")
        if loc and OTP_IN_URL.search(loc):
            ev = build_evidence(
                classification="OTP Exposed in Redirect Location Header",
                methodology="passive_redirect_otp_leak_check",
                target=ep,
                remediation="Avoid placing verification OTPs in redirect URLs.",
                extra={"endpoint": fr.path, "location": loc[:120]},
            )
            return [_f(
                ci.signature, "otp_in_url", "OTP passed in redirect Location URL",
                Severity.MEDIUM.value, Confidence.HIGH.value, ev,
                endpoint=fr.path, notes="OTP leaked via redirect Location query string.",
            )]
    return []


def _body_keys(fr) -> dict[str, str]:
    body = fr.req_body or ""
    keys: dict[str, str] = {}
    if not body:
        return keys
    ct = hdr_map(fr.req_headers).get("content-type", "").lower()
    if "json" in ct or body.lstrip().startswith("{"):
        try:
            obj = json.loads(body)
            if isinstance(obj, dict):
                for k, v in flatten_json_strings(obj):
                    leaf = k.rsplit(".", 1)[-1].split("[", 1)[0].lower()
                    keys[leaf] = v
                for k, v in obj.items():
                    if k.lower() not in keys:
                        keys[k.lower()] = str(v)
        except Exception:
            pass
    if not keys and ("=" in body and "<" not in body[:20]):
        for k, v in parse_qsl(body, keep_blank_values=True):
            keys[k.lower()] = v
    return keys


def check_mfa_present(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    seen_eps: set[str] = set()
    emitted_surface = False
    for fr in collect_flows(ci):
        ep = (fr.path or "").split("?", 1)[0]
        if _STATIC_ASSET_RE.search(ep) or ep in seen_eps:
            continue
        if OTP_PATH.search(ep) and fr.method.upper() in ("POST", "PUT", "PATCH"):
            seen_eps.add(ep)
            body = fr.req_body or ""
            bkeys = _body_keys(fr)
            hdrs_l = hdr_map(fr.resp_headers)
            has_rl = any("ratelimit" in h or "retry-after" in h for h in hdrs_l)
            verdict_echoed = bool(_CLIENT_VERDICT_RE.search(fr.resp_body or ""))
            user_bind_hit = next((k for k in bkeys if k in _USER_BIND_KEYS), "") or bool(USER_BIND_RE.search(body))

            # Unprotected MFA disable / backup-code retrieval lacking re-auth factor in body
            if _MFA_MGMT_PATH_RE.search(ep) and fr.status == 200 and not any(
                k in bkeys for k in ("password", "current_password", "otp", "code", "totp", "pin")
            ):
                ev_mgmt = build_evidence(
                    classification="MFA Disable / Recovery Exposed Without Re-Authentication",
                    methodology="passive_mfa_management_reauth_audit",
                    target=ep,
                    remediation="Require step-up password or valid TOTP verification before disabling 2FA or viewing backup codes.",
                    extra={"endpoint": fr.path, "status": fr.status},
                )
                out.append(_f(
                    ci.signature, "otp_unprotected_mfa_management",
                    f"MFA management action ({ep}) succeeded without re-authentication factor",
                    Severity.HIGH.value, Confidence.MEDIUM.value, ev_mgmt, endpoint=fr.path,
                    notes="Disabling MFA or fetching recovery codes lacked password/TOTP step-up confirmation.",
                ))

            # Client-controlled verdict flag leaked on 200 response alongside session token/cookie
            if verdict_echoed and fr.status == 200 and ("set-cookie" in hdrs_l or "access_token" in (fr.resp_body or "").lower()):
                ev_v = build_evidence(
                    classification="MFA Client-Side Verdict Boolean Exposure",
                    methodology="passive_mfa_verdict_and_session_audit",
                    target=ep,
                    remediation="Never issue usable session tokens/cookies alongside `'verified':false` / `requires_2fa` flags or rely on client-side boolean checks.",
                    extra={"endpoint": fr.path},
                )
                out.append(_f(
                    ci.signature, "otp_client_verdict_exposure",
                    f"MFA endpoint exposes client verdict flag alongside session credentials ({ep})",
                    Severity.MEDIUM.value, Confidence.MEDIUM.value, ev_v, endpoint=fr.path,
                    notes="Verify manipulating verdict boolean/status does not unlock full session access.",
                ))

            if user_bind_hit and not emitted_surface:
                emitted_surface = True
                ev = build_evidence(
                    classification="MFA Parameter-Splitting Attack Surface",
                    methodology="passive_mfa_request_schema_analysis",
                    target=ep,
                    param=str(user_bind_hit if isinstance(user_bind_hit, str) else "user_identifier"),
                    remediation="Derive the verifying account exclusively from the server-side authenticated session, never from request parameters.",
                    extra={"endpoint": fr.path, "has_ratelimit_headers": has_rl, "verdict_flag_in_resp": verdict_echoed},
                )
                out.append(_f(
                    ci.signature, "otp_param_split_surface",
                    "OTP verify accepts client-supplied user identifier (parameter-splitting surface)",
                    Severity.MEDIUM.value, Confidence.LOW.value, ev, endpoint=fr.path,
                    notes="Body includes both OTP and user/email/phone — test submitting your own OTP with victim's identifier.",
                ))
            elif not emitted_surface:
                emitted_surface = True
                ev = build_evidence(
                    classification="MFA / 2FA Verification Surface Discovered",
                    methodology="passive_mfa_surface_audit",
                    target=ep,
                    remediation="Enforce server-side MFA completion before issuing full session state and enforce per-account brute-force lockouts.",
                    extra={"endpoint": fr.path, "has_ratelimit_headers": has_rl, "verdict_flag_in_resp": verdict_echoed},
                )
                out.append(_f(
                    ci.signature, "mfa_present",
                    "MFA/2FA step present — test skip / brute / reuse",
                    Severity.INFO.value, Confidence.LOW.value, ev, endpoint=fr.path,
                    notes="Test: skip 2FA step, response verdict manipulation, brute code, reuse code, race verify, or spoof X-Forwarded-For.",
                ))
    return out


def check_mfa_step_skip(ci: CheckInput) -> list[Finding]:
    has_mfa_challenge = False
    for fr in collect_flows(ci):
        ep = (fr.path or "").split("?", 1)[0]
        if _STATIC_ASSET_RE.search(ep):
            continue
        if OTP_PATH.search(ep) and fr.status in (200, 302, 401):
            has_mfa_challenge = True
        elif has_mfa_challenge and fr.status == 200 and POST_MFA_PATH.search(ep):
            ev = build_evidence(
                classification="MFA Step-Skip / Pre-Auth Flow Surface",
                methodology="passive_mfa_flow_sequence_analysis",
                target=ep,
                remediation="Require server-side `mfa_verified=true` on session tokens before allowing access to authenticated endpoints.",
                extra={"endpoint": ep},
            )
            return [_f(
                ci.signature, "mfa_step_skip_surface",
                "MFA step-skip surface — test reaching post-login API pre-MFA",
                Severity.MEDIUM.value, Confidence.LOW.value, ev, endpoint=ep,
                notes="Verify pre-MFA session tokens cannot directly call this authenticated endpoint.",
            )]
    return []


def _auth_succeeded(resp) -> bool:
    if resp is None:
        return False
    if resp.status_code in (301, 302, 303, 307):
        loc = (hdr_map(resp.headers).get("location") or "").lower()
        return "login" not in loc and "otp" not in loc and "2fa" not in loc
    if resp.status_code != 200 or _is_error_body(resp.text or ""):
        return False
    txt = (resp.text or "").lower()
    if any(w in txt for w in ('"verified":false', '"valid":false', '"mfa_passed":false', "invalid otp", "invalid code", "incorrect")):
        return False
    return True


def run_active(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    flows = collect_flows(ci)
    client = SafeClient(ci.ctx)
    try:
        # 1) Active MFA step-skip: replay post-MFA GET route using pre-MFA session header
        pre_mfa_flow = None
        post_mfa_flow = None
        for fr in flows:
            ep = (fr.path or "").split("?", 1)[0]
            if _STATIC_ASSET_RE.search(ep):
                continue
            if OTP_PATH.search(ep) and pre_mfa_flow is None and (
                hdr_map(fr.req_headers).get("cookie") or hdr_map(fr.req_headers).get("authorization")
            ):
                pre_mfa_flow = fr
            elif pre_mfa_flow is not None and fr.method.upper() == "GET" and fr.status == 200 and POST_MFA_PATH.search(ep):
                post_mfa_flow = fr
                break

        if pre_mfa_flow is not None and post_mfa_flow is not None:
            pre_hdrs = clean_req_headers(pre_mfa_flow.req_headers)
            pre_l = hdr_map(pre_hdrs)
            if pre_l.get("cookie") or pre_l.get("authorization"):
                try:
                    r_skip = _send_get(client, post_mfa_flow.url, pre_hdrs, "otp_mfa:step_skip")
                except Exception:
                    r_skip = None
                if r_skip is not None and r_skip.status_code == 200 and not _is_error_body(r_skip.text or ""):
                    ev = build_evidence(
                        classification="Confirmed MFA Step-Skip Vulnerability",
                        methodology="active_pre_mfa_session_replay",
                        target=post_mfa_flow.path,
                        remediation="Bind MFA verification state to the session server-side and enforce MFA gating middleware across all protected routes.",
                        extra={
                            "pre_mfa_at": pre_mfa_flow.path,
                            "accessed": post_mfa_flow.path,
                            "status": r_skip.status_code,
                        },
                    )
                    out.append(_f(
                        ci.signature, "mfa_step_skip_confirmed",
                        f"MFA/2FA Step-Skip: pre-MFA session accessed {post_mfa_flow.path}",
                        Severity.CRITICAL.value, Confidence.HIGH.value, ev,
                        endpoint=post_mfa_flow.path,
                        poc=f"Replay GET {post_mfa_flow.url} using session from before {pre_mfa_flow.path}",
                        notes="Server allowed access to authenticated endpoint using a pre-MFA session.",
                    ))
                elif r_skip is not None and r_skip.status_code in (401, 403):
                    # Try Referer-to-OTP-step bypass & trust-header MFA bypass
                    try:
                        r_ref = _send_get(client, post_mfa_flow.url, dict(pre_hdrs, Referer=pre_mfa_flow.url), "otp_mfa:referer_skip")
                    except Exception:
                        r_ref = None
                    if r_ref is not None and r_ref.status_code == 200 and not _is_error_body(r_ref.text or ""):
                        ev_rs = build_evidence(
                            classification="Confirmed MFA Referer Step-Skip Vulnerability",
                            methodology="active_mfa_referer_spoof_step_skip",
                            target=post_mfa_flow.path,
                            remediation="Enforce server-side MFA completion state rather than inspecting Referer headers.",
                            extra={"pre_mfa_at": pre_mfa_flow.path, "referer": pre_mfa_flow.url, "status": r_ref.status_code},
                        )
                        out.append(_f(
                            ci.signature, "mfa_referer_step_skip_confirmed",
                            f"MFA/2FA Referer Step-Skip: `{pre_mfa_flow.path}` Referer unlocked {post_mfa_flow.path}",
                            Severity.CRITICAL.value, Confidence.HIGH.value, ev_rs,
                            endpoint=post_mfa_flow.path,
                            poc=f"Replay GET {post_mfa_flow.url} with `Referer: {pre_mfa_flow.url}`.",
                            notes="Protected route waived MFA enforcement when Referer pointed to the MFA step.",
                        ))
                    else:
                        for mhdr in ("X-MFA-Verified", "X-2FA-Passed", "X-Skip-MFA"):
                            try:
                                r_mh = _send_get(client, post_mfa_flow.url, dict(pre_hdrs, **{mhdr: "true"}), f"otp_mfa:hdr_{mhdr}")
                            except Exception:
                                r_mh = None
                            if r_mh is not None and r_mh.status_code == 200 and not _is_error_body(r_mh.text or ""):
                                ev_mh = build_evidence(
                                    classification="Confirmed MFA Trust-Header Bypass",
                                    methodology="active_mfa_trust_header_bypass",
                                    target=post_mfa_flow.path,
                                    remediation="Ignore client-supplied MFA status headers (`X-MFA-Verified`, `X-2FA-Passed`) completely.",
                                    extra={"header": mhdr, "accessed": post_mfa_flow.path, "status": r_mh.status_code},
                                )
                                out.append(_f(
                                    ci.signature, "mfa_header_bypass_confirmed",
                                    f"MFA bypassed via spoofed `{mhdr}: true` header on {post_mfa_flow.path}",
                                    Severity.CRITICAL.value, Confidence.HIGH.value, ev_mh,
                                    endpoint=post_mfa_flow.path,
                                    poc=f"Replay GET {post_mfa_flow.url} with `{mhdr}: true`.",
                                    notes="Backend relied on client-controlled HTTP header for MFA verification status.",
                                ))
                                break

        # 2) Active OTP verify checks (type confusion, param split, rate-limit + header reset)
        seen_otp: set[str] = set()
        victim_id = ""
        if ci.identities and "B" in ci.identities:
            victim_id = ci.identities["B"].email or ci.identities["B"].user_id or ci.identities["B"].account_id or ""

        for fr in flows:
            ep = (fr.path or "").split("?", 1)[0]
            if fr.method.upper() != "POST" or not OTP_PATH.search(ep) or ep in seen_otp:
                continue
            seen_otp.add(ep)
            base_hdrs = clean_req_headers(fr.req_headers)
            raw_body = fr.req_body or ""
            is_json = "{" in raw_body
            bkeys = _body_keys(fr)

            # Collect candidate type-confusion findings; commit only after wrong-code negative control fails
            type_conf_candidates: list[Finding] = []
            if is_json:
                try:
                    orig = json.loads(raw_body)
                except Exception:
                    orig = {}
                if isinstance(orig, dict):
                    otp_keys = [k for k in orig if k.lower() in _OTP_PARAM_KEYS]
                    for ok_key in otp_keys[:1]:
                        variants: list[tuple[str, object]] = [
                            ("empty", ""), ("null", None), ("int_zero", 0),
                            ("bool_true", True), ("empty_array", []), ("array", ["000000"]),
                        ]
                        for variant_name, val in variants:
                            mut = dict(orig)
                            mut[ok_key] = val
                            try:
                                r = _send_post(client, fr.url, base_hdrs, json.dumps(mut).encode(),
                                               f"otp_mfa:type_confusion:{variant_name}")
                            except Exception:
                                continue
                            if _auth_succeeded(r):
                                ev = build_evidence(
                                    classification="OTP Type-Confusion Validation Bypass",
                                    methodology="active_otp_type_confusion_with_wrong_code_control",
                                    target=ep,
                                    param=ok_key,
                                    remediation="Validate OTP parameter strictly as non-empty fixed-length string and compare using constant-time match.",
                                    extra={"endpoint": ep, "variant": variant_name, "payload": mut, "status": r.status_code},
                                )
                                type_conf_candidates.append(_f(
                                    ci.signature, "otp_validation_bypass",
                                    f"OTP validation bypass via {variant_name} value at {ep}",
                                    Severity.CRITICAL.value, Confidence.HIGH.value, ev,
                                    endpoint=ep, poc=json.dumps(mut),
                                    notes=f"OTP endpoint accepted {variant_name} payload without valid code.",
                                ))
                                break
                        if not type_conf_candidates:
                            # Test completely omitted OTP key
                            mut_omit = {k: v for k, v in orig.items() if k != ok_key}
                            try:
                                r_omit = _send_post(client, fr.url, base_hdrs, json.dumps(mut_omit).encode(),
                                                    "otp_mfa:type_confusion:omitted")
                            except Exception:
                                r_omit = None
                            if _auth_succeeded(r_omit):
                                ev = build_evidence(
                                    classification="OTP Missing-Parameter Bypass",
                                    methodology="active_otp_omitted_key_probe",
                                    target=ep,
                                    param=ok_key,
                                    remediation="Fail closed when the expected OTP parameter is missing or malformed.",
                                    extra={"endpoint": ep, "variant": "omitted", "status": r_omit.status_code},
                                )
                                type_conf_candidates.append(_f(
                                    ci.signature, "otp_validation_bypass",
                                    f"OTP validation bypass via omitted '{ok_key}' parameter at {ep}",
                                    Severity.CRITICAL.value, Confidence.HIGH.value, ev,
                                    endpoint=ep, poc=json.dumps(mut_omit),
                                    notes="Omitting the OTP field bypassed second-factor verification.",
                                ))
            elif "=" in raw_body:
                form_pairs = parse_qsl(raw_body, keep_blank_values=True)
                otp_form_keys = [k for k, _ in form_pairs if k.lower() in _OTP_PARAM_KEYS]
                for ok_key in otp_form_keys[:1]:
                    for f_var, f_payload in (
                        ("form_empty", urlencode([(k, "" if k == ok_key else v) for k, v in form_pairs]).encode()),
                        ("form_array", urlencode([(f"{k}[]" if k == ok_key else k, "000000" if k == ok_key else v) for k, v in form_pairs]).encode()),
                    ):
                        try:
                            r_fb = _send_post(client, fr.url, base_hdrs, f_payload, f"otp_mfa:type_confusion:{f_var}")
                        except Exception:
                            r_fb = None
                        if _auth_succeeded(r_fb):
                            ev = build_evidence(
                                classification="OTP Form Blank/Array Type-Confusion Bypass",
                                methodology=f"active_{f_var}_otp_probe",
                                target=ep,
                                param=ok_key,
                                remediation="Reject empty, missing, or array-wrapped form OTP values before verification lookup.",
                                extra={"endpoint": ep, "variant": f_var, "status": r_fb.status_code},
                            )
                            type_conf_candidates.append(_f(
                                ci.signature, "otp_validation_bypass",
                                f"OTP validation bypass via {f_var} at {ep}",
                                Severity.CRITICAL.value, Confidence.HIGH.value, ev,
                                endpoint=ep, poc=f_payload.decode("utf-8", "replace"),
                                notes=f"Form OTP submission accepted `{f_var}` payload without valid code.",
                            ))
                            break

            # Cross-user parameter splitting probe when User B identifier is known
            user_bind_key = next((k for k in bkeys if k in _USER_BIND_KEYS), "")
            if victim_id and user_bind_key and is_json:
                try:
                    mut_b = json.loads(raw_body)
                    for k in list(mut_b.keys()):
                        if k.lower() == user_bind_key:
                            mut_b[k] = victim_id
                    r_split = _send_post(client, fr.url, base_hdrs, json.dumps(mut_b).encode(),
                                         "otp_mfa:cross_user_param_split")
                    if _auth_succeeded(r_split):
                        ev = build_evidence(
                            classification="Cross-User OTP Parameter-Splitting Bypass",
                            methodology="active_cross_user_otp_replay",
                            target=ep,
                            param=user_bind_key,
                            remediation="Bind pending OTP verification challenges strictly to the server-side session user.",
                            extra={"endpoint": ep, "swapped_param": user_bind_key, "status": r_split.status_code},
                        )
                        out.append(_f(
                            ci.signature, "otp_param_split_confirmed",
                            f"MFA cross-user parameter splitting confirmed at {ep}",
                            Severity.CRITICAL.value, Confidence.HIGH.value, ev,
                            endpoint=ep,
                            notes="Endpoint accepted MFA submission with swapped victim account identifier.",
                        ))
                except Exception:
                    pass

            # Safe 3-probe rate-limit & wrong-code baseline control
            statuses: list[int] = []
            any_wrong_succeeded = False
            for idx in range(3):
                probe_code = f"99999{idx}"
                if is_json:
                    try:
                        mut = json.loads(raw_body)
                        for k in list(mut.keys()):
                            if k.lower() in _OTP_PARAM_KEYS:
                                mut[k] = probe_code
                        body_bytes = json.dumps(mut).encode()
                    except Exception:
                        body_bytes = raw_body.encode()
                else:
                    body_bytes = re.sub(
                        r"(?i)\b(otp|code|pin|mfa_code|totp)=[^&]*",
                        rf"\g<1>={probe_code}",
                        raw_body,
                    ).encode()
                try:
                    r = _send_post(client, fr.url, base_hdrs, body_bytes, "otp_mfa:rate_check")
                except Exception:
                    break
                if r is None:
                    break
                statuses.append(r.status_code)
                if _auth_succeeded(r):
                    any_wrong_succeeded = True

            # Only report type-confusion if bogus wrong codes did NOT trivially succeed too
            if type_conf_candidates and not any_wrong_succeeded:
                out.extend(type_conf_candidates)

            if len(statuses) == 3 and all(s != 429 for s in statuses):
                rl_hdrs = hdr_map(fr.resp_headers)
                if not any("ratelimit" in h or "retry-after" in h for h in rl_hdrs):
                    ev = build_evidence(
                        classification="Missing OTP Brute-Force Rate Limiting",
                        methodology="active_three_probe_rate_limit_check",
                        target=ep,
                        remediation="Enforce strict per-challenge and per-account lockout/rate limiting (e.g., max 5 attempts) after failed OTP checks.",
                        extra={"endpoint": ep, "statuses": statuses},
                    )
                    out.append(_f(
                        ci.signature, "otp_missing_ratelimit_headers",
                        f"OTP endpoint shows no rate-limit enforcement across consecutive probes ({ep})",
                        Severity.LOW.value, Confidence.MEDIUM.value, ev,
                        endpoint=ep, notes="Verify brute-force lockout / rate-limiting (OWASP WSTG-ATHN-11).",
                    ))
            elif 429 in statuses:
                for hdr_name, hdr_val in (
                    ("X-Forwarded-For", "127.0.0.99"),
                    ("X-Real-IP", "127.0.0.99"),
                    ("True-Client-IP", "127.0.0.99"),
                    ("CF-Connecting-IP", "127.0.0.99"),
                    ("Fastly-Client-IP", "127.0.0.99"),
                    ("X-Client-IP", "127.0.0.99"),
                    ("X-Cluster-Client-IP", "127.0.0.99"),
                    ("X-Originating-IP", "127.0.0.99"),
                    ("X-Azure-ClientIP", "127.0.0.99"),
                    ("Forwarded", "for=127.0.0.99"),
                    ("Connection", "close, X-Forwarded-For"),
                ):
                    h_xff = dict(base_hdrs)
                    h_xff[hdr_name] = hdr_val
                    try:
                        rx = _send_post(client, fr.url, h_xff, raw_body.encode(), "otp_mfa:xff_reset")
                    except Exception:
                        rx = None
                    if rx is not None and rx.status_code != 429:
                        if hdr_name == "Connection":
                            h_ctrl = dict(base_hdrs)
                            h_ctrl["Connection"] = "close, X-AR-Bogus-Ctrl-9x"
                            try:
                                r_ctrl = _send_post(client, fr.url, h_ctrl, raw_body.encode(), "otp_mfa:hbh_ctrl")
                            except Exception:
                                r_ctrl = None
                            if r_ctrl is not None and r_ctrl.status_code != 429:
                                continue
                        ev = build_evidence(
                            classification="OTP Rate-Limit Bypass via Client IP Spoofing Header",
                            methodology="active_rate_limit_ip_header_bypass",
                            target=ep,
                            remediation="Key OTP attempt counters to user/challenge ID server-side and ignore untrusted proxy headers.",
                            extra={"endpoint": ep, "bypass_header": hdr_name, "blocked_statuses": statuses, "xff_status": rx.status_code},
                        )
                        out.append(_f(
                            ci.signature, "otp_ratelimit_xff_bypass",
                            f"OTP rate-limit bypassed via {hdr_name} header ({ep})",
                            Severity.HIGH.value, Confidence.HIGH.value, ev,
                            endpoint=ep,
                            notes=f"Server reset 429 rate-limit counter when {hdr_name} was spoofed.",
                        ))
                        break
    finally:
        client.close()
    return out


DISPATCH = {
    "otp_leak": check_otp_leak,
    "otp_in_url": check_otp_in_url,
    "mfa_present": check_mfa_present,
    "step_skip": check_mfa_step_skip,
    "active": run_active,
}


def run(ci: CheckInput) -> list[Finding]:
    which = ci.signature.get("detector_fn")
    if which in DISPATCH:
        return DISPATCH[which](ci)
    return check_otp_leak(ci) + check_otp_in_url(ci) + check_mfa_present(ci) + check_mfa_step_skip(ci)
