"""Password-reset flow detectors (passive + safe negative-controlled active probes).

  token_leak   : reset token returned in HTTP response/headers or account enum [passive]
  token_in_url : reset token in URL/Referer/Location + weak entropy/Referrer-Policy [passive]
  host_poison  : isolated Host/XFH/X-Host/Forwarded reflection vs baseline      [ACTIVE]
"""
from __future__ import annotations

import json
import math
import re
import uuid
from collections import Counter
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

RESET_PATH = re.compile(r"(?i)(reset|forgot|recover|password/new|change-password)")
_RESET_TOKEN_PARAMS = frozenset({"reset_token", "reset-token", "token", "recovery_token", "code", "key", "t"})
TOKEN_RE = re.compile(r"(?i)(?:[?&]|^)(reset[_-]?token|recovery[_-]?token|token|code|key|t)=([A-Za-z0-9._\-]{4,})")
_RESP_TOKEN_RE = re.compile(r'(?i)"?(reset[_-]?token|recovery[_-]?token|password_reset_token|token)"?\s*[:=]\s*"?([A-Za-z0-9._\-]{8,})')
_EMAIL_IN_BODY_RE = re.compile(r'(?i)(?:"email"|email=)[^a-zA-Z0-9]*([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})')


def _f(sig, fid: str, title: str, sev: str, conf: str, ev: dict, endpoint: str = "", poc: str = "", notes: str = "") -> Finding:
    return make_finding(
        sig,
        fid=fid or sig.get("id", "pwreset"),
        title=title,
        category=sig.get("category", "password-reset"),
        severity=sev,
        confidence=conf,
        endpoint=endpoint,
        default_ref="OWASP WSTG-ATHN-09",
        evidence=ev,
        poc=poc,
        notes=notes,
    )


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in c.values())


def _token_weaknesses(tok: str) -> list[str]:
    issues: list[str] = []
    if len(tok) < 12:
        issues.append(f"short_length ({len(tok)} chars)")
    if tok.isdigit():
        issues.append("numeric_only")
    ent = _entropy(tok)
    if len(tok) < 24 and ent < 3.0:
        issues.append(f"low_shannon_entropy ({ent:.2f} bits/char)")
    if re.fullmatch(r"1[5-9]\d{8,11}", tok):
        issues.append("epoch_timestamp_pattern")
    if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-1[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", tok, re.I):
        issues.append("uuid_v1_predictable")
    return issues


def check_token_leak(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    forgot_posts: list[tuple[str, int, int, str]] = []
    seen_leak = False

    for fr in collect_flows(ci, include_b=True):
        ep = (fr.path or "").split("?", 1)[0]
        if not RESET_PATH.search(ep):
            continue
        body = fr.resp_body or ""
        rh = hdr_map(fr.resp_headers)

        # Header reset token leak
        for hk in ("x-reset-token", "x-recovery-token"):
            if rh.get(hk) and not seen_leak:
                ev = build_evidence(
                    classification="Password-Reset Token Returned in Response Header",
                    methodology="passive_response_header_reset_token_check",
                    target=ep,
                    remediation="Deliver password-reset tokens strictly via verified out-of-band channels (email/push).",
                    extra={"endpoint": fr.path, "header": hk},
                )
                out.append(_f(
                    ci.signature, ci.signature.get("id", "pwreset_token_leak"),
                    f"Password-reset token returned in response header ({hk})",
                    Severity.HIGH.value, Confidence.HIGH.value, ev, endpoint=fr.path,
                    notes="Reset secret leaked directly in HTTP response header.",
                ))
                seen_leak = True
                break

        # Body reset token leak (structured JSON first, then regex)
        if not seen_leak and body:
            matched_val = ""
            matched_key = ""
            if body.lstrip().startswith("{"):
                try:
                    for k, v in flatten_json_strings(json.loads(body)):
                        leaf = k.rsplit(".", 1)[-1].split("[", 1)[0].lower()
                        if leaf in _RESET_TOKEN_PARAMS and "csrf" not in leaf and len(v) >= 8:
                            matched_key, matched_val = k, v
                            break
                except Exception:
                    pass
            if not matched_val:
                m = _RESP_TOKEN_RE.search(body)
                if m and "csrf" not in m.group(1).lower():
                    matched_key, matched_val = m.group(1), m.group(2)
            if matched_val:
                weaknesses = _token_weaknesses(matched_val)
                ev = build_evidence(
                    classification="Password-Reset Token Returned in HTTP Response",
                    methodology="passive_response_body_reset_token_extraction",
                    target=ep,
                    param=matched_key,
                    remediation="Deliver password-reset tokens exclusively via verified email/SMS and never include them in API responses.",
                    extra={"endpoint": fr.path, "token_prefix": matched_val[:6] + "...", "token_weaknesses": weaknesses},
                )
                out.append(_f(
                    ci.signature, ci.signature.get("id", "pwreset_token_leak"),
                    "Password-reset token returned in HTTP response",
                    Severity.HIGH.value, Confidence.MEDIUM.value, ev, endpoint=fr.path,
                    notes="Reset token should be emailed, not returned to the browser — "
                          "an attacker who can read the response takes over the account.",
                ))
                seen_leak = True

        # Check reset-consume POST binding (both token + mutable email/user_id submitted)
        if fr.method.upper() == "POST" and ("confirm" in ep.lower() or "reset" in ep.lower() or "token" in (fr.req_body or "").lower()):
            req_b = fr.req_body or ""
            j_req: dict = {}
            if req_b.lstrip().startswith("{"):
                try:
                    parsed = json.loads(req_b)
                    if isinstance(parsed, dict):
                        j_req = parsed
                except Exception:
                    pass
            has_tok = bool(TOKEN_RE.search(req_b) or any(k.lower() in _RESET_TOKEN_PARAMS for k in j_req))
            has_ident = bool(re.search(r'(?i)(?:"|\b)(user_?id|email|username|account_?id)(?:"|\b)\s*[:=]', req_b))
            if has_tok and has_ident:
                ev_bind = build_evidence(
                    classification="Password-Reset Token Identity-Binding IDOR Surface",
                    methodology="passive_reset_consume_binding_audit",
                    target=ep,
                    remediation="Identify the target user exclusively from the hashed reset token record, never from client-supplied email/user_id parameters.",
                    extra={"endpoint": fr.path},
                )
                out.append(_f(
                    ci.signature, "pwreset_unbound_identity_param",
                    f"Password-reset completion accepts mutable identity parameter alongside token ({ep})",
                    Severity.HIGH.value, Confidence.MEDIUM.value, ev_bind, endpoint=fr.path,
                    notes="Submitting attacker's reset token with victim's user_id/email may reset victim's password.",
                ))

        # Track forgot-password POSTs across different accounts for passive enum diff
        if fr.method.upper() == "POST" and re.search(r"(?i)(forgot|recover|reset)", ep):
            em = _EMAIL_IN_BODY_RE.search(fr.req_body or "")
            email_val = em.group(1).lower() if em else str(len(forgot_posts))
            forgot_posts.append((email_val, fr.status or 0, len(body), ep))

    if len(forgot_posts) >= 2:
        by_email = {e: (st, blen, ep) for e, st, blen, ep in forgot_posts}
        if len(by_email) >= 2:
            vals = list(by_email.values())
            statuses = {v[0] for v in vals}
            lens = [v[1] for v in vals]
            if len(statuses) > 1 or (max(lens) - min(lens) > 40):
                ep = vals[0][2]
                ev = build_evidence(
                    classification="Password-Reset Account Enumeration Observable",
                    methodology="passive_forgot_password_response_diff",
                    target=ep,
                    remediation="Return identical status codes and generic confirmation messages regardless of whether the submitted email exists.",
                    extra={"statuses": list(statuses), "body_lengths": lens},
                )
                out.append(_f(
                    ci.signature, "pwreset_account_enumeration",
                    f"Password-reset flow reveals account existence via response differential ({ep})",
                    Severity.LOW.value, Confidence.MEDIUM.value, ev, endpoint=ep,
                    notes="Different forgot-password responses leak registered email addresses.",
                ))
    return out


def check_token_in_url(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    seen_url = False
    seen_weak = False

    for fr in collect_flows(ci):
        ep = (fr.path or "").split("?", 1)[0]
        if not RESET_PATH.search(ep):
            continue
        parsed = urlparse(fr.url or "")
        rh = hdr_map(fr.resp_headers)
        ref_pol = rh.get("referrer-policy", "").lower()
        weak_ref_policy = not ref_pol or ref_pol in ("unsafe-url", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin")

        for k, v in parse_qsl(parsed.query, keep_blank_values=True):
            if k.lower() in _RESET_TOKEN_PARAMS and len(v) >= 4:
                weaknesses = _token_weaknesses(v)
                if not seen_url:
                    ev = build_evidence(
                        classification="Password-Reset Token Transmitted in URL Query String",
                        methodology="passive_url_query_and_referrer_policy_audit",
                        target=ep,
                        param=k,
                        remediation=(
                            "Set `Referrer-Policy: no-referrer` on reset landing pages, immediately strip "
                            "the token into session/POST state, or avoid tokens in URLs where possible."
                        ),
                        extra={
                            "endpoint": fr.path,
                            "param": k,
                            "weak_referrer_policy": weak_ref_policy,
                            "referrer_policy": ref_pol or "<missing>",
                            "token_weaknesses": weaknesses,
                        },
                    )
                    out.append(_f(
                        ci.signature, ci.signature.get("id", "pwreset_token_url"),
                        "Password-reset token passed in URL",
                        Severity.MEDIUM.value, Confidence.MEDIUM.value, ev, endpoint=fr.path,
                        notes="Token in URL leaks via Referer headers to third-party scripts/assets, browser history, and proxy logs.",
                    ))
                    seen_url = True
                if weaknesses and not seen_weak:
                    ev_w = build_evidence(
                        classification="Low-Entropy / Predictable Password-Reset Token",
                        methodology="passive_shannon_entropy_and_format_analysis",
                        target=ep,
                        param=k,
                        remediation="Generate reset tokens from >=128 bits of CSPRNG output and hash tokens at rest (SHA-256) with short expiry.",
                        extra={"endpoint": fr.path, "param": k, "token_len": len(v), "weaknesses": weaknesses},
                    )
                    out.append(_f(
                        ci.signature, "pwreset_token_weak",
                        f"Weak or low-entropy password-reset token observed ({', '.join(weaknesses)})",
                        Severity.HIGH.value, Confidence.MEDIUM.value, ev_w, endpoint=fr.path,
                        notes="Short or low-entropy reset tokens enable brute-force or prediction account takeover.",
                    ))
                    seen_weak = True
                break
        if seen_url and seen_weak:
            break
    return out


def check_host_poison(ci: CheckInput) -> list[Finding]:
    """ACTIVE: Send isolated Host/XFH/X-Host/Forwarded probes with baseline negative control
    to detect password-reset link poisoning."""
    out: list[Finding] = []
    client = SafeClient(ci.ctx)
    tag = uuid.uuid4().hex[:6]
    try:
        seen_eps: set[str] = set()
        for fr in collect_flows(ci):
            ep = (fr.path or "").split("?", 1)[0]
            if fr.method.upper() != "POST" or not RESET_PATH.search(ep) or ep in seen_eps:
                continue
            seen_eps.add(ep)
            base_hdrs = clean_req_headers(fr.req_headers)
            body_bytes = (fr.req_body or "").encode()

            try:
                r_base = client.request(fr.method, fr.url, headers=base_hdrs, content=body_bytes,
                                        reason="reset host-poison baseline")
            except Exception:
                r_base = None
            base_txt = (r_base.text or "") if r_base else ""

            orig_host = urlparse(fr.url).netloc or "target.example"
            probes = [
                ("X-Forwarded-Host", f"poison-xfh-{tag}.example"),
                ("X-Host", f"poison-xh-{tag}.example"),
                ("X-Forwarded-Server", f"poison-xfs-{tag}.example"),
                ("X-Original-URL", f"https://poison-orig-{tag}.example/reset"),
                ("Forwarded", f"host=poison-fwd-{tag}.example"),
                ("Host", f"poison-host-{tag}.example"),
                ("Host", f"{orig_host}:@poison-userinfo-{tag}.example"),
            ]
            for hname, hval in probes:
                if hname == "Forwarded":
                    marker = f"poison-fwd-{tag}.example"
                elif "@poison-userinfo-" in hval:
                    marker = f"poison-userinfo-{tag}.example"
                elif "poison-orig-" in hval:
                    marker = f"poison-orig-{tag}.example"
                else:
                    marker = hval
                if marker in base_txt:
                    continue
                h_mut = dict(base_hdrs)
                h_mut[hname] = hval
                try:
                    r = client.request(fr.method, fr.url, headers=h_mut, content=body_bytes,
                                       reason=f"reset host-poison:{hname.lower()}")
                except Exception:
                    continue
                if r is None:
                    continue
                txt = r.text or ""
                loc = hdr_map(r.headers).get("location", "")
                if marker in txt or marker in loc:
                    where = "location" if marker in loc else "body"
                    ev = build_evidence(
                        classification="Password-Reset Host Header Poisoning",
                        methodology="active_isolated_header_host_poisoning_with_baseline",
                        target=ep,
                        remediation="Construct reset links using a hardcoded/allowlisted canonical origin; ignore untrusted Host/XFH headers.",
                        extra={
                            "endpoint": fr.path,
                            "header": hname,
                            "injected_value": hval,
                            "reflected": marker,
                            "reflected_in": where,
                        },
                    )
                    out.append(_f(
                        ci.signature, ci.signature.get("id", "pwreset_host_poison"),
                        f"Password-reset Host-header poisoning via {hname}",
                        Severity.HIGH.value, Confidence.HIGH.value, ev, endpoint=fr.path,
                        poc=f"POST {fr.path} with `{hname}: {hval}` reflected attacker domain into {where}.",
                        notes="Reset link is built from an attacker-controlled routing header, routing victim reset tokens externally.",
                    ))
                    break

            # Multi-recipient Carbon-Copy / JSON array email poisoning (with invalid-type negative control)
            raw_b = (fr.req_body or "").strip()
            if raw_b.startswith("{"):
                try:
                    jobj = json.loads(raw_b)
                except Exception:
                    jobj = None
                if isinstance(jobj, dict) and isinstance(jobj.get("email"), str):
                    ctrl_obj = dict(jobj, email=12345)
                    try:
                        r_ctrl = client.request(fr.method, fr.url, headers=base_hdrs, content=json.dumps(ctrl_obj).encode(), reason="reset:cc_invalid_ctrl")
                    except Exception:
                        r_ctrl = None
                    if r_ctrl is not None and (r_ctrl.status_code >= 400 or (r_base is not None and len(r_ctrl.text or "") != len(r_base.text or ""))):
                        orig_em = jobj["email"]
                        for cc_kind, cc_val in (
                            ("json_email_array", [orig_em, f"ar-cc-{tag}@invalid.example"]),
                            ("comma_separated_email", f"{orig_em},ar-cc-{tag}@invalid.example"),
                        ):
                            cc_obj = dict(jobj, email=cc_val)
                            try:
                                r_cc = client.request(fr.method, fr.url, headers=base_hdrs, content=json.dumps(cc_obj).encode(), reason=f"reset:{cc_kind}")
                            except Exception:
                                continue
                            if r_cc is not None and r_cc.status_code in (200, 202, 204) and r_cc.status_code != r_ctrl.status_code:
                                ev_cc = build_evidence(
                                    classification="Password-Reset Multi-Recipient Carbon-Copy Surface",
                                    methodology=f"active_pwreset_{cc_kind}_probe",
                                    target=ep,
                                    param="email",
                                    remediation="Validate `email` strictly as a single RFC 5322 email string, rejecting arrays or comma/semicolon lists.",
                                    extra={"variant": cc_kind, "ctrl_status": r_ctrl.status_code, "cc_status": r_cc.status_code},
                                )
                                out.append(_f(
                                    ci.signature, "pwreset_multi_recipient_cc_poison",
                                    f"Password-reset accepted multi-recipient email payload ({cc_kind}) at {ep}",
                                    Severity.HIGH.value, Confidence.MEDIUM.value, ev_cc, endpoint=fr.path,
                                    poc=json.dumps(cc_obj),
                                    notes="Invalid numeric type was rejected while array/comma multi-email list returned success.",
                                ))
                                break
            elif raw_b and ("=" in raw_b) and ("email" in raw_b.lower()):
                f_pairs = parse_qsl(raw_b, keep_blank_values=True)
                em_idx = next((i for i, (k, _) in enumerate(f_pairs) if k.lower() == "email"), -1)
                if em_idx >= 0:
                    orig_em = f_pairs[em_idx][1]
                    ctrl_pairs = [(pk, "12345" if i == em_idx else pv) for i, (pk, pv) in enumerate(f_pairs)]
                    try:
                        r_ctrl = client.request(fr.method, fr.url, headers=base_hdrs, content=urlencode(ctrl_pairs).encode(), reason="reset:form_cc_ctrl")
                    except Exception:
                        r_ctrl = None
                    if r_ctrl is not None and (r_ctrl.status_code >= 400 or (r_base is not None and len(r_ctrl.text or "") != len(r_base.text or ""))):
                        for hpp_kind, hpp_pairs in (
                            ("form_duplicate_email", list(f_pairs) + [("email", f"ar-cc-{tag}@invalid.example")]),
                            ("form_bracket_array", [(pk + "[]" if i == em_idx else pk, pv) for i, (pk, pv) in enumerate(f_pairs)] + [("email[]", f"ar-cc-{tag}@invalid.example")]),
                        ):
                            try:
                                r_hpp = client.request(fr.method, fr.url, headers=base_hdrs, content=urlencode(hpp_pairs).encode(), reason=f"reset:{hpp_kind}")
                            except Exception:
                                continue
                            if r_hpp is not None and r_hpp.status_code in (200, 202, 204) and r_hpp.status_code != r_ctrl.status_code:
                                ev_hpp = build_evidence(
                                    classification="Password-Reset Form HPP Multi-Recipient Surface",
                                    methodology=f"active_pwreset_{hpp_kind}_probe",
                                    target=ep,
                                    param="email",
                                    remediation="Validate `email` as a single scalar string; reject duplicate/array form keys.",
                                    extra={"variant": hpp_kind, "ctrl_status": r_ctrl.status_code, "hpp_status": r_hpp.status_code, "orig": orig_em},
                                )
                                out.append(_f(
                                    ci.signature, "pwreset_multi_recipient_cc_poison",
                                    f"Password-reset accepted form HPP multi-recipient email ({hpp_kind}) at {ep}",
                                    Severity.HIGH.value, Confidence.MEDIUM.value, ev_hpp, endpoint=fr.path,
                                    poc=urlencode(hpp_pairs),
                                    notes="Numeric control was rejected while duplicate/array email parameters succeeded.",
                                ))
                                break
    finally:
        client.close()
    return out


DISPATCH = {
    "token_leak": check_token_leak,
    "token_in_url": check_token_in_url,
    "host_poison": check_host_poison,
}


def run(ci: CheckInput) -> list[Finding]:
    which = ci.signature.get("detector_fn")
    if which in DISPATCH:
        return DISPATCH[which](ci)
    return check_token_leak(ci) + check_token_in_url(ci)
