"""WebAuthn / FIDO2 / Passkeys & legacy fallback downgrade detector (passive).

Inspects CreationOptions / RequestOptions JSON and captured assertion POSTs for:
  - userVerification='discouraged' or 'preferred' (top-level and nested authenticatorSelection)
  - Missing or under-entropy (<16 bytes) challenges and duplicate/reused challenges
  - Over-broad rp.id / rpId scope vs request hostname
  - Weak COSE algorithms in pubKeyCredParams (e.g. RS1 / -65535)
  - clientDataJSON crossOrigin=true iframe relay & authenticatorData UV bit == 0
  - Legacy SMS/OTP/password MFA downgrade fallback endpoints
"""
from __future__ import annotations

import base64
import json
import re
from urllib.parse import urlparse

from checks.base import CheckInput
from checks.common import build_evidence, clean_req_headers, collect_flows, make_finding
from core.http import SafeClient
from core.models import Confidence, Finding, Severity
from engine.diff import _is_error_body

_WEBAUTHN_PATH = re.compile(r"(?i)(/webauthn|/passkey|/fido2|/assertion|/credentials)")
_FALLBACK_PATH = re.compile(r"(?i)(/auth/otp|/login/password|/mfa/sms|/recovery|/magic-link)")


def _f(sig, fid: str, title: str, sev: str, conf: str, ev: dict, ep: str, notes: str) -> Finding:
    return make_finding(
        sig,
        fid=fid,
        title=title,
        category="webauthn",
        severity=sev,
        confidence=conf,
        endpoint=ep,
        default_ref="W3C WebAuthn Level 2/3",
        evidence=ev,
        notes=notes,
    )


def _b64u_decode(val: str) -> bytes:
    if not isinstance(val, str) or not val:
        return b""
    try:
        s = val.strip()
        s += "=" * (-len(s) % 4)
        return base64.urlsafe_b64decode(s)
    except Exception:
        return b""


def _unwrap_pk(data: dict) -> dict:
    if isinstance(data.get("publicKey"), dict):
        return data["publicKey"]
    return data


def _extract_host(fr) -> str:
    if fr.host:
        return fr.host.split(":", 1)[0].lower()
    return (urlparse(fr.url or "").hostname or "").lower()


def _is_overbroad_rpid(rp_id: str, host: str) -> bool:
    rp_l = (rp_id or "").lower().rstrip(".")
    host_l = (host or "").lower().rstrip(".")
    if not rp_l or not host_l or rp_l in ("localhost", "127.0.0.1") or rp_l == host_l:
        return False
    # Overbroad if rpId equals a 1-label TLD or sits >=2 subdomain levels above host (e.g. host=a.b.app.example, rpId=app.example is valid but host=a.b.c.com with rpId=c.com -> check if multi-tenant parent!)
    parts_rp = rp_l.split(".")
    parts_host = host_l.split(".")
    if len(parts_rp) <= 1:
        return True
    # E.g. app.github.io / herokuapp.com public parent or more than 1 parent jump
    if host_l.endswith("." + rp_l) and len(parts_host) - len(parts_rp) >= 2:
        return True
    return False


def run_passive(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    webauthn_eps: list[str] = []
    fallback_eps: list[str] = []
    seen_challenges: dict[str, str] = {}
    emitted_ids: set[tuple[str, str]] = set()

    def _emit(fid: str, title: str, sev: str, conf: str, ev: dict, ep: str, notes: str) -> None:
        key = (fid, ep)
        if key not in emitted_ids:
            emitted_ids.add(key)
            out.append(_f(ci.signature, fid, title, sev, conf, ev, ep, notes))

    for fr in collect_flows(ci, include_b=True):
        p = (fr.path or "").split("?", 1)[0]
        if _FALLBACK_PATH.search(p) and p not in fallback_eps:
            fallback_eps.append(p)
        if not _WEBAUTHN_PATH.search(p):
            continue
        if p not in webauthn_eps:
            webauthn_eps.append(p)

        req_host = _extract_host(fr)

        # 1) Inspect server WebAuthn Options JSON (CreationOptions / RequestOptions)
        body = fr.resp_body or ""
        if body.lstrip().startswith("{"):
            try:
                raw_data = json.loads(body)
            except Exception:
                raw_data = {}
            if isinstance(raw_data, dict):
                pk = _unwrap_pk(raw_data)
                auth_sel = pk.get("authenticatorSelection") if isinstance(pk.get("authenticatorSelection"), dict) else {}
                uv = str(pk.get("userVerification") or auth_sel.get("userVerification") or "").lower()
                if uv == "discouraged":
                    ev = build_evidence(
                        classification="WebAuthn User Verification Discouraged",
                        methodology="passive_webauthn_options_uv_audit",
                        target=p,
                        remediation="Require userVerification='required' for passwordless or MFA passkey authentication.",
                        extra={"endpoint": p, "userVerification": uv},
                    )
                    _emit(
                        "webauthn_uv_discouraged",
                        "WebAuthn userVerification set to 'discouraged'",
                        Severity.MEDIUM.value,
                        Confidence.HIGH.value,
                        ev,
                        p,
                        "Passwordless/MFA passkeys should require userVerification='required' rather than 'discouraged'.",
                    )
                elif uv == "preferred" and ("auth" in p.lower() or "assertion" in p.lower() or "login" in p.lower()):
                    ev = build_evidence(
                        classification="WebAuthn User Verification Only Preferred",
                        methodology="passive_webauthn_options_uv_audit",
                        target=p,
                        remediation="Enforce userVerification='required' so roaming authenticators cannot bypass local UV.",
                        extra={"endpoint": p, "userVerification": uv},
                    )
                    _emit(
                        "webauthn_uv_preferred",
                        "WebAuthn authentication uses userVerification='preferred' instead of 'required'",
                        Severity.LOW.value,
                        Confidence.MEDIUM.value,
                        ev,
                        p,
                        "Authenticators lacking PIN/biometric may authenticate with UV=0 when policy is 'preferred'.",
                    )

                # Challenge length & reuse check
                chal = pk.get("challenge")
                if isinstance(chal, str) and chal:
                    raw_chal = _b64u_decode(chal)
                    if 0 < len(raw_chal) < 16:
                        ev_ch = build_evidence(
                            classification="Insufficient WebAuthn Challenge Entropy",
                            methodology="passive_webauthn_challenge_entropy_audit",
                            target=p,
                            remediation="Generate WebAuthn challenges using >=16 bytes (128 bits) of CSPRNG output per ceremony.",
                            extra={"endpoint": p, "challenge_bytes": len(raw_chal)},
                        )
                        _emit(
                            "webauthn_weak_challenge",
                            f"WebAuthn challenge is shorter than 16 bytes ({len(raw_chal)} bytes)",
                            Severity.HIGH.value,
                            Confidence.HIGH.value,
                            ev_ch,
                            p,
                            "W3C WebAuthn §13.4.3 requires >=16 random bytes to prevent challenge replay/prediction.",
                        )
                    if chal in seen_challenges:
                        ev_cr = build_evidence(
                            classification="WebAuthn Challenge Reused Across Ceremonies",
                            methodology="passive_webauthn_challenge_reuse_correlation",
                            target=p,
                            remediation="Bind a fresh single-use challenge per ceremony to server session state and invalidate upon verification.",
                            extra={"endpoint": p, "first_seen_at": seen_challenges[chal]},
                        )
                        _emit(
                            "webauthn_challenge_reuse",
                            f"WebAuthn challenge reused across multiple ceremonies at {p}",
                            Severity.HIGH.value,
                            Confidence.HIGH.value,
                            ev_cr,
                            p,
                            "Reusing challenges enables assertion replay attacks.",
                        )
                    else:
                        seen_challenges[chal] = p

                # rp.id / rpId scope check
                rp_id = ""
                if isinstance(pk.get("rp"), dict):
                    rp_id = str(pk["rp"].get("id") or "")
                elif isinstance(pk.get("rpId"), str):
                    rp_id = pk["rpId"]
                if rp_id and _is_overbroad_rpid(rp_id, req_host):
                    ev_rp = build_evidence(
                        classification="Over-Broad WebAuthn Relying Party ID",
                        methodology="passive_webauthn_rpid_scope_audit",
                        target=p,
                        remediation="Scope rp.id strictly to the exact application origin rather than broad parent domains.",
                        extra={"endpoint": p, "rp_id": rp_id, "request_host": req_host},
                    )
                    _emit(
                        "webauthn_broad_rpid",
                        f"WebAuthn rp.id '{rp_id}' spans broad parent domain for '{req_host}'",
                        Severity.MEDIUM.value,
                        Confidence.MEDIUM.value,
                        ev_rp,
                        p,
                        "Over-broad rp.id widens passkey credential scope across sibling subdomains.",
                    )

                # Weak COSE alg check (RS1 = -65535)
                params = pk.get("pubKeyCredParams")
                if isinstance(params, list):
                    algs = [item.get("alg") for item in params if isinstance(item, dict)]
                    if -65535 in algs:
                        ev_alg = build_evidence(
                            classification="Deprecated RSA-SHA1 (RS1) WebAuthn Algorithm Permitted",
                            methodology="passive_webauthn_cose_alg_audit",
                            target=p,
                            remediation="Restrict pubKeyCredParams to strong COSE algorithms (-7 ES256, -8 EdDSA, -257 RS256).",
                            extra={"endpoint": p, "pubKeyCredParams_algs": algs},
                        )
                        _emit(
                            "webauthn_weak_cose_alg",
                            "WebAuthn pubKeyCredParams allows deprecated SHA-1 RS1 (-65535)",
                            Severity.LOW.value,
                            Confidence.HIGH.value,
                            ev_alg,
                            p,
                            "Permit only SHA-256+ / EdDSA COSE credential algorithms.",
                        )

        # 2) Inspect captured client assertion POST (clientDataJSON + authenticatorData)
        req_body = fr.req_body or ""
        if fr.method.upper() == "POST" and req_body.lstrip().startswith("{"):
            try:
                req_json = json.loads(req_body)
            except Exception:
                req_json = {}
            if isinstance(req_json, dict):
                resp_obj = req_json.get("response") if isinstance(req_json.get("response"), dict) else req_json
                cd_raw = _b64u_decode(str(resp_obj.get("clientDataJSON") or ""))
                if cd_raw:
                    try:
                        cd = json.loads(cd_raw.decode("utf-8", "replace"))
                    except Exception:
                        cd = {}
                    if isinstance(cd, dict) and cd.get("crossOrigin") is True:
                        ev_xo = build_evidence(
                            classification="WebAuthn Cross-Origin Iframe Assertion",
                            methodology="passive_clientdatajson_inspection",
                            target=p,
                            remediation="Validate clientDataJSON.crossOrigin == false unless explicitly delegating passkeys.",
                            extra={"endpoint": p, "origin": cd.get("origin"), "crossOrigin": True},
                        )
                        _emit(
                            "webauthn_cross_origin_assertion",
                            f"WebAuthn assertion submitted with crossOrigin=true at {p}",
                            Severity.MEDIUM.value,
                            Confidence.HIGH.value,
                            ev_xo,
                            p,
                            "Cross-origin WebAuthn assertions indicate delegated iframe framing surface; verify topOrigin/Permissions-Policy.",
                        )

                ad_raw = _b64u_decode(str(resp_obj.get("authenticatorData") or ""))
                if len(ad_raw) >= 37:
                    flags = ad_raw[32]
                    up_bit = bool(flags & 0x01)
                    uv_bit = bool(flags & 0x04)
                    if up_bit and not uv_bit and (fr.status or 0) == 200:
                        ev_uv0 = build_evidence(
                            classification="WebAuthn Authentication Succeeded With UV=0",
                            methodology="passive_authenticatordata_flags_audit",
                            target=p,
                            remediation="Enforce server-side verification that the authenticatorData UV flag (bit 2) is set on passkey logins.",
                            extra={"endpoint": p, "flags_byte": hex(flags), "up": up_bit, "uv": uv_bit},
                        )
                        _emit(
                            "webauthn_uv_bit_false",
                            f"WebAuthn assertion accepted with User Verification (UV) bit unset at {p}",
                            Severity.MEDIUM.value,
                            Confidence.HIGH.value,
                            ev_uv0,
                            p,
                            "Assertion authenticatorData shows UP=1 but UV=0; verify passwordless/MFA policy enforces biometric/PIN verification.",
                        )

    if webauthn_eps and fallback_eps:
        ev_d = build_evidence(
            classification="WebAuthn MFA Downgrade Fallback Surface",
            methodology="passive_auth_fallback_correlation",
            target=webauthn_eps[0],
            remediation="Enforce minimum AAL/AMR assurance server-side so weak OTP/SMS/recovery paths cannot downgrade WebAuthn policy.",
            extra={"webauthn": webauthn_eps[:5], "fallbacks": fallback_eps[:5]},
        )
        _emit(
            "webauthn_downgrade_surface",
            "Passkey/WebAuthn present alongside weaker legacy auth fallback",
            Severity.LOW.value,
            Confidence.LOW.value,
            ev_d,
            webauthn_eps[0],
            "Verify hardware/passkey MFA policy cannot be downgraded via fallback endpoints.",
        )
    elif webauthn_eps and not out:
        ev_p = build_evidence(
            classification="WebAuthn / Passkey Ceremony Surface",
            methodology="passive_webauthn_surface_inventory",
            target=webauthn_eps[0],
            remediation="Verify single-use challenge binding, strict origin, rpIdHash validation, and UV flag enforcement.",
            extra={"endpoints": webauthn_eps[:5]},
        )
        _emit(
            "webauthn_present",
            "WebAuthn / Passkey flow observed — test rp.id, origin & challenge replay",
            Severity.INFO.value,
            Confidence.HIGH.value,
            ev_p,
            webauthn_eps[0],
            "Verify single-use challenge binding, exact origin, and rpIdHash validation.",
        )
    return out


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def run_active(ci: CheckInput) -> list[Finding]:
    """ACTIVE: Negative-controlled WebAuthn assertion replay, UV=0 flag strip & identity swap probes."""
    out: list[Finding] = []
    client = SafeClient(ci.ctx)
    ids = ci.identities or {}
    b_ident = ids.get("B")
    try:
        seen: set[str] = set()
        for fr in collect_flows(ci):
            p = (fr.path or "").split("?", 1)[0]
            if fr.method.upper() != "POST" or not _WEBAUTHN_PATH.search(p) or p in seen:
                continue
            body_raw = (fr.req_body or "").strip()
            if not body_raw.startswith("{"):
                continue
            try:
                req_json = json.loads(body_raw)
            except Exception:
                continue
            if not isinstance(req_json, dict):
                continue
            resp_obj = req_json.get("response") if isinstance(req_json.get("response"), dict) else req_json
            if not any(k in resp_obj for k in ("signature", "authenticatorData", "clientDataJSON")):
                continue
            seen.add(p)
            hdrs = clean_req_headers(fr.req_headers)

            # Negative control: corrupt signature / authenticatorData must fail
            ctrl_obj = json.loads(body_raw)
            ctrl_resp = ctrl_obj.get("response") if isinstance(ctrl_obj.get("response"), dict) else ctrl_obj
            ctrl_resp["signature"] = "AAAA"
            ctrl_resp["authenticatorData"] = "AAAA"
            try:
                r_ctrl = client.post(fr.url, headers=hdrs, content=json.dumps(ctrl_obj).encode(), reason="webauthn:neg_ctrl") if hasattr(client, "post") else client.request("POST", fr.url, headers=hdrs, content=json.dumps(ctrl_obj).encode(), reason="webauthn:neg_ctrl")
            except Exception:
                r_ctrl = None
            ctrl_rejected = r_ctrl is None or r_ctrl.status_code in (400, 401, 403, 422) or _is_error_body(getattr(r_ctrl, "text", "") or "")
            if not ctrl_rejected:
                continue

            # 1) Exact assertion replay check (verifies single-use challenge consumption)
            try:
                r_rep = client.post(fr.url, headers=hdrs, content=body_raw.encode(), reason="webauthn:replay") if hasattr(client, "post") else client.request("POST", fr.url, headers=hdrs, content=body_raw.encode(), reason="webauthn:replay")
            except Exception:
                r_rep = None
            if r_rep is not None and r_rep.status_code in (200, 302) and not _is_error_body(r_rep.text or ""):
                ev_r = build_evidence(
                    classification="WebAuthn Assertion Replay Accepted (Challenge Reuse)",
                    methodology="active_webauthn_assertion_replay_with_control",
                    target=p,
                    remediation="Invalidate WebAuthn ceremony challenges immediately after single use and verify signCount.",
                    extra={"endpoint": p, "replay_status": r_rep.status_code, "ctrl_status": getattr(r_ctrl, "status_code", None)},
                )
                out.append(_f(
                    ci.signature, "webauthn_assertion_replay_accepted",
                    f"WebAuthn assertion accepted on replay (challenge not single-use) at {p}",
                    Severity.HIGH.value, Confidence.HIGH.value, ev_r, p,
                    "Backend accepted an identical WebAuthn assertion twice without invalidating the ceremony challenge.",
                ))

            # 2) Clear UV bit in authenticatorData while keeping signature -> detects unverified signature/UV bypass
            ad_raw = _b64u_decode(str(resp_obj.get("authenticatorData") or ""))
            if len(ad_raw) >= 37 and (ad_raw[32] & 0x04):
                mut_ad = bytearray(ad_raw)
                mut_ad[32] = mut_ad[32] & ~0x04
                uv_obj = json.loads(body_raw)
                uv_resp = uv_obj.get("response") if isinstance(uv_obj.get("response"), dict) else uv_obj
                uv_resp["authenticatorData"] = _b64u_encode(bytes(mut_ad))
                try:
                    r_uv = client.post(fr.url, headers=hdrs, content=json.dumps(uv_obj).encode(), reason="webauthn:uv0_probe") if hasattr(client, "post") else client.request("POST", fr.url, headers=hdrs, content=json.dumps(uv_obj).encode(), reason="webauthn:uv0_probe")
                except Exception:
                    r_uv = None
                if r_uv is not None and r_uv.status_code in (200, 302) and not _is_error_body(r_uv.text or ""):
                    ev_uv = build_evidence(
                        classification="WebAuthn Modified authenticatorData (UV=0) Accepted",
                        methodology="active_webauthn_uv_strip_with_control",
                        target=p,
                        remediation="Verify authenticatorData ECDSA/EdDSA signature over clientDataJSON hash and enforce UV=1.",
                        extra={"endpoint": p, "status": r_uv.status_code},
                    )
                    out.append(_f(
                        ci.signature, "webauthn_signature_or_uv_bypass",
                        f"WebAuthn verifier accepted tampered authenticatorData with UV=0 at {p}",
                        Severity.CRITICAL.value, Confidence.HIGH.value, ev_uv, p,
                        "Tampering authenticatorData flags did not fail cryptographic signature or UV validation.",
                    ))

            # 3) Cross-user credential binding swap when User B exists & body carries email/username
            if b_ident is not None:
                id_key = next((k for k in ("email", "username", "user_id") if isinstance(req_json.get(k), str)), "")
                b_val = getattr(b_ident, "email", None) or getattr(b_ident, "user_id", None) if id_key in ("email", "user_id") else getattr(b_ident, "email", None)
                if id_key and b_val and req_json.get(id_key) != b_val:
                    swap_obj = json.loads(body_raw)
                    swap_obj[id_key] = b_val
                    try:
                        r_sw = client.post(fr.url, headers=hdrs, content=json.dumps(swap_obj).encode(), reason="webauthn:cross_user_swap") if hasattr(client, "post") else client.request("POST", fr.url, headers=hdrs, content=json.dumps(swap_obj).encode(), reason="webauthn:cross_user_swap")
                    except Exception:
                        r_sw = None
                    if r_sw is not None and r_sw.status_code in (200, 302) and not _is_error_body(r_sw.text or ""):
                        ev_sw = build_evidence(
                            classification="WebAuthn Cross-User Assertion Binding Bypass",
                            methodology="active_webauthn_identity_swap_with_control",
                            target=p,
                            remediation="Look up the user record exclusively via credential ID -> registered owner binding, ignoring mutable email/username body fields.",
                            extra={"endpoint": p, "swapped_key": id_key, "status": r_sw.status_code},
                        )
                        out.append(_f(
                            ci.signature, "webauthn_cross_user_binding_bypass",
                            f"WebAuthn assertion paired with User B `{id_key}` succeeded at {p}",
                            Severity.CRITICAL.value, Confidence.HIGH.value, ev_sw, p,
                            "Submitting User A's WebAuthn assertion with User B's identifier bypassed credential ownership validation.",
                        ))
    finally:
        client.close()
    return out


def run(ci: CheckInput) -> list[Finding]:
    if ci.signature.get("detector_fn") == "active":
        return run_active(ci)
    return run_passive(ci)
