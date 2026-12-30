"""ACTIVE: verify whether sessions/tokens remain valid after logout or password reset.

Supports both Cookie sessions and Bearer JWT sessions, checking authed endpoint
replay before vs after triggering the captured logout/revoke/password-change endpoint.
"""
from __future__ import annotations

import re

from checks.base import CheckInput
from checks.common import build_evidence, collect_flows, make_finding, responses_near_identical
from core.models import Confidence, Severity
from engine.diff import _is_error_body
from engine.replay import replay

LOGOUT_RE = re.compile(
    r"(?i)(logout|signout|sign-out|log-out|/sessions?/revoke|/auth/revoke|"
    r"/password/change|/change-password|/users?/password|/mfa/disable)"
)


def _authed_marker(identity) -> str | None:
    return identity.email or identity.user_id or identity.account_id


def run(ci: CheckInput) -> list:
    ids = ci.identities
    if "A" not in ids:
        return []
    me = ids["A"]
    marker = _authed_marker(me)
    flows = collect_flows(ci)

    # Select an authenticated GET endpoint returning User A's session-bound data
    authed_with_marker = None
    authed_fallback = None
    logout_fr = None
    token_refresh_fr = None
    for fr in flows:
        if fr.method.upper() == "GET" and fr.status == 200 and not _is_error_body(fr.resp_body or ""):
            if marker and marker.lower() in (fr.resp_body or "").lower():
                authed_with_marker = authed_with_marker or fr
            elif authed_fallback is None and any(k in (fr.req_headers or {}) for k in ("Cookie", "cookie", "Authorization", "authorization")):
                if not LOGOUT_RE.search(fr.path or ""):
                    authed_fallback = fr
        if LOGOUT_RE.search(fr.path or "") and logout_fr is None:
            logout_fr = fr
        if fr.method.upper() == "POST" and "refresh_token" in (fr.req_body or ""):
            token_refresh_fr = token_refresh_fr or fr

    authed = authed_with_marker or authed_fallback
    if authed is None or logout_fr is None:
        return []

    baseline = replay(ci.ctx, authed, as_identity=me, reason="session baseline")
    if baseline is None or baseline.status_code != 200 or _is_error_body(baseline.text or ""):
        return []

    # Trigger captured logout / revoke / password-change with the same session
    logout_resp = replay(ci.ctx, logout_fr, as_identity=me, reason="trigger logout")
    if logout_resp is not None and logout_resp.status_code >= 400:
        # If logout itself rejected the test request, do not falsely claim session non-invalidation
        return []

    out = []
    after = replay(ci.ctx, authed, as_identity=me, reason="post-logout replay")
    still_valid = False
    if after is not None and after.status_code == 200 and not _is_error_body(after.text or ""):
        if marker and marker.lower() in (after.text or "").lower():
            still_valid = True
        elif not marker and responses_near_identical(baseline, after, len_tol=30):
            still_valid = True

    if still_valid:
        ev = build_evidence(
            classification="Missing Server-Side Session Invalidation",
            methodology="active_post_logout_replay",
            target=authed.path,
            remediation="Revoke server-side session state (or maintain a short-lived token denylist by `jti`) immediately upon logout and password change.",
            extra={
                "authed_endpoint": authed.path,
                "logout_endpoint": logout_fr.path,
                "logout_status": logout_resp.status_code if logout_resp else None,
                "post_logout_status": after.status_code,
            },
        )
        out.append(make_finding(
            ci.signature,
            fid=ci.signature.get("id", "session_invalidation"),
            title="Session still valid after logout/credential boundary (not invalidated)",
            category="session",
            severity=Severity.HIGH.value,
            confidence=Confidence.HIGH.value if marker else Confidence.MEDIUM.value,
            endpoint=authed.url,
            default_ref="RFC 9700 §4.14",
            evidence=ev,
            poc=f"Trigger `{logout_fr.method} {logout_fr.path}`, then replay `GET {authed.path}` with the previous token/cookie.",
            notes="Server did not invalidate the session/token on logout/credential boundary; a captured session remains usable.",
        ))

    # Also verify refresh_token revocation after logout when observed
    if token_refresh_fr is not None:
        r_ref = replay(ci.ctx, token_refresh_fr, as_identity=me, reason="post-logout refresh replay")
        if r_ref is not None and r_ref.status_code == 200 and ("access_token" in (r_ref.text or "") or "id_token" in (r_ref.text or "")):
            ev_ref = build_evidence(
                classification="Refresh Token Survives Session Logout / Revocation",
                methodology="active_post_logout_refresh_replay",
                target=token_refresh_fr.path,
                remediation="Revoke the entire refresh-token family on logout and password change (RFC 9700 §4.14).",
                extra={"refresh_endpoint": token_refresh_fr.path, "logout_endpoint": logout_fr.path, "status": r_ref.status_code},
            )
            out.append(make_finding(
                ci.signature,
                fid="refresh_token_not_invalidated_on_logout",
                title="Refresh token still exchanges for new access tokens after logout",
                category="session",
                severity=Severity.HIGH.value,
                confidence=Confidence.HIGH.value,
                endpoint=token_refresh_fr.path,
                default_ref="RFC 9700 §4.14",
                evidence=ev_ref,
            ))
    return out
