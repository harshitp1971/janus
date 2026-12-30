"""Active OIDC UserInfo endpoint checks (`oauth-userinfo`).

Probes:
  1. Unauthenticated access (no Authorization header / Cookie)
  2. Cross-user token substitution (User B's access token returns User A's claims)
  3. Token-type confusion (OIDC `id_token` accepted as Bearer `access_token`)
  4. Bearer token passed via insecure URL query (`?access_token=...`)
  5. Arbitrary CORS origin reflection + credentials on UserInfo PII response
"""
from __future__ import annotations

import json
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from checks.base import CheckInput
from checks.common import build_evidence, hdr_map, make_finding
from core.http import SafeClient
from core.models import Confidence, Finding, Severity
from engine.diff import _is_error_body


def _send_get(client, url: str, headers: dict | None = None, reason: str = "userinfo"):
    kw = {"headers": headers or {}, "reason": reason} if headers is not None else {"reason": reason}
    if hasattr(client, "get"):
        return client.get(url, **kw)
    return client.request("GET", url, **kw)


def _has_claims(txt: str) -> bool:
    if not txt or _is_error_body(txt):
        return False
    low = txt.lower()
    if any(k in low for k in ('"sub"', '"email"', '"preferred_username"', '"user_id"')):
        return True
    return "sub" in txt or "email" in txt


def run(ci: CheckInput) -> list[Finding]:
    f = ci.oauth_a
    if not f.userinfo_url:
        return []
    out: list[Finding] = []
    client = SafeClient(ci.ctx)
    ids = ci.identities or {}
    a_email = (ids["A"].email.lower() if "A" in ids and ids["A"].email else "")
    token_a = f.access_token or (ids["A"].tokens.get("access_token") if "A" in ids else "") or ""
    token_b = (
        getattr(ci.oauth_b, "access_token", None)
        or (ids["B"].tokens.get("access_token") if "B" in ids else "")
        or ""
    )

    try:
        # 1) Unauthenticated UserInfo request (no token)
        try:
            r_noauth = _send_get(client, f.userinfo_url, reason="userinfo no-token test")
        except Exception:
            r_noauth = None
        if r_noauth is not None and r_noauth.status_code == 200 and _has_claims(r_noauth.text or ""):
            ev = build_evidence(
                classification="Unauthenticated OIDC UserInfo Exposure",
                methodology="active_userinfo_unauthenticated_probe",
                target=f.userinfo_url,
                remediation="Require a valid Bearer access token with `openid` / `profile` scope and return 401 WWW-Authenticate otherwise.",
                extra={"status": r_noauth.status_code},
            )
            out.append(make_finding(
                ci.signature,
                fid=ci.signature.get("id", "userinfo_unauth"),
                title="UserInfo endpoint accessible without a token",
                category="oauth-userinfo",
                severity=Severity.HIGH.value,
                confidence=Confidence.HIGH.value,
                endpoint=f.userinfo_url,
                default_ref="OIDC Core §5.3",
                evidence=ev,
                poc=f"GET {f.userinfo_url} with no Authorization header returned HTTP {r_noauth.status_code} identity claims.",
                notes="UserInfo must require a valid access token.",
            ))
            # If unauthenticated returns data to anyone, downstream token-confusion checks add noise
            return out

        # 2) Cross-user access token check (User B's token returning User A's claims)
        if token_b and token_a and token_b != token_a and a_email:
            try:
                r_b = _send_get(
                    client,
                    f.userinfo_url,
                    headers={"Authorization": f"Bearer {token_b}"},
                    reason="userinfo cross-user token test",
                )
            except Exception:
                r_b = None
            if r_b is not None and r_b.status_code == 200 and a_email in (r_b.text or "").lower():
                ev_b = build_evidence(
                    classification="UserInfo Cross-User Token Confusion / IDOR",
                    methodology="active_userinfo_cross_user_bearer_probe",
                    target=f.userinfo_url,
                    remediation="Bind /userinfo lookup strictly to the authenticated token's verified `sub` claim.",
                    extra={"leaked_identity": a_email, "status": r_b.status_code},
                )
                out.append(make_finding(
                    ci.signature,
                    fid="userinfo_cross_user_token",
                    title="UserInfo returned User A claims when called with User B's token",
                    category="oauth-userinfo",
                    severity=Severity.CRITICAL.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=f.userinfo_url,
                    default_ref="OIDC Core §5.3",
                    evidence=ev_b,
                    poc=f"GET {f.userinfo_url} with Authorization: Bearer <User-B-token> returned User A ({a_email}).",
                    notes="UserInfo failed to isolate identity lookup to the presented Bearer token's subject.",
                ))

        # 3) ID token mistaken as Bearer access token
        if f.id_token and f.id_token != token_a:
            try:
                r_idt = _send_get(
                    client,
                    f.userinfo_url,
                    headers={"Authorization": f"Bearer {f.id_token}"},
                    reason="userinfo id_token confusion",
                )
            except Exception:
                r_idt = None
            if r_idt is not None and r_idt.status_code == 200 and _has_claims(r_idt.text or ""):
                ev_idt = build_evidence(
                    classification="OIDC ID Token Accepted as Access Token at UserInfo",
                    methodology="active_token_type_confusion_probe",
                    target=f.userinfo_url,
                    remediation="Enforce RFC 9068 `typ` / audience / scope checks separating ID tokens from Bearer access tokens.",
                    extra={"status": r_idt.status_code},
                )
                out.append(make_finding(
                    ci.signature,
                    fid="userinfo_idtoken_accepted_as_bearer",
                    title="UserInfo accepted OIDC id_token in place of Bearer access_token",
                    category="oauth-userinfo",
                    severity=Severity.HIGH.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=f.userinfo_url,
                    default_ref="RFC 9700 §2.2 / RFC 9068",
                    evidence=ev_idt,
                    poc=f"GET {f.userinfo_url} with `Authorization: Bearer <id_token>` returned HTTP {r_idt.status_code}.",
                    notes="Accepting ID tokens as resource-server access tokens indicates missing token-type / audience isolation.",
                ))

        # 4) Bearer token in query param + permissive CORS check (if access_token known)
        if token_a:
            p = urlparse(f.userinfo_url)
            qs = parse_qsl(p.query, keep_blank_values=True) + [("access_token", token_a)]
            q_url = urlunparse(p._replace(query=urlencode(qs)))
            try:
                r_q = _send_get(client, q_url, reason="userinfo query-string token test")
            except Exception:
                r_q = None
            if r_q is not None and r_q.status_code == 200 and _has_claims(r_q.text or ""):
                ev_q = build_evidence(
                    classification="UserInfo Accepts Bearer Token in URL Query String",
                    methodology="active_rfc6750_query_token_probe",
                    target=f.userinfo_url,
                    remediation="Reject `?access_token=` URL query delivery (RFC 6750 §2.3) and require `Authorization: Bearer` header.",
                    extra={"status": r_q.status_code},
                )
                out.append(make_finding(
                    ci.signature,
                    fid="userinfo_query_token_accepted",
                    title="UserInfo accepts access_token in URL query parameter",
                    category="oauth-userinfo",
                    severity=Severity.MEDIUM.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=f.userinfo_url,
                    default_ref="RFC 6750 §2.3",
                    evidence=ev_q,
                    notes="Passing Bearer tokens in query parameters leaks credentials in Referer headers and server logs.",
                ))

            try:
                r_cors = _send_get(
                    client,
                    f.userinfo_url,
                    headers={"Authorization": f"Bearer {token_a}", "Origin": "https://evil.example"},
                    reason="userinfo cors origin test",
                )
            except Exception:
                r_cors = None
            if r_cors is not None and r_cors.status_code == 200:
                rh = hdr_map(r_cors.headers)
                acao = rh.get("access-control-allow-origin", "")
                acac = rh.get("access-control-allow-credentials", "").lower()
                if "evil.example" in acao and acac == "true":
                    ev_c = build_evidence(
                        classification="Permissive CORS on Authenticated UserInfo Endpoint",
                        methodology="active_userinfo_cors_probe",
                        target=f.userinfo_url,
                        remediation="Restrict Access-Control-Allow-Origin strictly to registered client origins without arbitrary reflection.",
                        extra={"acao": acao, "acac": acac},
                    )
                    out.append(make_finding(
                        ci.signature,
                        fid="userinfo_cors_leak",
                        title="UserInfo reflects arbitrary Origin with Allow-Credentials: true",
                        category="oauth-userinfo",
                        severity=Severity.HIGH.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=f.userinfo_url,
                        default_ref="OIDC Core §5.3",
                        evidence=ev_c,
                        notes="Any malicious origin can read authenticated OIDC UserInfo PII cross-origin.",
                    ))
    finally:
        client.close()
    return out
