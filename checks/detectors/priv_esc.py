"""Vertical privilege escalation & forced-browsing audit (passive + A/B capture + read-only active).

Flags:
  1) Captured User A privileged/admin paths (`priv_esc`).
  2) Passive A/B capture confirmation when low-privilege User B ALSO received 2xx
     on the same privileged route (`priv_esc_ab_admin_accessible`).
  3) Uncaptured recon-discovered admin/internal routes (`priv_esc_recon_admin_surface`).
  4) Client-controlled role/admin parameters in requests (`priv_esc_role_param_surface`).
  5) Active (`detector_fn: active`): read-only GET User B replay + unauth soft-404
     controlled forced-browsing verification on admin/internal routes.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

from checks.base import CheckInput
from checks.common import build_evidence, clean_req_headers, collect_flows, extract_flow_inputs, get_endpoints_by_tag, make_finding, responses_near_identical
from core.http import SafeClient
from core.models import Confidence, Severity
from engine.diff import _is_error_body, compare_three_way
from engine.replay import replay

ADMIN_PATH = re.compile(
    r"(?i)(/admin|/manage|/internal|/console|/dashboard|/superuser|/staff|/backoffice|/actuator)"
)
_ROLE_PARAM_RE = re.compile(r"(?i)^(is_?admin|admin|role|roles|privilege|user_role|access_level|is_staff)$")


def run_passive(ci: CheckInput) -> list:
    out = []
    seen: set[tuple[str, str]] = set()
    flows_a = collect_flows(ci)
    flows_b = list(ci.store.iter_flows("B")) if ci.identities and "B" in ci.identities else []
    b_ok_by_ep = {
        (fb.method.upper(), (fb.path or "").split("?")[0]): fb
        for fb in flows_b
        if fb.status in (200, 201, 204) and not _is_error_body(fb.resp_body or "")
    }

    for fr in flows_a:
        ep = (fr.path or "").split("?")[0]
        method = fr.method.upper()

        # 1) Client-side role/privilege parameter observed in request
        for surface, k, v in extract_flow_inputs(fr):
            if surface in ("query", "post_form", "post_json", "cookie") and _ROLE_PARAM_RE.match(k.rsplit(".", 1)[-1]):
                if ("role_param", ep, k) not in seen:
                    seen.add(("role_param", ep, k))
                    ev = build_evidence(
                        classification="Client-Supplied Privilege Parameter",
                        methodology="passive_role_parameter_audit",
                        target=ep,
                        param=f"{surface}:{k}",
                        remediation="Derive roles strictly from server-side session state, never from client query/body/cookie flags.",
                        extra={"surface": surface, "param": k, "sample_value": str(v)[:30]},
                    )
                    out.append(make_finding(
                        ci.signature,
                        fid="priv_esc_role_param_surface",
                        title=f"Request passes client role/admin parameter '{k}' ({ep})",
                        category="access-control",
                        severity=Severity.MEDIUM.value,
                        confidence=Confidence.MEDIUM.value,
                        endpoint=ep,
                        default_ref="OWASP API5:2023 (BFLA)",
                        evidence=ev,
                        poc=f"Inspect whether `{method} {ep}` trusts `{k}={v}` from {surface}.",
                        notes="Client-side privilege parameters are prime vertical privilege escalation targets.",
                    ))

        if not ADMIN_PATH.search(ep):
            continue
        key = (method, ep)
        if key in seen:
            continue
        seen.add(key)

        # 2) Passive A/B capture comparison: User B also accessed admin route cleanly
        fb_match = b_ok_by_ep.get(key)
        if fb_match is not None:
            ev = build_evidence(
                classification="Vertical Privilege Escalation (Passive A/B Capture)",
                methodology="passive_ab_admin_capture_diff",
                target=ep,
                remediation="Enforce explicit role checks (`user.role == 'admin'`) inside every admin route handler.",
                extra={"method": method, "status_a": fr.status, "status_b": fb_match.status},
            )
            out.append(make_finding(
                ci.signature,
                fid="priv_esc_ab_admin_accessible",
                title=f"User B accessed privileged route {method} {ep} ({fb_match.status})",
                category="access-control",
                severity=Severity.HIGH.value,
                confidence=Confidence.HIGH.value,
                endpoint=fr.path,
                default_ref="OWASP API5:2023 (BFLA)",
                evidence=ev,
                poc=f"Replay `{method} {ep}` using User B's captured session.",
                notes="Low-privilege User B capture already reached this admin/internal route with 2xx status.",
            ))
            continue

        # 3) Standard passive privileged path flag
        privileged = fr.status in (200, 201, 204, 302)
        ev = build_evidence(
            classification="Privileged Function Surface",
            methodology="passive_admin_path_inventory",
            target=ep,
            remediation="Enforce deny-by-default role authorization on all admin, internal, and management endpoints.",
            extra={"status": fr.status, "method": method},
        )
        out.append(make_finding(
            ci.signature,
            fid=ci.signature.get("id", "priv_esc"),
            title=f"Privileged path reached: {method} {ep} ({fr.status})",
            category="access-control",
            severity=Severity.MEDIUM.value,
            confidence=Confidence.LOW.value,
            endpoint=fr.path,
            default_ref="OWASP API5:2023 (BFLA)",
            evidence=ev,
            poc=f"Re-request `{method} {ep}` as a low-privilege User B session to verify role enforcement.",
            notes=(
                "Admin/privileged path — verify with a lower-privilege session for missing authorization."
                if privileged else "Admin path seen in traffic."
            ),
        ))
        if len(out) >= 14:
            break

    # 4) Recon-discovered uncaptured admin paths (robots/OpenAPI/JS/SourceMaps)
    for ep_obj in get_endpoints_by_tag(ci, "admin")[:6]:
        m = (ep_obj.get("method", "GET") if isinstance(ep_obj, dict) else getattr(ep_obj, "method", "GET")).upper()
        tmpl = ep_obj.get("url_template", "") if isinstance(ep_obj, dict) else getattr(ep_obj, "url_template", "")
        src = ep_obj.get("source", "recon") if isinstance(ep_obj, dict) else getattr(ep_obj, "source", "recon")
        st = ep_obj.get("status") if isinstance(ep_obj, dict) else getattr(ep_obj, "status", None)
        if not tmpl or (m, tmpl) in seen:
            continue
        seen.add((m, tmpl))
        ev = build_evidence(
            classification="Recon-Discovered Privileged Route",
            methodology="passive_recon_admin_surface",
            target=tmpl,
            remediation="Ensure unlinked admin/internal routes discovered via robots/JS/OpenAPI enforce strict authentication and RBAC.",
            extra={"method": m, "source": src, "status": st},
        )
        out.append(make_finding(
            ci.signature,
            fid="priv_esc_recon_admin_surface",
            title=f"Recon discovered privileged route: {m} {tmpl} (via {src})",
            category="access-control",
            severity=Severity.MEDIUM.value if st == 200 else Severity.LOW.value,
            confidence=Confidence.MEDIUM.value if st == 200 else Confidence.LOW.value,
            endpoint=tmpl,
            default_ref="OWASP API5:2023 (BFLA)",
            evidence=ev,
            poc=f"Test `{m} {tmpl}` unauthenticated and as User B.",
            notes="Hidden or administrative path extracted by recon pipeline.",
        ))
    return out


def run_active(ci: CheckInput) -> list:
    """Read-only active BFLA / forced-browsing verification on captured & recon admin routes."""
    out = []
    seen: set[str] = set()
    flows_a = collect_flows(ci)
    ident_a = (ci.identities or {}).get("A")
    ident_b = (ci.identities or {}).get("B")
    markers_a = [m for m in ([getattr(ident_a, "email", None), getattr(ident_a, "user_id", None)] if ident_a else []) if m]
    markers_b = [m for m in ([getattr(ident_b, "email", None), getattr(ident_b, "user_id", None)] if ident_b else []) if m]
    client = SafeClient(ci.ctx)

    try:
        # 1) Read-only GET replay as User B vs unauth negative control on captured User A admin routes
        if ident_b is not None:
            for fr in flows_a:
                if fr.method.upper() != "GET" or fr.status not in (200, 201, 204):
                    continue
                ep = (fr.path or "").split("?")[0]
                if not ADMIN_PATH.search(ep) or ep in seen:
                    continue
                seen.add(ep)
                unauth_hdrs = clean_req_headers(
                    fr.req_headers,
                    strip_auth=True,
                    extra_drop=frozenset({"x-api-key", "x-auth-token", "x-session-token", "x-access-token"}),
                )
                try:
                    r_unauth = client.get(fr.url, headers=unauth_hdrs, reason="priv_esc_unauth_ctrl")
                except Exception:
                    r_unauth = None
                r_b = replay(ci.ctx, fr, as_identity=ident_b, reason="priv_esc_user_b_swap")
                if r_b is None or r_b.status_code not in (200, 201, 204) or _is_error_body(r_b.text or ""):
                    continue
                if r_unauth is not None and r_unauth.status_code in (401, 403):
                    pass  # Strong proof: unauth rejected while User B succeeded
                else:
                    r_a = type("_R", (), {"status_code": fr.status, "text": fr.resp_body or "", "headers": fr.resp_headers or {}})()
                    verdict = compare_three_way(r_a, None, r_b, markers_a, markers_b)
                    if verdict.verdict != "match":
                        continue
                ev = build_evidence(
                    classification="Vertical Privilege Escalation (Active BFLA Replay)",
                    methodology="active_readonly_bfla_user_b_replay",
                    target=ep,
                    remediation="Enforce strict server-side role/capability authorization (`admin` required) on every privileged endpoint.",
                    extra={
                        "probe_url": fr.url,
                        "status": r_b.status_code,
                        "ctrl_status": getattr(r_unauth, "status_code", None),
                    },
                )
                out.append(make_finding(
                    ci.signature,
                    fid="priv_esc_active_bfla_confirmed",
                    title=f"Active BFLA confirmed: User B accessed privileged route GET {ep} ({r_b.status_code})",
                    category="access-control",
                    severity=Severity.HIGH.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    default_ref="OWASP API5:2023 (BFLA)",
                    evidence=ev,
                    poc=f"Replay `GET {ep}` with User B session -> HTTP {r_b.status_code} (unauth control: {getattr(r_unauth, 'status_code', 'n/a')}).",
                ))
                if len(out) >= 5:
                    break

        # 2) Recon-discovered admin routes: verify unauthenticated / User B reachability vs soft-404 control
        ctrl_resp = None
        for ep_obj in get_endpoints_by_tag(ci, "admin")[:4]:
            m = (ep_obj.get("method", "GET") if isinstance(ep_obj, dict) else getattr(ep_obj, "method", "GET")).upper()
            tmpl = ep_obj.get("url_template", "") if isinstance(ep_obj, dict) else getattr(ep_obj, "url_template", "")
            if m != "GET" or not tmpl or "{" in tmpl or tmpl in seen:
                continue
            target_u = tmpl if tmpl.startswith(("http://", "https://")) else (urljoin(ci.base_url.rstrip("/") + "/", tmpl.lstrip("/")) if ci.base_url else "")
            if not target_u or not ci.ctx.scope.allowed(target_u):
                continue
            seen.add(tmpl)
            if ctrl_resp is None:
                p = urlparse(target_u)
                ctrl_u = f"{p.scheme}://{p.netloc}/__ar_priv_neg_ctrl_9x__"
                try:
                    ctrl_resp = client.get(ctrl_u, reason="priv_esc_soft404_ctrl")
                except Exception:
                    ctrl_resp = None
            try:
                r_adm = client.get(target_u, reason="priv_esc_recon_probe")
            except Exception:
                continue
            if r_adm is None or r_adm.status_code != 200 or _is_error_body(r_adm.text or ""):
                continue
            if ctrl_resp is not None and responses_near_identical(r_adm, ctrl_resp):
                continue
            ev = build_evidence(
                classification="Unauthenticated Exposed Admin / Internal Route",
                methodology="active_recon_admin_forced_browsing",
                target=tmpl,
                remediation="Require authentication and administrative RBAC checks on all internal/management routes.",
                extra={"probe_url": target_u, "status": r_adm.status_code, "ctrl_status": getattr(ctrl_resp, "status_code", None)},
            )
            out.append(make_finding(
                ci.signature,
                fid="priv_esc_active_exposed_admin_route",
                title=f"Unauthenticated privileged route accessible: GET {tmpl} (200)",
                category="access-control",
                severity=Severity.HIGH.value,
                confidence=Confidence.HIGH.value,
                endpoint=tmpl,
                default_ref="OWASP API5:2023 (BFLA)",
                evidence=ev,
                poc=f"GET `{target_u}` returned HTTP 200 differing from soft-404 control.",
            ))
    finally:
        client.close()
    return out


def run(ci: CheckInput) -> list:
    if (ci.signature.get("detector_fn") or "").lower() == "active":
        return run_active(ci)
    return run_passive(ci)
