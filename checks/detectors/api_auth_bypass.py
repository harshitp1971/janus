"""Active BFLA (Broken Function Level Authorization) + Edge/Middleware Header Spoofing
(CVE-2025-29927), Empty/Null Auth-Token Truthiness Bypasses, Path-Normalization,
IP-Trust Headers, URL-Override Headers, Referer/Verb Tampering & Recon Forced-Browsing.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse, urlunparse

from checks.base import CheckInput
from checks.common import (
    build_evidence, clean_req_headers, collect_flows, get_endpoints_by_tag,
    hdr_map, make_finding, responses_near_identical,
)
from core.http import SafeClient
from core.models import Confidence, Finding, Severity
from engine.diff import _is_error_body, compare
from engine.replay import replay

ADMIN_PATH = re.compile(
    r"(?i)(/admin|/manage|/internal|/console|/dashboard|/superuser|/staff|/backoffice|/actuator|/api/v\d+/admin)"
)

_IP_SPOOF_HEADERS = (
    "X-Forwarded-For", "X-Originating-IP", "X-Remote-IP", "X-Remote-Addr",
    "X-Client-IP", "X-Real-IP", "Forwarded-For", "True-Client-IP",
    "X-Custom-IP-Authorization", "Client-IP", "X-Forwarded-Host", "Host",
    "CF-Connecting-IP", "Fastly-Client-IP", "X-Cluster-Client-IP",
    "Cluster-Client-IP", "X-ProxyUser-Ip", "X-Azure-ClientIP", "X-Forwarded",
)
_SCHEME_BYPASS_HEADERS: tuple[tuple[str, str], ...] = (
    ("X-Forwarded-Proto", "https"),
    ("X-Forwarded-Scheme", "https"),
    ("X-Forwarded-SSL", "on"),
    ("Front-End-Https", "on"),
    ("X-Forwarded-Port", "443"),
)
_HOP_BY_HOP_STRIP_PROBES: tuple[tuple[str, str], ...] = (
    ("xff_strip", "close, X-Forwarded-For"),
    ("real_ip_strip", "close, X-Real-IP, True-Client-IP"),
    ("xfh_strip", "close, X-Forwarded-Host"),
    ("cookie_strip", "close, Cookie"),
)
_URL_OVERRIDE_HEADERS = ("X-Original-URL", "X-Rewrite-URL", "X-Override-URL")
_MIDDLEWARE_BYPASS_HEADERS: tuple[tuple[str, str, str], ...] = (
    ("nextjs_middleware_subrequest", "X-Middleware-Subrequest", "middleware:middleware:middleware:middleware:middleware"),
    ("nextjs_src_middleware_subrequest", "X-Middleware-Subrequest", "src/middleware:src/middleware:src/middleware:src/middleware:src/middleware"),
    ("nextjs_pages_middleware", "X-Middleware-Subrequest", "pages/_middleware"),
    ("x_invoke_path", "X-Invoke-Path", "{path}"),
    ("x_accel_redirect", "X-Accel-Redirect", "{path}"),
    ("x_forwarded_prefix_admin", "X-Forwarded-Prefix", "/admin"),
    ("x_authenticated_true", "X-Authenticated", "true"),
    ("x_authenticated_user_admin", "X-Authenticated-User", "admin"),
    ("x_internal_service_true", "X-Internal-Service", "true"),
    ("x_gateway_auth_true", "X-Gateway-Auth", "true"),
)
_VERB_OVERRIDE_HEADERS = (
    ("X-HTTP-Method-Override", "GET"),
    ("X-Method-Override", "POST"),
    ("X-HTTP-Method", "PUT"),
)
_TRUTHINESS_AUTH_HEADERS: tuple[tuple[str, str], ...] = (
    ("bearer_null", "Bearer null"),
    ("bearer_undefined", "Bearer undefined"),
    ("bearer_empty", "Bearer "),
    ("basic_empty_creds", "Basic Og=="),
)


def _path_variants(path: str) -> list[tuple[str, str]]:
    trimmed = path.lstrip("/")
    base = path.rstrip("/")
    variants = [
        ("dot_segment_prefix", f"/public/../{trimmed}"),
        ("double_slash", f"//{trimmed}//"),
        ("trailing_slash", f"{base}/"),
        ("trailing_dot", f"{base}/."),
        ("encoded_dot", f"/%2e/{trimmed}"),
        ("double_encoded_dot", f"/%252e/{trimmed}"),
        ("semicolon_prefix", f"/;/{trimmed}"),
        ("dot_semicolon", f"/.;/{trimmed}"),
        ("semicolon_matrix", f"/..;/{trimmed}"),
        ("json_suffix", f"{base}.json"),
        ("html_suffix", f"{base}.html"),
        ("jsessionid_matrix", f"{base};jsessionid=1"),
        ("trailing_space_enc", f"{base}%20"),
        ("trailing_tab_enc", f"{base}%09"),
        ("semicolon_static_suffix", f"{base};.css"),
        ("encoded_leading_slash", f"/%2f{trimmed}"),
        ("unicode_fullwidth_slash", f"/%ef%bc%8f{trimmed}"),
    ]
    if path != path.upper():
        variants.append(("case_upper", path.upper()))
    return variants


def _is_soft_404(client, method: str, orig_url: str, base_hdrs: dict[str, str], matched_resp, kind: str) -> bool:
    """Confirm 200 OK is not a generic catch-all SPA fallback."""
    p = urlparse(orig_url)
    hdrs = dict(base_hdrs)
    if kind == "path":
        ctrl_url = urlunparse(p._replace(path="/__ar_nonexistent_401_ctrl__"))
    else:
        hdrs["X-AR-Bogus-Ctrl"] = "1"
        ctrl_url = orig_url
    try:
        ctrl = client.request(method, ctrl_url, headers=hdrs, reason="api_auth_bypass:neg_ctrl")
    except Exception:
        return False
    if ctrl is None or ctrl.status_code != matched_resp.status_code:
        return False
    mb, cb = matched_resp.text or "", ctrl.text or ""
    return mb == cb or (abs(len(mb) - len(cb)) <= 8 and mb[:120] == cb[:120])


def _bypass_finding(
    ci: CheckInput,
    *,
    fid: str,
    title: str,
    severity: str,
    endpoint: str,
    classification: str,
    methodology: str,
    rfc_ref: str = "OWASP API5:2023",
    extra: dict,
    poc: str,
    notes: str,
) -> Finding:
    ev = build_evidence(
        classification=classification,
        methodology=methodology,
        target=endpoint,
        remediation=(
            "Enforce authentication and role authorization in backend route handlers after uniform URL "
            "canonicalization; strip untrusted internal/edge headers (X-Middleware-Subrequest, X-Original-URL, "
            "X-Forwarded-For, X-Authenticated-User, method overrides) at the perimeter; reject empty/`null`/`undefined` "
            "Authorization tokens explicitly; bind ACLs across all HTTP verbs."
        ),
        extra=extra,
    )
    return make_finding(
        ci.signature,
        fid=fid,
        title=title,
        category="access-control",
        severity=severity,
        confidence=Confidence.HIGH.value,
        endpoint=endpoint,
        default_ref=rfc_ref,
        evidence=ev,
        poc=poc,
        notes=notes,
    )


def _probe_broken_auth_tokens(client, ci: CheckInput, fr, p, base_hdrs: dict[str, str]) -> Finding | None:
    """Detect string-truthiness / null-token auth bypasses on 401/403 endpoints."""
    no_auth_hdrs = clean_req_headers(fr.req_headers, strip_auth=True)
    bogus_hdrs = dict(no_auth_hdrs, Authorization="Bearer ar-invalid-token-ctrl-999")
    try:
        r_bogus = client.request(fr.method, fr.url, headers=bogus_hdrs, reason="api_auth_bypass:bogus_tok_ctrl")
    except Exception:
        r_bogus = None
    if r_bogus is not None and r_bogus.status_code == 200 and not _is_error_body(r_bogus.text or ""):
        return None  # Random bogus tokens also pass -> not specifically a null/empty truthiness bug

    for label, tok_hdr in _TRUTHINESS_AUTH_HEADERS:
        th = dict(no_auth_hdrs, Authorization=tok_hdr)
        try:
            r = client.request(fr.method, fr.url, headers=th, reason=f"api_auth_bypass:tok_{label}")
        except Exception:
            continue
        if r is not None and r.status_code == 200 and not _is_error_body(r.text or ""):
            if not _is_soft_404(client, fr.method, fr.url, no_auth_hdrs, r, "header"):
                return _bypass_finding(
                    ci,
                    fid="api_empty_token_truthiness_bypass",
                    title=f"Authentication bypass via `{tok_hdr}` ({label}): {p.path}",
                    severity=Severity.CRITICAL.value,
                    endpoint=p.path,
                    classification="Null / Empty Bearer Truthiness Auth Bypass",
                    methodology=f"active_auth_token_{label}",
                    rfc_ref="OWASP API2:2023",
                    extra={"original_status": fr.status, "variant": label, "header_value": tok_hdr, "status": r.status_code},
                    poc=f"Replay `{fr.method} {fr.url}` with `Authorization: {tok_hdr}`.",
                    notes="Token parser treated `'null'`/`'undefined'`/empty credentials as truthy valid auth while rejecting random bogus tokens.",
                )
    return None


def _probe_middleware_headers(client, ci: CheckInput, fr, p, base_hdrs: dict[str, str]) -> Finding | None:
    """Probe Next.js `x-middleware-subrequest` (CVE-2025-29927) & gateway/internal trust headers."""
    for label, hdr_name, val_tmpl in _MIDDLEWARE_BYPASS_HEADERS:
        val = val_tmpl.format(path=p.path)
        h = dict(base_hdrs)
        h[hdr_name] = val
        try:
            r = client.request(fr.method, fr.url, headers=h, reason=f"middleware_hdr:{label}")
        except Exception:
            continue
        if r is not None and r.status_code == 200 and not _is_error_body(r.text or ""):
            if not _is_soft_404(client, fr.method, fr.url, base_hdrs, r, "header"):
                return _bypass_finding(
                    ci,
                    fid="api_middleware_or_gateway_bypass",
                    title=f"Middleware/Gateway auth bypass via `{hdr_name}` ({label}): {p.path}",
                    severity=Severity.CRITICAL.value,
                    endpoint=p.path,
                    classification="Edge Middleware / Internal Header Auth Bypass",
                    methodology=f"active_middleware_header_{label}",
                    rfc_ref="OWASP API2:2023 / CVE-2025-29927",
                    extra={"header": hdr_name, "value": val, "variant": label, "status": r.status_code},
                    poc=f"Replay `{fr.method} {fr.url}` with header `{hdr_name}: {val}`.",
                    notes="Application/middleware honored spoofed internal routing/subrequest/identity header to skip auth.",
                )
    return None


def _probe_scheme_and_hop_by_hop_bypass(
    client, ci: CheckInput, fr, p, base_hdrs: dict[str, str]
) -> list[Finding]:
    """Probe HTTPS/port enforcement spoof headers and hop-by-hop `Connection` stripping bypasses."""
    found: list[Finding] = []
    for hdr_name, hdr_val in _SCHEME_BYPASS_HEADERS:
        h = dict(base_hdrs)
        h[hdr_name] = hdr_val
        try:
            r = client.request(fr.method, fr.url, headers=h, reason=f"scheme_header:{hdr_name}")
        except Exception:
            continue
        if r is not None and r.status_code == 200 and not _is_error_body(r.text or ""):
            if not _is_soft_404(client, fr.method, fr.url, base_hdrs, r, "header"):
                found.append(_bypass_finding(
                    ci,
                    fid="api_scheme_header_bypass",
                    title=f"401/403 scheme gate bypassed via `{hdr_name}: {hdr_val}`: {p.path}",
                    severity=Severity.HIGH.value,
                    endpoint=p.path,
                    classification="Scheme / Port Spoof Header ACL Bypass",
                    methodology=f"active_scheme_header_{hdr_name.lower()}",
                    rfc_ref="OWASP WSTG-ATHZ-02",
                    extra={"header": hdr_name, "value": hdr_val, "status": r.status_code},
                    poc=f"Replay `{fr.method} {fr.url}` with header `{hdr_name}: {hdr_val}`.",
                    notes="Endpoint relaxed 401/403 enforcement when trusted TLS/port forwarding header was supplied.",
                ))
                break

    ctrl_hbh = None
    ctrl_checked = False
    for label, conn_val in _HOP_BY_HOP_STRIP_PROBES:
        h = dict(base_hdrs)
        h["Connection"] = conn_val
        try:
            r = client.request(fr.method, fr.url, headers=h, reason=f"hop_by_hop:{label}")
        except Exception:
            continue
        if r is None or r.status_code != 200 or _is_error_body(r.text or ""):
            continue
        if _is_soft_404(client, fr.method, fr.url, base_hdrs, r, "header"):
            continue
        if not ctrl_checked:
            ctrl_checked = True
            hc = dict(base_hdrs)
            hc["Connection"] = "close, X-AR-Bogus-Ctrl-9x"
            try:
                ctrl_hbh = client.request(fr.method, fr.url, headers=hc, reason="hop_by_hop:neg_ctrl")
            except Exception:
                ctrl_hbh = None
        if responses_near_identical(r, ctrl_hbh):
            continue
        found.append(_bypass_finding(
            ci,
            fid="api_hop_by_hop_bypass",
            title=f"401/403 bypass via Hop-by-Hop Connection header ({conn_val}): {p.path}",
            severity=Severity.HIGH.value,
            endpoint=p.path,
            classification="Hop-by-Hop Header Stripping ACL Bypass",
            methodology=f"active_hop_by_hop_{label}",
            rfc_ref="OWASP API5:2023 / RFC 9110 §7.6.1",
            extra={"connection_header": conn_val, "variant": label, "status": r.status_code},
            poc=f"Replay `{fr.method} {fr.url}` with header `Connection: {conn_val}`.",
            notes="Listing a proxy/security header inside client `Connection` caused fail-open authorization bypass.",
        ))
        break
    return found


def run(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    ids = ci.identities
    seen: set[tuple[str, str]] = set()
    client = SafeClient(ci.ctx)
    flows_a = collect_flows(ci)

    try:
        # 1) Active BFLA: replay A's privileged GET/HEAD paths as User B and unauthenticated
        for fr in flows_a:
            if fr.method.upper() not in ("GET", "HEAD") or not ADMIN_PATH.search(fr.path or ""):
                continue
            base_path = (fr.path or "").split("?")[0]
            if ("bfla", base_path) in seen:
                continue
            seen.add(("bfla", base_path))
            if fr.status in (200, 201, 204):
                baseline = replay(ci.ctx, fr, as_identity=ids.get("A"), reason="bfla baseline")
                if "B" in ids:
                    mut_b = replay(ci.ctx, fr, as_identity=ids["B"], reason="bfla replay as B")
                    d = compare(baseline, mut_b, [])
                    if d.verdict == "match":
                        out.append(_bypass_finding(
                            ci,
                            fid="api_bfla",
                            title=f"BFLA: User B accessed privileged {base_path}",
                            severity=Severity.HIGH.value,
                            endpoint=base_path,
                            classification="Broken Function Level Authorization (BFLA)",
                            methodology="active_vertical_role_replay",
                            rfc_ref="OWASP API5:2023 (BFLA)",
                            extra={"status": mut_b.status_code if mut_b else None, "detail": d.detail},
                            poc=f"Replay `{fr.method} {fr.url}` with User B's token.",
                            notes="Privileged endpoint lacks server-side role authorization.",
                        ))
                hdrs = clean_req_headers(fr.req_headers, strip_auth=True)
                try:
                    unauth = client.request(fr.method, fr.url, headers=hdrs, reason="bfla unauth")
                except Exception:
                    unauth = None
                if (
                    unauth is not None
                    and unauth.status_code == 200
                    and not _is_error_body(unauth.text or "")
                    and not _is_soft_404(client, fr.method, fr.url, hdrs, unauth, "path")
                ):
                    out.append(_bypass_finding(
                        ci,
                        fid="api_unauth_admin",
                        title=f"Unauthenticated access to privileged {base_path}",
                        severity=Severity.CRITICAL.value,
                        endpoint=base_path,
                        classification="Unauthenticated Privileged Route",
                        methodology="active_unauthenticated_admin_probe",
                        rfc_ref="OWASP API5:2023 (BFLA)",
                        extra={"status": unauth.status_code},
                        poc=f"Send `{fr.method} {fr.url}` without auth headers.",
                        notes="Privileged route returns 200 OK with no authentication.",
                    ))

        # 1b) Probe uncaptured recon-discovered admin/internal routes (soft-404 filtered)
        captured_admin_paths = {(fr.path or "").split("?")[0] for fr in flows_a}
        recon_checked = 0
        for ep_obj in get_endpoints_by_tag(ci, "admin"):
            if recon_checked >= 5:
                break
            m = (ep_obj.get("method", "GET") if isinstance(ep_obj, dict) else getattr(ep_obj, "method", "GET")).upper()
            tmpl = ep_obj.get("url_template", "") if isinstance(ep_obj, dict) else getattr(ep_obj, "url_template", "")
            seen_vals = ep_obj.get("seen_values", {}) if isinstance(ep_obj, dict) else getattr(ep_obj, "seen_values", {})
            ex_url = (seen_vals or {}).get("example") or (
                ci.base_url.rstrip("/") + tmpl if ci.base_url and tmpl.startswith("/") else ""
            )
            if m not in ("GET", "HEAD") or not ex_url or "{" in ex_url:
                continue
            p_ep = urlparse(ex_url).path
            if not ADMIN_PATH.search(p_ep) or p_ep in captured_admin_paths or ("bfla", p_ep) in seen:
                continue
            seen.add(("bfla", p_ep))
            recon_checked += 1
            try:
                ru = client.request(m, ex_url, headers={}, reason="bfla:recon_unauth")
            except Exception:
                ru = None
            if (
                ru is not None
                and ru.status_code == 200
                and not _is_error_body(ru.text or "")
                and not _is_soft_404(client, m, ex_url, {}, ru, "path")
            ):
                out.append(_bypass_finding(
                    ci,
                    fid="api_unauth_admin",
                    title=f"Unauthenticated access to recon-discovered admin route {p_ep}",
                    severity=Severity.CRITICAL.value,
                    endpoint=p_ep,
                    classification="Unauthenticated Recon Privileged Route",
                    methodology="active_recon_forced_browsing_probe",
                    rfc_ref="OWASP API5:2023 (BFLA)",
                    extra={"status": ru.status_code, "url": ex_url},
                    poc=f"Verify unauthenticated `{m} {ex_url}`.",
                    notes="Privileged endpoint discovered during recon returned 200 OK without authentication.",
                ))

        # 2) HackTricks / OWASP / Modern Middleware 401/403 authorization consistency checks
        all_flows = list(flows_a) + list(ci.store.iter_flows("B"))
        for fr in all_flows:
            if fr.method.upper() not in ("GET", "HEAD") or fr.status not in (401, 403):
                continue
            p = urlparse(fr.url)
            if ("norm", p.path) in seen:
                continue
            seen.add(("norm", p.path))
            base_hdrs = clean_req_headers(fr.req_headers)

            # 2a) Path normalization & encoding/delimiter variants
            for label, new_path in _path_variants(p.path):
                test_url = urlunparse(p._replace(path=new_path))
                try:
                    r = client.request(fr.method, test_url, headers=base_hdrs, reason=f"path_norm:{label}")
                except Exception:
                    continue
                if r is not None and r.status_code == 200 and not _is_error_body(r.text or ""):
                    if not _is_soft_404(client, fr.method, fr.url, base_hdrs, r, "path"):
                        out.append(_bypass_finding(
                            ci,
                            fid="api_path_normalization_bypass",
                            title=f"Path normalization auth bypass ({label}): {p.path}",
                            severity=Severity.HIGH.value,
                            endpoint=p.path,
                            classification="Path Normalization ACL Bypass",
                            methodology=f"active_path_norm_{label}",
                            extra={"original_status": fr.status, "variant": label, "bypass_url": test_url, "status": r.status_code},
                            poc=f"{fr.method} {test_url}",
                            notes="Gateway/app path normalization mismatch bypassed 401/403 check.",
                        ))
                        break

            # 2b) Framework Middleware Subrequest (CVE-2025-29927) & URL Override headers
            mw_hit = _probe_middleware_headers(client, ci, fr, p, base_hdrs)
            if mw_hit is not None:
                out.append(mw_hit)

            # 2c) Null / Empty / Truthiness Bearer Token bypasses
            if fr.status == 401 or "authorization" in hdr_map(fr.req_headers):
                tok_hit = _probe_broken_auth_tokens(client, ci, fr, p, base_hdrs)
                if tok_hit is not None:
                    out.append(tok_hit)

            # 2d) URL override headers on root "/" and direct URL
            root_url = urlunparse(p._replace(path="/", query=""))
            url_override_hit = False
            for hdr_name in _URL_OVERRIDE_HEADERS:
                h = dict(base_hdrs)
                h[hdr_name] = p.path
                for tgt in (root_url, fr.url):
                    try:
                        r = client.get(tgt, headers=h, reason=f"header_override:{hdr_name}")
                    except Exception:
                        continue
                    if r is not None and r.status_code == 200 and not _is_error_body(r.text or ""):
                        if not _is_soft_404(client, "GET", tgt, base_hdrs, r, "header"):
                            out.append(_bypass_finding(
                                ci,
                                fid="api_header_url_override",
                                title=f"Auth bypass via {hdr_name} header: {p.path}",
                                severity=Severity.HIGH.value,
                                endpoint=p.path,
                                classification="Proxy URL Override Header Bypass",
                                methodology=f"active_url_override_{hdr_name}",
                                extra={"header": hdr_name, "target_path": p.path, "status": r.status_code},
                                poc=f"GET {tgt} with header {hdr_name}: {p.path}",
                                notes="Backend honored proxy URL override header to reach restricted path.",
                            ))
                            url_override_hit = True
                            break
                if url_override_hit:
                    break

            # 2e) Localhost / internal IP trust + RFC 7239 Forwarded + Referer trust checks
            ip_checks = [
                (ip_hdr, "localhost" if ip_hdr == "X-Forwarded-Host" else "127.0.0.1")
                for ip_hdr in _IP_SPOOF_HEADERS
            ] + [
                ("Forwarded", "for=127.0.0.1"),
                ("Referer", urlunparse(p._replace(path="/admin", query=""))),
            ]
            for ip_hdr, ip_val in ip_checks:
                h = dict(base_hdrs)
                h[ip_hdr] = ip_val
                try:
                    r = client.request(fr.method, fr.url, headers=h, reason=f"ip_header:{ip_hdr}")
                except Exception:
                    continue
                if r is not None and r.status_code == 200 and not _is_error_body(r.text or ""):
                    if not _is_soft_404(client, fr.method, fr.url, base_hdrs, r, "header"):
                        out.append(_bypass_finding(
                            ci,
                            fid="api_ip_header_bypass",
                            title=f"401/403 bypass via trusted header ({ip_hdr}: {ip_val}): {p.path}",
                            severity=Severity.HIGH.value,
                            endpoint=p.path,
                            classification="Spoofable Trust Header ACL Bypass",
                            methodology=f"active_trust_header_{ip_hdr}",
                            rfc_ref="OWASP WSTG-ATHZ-02",
                            extra={"header": ip_hdr, "value": ip_val, "status": r.status_code},
                            poc=f"Replay `{fr.method} {fr.url}` with header `{ip_hdr}: {ip_val}`.",
                            notes="ACL trusted client-supplied forwarding, localhost Host, or Referer header.",
                        ))
                        break

            out.extend(_probe_scheme_and_hop_by_hop_bypass(client, ci, fr, p, base_hdrs))

            # 2f) Safe HTTP verb tampering & method override headers
            verb_hit = False
            for alt_verb in ("HEAD", "OPTIONS"):
                if alt_verb == fr.method.upper():
                    continue
                try:
                    r = client.request(alt_verb, fr.url, headers=base_hdrs, reason=f"verb_tamper:{alt_verb}")
                except Exception:
                    continue
                if r is not None and r.status_code == 200 and not _is_error_body(r.text or ""):
                    if not _is_soft_404(client, alt_verb, fr.url, base_hdrs, r, "path"):
                        out.append(_bypass_finding(
                            ci,
                            fid="api_verb_tampering_bypass",
                            title=f"HTTP verb tampering ({alt_verb}) bypassed {fr.status} on {p.path}",
                            severity=Severity.MEDIUM.value,
                            endpoint=p.path,
                            classification="HTTP Verb Tampering ACL Bypass",
                            methodology=f"active_verb_tamper_{alt_verb}",
                            rfc_ref="OWASP WSTG-ATHZ-02",
                            extra={"original_status": fr.status, "verb": alt_verb, "status": r.status_code},
                            poc=f"Replay `{alt_verb} {fr.url}` with same headers.",
                            notes="Authorization rule is bound only to specific HTTP verbs.",
                        ))
                        verb_hit = True
                        break
            if not verb_hit:
                for ov_hdr, ov_val in _VERB_OVERRIDE_HEADERS:
                    h = dict(base_hdrs)
                    h[ov_hdr] = ov_val
                    try:
                        r = client.request(fr.method, fr.url, headers=h, reason=f"verb_override:{ov_hdr}")
                    except Exception:
                        continue
                    if r is not None and r.status_code == 200 and not _is_error_body(r.text or ""):
                        if not _is_soft_404(client, fr.method, fr.url, base_hdrs, r, "header"):
                            out.append(_bypass_finding(
                                ci,
                                fid="api_verb_override_bypass",
                                title=f"Method override header ({ov_hdr}: {ov_val}) bypassed {fr.status} on {p.path}",
                                severity=Severity.HIGH.value,
                                endpoint=p.path,
                                classification="Method Override ACL Bypass",
                                methodology=f"active_verb_override_{ov_hdr}",
                                rfc_ref="OWASP WSTG-ATHZ-02",
                                extra={"header": ov_hdr, "value": ov_val, "status": r.status_code},
                                poc=f"Replay `{fr.method} {fr.url}` with `{ov_hdr}: {ov_val}`.",
                                notes="Application accepted method-override header to bypass ACL.",
                            ))
                            break

            if len(seen) >= 24:
                break
    finally:
        client.close()
    return out
