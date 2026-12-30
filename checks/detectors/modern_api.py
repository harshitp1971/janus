"""Modern API & Framework Surface detector (Next.js RSC/Server Actions, tRPC, gRPC-Web, SSE).

Passive (`detector_fn: passive`):
  - Identifies Next.js `Next-Action` Server Actions, `text/x-component` (`?_rsc=`),
    `__NEXT_DATA__` sensitive PII/token props, tRPC (`/api/trpc/`), gRPC/gRPC-Web
    (`application/grpc*`), and Server-Sent Events (`text/event-stream`) surfaces.
Active (`detector_fn: active`, scope-gated via SafeClient):
  - Safely tests unauthenticated / cross-origin replay of captured Next.js Server Actions,
    `?_rsc=1` RSC flight payload disclosure, SSE unauthenticated streams, gRPC-Web routes,
    and tRPC endpoints against baseline & negative controls.
"""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from checks.base import CheckInput
from checks.common import build_evidence, clean_req_headers, collect_flows, hdr_map, make_finding, responses_near_identical
from core.http import SafeClient
from core.models import Confidence, Finding, Severity
from engine.diff import _is_error_body, compare_three_way
from engine.replay import replay

_TRPC_RE = re.compile(r"(?i)/api/trpc/|/trpc/")
_GRPC_CT_RE = re.compile(r"(?i)application/grpc(?:-web(?:-text)?)?")
_SSE_CT_RE = re.compile(r"(?i)text/event-stream")
_NEXT_DATA_RE = re.compile(r'<script[^>]+id="__NEXT_DATA__"[^>]*>(.*?)</script>', re.I | re.S)
_SENSITIVE_NEXT_KEYS = frozenset({"email", "password", "password_hash", "secret", "api_key", "token", "access_token", "ssn", "role", "is_admin"})
_DESTRUCTIVE_RE = re.compile(r"(?i)/(?:delete|remove|destroy|logout|signout|pay|transfer)")


def _mod_finding(
    ci: CheckInput,
    *,
    fid: str,
    title: str,
    severity: str,
    confidence: str,
    endpoint: str,
    classification: str,
    methodology: str,
    remediation: str,
    extra: dict[str, Any] | None = None,
    poc: str = "",
) -> Finding:
    ev = build_evidence(
        classification=classification,
        methodology=methodology,
        target=endpoint,
        remediation=remediation,
        extra=extra,
    )
    return make_finding(
        ci.signature,
        fid=fid,
        title=title,
        category="modern-api",
        severity=severity,
        confidence=confidence,
        endpoint=endpoint,
        default_ref="OWASP API Security / Next.js & Streaming Hardening",
        evidence=ev,
        poc=poc,
    )


def _walk_sensitive(obj: Any, out: list[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in _SENSITIVE_NEXT_KEYS and v not in (None, "", False):
                out.append(str(k))
            _walk_sensitive(v, out)
    elif isinstance(obj, list):
        for item in obj[:10]:
            _walk_sensitive(item, out)


def run_passive(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for fr in collect_flows(ci):
        ep = (fr.path or "").split("?")[0]
        reqh = hdr_map(fr.req_headers)
        resph = hdr_map(fr.resp_headers)
        req_ct = reqh.get("content-type", "")
        resp_ct = resph.get("content-type", "")
        body = fr.resp_body or ""

        if reqh.get("next-action") and ("next_action", ep) not in seen:
            seen.add(("next_action", ep))
            out.append(_mod_finding(
                ci,
                fid="modern_api_nextjs_server_action_surface",
                title=f"Next.js Server Action (`Next-Action`) observed at {ep}",
                severity=Severity.INFO.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                classification="Next.js Server Action Surface",
                methodology="passive_next_action_header_audit",
                remediation="Verify authentication, authorization, and Origin/CSRF validation inside every Next.js Server Action.",
                extra={"next_action": reqh.get("next-action", "")[:32], "status": fr.status},
            ))

        m_nd = _NEXT_DATA_RE.search(body) if "__NEXT_DATA__" in body else None
        if m_nd and ("next_data", ep) not in seen:
            try:
                nd_obj = json.loads(m_nd.group(1))
            except Exception:
                nd_obj = None
            sens: list[str] = []
            if nd_obj is not None:
                _walk_sensitive(nd_obj, sens)
            if sens:
                seen.add(("next_data", ep))
                out.append(_mod_finding(
                    ci,
                    fid="modern_api_next_data_sensitive_props",
                    title=f"Next.js `__NEXT_DATA__` serializes sensitive props ({', '.join(sorted(set(sens))[:4])}) at {ep}",
                    severity=Severity.MEDIUM.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    classification="Next.js SSR Hydration Sensitive Prop Leakage",
                    methodology="passive_next_data_prop_audit",
                    remediation="Filter server-side props (`getServerSideProps` / RSC props) before serialization so internal/PII fields never reach client HTML.",
                    extra={"sensitive_keys": sorted(set(sens))[:10], "status": fr.status},
                ))

        if (_GRPC_CT_RE.search(req_ct) or _GRPC_CT_RE.search(resp_ct)) and ("grpc", ep) not in seen:
            seen.add(("grpc", ep))
            out.append(_mod_finding(
                ci,
                fid="modern_api_grpc_surface",
                title=f"gRPC / gRPC-Web service endpoint observed at {ep}",
                severity=Severity.INFO.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                classification="gRPC / gRPC-Web API Surface",
                methodology="passive_grpc_content_type_audit",
                remediation="Enforce per-RPC authentication/authorization interceptors and disable production gRPC reflection.",
                extra={"content_type": req_ct or resp_ct, "status": fr.status},
            ))

        if _SSE_CT_RE.search(resp_ct) and ("sse", ep) not in seen:
            seen.add(("sse", ep))
            out.append(_mod_finding(
                ci,
                fid="modern_api_sse_stream_surface",
                title=f"Server-Sent Events (SSE) stream observed at {ep}",
                severity=Severity.INFO.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                classification="Server-Sent Events Streaming Surface",
                methodology="passive_sse_content_type_audit",
                remediation="Authenticate SSE handshake requests and scope streamed events strictly to the authenticated principal.",
                extra={"content_type": resp_ct, "status": fr.status},
            ))

        if _TRPC_RE.search(ep) and ("trpc", ep) not in seen:
            seen.add(("trpc", ep))
            out.append(_mod_finding(
                ci,
                fid="modern_api_trpc_surface",
                title=f"tRPC procedure/batch endpoint observed at {ep}",
                severity=Severity.INFO.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                classification="tRPC Procedure Endpoint Surface",
                methodology="passive_trpc_route_audit",
                remediation="Use `protectedProcedure` middleware for authenticated tRPC routes and limit batch sizes.",
                extra={"method": fr.method, "status": fr.status},
            ))
    return out


def run_active(ci: CheckInput) -> list[Finding]:
    flows = collect_flows(ci)
    if not flows:
        return []
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    client = SafeClient(ci.ctx)
    ident_a = (ci.identities or {}).get("A")
    ident_b = (ci.identities or {}).get("B")
    markers_a = [
        str(m) for m in (
            [getattr(ident_a, "email", None), getattr(ident_a, "user_id", None)]
            + list(getattr(ident_a, "emails", []) or [])
        )
        if m and len(str(m)) >= 4
    ] if ident_a else []

    try:
        for fr in flows:
            ep = (fr.path or "").split("?")[0]
            if _DESTRUCTIVE_RE.search(ep):
                continue
            reqh = hdr_map(fr.req_headers)
            resph = hdr_map(fr.resp_headers)
            has_auth = bool(reqh.get("authorization") or reqh.get("cookie"))
            unauth_hdrs = clean_req_headers(fr.req_headers, strip_auth=True)

            # 1) Next.js Server Action unauthenticated / cross-origin replay
            if reqh.get("next-action") and fr.method.upper() == "POST" and has_auth and ("next_action", ep) not in seen:
                seen.add(("next_action", ep))
                evil_hdrs = dict(unauth_hdrs)
                evil_hdrs["Origin"] = "https://evil-action.example"
                try:
                    ru = client.request("POST", fr.url, headers=evil_hdrs, content=(fr.req_body or "").encode(), reason="modern_api:next_action_unauth")
                except Exception:
                    ru = None
                if ru is not None and ru.status_code in (200, 201) and not _is_error_body(ru.text or ""):
                    out.append(_mod_finding(
                        ci,
                        fid="modern_api_nextjs_server_action_unauth",
                        title=f"Next.js Server Action executed without auth/Origin validation at {ep}",
                        severity=Severity.HIGH.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        classification="Unauthenticated / Cross-Origin Next.js Server Action",
                        methodology="active_nextjs_server_action_unauth_replay",
                        remediation="Enforce server-side session checks inside every `use server` action and validate `Origin` against allowed hosts.",
                        extra={"probe_url": fr.url, "status": ru.status_code, "next_action": reqh.get("next-action", "")[:32]},
                        poc=f"POST `{ep}` with `Next-Action` header and stripped Cookie/Authorization returned HTTP {ru.status_code}.",
                    ))

            # 2) Next.js RSC (`?_rsc=1` / `RSC: 1`) unauthenticated flight payload leak
            is_next = bool("__NEXT_DATA__" in (fr.resp_body or "") or "_next" in (fr.resp_body or "") or reqh.get("rsc") or "text/x-component" in resph.get("content-type", ""))
            if is_next and fr.method.upper() == "GET" and has_auth and ("rsc", ep) not in seen:
                seen.add(("rsc", ep))
                p = urlparse(fr.url)
                qs = parse_qsl(p.query, keep_blank_values=True)
                rsc_url = urlunparse(p._replace(query=urlencode(qs + [("__rsc", "1"), ("_rsc", "ar7k9z")])))
                ctrl_url = urlunparse(p._replace(path="/__ar_nonexistent_rsc_ctrl__", query=""))
                rsc_hdrs = dict(unauth_hdrs)
                rsc_hdrs["RSC"] = "1"
                try:
                    r_ctrl = client.get(ctrl_url, headers=rsc_hdrs, reason="modern_api:rsc_ctrl")
                    r_rsc = client.get(rsc_url, headers=rsc_hdrs, reason="modern_api:rsc_unauth")
                except Exception:
                    r_ctrl, r_rsc = None, None
                if (
                    r_rsc is not None
                    and r_rsc.status_code == 200
                    and not _is_error_body(r_rsc.text or "")
                    and not responses_near_identical(r_rsc, r_ctrl)
                ):
                    r_ct = hdr_map(r_rsc.headers).get("content-type", "").lower()
                    r_txt = r_rsc.text or ""
                    marker_hit = any(m.lower() in r_txt.lower() for m in markers_a)
                    if "text/x-component" in r_ct or marker_hit:
                        out.append(_mod_finding(
                            ci,
                            fid="modern_api_nextjs_rsc_unauth_leak",
                            title=f"Next.js RSC flight payload (`_rsc`) leaked authenticated data without auth at {ep}",
                            severity=Severity.HIGH.value,
                            confidence=Confidence.HIGH.value,
                            endpoint=ep,
                            classification="Next.js React Server Component Auth Bypass / Flight Data Leak",
                            methodology="active_nextjs_rsc_unauth_probe",
                            remediation="Perform session authentication in every Server Component / layout data loader, not solely in client middleware.",
                            extra={"probe_url": rsc_url, "status": r_rsc.status_code, "ctrl_status": getattr(r_ctrl, "status_code", None), "rsc_ct": r_ct},
                            poc=rsc_url,
                        ))

            # 3) SSE / gRPC-Web / tRPC unauthenticated & cross-user checks
            is_sse = bool(_SSE_CT_RE.search(resph.get("content-type", "")))
            is_grpc = bool(_GRPC_CT_RE.search(reqh.get("content-type", "")) or _GRPC_CT_RE.search(resph.get("content-type", "")))
            is_trpc = bool(_TRPC_RE.search(ep))
            kind = "sse" if is_sse else ("grpc" if is_grpc else ("trpc" if is_trpc else ""))
            if kind and has_auth and fr.status == 200 and (kind, ep) not in seen:
                seen.add((kind, ep))
                try:
                    ru = client.request(
                        fr.method.upper(),
                        fr.url,
                        headers=unauth_hdrs,
                        content=(fr.req_body or "").encode() if fr.req_body else None,
                        reason=f"modern_api:{kind}_unauth",
                    )
                except Exception:
                    ru = None
                if ru is not None and ru.status_code == 200 and not _is_error_body(ru.text or "") and (ru.text or "").strip():
                    fid = f"modern_api_{kind}_unauth_access"
                    out.append(_mod_finding(
                        ci,
                        fid=fid,
                        title=f"{kind.upper()} endpoint accessible without authentication at {ep}",
                        severity=Severity.HIGH.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        classification=f"Unauthenticated {kind.upper()} Access",
                        methodology=f"active_{kind}_unauth_replay",
                        remediation=f"Enforce authentication on every {kind.upper()} handler before returning stream or procedure data.",
                        extra={"probe_url": fr.url, "status": ru.status_code, "kind": kind},
                        poc=f"{fr.method.upper()} `{ep}` without Cookie/Authorization returned HTTP 200.",
                    ))
                elif ident_b is not None and markers_a:
                    a_own = replay(ci.ctx, fr, as_identity=ident_a, reason=f"modern_api:{kind}_a")
                    b_as_a = replay(ci.ctx, fr, as_identity=ident_b, reason=f"modern_api:{kind}_b")
                    d = compare_three_way(a_own, None, b_as_a, markers_a, [])
                    if d.verdict == "match":
                        out.append(_mod_finding(
                            ci,
                            fid=f"modern_api_{kind}_ab_bola",
                            title=f"{kind.upper()} cross-user authorization bypass (User B received User A data) at {ep}",
                            severity=Severity.HIGH.value,
                            confidence=Confidence.HIGH.value,
                            endpoint=ep,
                            classification=f"Cross-User {kind.upper()} BOLA",
                            methodology=f"active_{kind}_three_way_replay",
                            remediation=f"Authorize object/stream ownership per authenticated user inside {kind.upper()} resolvers.",
                            extra={"probe_url": fr.url, "shared_markers": d.shared_markers, "status": getattr(b_as_a, "status_code", 200)},
                        ))
    finally:
        client.close()
    return out


def run(ci: CheckInput) -> list[Finding]:
    if (ci.signature.get("detector_fn") or "").lower() == "active":
        return run_active(ci)
    return run_passive(ci)

