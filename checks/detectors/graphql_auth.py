"""GraphQL authentication, introspection bypass, field-suggestion, alias/batching & BOLA detector.

Connects to recon (`ci.endpoints` + `attack_surface.json` `graphql_ops` + `js_analysis.json`),
uses strictly read-only/bounded diagnostic queries, and avoids DoS depth bombs or destructive mutations.
"""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import quote, urlparse

from checks.base import CheckInput
from checks.common import build_evidence, clean_req_headers, collect_flows, load_attack_surface, make_finding
from core.http import SafeClient
from core.models import Confidence, Finding, Severity
from engine.diff import _is_error_body, compare_three_way
from engine.replay import replay

GQL_PATH = re.compile(r"(?i)(/graphql|/api/graphql|/v\d+/graphql|/gql|/query)")
_SENSITIVE_SCHEMA_HINT_RE = re.compile(
    r"(?i)\b(deleteUser|setRole|makeAdmin|admin|passwordHash|secret|token|internal|privateKey|resetPassword|users|orders|invoices|updateRole)\b"
)
_DESTRUCTIVE_GQL_RE = re.compile(r"(?i)\b(delete|remove|destroy|drop|logout|signout|revoke|transfer|pay|checkout|purchase)\b")
_SUGGESTION_RE = re.compile(r"(?i)did you mean")


def _gql_finding(
    ci: CheckInput,
    *,
    fid: str,
    title: str,
    severity: str,
    confidence: str,
    endpoint: str,
    classification: str,
    methodology: str,
    default_ref: str = "OWASP API9 / GraphQL",
    extra: dict[str, Any] | None = None,
    poc: str = "",
    notes: str = "",
) -> Finding:
    ev = build_evidence(
        classification=classification,
        methodology=methodology,
        target=endpoint,
        remediation=(
            "Disable GraphQL introspection and field suggestions in production, enforce object/field-level authorization per resolver, enforce query depth/cost limits, disable arbitrary array/alias batching, and disallow GET queries for mutations."
        ),
        extra=extra,
    )
    return make_finding(
        ci.signature,
        fid=fid,
        title=title,
        category="graphql",
        severity=severity,
        confidence=confidence,
        endpoint=endpoint,
        default_ref=default_ref,
        evidence=ev,
        poc=poc,
        notes=notes,
    )


def _discover_graphql_targets(ci: CheckInput) -> tuple[list[tuple[str, dict[str, str]]], list[Any]]:
    """Collect candidate GraphQL URLs from flows, recon endpoints, and attack_surface.json."""
    candidates: list[tuple[str, dict[str, str]]] = []
    seen: set[str] = set()
    gql_flows: list[Any] = []

    for fr in collect_flows(ci):
        if GQL_PATH.search(fr.path or ""):
            gql_flows.append(fr)
            base = fr.url.split("?")[0]
            if base not in seen:
                seen.add(base)
                candidates.append((base, fr.req_headers))

    for ep in ci.endpoints or []:
        u = getattr(ep, "url_template", "") or (ep.get("url_template", "") if isinstance(ep, dict) else "")
        ex = (getattr(ep, "seen_values", {}) or {}).get("example", "") if not isinstance(ep, dict) else (ep.get("seen_values", {}) or {}).get("example", "")
        raw = ex or (ci.base_url.rstrip("/") + u if ci.base_url and u.startswith("/") else u)
        if raw and GQL_PATH.search(raw):
            base = raw.split("?")[0]
            if base not in seen:
                seen.add(base)
                candidates.append((base, {}))

    surface = load_attack_surface(ci)
    if not candidates and surface.get("graphql_ops") and ci.base_url:
        cand = ci.base_url.rstrip("/") + "/graphql"
        if cand not in seen:
            seen.add(cand)
            candidates.append((cand, {}))

    return candidates, gql_flows


def run(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    candidates, gql_flows = _discover_graphql_targets(ci)
    if not candidates:
        return out

    surface = load_attack_surface(ci)
    recon_ops = surface.get("graphql_ops") or []
    client = SafeClient(ci.ctx)

    try:
        for url, orig_hdrs in candidates[:5]:
            ep = urlparse(url).path or "/graphql"
            hdrs = clean_req_headers(orig_hdrs)
            hdrs["Content-Type"] = "application/json"

            # 1) Introspection enabled (POST JSON -> fallback GET -> fallback application/graphql)
            intro = {"query": "{__schema{types{name}}}"}
            intro_hit = False
            try:
                r = client.post(url, headers=hdrs, content=json.dumps(intro).encode(), reason="graphql:introspection")
            except Exception:
                r = None

            if r is not None and r.status_code == 200 and "__schema" in (r.text or ""):
                intro_hit = True
                sens = sorted(set(_SENSITIVE_SCHEMA_HINT_RE.findall(r.text or "")))[:10]
                out.append(_gql_finding(
                    ci,
                    fid="graphql_introspection",
                    title="GraphQL introspection enabled",
                    severity=Severity.MEDIUM.value if sens else Severity.LOW.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    classification="GraphQL Introspection Enabled",
                    methodology="active_post_introspection",
                    extra={"url": url, "sensitive_schema_hints": sens, "status": r.status_code},
                    poc=f"POST {url} {json.dumps(intro)}",
                    notes="Introspection exposes full schema (mutations/queries/auth types).",
                ))
            else:
                # 1b) Bypass check: GET ?query=... or POST Content-Type: application/graphql
                bypass_r = None
                bypass_via = ""
                if hasattr(client, "get"):
                    try:
                        q_url = f"{url}?query={quote('{__schema{types{name}}}')}"
                        rg = client.get(q_url, headers=clean_req_headers(orig_hdrs), reason="graphql:get_introspection")
                        if rg is not None and rg.status_code == 200 and "__schema" in (rg.text or ""):
                            bypass_r, bypass_via = rg, "GET query string"
                    except Exception:
                        pass
                if bypass_r is None:
                    try:
                        ag_hdrs = clean_req_headers(orig_hdrs)
                        ag_hdrs["Content-Type"] = "application/graphql"
                        ra = client.post(url, headers=ag_hdrs, content=b"{__schema{types{name}}}", reason="graphql:ct_graphql")
                        if ra is not None and ra.status_code == 200 and "__schema" in (ra.text or ""):
                            bypass_r, bypass_via = ra, "Content-Type: application/graphql"
                    except Exception:
                        pass
                if bypass_r is not None:
                    intro_hit = True
                    out.append(_gql_finding(
                        ci,
                        fid="graphql_introspection_bypass",
                        title=f"GraphQL introspection restriction bypassed via {bypass_via} ({ep})",
                        severity=Severity.MEDIUM.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        classification="GraphQL Introspection Filter Bypass",
                        methodology="active_introspection_content_type_or_get_bypass",
                        extra={"url": url, "bypass_via": bypass_via, "status": bypass_r.status_code},
                        notes="POST JSON introspection was blocked yet alternate GET/Content-Type succeeded.",
                    ))

            # 2) Field suggestion leakage ("Did you mean __typename?" when introspection blocked)
            if not intro_hit:
                try:
                    rs = client.post(url, headers=hdrs, content=json.dumps({"query": "{__typenam}"}).encode(), reason="graphql:field_suggest")
                except Exception:
                    rs = None
                if rs is not None and _SUGGESTION_RE.search(rs.text or ""):
                    out.append(_gql_finding(
                        ci,
                        fid="graphql_field_suggestions",
                        title=f"GraphQL field suggestion hints enabled ({ep})",
                        severity=Severity.LOW.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        classification="GraphQL Schema Inference via Field Suggestions",
                        methodology="active_typo_suggestion_probe",
                        extra={"url": url, "status": rs.status_code, "recon_ops_known": len(recon_ops)},
                        notes="Server returns 'Did you mean' schema suggestions enabling Clairvoyance-style field enumeration.",
                    ))

            # 3) Unauthenticated introspection or __typename execution
            unauth_hdrs = clean_req_headers(orig_hdrs, strip_auth=True)
            unauth_hdrs["Content-Type"] = "application/json"
            try:
                ru = client.post(url, headers=unauth_hdrs, content=json.dumps(intro).encode(), reason="graphql:unauth_introspection")
            except Exception:
                ru = None
            if ru is not None and ru.status_code == 200 and "__schema" in (ru.text or "") and not _is_error_body(ru.text or ""):
                out.append(_gql_finding(
                    ci,
                    fid="graphql_unauth",
                    title="GraphQL endpoint responds without authentication",
                    severity=Severity.MEDIUM.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    classification="Unauthenticated GraphQL Endpoint",
                    methodology="active_unauthenticated_graphql_probe",
                    extra={"url": url, "status": ru.status_code},
                    notes="Verify sensitive queries/mutations enforce authentication.",
                ))

            # 4) Array batching vs Alias amplification check
            batch = [{"query": "{__typename}"}, {"query": "{__typename}"}]
            try:
                rb = client.post(url, headers=hdrs, content=json.dumps(batch).encode(), reason="graphql:batching")
            except Exception:
                rb = None
            if rb is not None and rb.status_code == 200 and (rb.text or "").strip().startswith("["):
                out.append(_gql_finding(
                    ci,
                    fid="graphql_batching",
                    title="GraphQL query batching enabled (rate-limit bypass surface)",
                    severity=Severity.MEDIUM.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    classification="GraphQL Array Query Batching",
                    methodology="active_array_batch_probe",
                    default_ref="OWASP API4:2023",
                    extra={"url": url, "batch_response": True, "status": rb.status_code},
                    poc=f"POST {url} with JSON array of mutations.",
                    notes="Array batching lets attackers bundle many operations in one HTTP request.",
                ))
            else:
                alias_q = {"query": "{ a1:__typename a2:__typename a3:__typename }"}
                try:
                    ral = client.post(url, headers=hdrs, content=json.dumps(alias_q).encode(), reason="graphql:alias_batch")
                except Exception:
                    ral = None
                if ral is not None and ral.status_code == 200 and all(k in (ral.text or "") for k in ('"a1"', '"a2"', '"a3"')):
                    out.append(_gql_finding(
                        ci,
                        fid="graphql_alias_batching",
                        title=f"GraphQL multi-alias execution enabled without array batching ({ep})",
                        severity=Severity.LOW.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        classification="GraphQL Alias Amplification Surface",
                        methodology="active_alias_probe",
                        default_ref="OWASP API4:2023",
                        extra={"url": url, "aliases_executed": 3, "status": ral.status_code},
                        notes="Multiple aliased operations execute in one query without rate/cost throttling.",
                    ))

            # 5) GET CSRF surface on cookie-auth GraphQL endpoints
            has_cookie = "cookie" in {k.lower() for k in orig_hdrs}
            if has_cookie and hasattr(client, "get"):
                try:
                    get_url = f"{url}?query={quote('{__typename}')}"
                    rc = client.get(get_url, headers=clean_req_headers(orig_hdrs), reason="graphql:get_csrf")
                except Exception:
                    rc = None
                if rc is not None and rc.status_code == 200 and '"__typename"' in (rc.text or "") and not _is_error_body(rc.text or ""):
                    out.append(_gql_finding(
                        ci,
                        fid="graphql_get_csrf_surface",
                        title=f"Cookie-authenticated GraphQL accepts GET queries ({ep})",
                        severity=Severity.MEDIUM.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        classification="GraphQL GET Query CSRF Surface",
                        methodology="active_get_method_check",
                        extra={"url": get_url, "status": rc.status_code},
                        notes="Accepting GET queries alongside cookie auth bypasses JSON CORS/preflight CSRF protections.",
                    ))

            # 5b) Schema-driven sensitive query/mutation enumeration & arg-aware unauth/AB probe
            if intro_hit:
                full_q = {
                    "query": (
                        "{__schema{queryType{fields{name args{name type{name kind ofType{name kind}}}}}"
                        " mutationType{fields{name args{name type{name kind}}}}}}"
                    )
                }
                try:
                    rf_s = client.post(url, headers=hdrs, content=json.dumps(full_q).encode(), reason="graphql:schema_ops")
                except Exception:
                    rf_s = None
                if rf_s is not None and rf_s.status_code == 200 and "__schema" in (rf_s.text or ""):
                    try:
                        s_obj = json.loads(rf_s.text or "{}").get("data", {}).get("__schema", {})
                    except Exception:
                        s_obj = {}
                    q_fields = [f for f in ((s_obj.get("queryType") or {}).get("fields") or []) if isinstance(f, dict) and f.get("name")]
                    m_fields = [str(f.get("name", "")) for f in ((s_obj.get("mutationType") or {}).get("fields") or []) if isinstance(f, dict) and f.get("name")]
                    priv_muts = [m for m in m_fields if _SENSITIVE_SCHEMA_HINT_RE.search(m)][:8]
                    if priv_muts:
                        out.append(_gql_finding(
                            ci,
                            fid="graphql_sensitive_mutations_exposed",
                            title=f"GraphQL introspection exposes privileged/sensitive mutations ({', '.join(priv_muts[:4])})",
                            severity=Severity.HIGH.value,
                            confidence=Confidence.HIGH.value,
                            endpoint=ep,
                            classification="Privileged GraphQL Mutation Schema Exposure",
                            methodology="active_introspection_mutation_discovery",
                            extra={"url": url, "privileged_mutations": priv_muts, "query_fields_count": len(q_fields)},
                            notes="Verify resolver-level RBAC/BFLA on every discovered privileged mutation.",
                        ))

                    def _dummy_arg_val(arg_spec: dict[str, Any]) -> str:
                        tp = arg_spec.get("type") or {}
                        while isinstance(tp, dict) and tp.get("kind") in ("NON_NULL", "LIST") and tp.get("ofType"):
                            tp = tp["ofType"]
                        tname = str((tp or {}).get("name") or "String")
                        if tname == "Int":
                            return "1"
                        if tname == "Float":
                            return "1.0"
                        if tname == "Boolean":
                            return "true"
                        return '"1"'

                    def _build_schema_query(f_spec: dict[str, Any]) -> str:
                        fname = str(f_spec["name"])
                        args = [a for a in (f_spec.get("args") or []) if isinstance(a, dict) and a.get("name")]
                        if args:
                            arg_str = ", ".join(f"{a['name']}: {_dummy_arg_val(a)}" for a in args[:3])
                            return f"{{ {fname}({arg_str}) {{ __typename }} }}"
                        return f"{{ {fname} {{ __typename }} }}"

                    priv_q_specs = [qf for qf in q_fields if _SENSITIVE_SCHEMA_HINT_RE.search(str(qf.get("name", "")))][:4]
                    for q_spec in priv_q_specs:
                        pq = str(q_spec["name"])
                        q_body = _build_schema_query(q_spec)
                        try:
                            rq_u = client.post(
                                url,
                                headers=unauth_hdrs,
                                content=json.dumps({"query": q_body}).encode(),
                                reason=f"graphql:unauth_query:{pq}",
                            )
                        except Exception:
                            rq_u = None
                        if rq_u is not None and rq_u.status_code == 200 and '"data"' in (rq_u.text or "") and not _is_error_body(rq_u.text or ""):
                            if f'"{pq}":null' not in (rq_u.text or "").replace(" ", ""):
                                out.append(_gql_finding(
                                    ci,
                                    fid="graphql_unauth_sensitive_query",
                                    title=f"Sensitive GraphQL query `{pq}` returned data without authentication ({ep})",
                                    severity=Severity.HIGH.value,
                                    confidence=Confidence.HIGH.value,
                                    endpoint=ep,
                                    classification="Unauthenticated Sensitive GraphQL Query",
                                    methodology="active_schema_driven_unauth_query_probe",
                                    extra={"url": url, "query_field": pq, "query": q_body, "status": rq_u.status_code},
                                    poc=f"POST {url} {json.dumps({'query': q_body})}",
                                    notes="Introspected sensitive query returned non-null data cleanly without auth credentials.",
                                ))
                                break
                        # Schema-driven A/B BOLA check when unauth was blocked and User B exists
                        ident_a = (ci.identities or {}).get("A")
                        ident_b = (ci.identities or {}).get("B")
                        if ident_b is not None and (rq_u is None or rq_u.status_code in (401, 403) or _is_error_body(rq_u.text or "")):
                            b_hdrs = clean_req_headers(orig_hdrs, strip_auth=True)
                            b_hdrs["Content-Type"] = "application/json"
                            if getattr(ident_b, "cookies", None):
                                b_hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in ident_b.cookies.items())
                            if getattr(ident_b, "extra_auth_headers", None):
                                b_hdrs.update(ident_b.extra_auth_headers)
                            btoks = getattr(ident_b, "bearer_tokens", None) or []
                            btok = (getattr(ident_b, "tokens", None) or {}).get("access_token") or (btoks[0] if btoks else None)
                            if btok:
                                b_hdrs["Authorization"] = f"Bearer {btok}"
                            try:
                                rq_a = client.post(url, headers=hdrs, content=json.dumps({"query": q_body}).encode(), reason=f"graphql:schema_bola_a:{pq}")
                                rq_b = client.post(url, headers=b_hdrs, content=json.dumps({"query": q_body}).encode(), reason=f"graphql:schema_bola_b:{pq}")
                            except Exception:
                                rq_a, rq_b = None, None
                            a_marks = [m for m in [getattr(ident_a, "email", None), getattr(ident_a, "user_id", None)] if m]
                            if rq_b is not None and rq_b.status_code == 200 and '"data"' in (rq_b.text or "") and not _is_error_body(rq_b.text or ""):
                                if f'"{pq}":null' not in (rq_b.text or "").replace(" ", "") and a_marks and any(m in (rq_b.text or "") for m in a_marks):
                                    out.append(_gql_finding(
                                        ci,
                                        fid="graphql_schema_ab_bola",
                                        title=f"Schema-driven GraphQL query `{pq}` leaked User A data to User B ({ep})",
                                        severity=Severity.HIGH.value,
                                        confidence=Confidence.HIGH.value,
                                        endpoint=ep,
                                        classification="GraphQL Schema-Driven Cross-User BOLA",
                                        methodology="active_schema_driven_ab_query_probe",
                                        extra={"url": url, "query_field": pq, "query": q_body, "status": rq_b.status_code, "ctrl_status": getattr(rq_u, "status_code", None)},
                                    ))
                                    break

        # 6) Cross-user GraphQL BOLA/IDOR + Unauth Replay + Safe Mutation BOLA/BFLA
        ids = ci.identities or {}
        seen_gql_bola: set[tuple[str, str]] = set()
        for fr in gql_flows:
            body_l = (fr.req_body or "").lower()
            if fr.status != 200 or "__schema" in body_l or "__typename" in body_l:
                continue
            is_mutation = "mutation" in body_l
            if is_mutation and _DESTRUCTIVE_GQL_RE.search(body_l):
                continue
            ep_path = urlparse(fr.url).path

            # 6a) Unauthenticated replay when User A request required auth
            reqh_a = {k.lower() for k in (fr.req_headers or {})}
            if ("cookie" in reqh_a or "authorization" in reqh_a) and (fr.url, "unauth") not in seen_gql_bola:
                seen_gql_bola.add((fr.url, "unauth"))
                unauth_q_hdrs = clean_req_headers(fr.req_headers, strip_auth=True)
                try:
                    ru_op = client.post(
                        fr.url,
                        headers=unauth_q_hdrs,
                        content=(fr.req_body or "").encode(),
                        reason="graphql:unauth_op_replay",
                    )
                except Exception:
                    ru_op = None
                if (
                    ru_op is not None
                    and ru_op.status_code == 200
                    and '"data"' in (ru_op.text or "")
                    and not _is_error_body(ru_op.text or "")
                ):
                    out.append(_gql_finding(
                        ci,
                        fid="graphql_unauth_operation_access",
                        title=f"Authenticated GraphQL {'mutation' if is_mutation else 'query'} succeeded without credentials ({ep_path})",
                        severity=Severity.CRITICAL.value if is_mutation else Severity.HIGH.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep_path,
                        classification="Unauthenticated GraphQL Operation Execution",
                        methodology="active_unauth_operation_replay",
                        extra={"url": fr.url, "status": ru_op.status_code, "is_mutation": is_mutation},
                        notes="Stripping Cookie/Authorization headers still executed the captured GraphQL operation cleanly.",
                    ))

            # 6b) Cross-user BOLA/BFLA (User B replaying User A's query or safe mutation)
            if "B" in ids and (fr.url, "ab") not in seen_gql_bola:
                seen_gql_bola.add((fr.url, "ab"))
                a_own = replay(ci.ctx, fr, as_identity=ids.get("A"), reason="graphql:bola_a")
                b_as_a = replay(ci.ctx, fr, as_identity=ids["B"], reason="graphql:bola_b")
                a_markers = [m for m in [getattr(ids.get("A"), "email", None), getattr(ids.get("A"), "user_id", None)] if m]
                d = compare_three_way(a_own, None, b_as_a, a_markers, [])
                if d.verdict == "match" and b_as_a is not None and b_as_a.status_code == 200 and not _is_error_body(b_as_a.text or "") and (a_markers or is_mutation):
                    out.append(_gql_finding(
                        ci,
                        fid="graphql_mutation_bola_idor" if is_mutation else "graphql_bola_idor",
                        title=(
                            f"GraphQL Mutation BOLA/BFLA: User B replayed User A mutation ({ep_path})"
                            if is_mutation else
                            f"GraphQL BOLA/IDOR: User B accessed User A query data ({ep_path})"
                        ),
                        severity=Severity.CRITICAL.value if is_mutation else Severity.HIGH.value,
                        confidence=Confidence.MEDIUM.value,
                        endpoint=ep_path,
                        classification="GraphQL Mutation BOLA/BFLA" if is_mutation else "GraphQL Resolver Authorization Bypass (BOLA)",
                        methodology="active_three_way_graphql_replay",
                        extra={"shared_markers": d.shared_markers, "status": b_as_a.status_code, "is_mutation": is_mutation},
                        notes="Replaying User A's GraphQL operation as User B succeeded with matching response.",
                    ))
    finally:
        client.close()
    return out
