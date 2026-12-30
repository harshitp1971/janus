"""Adaptive Multi-Wave Recon Agent — reasons across orthogonal recon vectors.

Unlike static scripts, this engine inspects Wave-1 signals (captured traffic,
tech banners, frameworks, JS bundles, OpenAPI/OIDC specs, and JSON responses)
and dynamically compiles + tests recon hypotheses with soft-404 suppression,
keeping an auditable `recon_trace.json` log.

Zero HTTP requests are sent when `passive=True` (passive mining still runs,
and active hypotheses are logged cleanly as `passive_deferred`).
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Optional
from urllib.parse import parse_qsl, urljoin, urlparse

from core.config import RunContext
from core.http import SafeClient
from core.models import Confidence, FlowRecord, dump_json
from recon import spec_discovery

_PRIV_KEY_RE = re.compile(
    r"(?i)^(role|roles|is_?admin|admin|superuser|permissions?|scopes?|plan|tier|"
    r"credits?|balance|verified|email_?verified|org_?id|tenant_?id|owner_?id|user_?id|"
    r"api_?key|secret|password_?hash|ssn|token)$"
)
_VERSION_SEG_RE = re.compile(r"(/api)?(/v([1-9]\d*))(/[^\s?#]+)")
_NEXT_ROUTE_RE = re.compile(r"""["'](/[a-zA-Z0-9_\-\[\]/]+)["']""")

_STACK_PROBES: dict[str, list[tuple[str, str, str]]] = {
    # (path, validation_mode, tag)
    "spring_boot": [
        ("/actuator", "json_or_actuator", "admin"),
        ("/actuator/health", "json", "admin"),
        ("/actuator/mappings", "json", "admin"),
        ("/actuator/env", "json", "admin"),
        ("/v3/api-docs/swagger-config", "json", "openapi"),
    ],
    "java_spring": [
        ("/actuator/health", "json", "admin"),
        ("/actuator/mappings", "json", "admin"),
    ],
    "uvicorn_fastapi": [
        ("/docs", "swagger_html", "openapi"),
        ("/redoc", "redoc_html", "openapi"),
        ("/openapi.yaml", "yaml_openapi", "openapi"),
    ],
    "werkzeug_flask": [
        ("/_debug", "non_soft404", "admin"),
        ("/metrics", "prometheus_or_json", "admin"),
    ],
    "express": [
        ("/api/health", "json", "admin"),
        ("/metrics", "prometheus_or_json", "admin"),
        ("/api-docs", "swagger_html", "openapi"),
    ],
    "graphql": [
        ("/graphql", "graphql", "graphql"),
        ("/api/graphql", "graphql", "graphql"),
        ("/v1/graphql", "graphql", "graphql"),
        ("/playground", "graphql_ui", "graphql"),
    ],
    "oauth2_oidc": [
        ("/.well-known/webfinger", "json", "oauth"),
        ("/oauth/jwks", "json_keys", "oauth"),
    ],
    "saml": [
        ("/saml/metadata", "xml_saml", "auth"),
        ("/FederationMetadata/2007-06/FederationMetadata.xml", "xml_saml", "auth"),
    ],
    "wordpress": [
        ("/wp-json/wp/v2/users", "json", "auth"),
    ],
}

_HYGIENE_PROBES: list[tuple[str, str, str]] = [
    ("/.git/HEAD", "git_head", "admin"),
    ("/.env", "dotenv", "admin"),
    ("/config.json", "json_dict", "admin"),
    ("/runtime-config.json", "json_dict", "admin"),
]


@dataclass
class ReconHypothesis:
    wave: int
    vector: str
    hypothesis: str
    targets: list[str]
    verdict: str               # "confirmed" | "no_signal" | "passive_deferred" | "skipped"
    discovered_count: int = 0
    details: dict[str, Any] = field(default_factory=dict)


def _flatten_json_keys(obj: Any, depth: int = 0) -> set[str]:
    keys: set[str] = set()
    if depth > 4:
        return keys
    if isinstance(obj, dict):
        for k, v in obj.items():
            ks = str(k)
            keys.add(ks)
            keys.update(_flatten_json_keys(v, depth + 1))
    elif isinstance(obj, list):
        for item in obj[:5]:
            keys.update(_flatten_json_keys(item, depth + 1))
    return keys


def _mine_response_schemas(
    flows: list[FlowRecord],
    endpoints: list[dict[str, Any]] | list[Any],
    crawl_res: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Passively inspect JSON responses, HTML forms, and auth presence across captured traffic."""
    response_keys: set[str] = set()
    privileged_candidates: set[str] = set()
    unauthenticated_apis: list[str] = []
    seen_unauth: set[str] = set()
    param_counts: dict[str, int] = {}

    for fr in flows:
        ep = (fr.path or "").split("?", 1)[0]
        reqh = {k.lower(): v for k, v in (fr.req_headers or {}).items()}
        has_auth = bool(reqh.get("cookie") or reqh.get("authorization") or reqh.get("x-api-key"))
        body = (fr.resp_body or "").strip()
        if (fr.status or 0) in (200, 201) and body.startswith(("{", "[")):
            try:
                parsed = json.loads(body)
                fkeys = _flatten_json_keys(parsed)
                response_keys.update(fkeys)
                for k in fkeys:
                    if _PRIV_KEY_RE.match(k):
                        privileged_candidates.add(k)
            except Exception:
                pass
            if not has_auth and ep and ep not in seen_unauth and ("/api" in ep or "/graphql" in ep):
                seen_unauth.add(ep)
                unauthenticated_apis.append(f"{fr.method.upper()} {ep}")

        for k, _ in parse_qsl(urlparse(fr.url or "").query, keep_blank_values=True):
            if k:
                param_counts[k] = param_counts.get(k, 0) + 1

    for ep in endpoints or []:
        qp = ep.get("query_params", []) if isinstance(ep, dict) else getattr(ep, "query_params", [])
        bp = ep.get("body_params", []) if isinstance(ep, dict) else getattr(ep, "body_params", [])
        for p in (qp or []) + (bp or []):
            param_counts[str(p)] = param_counts.get(str(p), 0) + 1
            if _PRIV_KEY_RE.match(str(p)):
                privileged_candidates.add(str(p))

    hidden_form_params = list((crawl_res or {}).get("hidden_inputs") or [])
    for fp in (crawl_res or {}).get("form_params") or []:
        param_counts[str(fp)] = param_counts.get(str(fp), 0) + 1

    cross_surface_params = sorted(k for k, cnt in param_counts.items() if cnt >= 2)[:30]
    return {
        "response_keys": sorted(response_keys)[:80],
        "privileged_field_candidates": sorted(privileged_candidates)[:25],
        "hidden_form_params": hidden_form_params[:25],
        "unauthenticated_apis": unauthenticated_apis[:20],
        "cross_surface_params": cross_surface_params,
    }


def _derive_version_shadows(endpoints: list[Any], root_base: str) -> list[tuple[str, str]]:
    """Reason sibling API versions (`/api/v2/users` -> `/api/v1/users`) up to 6 targets."""
    if not root_base:
        return []
    existing_paths = {
        (ep.get("url_template", "") if isinstance(ep, dict) else getattr(ep, "url_template", "")).lower()
        for ep in (endpoints or [])
    }
    candidates: list[tuple[str, str]] = []
    seen: set[str] = set()
    for ep in endpoints or []:
        tmpl = ep.get("url_template", "") if isinstance(ep, dict) else getattr(ep, "url_template", "")
        if not tmpl or "{" in tmpl:
            continue
        m = _VERSION_SEG_RE.search(tmpl)
        if not m:
            continue
        api_prefix = m.group(1) or ""
        cur_ver = int(m.group(3))
        rest = m.group(4)
        alt_versions = [v for v in (cur_ver - 1, cur_ver + 1, 1) if v >= 1 and v != cur_ver]
        for alt_v in alt_versions[:2]:
            cand_path = f"{api_prefix}/v{alt_v}{rest}"
            if cand_path.lower() not in existing_paths and cand_path not in seen:
                seen.add(cand_path)
                candidates.append((cand_path, urljoin(root_base.rstrip("/") + "/", cand_path.lstrip("/"))))
            if len(candidates) >= 6:
                return candidates
    return candidates


def _validate_stack_probe_response(resp, mode: str, soft404: tuple[int, int, str] | None) -> bool:
    if spec_discovery._looks_soft_404(resp, soft404):
        return False
    if resp.status_code not in (200, 201, 401, 403):
        return False
    txt = (resp.text or "").strip()
    ct = (resp.headers.get("content-type") or "").lower()
    if mode == "git_head":
        return resp.status_code == 200 and "ref: refs/" in txt[:200]
    if mode == "dotenv":
        return resp.status_code == 200 and bool(re.search(r"(?m)^[A-Z0-9_]{3,}=\S+", txt[:2000]))
    if mode == "json_dict":
        return resp.status_code == 200 and txt.startswith("{")
    if mode == "json_keys":
        return resp.status_code == 200 and txt.startswith("{") and '"keys"' in txt
    if mode == "json":
        return resp.status_code == 200 and ("json" in ct or txt.startswith(("{", "[")))
    if mode == "json_or_actuator":
        return resp.status_code in (200, 401, 403) and ("_links" in txt or "actuator" in txt.lower() or "json" in ct)
    if mode == "swagger_html":
        return resp.status_code == 200 and ("swagger" in txt.lower() or "openapi" in txt.lower())
    if mode == "redoc_html":
        return resp.status_code == 200 and "redoc" in txt.lower()
    if mode == "yaml_openapi":
        return resp.status_code == 200 and ("openapi:" in txt[:400].lower() or "swagger:" in txt[:400].lower())
    if mode == "prometheus_or_json":
        return resp.status_code == 200 and ("# TYPE " in txt or txt.startswith("{"))
    if mode == "xml_saml":
        return resp.status_code == 200 and ("EntityDescriptor" in txt or "IDPSSODescriptor" in txt)
    if mode == "graphql":
        return resp.status_code in (200, 400) and ("graphql" in txt.lower() or "__typename" in txt or '"errors"' in txt or '"data"' in txt)
    if mode == "graphql_ui":
        return resp.status_code == 200 and ("graphiql" in txt.lower() or "playground" in txt.lower())
    return resp.status_code == 200


def run(
    ctx: RunContext,
    root_base: str,
    *,
    captured_flows: list[FlowRecord],
    endpoints: list[Any],
    tech_profile: dict[str, Any],
    js_analysis: dict[str, Any],
    crawl_res: dict[str, Any] | None = None,
    discovered_specs: dict[str, Any] | None = None,
    passive: bool = False,
    llm=None,
) -> dict[str, Any]:
    """Run iterative multi-wave adaptive recon reasoning and persist `recon_trace.json`."""
    steps: list[ReconHypothesis] = []
    discovered_routes: list[dict[str, Any]] = []
    extra_js_urls: list[str] = []
    shadow_routes: list[str] = []
    hidden_methods: list[dict[str, Any]] = []
    graphql_confirmed: list[str] = []

    rcfg = ctx.settings.get("recon", {})
    enabled = bool(rcfg.get("enable_adaptive_agent", True))
    max_probes = int(rcfg.get("max_agent_probes", 24))

    # ── Wave 1 (Passive Reasoning): Schema keys, privilege fields, unauth APIs, cross-surface params ──
    schema_intel = _mine_response_schemas(captured_flows, endpoints, crawl_res=crawl_res)
    steps.append(ReconHypothesis(
        wave=1,
        vector="response_schema_mining",
        hypothesis="Mine captured API responses & HTML forms for privileged mass-assignment fields and unauth APIs",
        targets=[f"flows:{len(captured_flows)}", f"endpoints:{len(endpoints)}"],
        verdict="confirmed" if (schema_intel["privileged_field_candidates"] or schema_intel["unauthenticated_apis"] or schema_intel["response_keys"]) else "no_signal",
        discovered_count=len(schema_intel["privileged_field_candidates"]) + len(schema_intel["unauthenticated_apis"]),
        details={
            "privileged_fields": schema_intel["privileged_field_candidates"][:10],
            "unauth_apis": schema_intel["unauthenticated_apis"][:6],
            "hidden_form_params": schema_intel["hidden_form_params"][:10],
        },
    ))

    # Plan Wave-2 active hypotheses cleanly
    technologies = set(tech_profile.get("technologies") or [])
    auth_schemes = set(tech_profile.get("auth_schemes") or [])
    nextjs_info = tech_profile.get("nextjs_build") or {}
    version_shadows = _derive_version_shadows(endpoints, root_base)

    # Identify top existing /api/ endpoints for OPTIONS HTTP method discovery
    seen_opts: set[str] = set()
    options_targets: list[str] = []
    if root_base:
        for ep in endpoints or []:
            tmpl = ep.get("url_template", "") if isinstance(ep, dict) else getattr(ep, "url_template", "")
            sv = ep.get("seen_values", {}) if isinstance(ep, dict) else getattr(ep, "seen_values", {})
            ex = (sv or {}).get("example") or ""
            m = (ep.get("method", "GET") if isinstance(ep, dict) else getattr(ep, "method", "GET")).upper()
            if m == "GET" and "/api" in tmpl.lower() and "{" not in tmpl:
                full = ex if ex.startswith("http") else urljoin(root_base.rstrip("/") + "/", tmpl.lstrip("/"))
                clean = full.split("?", 1)[0]
                if clean not in seen_opts and ctx.scope.allowed(clean):
                    seen_opts.add(clean)
                    options_targets.append(clean)
                if len(options_targets) >= 5:
                    break

    # Stack probe candidates based on fingerprinted stack + baseline leaks
    existing_paths = {
        (ep.get("url_template", "") if isinstance(ep, dict) else getattr(ep, "url_template", "")).lower()
        for ep in endpoints or []
    }
    stack_probes: list[tuple[str, str, str, str]] = []  # (stack_name, path, mode, tag)
    for key in sorted(technologies | auth_schemes):
        for p, mode, tag in _STACK_PROBES.get(key, []):
            if p.lower() not in existing_paths:
                stack_probes.append((key, p, mode, tag))
    for p, mode, tag in _HYGIENE_PROBES:
        if p.lower() not in existing_paths:
            stack_probes.append(("config_hygiene", p, mode, tag))

    if passive or not enabled or not root_base or not ctx.scope.allowed(root_base):
        if nextjs_info.get("buildId"):
            steps.append(ReconHypothesis(
                wave=2, vector="nextjs_manifest",
                hypothesis=f"Next.js buildId={nextjs_info['buildId']} detected — defer _buildManifest.js fetch in passive mode",
                targets=[f"/_next/static/{nextjs_info['buildId']}/_buildManifest.js"],
                verdict="passive_deferred",
            ))
        if version_shadows:
            steps.append(ReconHypothesis(
                wave=2, vector="api_version_shadow",
                hypothesis="Versioned API routes observed — defer sibling version probing in passive mode",
                targets=[p for p, _ in version_shadows],
                verdict="passive_deferred",
            ))
        if stack_probes:
            steps.append(ReconHypothesis(
                wave=2, vector="tech_stack_probe",
                hypothesis="Stack-matched debug/spec/manifest paths ready for active probing",
                targets=[p for _, p, _, _ in stack_probes[:10]],
                verdict="passive_deferred",
            ))
        trace_path = os.path.join(ctx.run_dir, "recon_trace.json")
        dump_json(trace_path, [asdict(s) for s in steps])
        return {
            **schema_intel,
            "discovered_routes": discovered_routes,
            "extra_js_urls": extra_js_urls,
            "shadow_routes": shadow_routes,
            "hidden_methods": hidden_methods,
            "graphql_confirmed": graphql_confirmed,
            "hypotheses": [asdict(s) for s in steps],
        }

    # ── Wave 2 (Active Adaptive Probing via SafeClient, Soft-404 Guarded) ──
    client = SafeClient(ctx)
    probes_used = 0
    try:
        soft404 = spec_discovery._soft_404_probe(client, root_base)

        # Hypothesis A: Next.js Manifest Route Extraction
        if nextjs_info.get("buildId") and probes_used < max_probes:
            bid = nextjs_info["buildId"]
            man_url = f"{root_base.rstrip('/')}/_next/static/{bid}/_buildManifest.js"
            probes_used += 1
            try:
                rm = client.get(man_url, reason="recon_agent:nextjs_manifest")
            except Exception:
                rm = None
            nxt_found: list[str] = []
            if rm is not None and rm.status_code == 200 and not spec_discovery._looks_soft_404(rm, soft404):
                extra_js_urls.append(man_url)
                for m_rt in _NEXT_ROUTE_RE.finditer(rm.text or ""):
                    rt_path = m_rt.group(1)
                    if not rt_path.startswith("/_next") and rt_path not in nxt_found:
                        nxt_found.append(rt_path)
                        discovered_routes.append({
                            "method": "GET",
                            "url": urljoin(root_base.rstrip("/") + "/", rt_path.lstrip("/")),
                            "source": "recon_agent",
                            "tags": ["nextjs_route"],
                        })
            steps.append(ReconHypothesis(
                wave=2,
                vector="nextjs_manifest",
                hypothesis=f"Next.js buildId '{bid}' exposes route manifest listing SSR/client pages",
                targets=[man_url],
                verdict="confirmed" if nxt_found else "no_signal",
                discovered_count=len(nxt_found),
                details={"routes": nxt_found[:20]},
            ))

        # Hypothesis B: Tech-Stack Specific Hidden Docs, Actuators & Metadata
        stack_hits: list[str] = []
        stack_targets_tried: list[str] = []
        for stack_name, rel_p, mode, tag in stack_probes:
            if probes_used >= max_probes:
                break
            target_u = urljoin(root_base.rstrip("/") + "/", rel_p.lstrip("/"))
            if not ctx.scope.allowed(target_u):
                continue
            probes_used += 1
            stack_targets_tried.append(rel_p)
            try:
                if mode == "graphql":
                    r = (
                        client.post(
                            target_u,
                            headers={"Content-Type": "application/json"},
                            content=b'{"query":"{__typename}"}',
                            reason=f"recon_agent:{stack_name}:{rel_p}",
                        )
                        if hasattr(client, "post")
                        else client.request(
                            "POST", target_u,
                            headers={"Content-Type": "application/json"},
                            content=b'{"query":"{__typename}"}',
                            reason=f"recon_agent:{stack_name}:{rel_p}",
                        )
                    )
                else:
                    r = client.get(target_u, reason=f"recon_agent:{stack_name}:{rel_p}")
            except Exception:
                continue
            if _validate_stack_probe_response(r, mode, soft404):
                stack_hits.append(rel_p)
                if tag == "graphql":
                    graphql_confirmed.append(rel_p)
                discovered_routes.append({
                    "method": "POST" if mode == "graphql" else "GET",
                    "url": target_u,
                    "source": "recon_agent",
                    "status": r.status_code,
                    "tags": [tag, "stack_recon"],
                })
        if stack_targets_tried:
            steps.append(ReconHypothesis(
                wave=2,
                vector="tech_stack_probe",
                hypothesis=f"Probe stack-matched actuators, specs, GraphQL, and config exposures ({', '.join(sorted(technologies or {'hygiene'}))})",
                targets=stack_targets_tried[:12],
                verdict="confirmed" if stack_hits else "no_signal",
                discovered_count=len(stack_hits),
                details={"hits": stack_hits},
            ))

        # Hypothesis C: API Version Shadow Drift (v2 -> v1)
        if version_shadows:
            shadow_hits: list[str] = []
            for rel_p, full_u in version_shadows:
                if probes_used >= max_probes or not ctx.scope.allowed(full_u):
                    break
                probes_used += 1
                try:
                    rs = client.get(full_u, reason="recon_agent:api_shadow")
                except Exception:
                    continue
                if rs is not None and not spec_discovery._looks_soft_404(rs, soft404) and rs.status_code in (200, 401, 403):
                    shadow_hits.append(rel_p)
                    shadow_routes.append(rel_p)
                    discovered_routes.append({
                        "method": "GET",
                        "url": full_u,
                        "source": "recon_agent",
                        "status": rs.status_code,
                        "tags": ["shadow_api", "version_drift"],
                    })
            steps.append(ReconHypothesis(
                wave=2,
                vector="api_version_shadow",
                hypothesis="Versioned API routes may leave older unpatched shadow versions live (`/v1/` alongside `/v2/`)",
                targets=[p for p, _ in version_shadows],
                verdict="confirmed" if shadow_hits else "no_signal",
                discovered_count=len(shadow_hits),
                details={"shadow_hits": shadow_hits},
            ))

        # Hypothesis D: HTTP OPTIONS Undocumented Method Discovery
        if options_targets:
            opt_hits: list[dict[str, Any]] = []
            for full_u in options_targets:
                if probes_used >= max_probes:
                    break
                probes_used += 1
                try:
                    ro = client.request("OPTIONS", full_u, reason="recon_agent:options")
                except Exception:
                    continue
                if ro is None:
                    continue
                hdrs = {k.lower(): v for k, v in (ro.headers or {}).items()}
                raw_allow = hdrs.get("allow") or hdrs.get("access-control-allow-methods") or ""
                if not raw_allow:
                    continue
                verbs = [
                    v.strip().upper()
                    for v in raw_allow.split(",")
                    if v.strip().upper() in ("POST", "PUT", "PATCH", "DELETE")
                ]
                if verbs:
                    p_only = urlparse(full_u).path
                    opt_hits.append({"path": p_only, "methods": verbs})
                    hidden_methods.append({"path": p_only, "methods": verbs})
                    for mv in verbs:
                        discovered_routes.append({
                            "method": mv,
                            "url": full_u,
                            "source": "recon_agent",
                            "tags": ["hidden_method", "state_change"],
                        })
            steps.append(ReconHypothesis(
                wave=2,
                vector="options_verb_mining",
                hypothesis="Send OPTIONS on GET API endpoints to uncover undocumented PUT/PATCH/DELETE methods",
                targets=[urlparse(u).path for u in options_targets],
                verdict="confirmed" if opt_hits else "no_signal",
                discovered_count=sum(len(h["methods"]) for h in opt_hits),
                details={"discovered_methods": opt_hits},
            ))

        # Hypothesis E: Optional LLM Contextual Path Hypothesis Expansion
        if llm is not None and getattr(llm, "available", lambda: False)() and probes_used < max_probes:
            try:
                summary_ctx = {
                    "technologies": sorted(technologies),
                    "auth_schemes": sorted(auth_schemes),
                    "sample_paths": list(existing_paths)[:20],
                    "privileged_fields": schema_intel["privileged_field_candidates"][:10],
                }
                ai_res = llm.json(
                    "Suggest up to 5 high-value hidden API/admin/config relative paths (starting with '/') worth verifying safely based on this tech profile. Respond ONLY as JSON: {\"paths\": [\"/...\"], \"reason\": \"...\"}",
                    json.dumps(summary_ctx),
                    max_tokens=400,
                )
                llm_paths = [
                    str(p).strip()
                    for p in (ai_res or {}).get("paths", [])[:5]
                    if isinstance(p, str) and p.strip().startswith("/")
                ]
                llm_hits: list[str] = []
                for lp in llm_paths:
                    if probes_used >= max_probes or lp.lower() in existing_paths:
                        continue
                    fu = urljoin(root_base.rstrip("/") + "/", lp.lstrip("/"))
                    if not ctx.scope.allowed(fu):
                        continue
                    probes_used += 1
                    try:
                        rl = client.get(fu, reason="recon_agent:llm_hypothesis")
                    except Exception:
                        continue
                    if rl is not None and not spec_discovery._looks_soft_404(rl, soft404) and rl.status_code in (200, 401, 403):
                        llm_hits.append(lp)
                        discovered_routes.append({
                            "method": "GET",
                            "url": fu,
                            "source": "recon_agent",
                            "status": rl.status_code,
                            "tags": ["llm_hypothesis"],
                        })
                if llm_paths:
                    steps.append(ReconHypothesis(
                        wave=2,
                        vector="llm_hypothesis",
                        hypothesis=str((ai_res or {}).get("reason") or "LLM contextual path discovery"),
                        targets=llm_paths,
                        verdict="confirmed" if llm_hits else "no_signal",
                        discovered_count=len(llm_hits),
                        details={"hits": llm_hits},
                    ))
            except Exception:
                pass
    finally:
        client.close()

    trace_path = os.path.join(ctx.run_dir, "recon_trace.json")
    dump_json(trace_path, [asdict(s) for s in steps])
    return {
        **schema_intel,
        "discovered_routes": discovered_routes,
        "extra_js_urls": sorted(set(extra_js_urls)),
        "shadow_routes": shadow_routes,
        "hidden_methods": hidden_methods,
        "graphql_confirmed": graphql_confirmed,
        "hypotheses": [asdict(s) for s in steps],
    }

