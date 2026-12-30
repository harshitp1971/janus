"""Pro-level Recon Orchestrator:
capture + spec discovery + wayback + soft-404 livecheck + crawler + deep JS/SourceMap + tech fingerprint
-> prioritized master_endpoints.json, js_analysis.json, and attack_surface.json.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlparse

from capture.flow_store import FlowStore
from core.config import RunContext
from core.models import Confidence, Endpoint, FlowRecord, dump_json
from recon import browser_crawl, fingerprint, js_analyze, js_crawl, livecheck, recon_agent, spec_discovery, subdomains, wayback

NUMERIC = re.compile(r"^\d+$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
HEXID_RE = re.compile(r"^[0-9a-f]{16,}$", re.I)
PREFIXED_ID_RE = re.compile(r"^[a-z]{2,5}_[A-Za-z0-9]{4,}$")
OPENAPI_PARAM_RE = re.compile(r"^\{([A-Za-z0-9_]+)\}$")

_IDOR_PARAM_HINT = re.compile(r"(?i)^(id|.*_id|uid|uuid|account|user|org|tenant|doc|file|order|profile)$")
_AUTH_PATH_RE = re.compile(r"(?i)(/login|/signin|/signup|/register|/forgot|/reset|/password|/verify|/mfa|/otp|/2fa|/session)")
_OAUTH_PATH_RE = re.compile(r"(?i)(/oauth|/authorize|/callback|/consent|/openid|/jwks|/par\b|/introspect|/device)")
_ADMIN_PATH_RE = re.compile(r"(?i)(/admin|/internal|/debug|/actuator|/swagger|/openapi|/api-docs|/metrics|/console)")
_UPLOAD_PATH_RE = re.compile(r"(?i)(/upload|/avatar|/import|/attachment|/media|/file|/receipt)")
_GRAPHQL_PATH_RE = re.compile(r"(?i)(/graphql|/gql)")
_REDIRECT_PARAM_HINT = re.compile(r"(?i)^(next|next_url|redirect|redirect_uri|redirect_url|redirect_to|return|returnto|return_to|returnurl|continue|dest|destination|go|goto|target|callback)$")
_SSRF_PARAM_HINT = re.compile(r"(?i)(url|uri|webhook|callback|fetch|proxy|dest|endpoint|jwks|avatar|image)$")
_INJECTION_PARAM_HINT = re.compile(r"(?i)^(q|query|search|filter|sort|order|dir|tpl|template|msg|name|title|comment|bio|where|cat)$")

_CONF_RANK = {
    Confidence.HIGH.value: 3,
    Confidence.MEDIUM.value: 2,
    Confidence.LOW.value: 1,
}
_SOURCE_WEIGHT = {
    "captured": 22,
    "openapi": 20,
    "wellknown": 18,
    "recon_agent": 17,
    "sourcemap": 15,
    "crawl": 12,
    "js": 12,
    "robots": 10,
    "sitemap": 8,
    "wayback": 5,
}


def _classify_id_segment(seg: str) -> tuple[str, str] | None:
    m_api = OPENAPI_PARAM_RE.match(seg)
    if m_api:
        return seg, m_api.group(1)
    if NUMERIC.match(seg):
        return "{id}", "id"
    if UUID_RE.match(seg):
        return "{uuid}", "uuid"
    if HEXID_RE.match(seg):
        return "{hex}", "hex"
    if PREFIXED_ID_RE.match(seg):
        return "{prefixed_id}", "prefixed_id"
    return None


def templatize(url: str) -> tuple[str, list[str]]:
    """Normalize dynamic path IDs (`/api/user/123/profile` -> `/api/user/{id}/profile`, `['id']`)."""
    p = urlparse(url)
    segs = p.path.split("/")
    id_params: list[str] = []
    out: list[str] = []
    for seg in segs:
        if not seg:
            out.append(seg)
            continue
        matched = _classify_id_segment(seg)
        if matched:
            tok, param_label = matched
            id_params.append(param_label)
            out.append(tok)
        else:
            out.append(seg)
    return "/".join(out), id_params


def _extract_flow_params(fr: FlowRecord) -> tuple[list[str], list[str], bool | None]:
    """Extract query parameter names, body field keys, and auth presence from a FlowRecord."""
    p = urlparse(fr.url or "")
    q_params = [k for k, _ in parse_qsl(p.query, keep_blank_values=True) if k]

    b_params: list[str] = []
    raw = fr.req_body or ""
    reqh = {k.lower(): v for k, v in (fr.req_headers or {}).items()}
    req_ct = reqh.get("content-type", "").lower()
    if raw:
        if "json" in req_ct or raw.lstrip().startswith("{"):
            try:
                obj = json.loads(raw)
                if isinstance(obj, dict):
                    b_params = [str(k) for k in obj.keys()]
            except Exception:
                pass
        elif "x-www-form-urlencoded" in req_ct or ("=" in raw and "<" not in raw[:20]):
            b_params = [k for k, _ in parse_qsl(raw, keep_blank_values=True) if k]

    has_auth = bool(reqh.get("cookie") or reqh.get("authorization") or reqh.get("x-api-key"))
    return sorted(set(q_params)), sorted(set(b_params)), (True if has_auth else None)


def _score_and_tag(ep: Endpoint) -> tuple[list[str], int]:
    """Classify endpoint into attack-surface tags and assign a 0..100 risk score."""
    tags: set[str] = set(ep.tags or [])
    path = ep.url_template or ""
    all_params = set(ep.query_params or []) | set(ep.body_params or [])

    score = _SOURCE_WEIGHT.get(ep.source, 6)
    if ep.alive:
        score += 10
    if ep.method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
        tags.add("state_change")
        score += 12

    if ep.id_params or any(_IDOR_PARAM_HINT.match(k) for k in all_params):
        tags.add("idor")
        score += 22
    if _AUTH_PATH_RE.search(path):
        tags.add("auth")
        score += 18
    if _OAUTH_PATH_RE.search(path):
        tags.add("oauth")
        score += 20
    if _ADMIN_PATH_RE.search(path):
        tags.add("admin")
        score += 25
    if _UPLOAD_PATH_RE.search(path):
        tags.add("upload")
        score += 20
    if _GRAPHQL_PATH_RE.search(path):
        tags.add("graphql")
        score += 20
    if any(_REDIRECT_PARAM_HINT.match(k) for k in all_params):
        tags.add("redirect")
        score += 16
    if any(_SSRF_PARAM_HINT.search(k) for k in all_params):
        tags.add("ssrf")
        score += 16
    if any(_INJECTION_PARAM_HINT.match(k) for k in all_params) or ep.body_params:
        tags.add("injection")
        score += 12
    if any(k in path.lower() for k in ("/api/trpc", "/trpc/", "/_next", "/events", "/stream")):
        tags.add("modern_api")
        score += 16
    if any(k in path.lower() for k in ("/chat/completions", "/api/chat", "/api/rag", "/api/agent", "/mcp", "/threads", "/conversations")):
        tags.add("ai")
        score += 18
    if any(k in path.lower() for k in ("/shadow", "hidden_method")) or ("shadow_api" in tags or "hidden_method" in tags):
        score += 18
    if ep.auth_required is False and ({"admin", "upload", "idor", "state_change"} & tags):
        score += 10

    return sorted(tags), min(100, score)


def _recommend_categories(
    endpoints: list[Endpoint],
    tech_profile: dict[str, Any],
    js_analysis: dict[str, Any],
) -> list[str]:
    """Derive ordered recommended Janus check categories from recon evidence."""
    all_tags = {t for ep in endpoints for t in ep.tags}
    recs: list[str] = []

    def _add(cat: str) -> None:
        if cat not in recs:
            recs.append(cat)

    if "oauth2_oidc" in tech_profile.get("auth_schemes", []) or "oauth" in all_tags:
        for c in ("oauth-redirect", "oauth-pkce", "oauth-csrf", "oauth-modern"):
            _add(c)
    if "bearer_jwt" in tech_profile.get("auth_schemes", []):
        _add("jwt")
    if "graphql" in tech_profile.get("technologies", []) or "graphql" in all_tags or js_analysis.get("graphql_ops"):
        _add("graphql")
    if "idor" in all_tags or "admin" in all_tags:
        _add("access-control")
    if "upload" in all_tags:
        _add("file-upload")
    if "redirect" in all_tags:
        _add("open-redirect")
    if "ssrf" in all_tags:
        _add("ssrf")
    if js_analysis.get("websocket_urls"):
        _add("websocket")
    if js_analysis.get("dom_sinks") or js_analysis.get("postmessage_issues") or "injection" in all_tags:
        _add("xss")
        _add("injection-sqli-nosqli")
        _add("nosqli")
        _add("ssti")
        _add("prototype-pollution")
        _add("path-traversal")
    if js_analysis.get("cspt_sinks"):
        _add("cspt")
        _add("web-cache-poisoning")
        _add("csrf")
    if "cookie_session" in tech_profile.get("auth_schemes", []):
        _add("csrf")
        _add("session")
    if "state_change" in all_tags:
        _add("cors")
        _add("session")
        _add("business-logic")
    if js_analysis.get("secrets") or js_analysis.get("exposed_sourcemaps") or (tech_profile.get("cloud_assets")):
        _add("secrets-exposure")
    if "redirect" in all_tags:
        _add("crlf-injection")
    if "modern_api" in all_tags or any(t in ("nextjs", "trpc", "grpc") for t in (tech_profile.get("technologies") or [])):
        _add("modern-api")
    if "ai" in all_tags:
        _add("ai-security")
    return recs


def run(ctx: RunContext, base_url: str | None = None, *, passive: bool = False, llm=None) -> list[Endpoint]:
    """Execute staged recon pipeline and persist master_endpoints.json, js_analysis.json, and attack_surface.json."""
    endpoints: dict[tuple[str, str], Endpoint] = {}

    def add_or_merge(
        method: str,
        url: str,
        source: str,
        confidence: str,
        *,
        alive=None,
        status=None,
        query_params: list[str] | None = None,
        body_params: list[str] | None = None,
        tags: list[str] | None = None,
        auth_required: bool | None = None,
    ) -> None:
        if not url:
            return
        host = urlparse(url).hostname or ""
        if host and not ctx.scope.allowed(host):
            return
        m_up = (method or "GET").upper()
        tmpl, id_params = templatize(url)
        if not tmpl:
            tmpl = "/"
        key = (m_up, tmpl)
        q_set = sorted(set(query_params or []) | {k for k, _ in parse_qsl(urlparse(url).query, keep_blank_values=True) if k})
        b_set = sorted(set(body_params or []))
        t_set = sorted(set(tags or []))

        if key in endpoints:
            cur = endpoints[key]
            if _CONF_RANK.get(confidence, 0) > _CONF_RANK.get(cur.confidence, 0):
                cur.confidence = confidence
                cur.source = source
            if alive is not None:
                cur.alive = alive
            if status is not None and (cur.status is None or cur.status >= 400):
                cur.status = status
            cur.id_params = sorted(set(cur.id_params) | set(id_params))
            cur.query_params = sorted(set(cur.query_params) | set(q_set))
            cur.body_params = sorted(set(cur.body_params) | set(b_set))
            cur.tags = sorted(set(cur.tags) | set(t_set))
            if cur.auth_required is None and auth_required is not None:
                cur.auth_required = auth_required
            sources_list = cur.seen_values.setdefault("sources", [])
            if source not in sources_list:
                sources_list.append(source)
            cur.tags, cur.priority = _score_and_tag(cur)
            return

        ep = Endpoint(
            method=m_up,
            url_template=tmpl,
            source=source,
            confidence=confidence,
            alive=alive,
            status=status,
            id_params=id_params,
            query_params=q_set,
            body_params=b_set,
            tags=t_set,
            auth_required=auth_required,
            seen_values={"example": url, "sources": [source]},
        )
        ep.tags, ep.priority = _score_and_tag(ep)
        endpoints[key] = ep

    # 1) Captured flows — highest confidence
    store = FlowStore(ctx.run_dir)
    captured_flows = [fr for fr in store.iter_flows() if ctx.scope.allowed(fr.host)]
    scope_domains: set[str] = set()
    for fr in captured_flows:
        scope_domains.add(fr.host)
        qp, bp, auth_req = _extract_flow_params(fr)
        add_or_merge(
            fr.method, fr.url, "captured", Confidence.HIGH.value,
            alive=True, status=fr.status,
            query_params=qp, body_params=bp, auth_required=auth_req,
        )

    if base_url and ctx.scope.allowed(base_url):
        base_host = urlparse(base_url).hostname or ""
        if base_host:
            scope_domains.add(base_host)

    rcfg = ctx.settings.get("recon", {})
    root_base = (base_url or (f"{urlparse(captured_flows[0].url).scheme}://{urlparse(captured_flows[0].url).netloc}" if captured_flows else "")).rstrip("/")

    # 2) Spec discovery (OpenAPI, Swagger, OIDC well-known, robots.txt, sitemap.xml)
    spec_routes, discovered_specs = spec_discovery.discover_from_flows(captured_flows, root_base)
    if not passive and rcfg.get("enable_spec_discovery", True) and root_base:
        live_spec_routes, live_specs = spec_discovery.discover_live(ctx, root_base)
        spec_routes.extend(live_spec_routes)
        discovered_specs.update(live_specs)
    for rt in spec_routes:
        src = rt.get("source", "openapi")
        conf = Confidence.HIGH.value if src in ("openapi", "wellknown") else Confidence.LOW.value
        add_or_merge(
            rt.get("method", "GET"), rt.get("url", ""), src, conf,
            alive=True if src in ("openapi", "wellknown") else None,
            query_params=rt.get("query_params"), body_params=rt.get("body_params"),
            tags=rt.get("tags"), auth_required=rt.get("auth_required"),
        )

    # 3) Wayback / GAU + Soft-404-aware Livecheck (skipped cleanly in passive mode)
    js_urls: list[str] = []
    live_rows: list[dict[str, Any]] = []
    if not passive and rcfg.get("enable_wayback", True) and scope_domains:
        hist = wayback.gather(ctx, sorted(d for d in scope_domains if d))
        live_rows = livecheck.probe(ctx, hist)
        for row in live_rows:
            if not row.get("alive"):
                continue
            if row.get("category") == "js":
                js_urls.append(row["url"])
            add_or_merge(
                "GET", row["url"], "wayback", Confidence.MEDIUM.value if row.get("status") == 200 else Confidence.LOW.value,
                alive=True, status=row.get("status"),
            )

    # 4) Built-in Crawler + Katana + Form harvesting
    crawl_res = {"urls": [], "js_urls": [], "links": [], "forms": []}
    if rcfg.get("enable_js_analysis", True):
        crawl_passive = passive or not bool(rcfg.get("enable_crawl", True))
        crawl_res = js_crawl.crawl_detailed(
            ctx, root_base, seed_flows=captured_flows, passive=crawl_passive,
        )
        js_urls.extend(crawl_res.get("js_urls", []))
        for link_u in crawl_res.get("links", []):
            add_or_merge("GET", link_u, "crawl", Confidence.MEDIUM.value if not passive else Confidence.LOW.value)
        for fm in crawl_res.get("forms", []):
            fm_inputs = list(fm.get("inputs") or [])
            fm_m = (fm.get("method") or "GET").upper()
            add_or_merge(
                fm_m,
                fm["action"],
                "crawl",
                Confidence.MEDIUM.value,
                query_params=fm_inputs if fm_m == "GET" else None,
                body_params=fm_inputs if fm_m != "GET" else None,
                tags=["state_change"] if fm_m != "GET" else [],
            )

    # 4b) Optional Headless Playwright SPA Dynamic XHR & WebSocket Discovery
    spa_ws: list[str] = []
    if not passive and rcfg.get("enable_browser_crawl", False) and root_base:
        spa = browser_crawl.crawl_spa(ctx, root_base, passive=passive)
        for req_item in spa.get("requests", []):
            if req_item.get("resource_type") in ("xhr", "fetch", "document"):
                add_or_merge(
                    req_item.get("method", "GET"),
                    req_item["url"],
                    "crawl",
                    Confidence.MEDIUM.value,
                    alive=True,
                )
        for spa_link in spa.get("links", []):
            add_or_merge("GET", spa_link, "crawl", Confidence.LOW.value)
        spa_ws.extend(spa.get("websockets", []))

    # 5) Deep JS + SourceMap analysis (works offline over captured JS too when passive=True)
    analysis: dict[str, Any] = {}
    if rcfg.get("enable_js_analysis", True):
        js_urls = sorted(set(js_urls))
        analysis = js_analyze.analyze(ctx, js_urls, captured_flows=captured_flows, passive=passive)
        dump_json(os.path.join(ctx.run_dir, "js_analysis.json"), analysis)

        for me in analysis.get("method_endpoints", []):
            path = me.get("path", "")
            full = path if path.startswith("http") else (urljoin(root_base + "/", path.lstrip("/")) if root_base else "")
            if full:
                src_label = "sourcemap" if "::" in (me.get("source_file") or "") else "js"
                add_or_merge(me.get("method", "GET"), full, src_label, Confidence.MEDIUM.value if src_label == "sourcemap" else Confidence.LOW.value)

        for ep_str in analysis.get("endpoints", []):
            full = ep_str if ep_str.startswith("http") else (urljoin(root_base + "/", ep_str.lstrip("/")) if root_base else "")
            if full:
                add_or_merge("GET", full, "js", Confidence.LOW.value)

    # 6) Tech stack, WAF/CDN, Auth Scheme, IdP, CSP/CORS Origins, Cloud Assets fingerprint
    tech_profile = fingerprint.fingerprint_flows(captured_flows, live_rows=live_rows, js_analysis=analysis)

    # 7) Adaptive Multi-Wave Recon Agent & Subdomain/Origin Intelligence
    subdomain_intel = subdomains.discover(
        ctx, captured_flows, tech_profile=tech_profile, js_analysis=analysis,
        base_url=root_base, passive=passive,
    )
    recon_llm = llm
    if recon_llm is None and not passive:
        agent_cfg = (ctx.settings.get("agent") or {})
        if agent_cfg.get("enabled", True):
            from llm.client import LLM
            recon_llm = LLM(model=agent_cfg.get("model", "claude-sonnet-4-5"))

    agent_intel = recon_agent.run(
        ctx,
        root_base,
        captured_flows=captured_flows,
        endpoints=list(endpoints.values()),
        tech_profile=tech_profile,
        js_analysis=analysis,
        crawl_res=crawl_res,
        discovered_specs=discovered_specs,
        passive=passive,
        llm=recon_llm,
    )
    for art in agent_intel.get("discovered_routes") or []:
        add_or_merge(
            art.get("method", "GET"),
            art.get("url", ""),
            art.get("source", "recon_agent"),
            Confidence.MEDIUM.value,
            alive=True,
            status=art.get("status"),
            tags=art.get("tags"),
        )
    if agent_intel.get("extra_js_urls") and rcfg.get("enable_js_analysis", True):
        wave3_js = js_analyze.analyze(
            ctx,
            list(agent_intel["extra_js_urls"]),
            captured_flows=captured_flows,
            passive=passive,
        )
        for ep_str in wave3_js.get("endpoints", []):
            full = ep_str if ep_str.startswith("http") else (urljoin(root_base + "/", ep_str.lstrip("/")) if root_base else "")
            if full:
                add_or_merge("GET", full, "js", Confidence.MEDIUM.value)
        if wave3_js.get("secrets"):
            analysis.setdefault("secrets", []).extend(wave3_js["secrets"])
        if wave3_js.get("params"):
            analysis["params"] = sorted(set(analysis.get("params") or []) | set(wave3_js["params"]))
        if wave3_js.get("cspt_sinks"):
            analysis.setdefault("cspt_sinks", []).extend(wave3_js["cspt_sinks"])

    if agent_intel.get("graphql_confirmed") and "graphql" not in (tech_profile.get("technologies") or []):
        tech_profile.setdefault("technologies", []).append("graphql")
        tech_profile["technologies"].sort()

    # 8) Prioritize & persist outputs
    result = sorted(endpoints.values(), key=lambda e: (-e.priority, e.method, e.url_template))
    dump_json(os.path.join(ctx.run_dir, "master_endpoints.json"), [e.to_dict() for e in result])

    tag_counts: dict[str, int] = {}
    for ep in result:
        for t in ep.tags:
            tag_counts[t] = tag_counts.get(t, 0) + 1

    attack_surface = {
        "base_url": root_base,
        "passive": passive,
        "endpoint_count": len(result),
        "tech_profile": tech_profile,
        "discovered_specs": discovered_specs,
        "exposed_sourcemaps": analysis.get("exposed_sourcemaps", []),
        "exposed_secrets": analysis.get("secrets", []),
        "cspt_sinks": analysis.get("cspt_sinks", [])[:50],
        "graphql_ops": analysis.get("graphql_ops", []),
        "js_params": analysis.get("params", []),
        "websocket_urls": sorted(set((analysis.get("websocket_urls") or []) + spa_ws)),
        "storage_ops": analysis.get("storage_ops", []),
        "subdomains": subdomain_intel,
        "idp_providers": tech_profile.get("idp_providers", []),
        "csp_summary": tech_profile.get("csp_summary", {}),
        "external_origins": tech_profile.get("external_origins", []),
        "privileged_field_candidates": agent_intel.get("privileged_field_candidates", []),
        "hidden_form_params": agent_intel.get("hidden_form_params", []),
        "unauthenticated_apis": agent_intel.get("unauthenticated_apis", []),
        "cross_surface_params": agent_intel.get("cross_surface_params", []),
        "shadow_routes": agent_intel.get("shadow_routes", []),
        "hidden_methods": agent_intel.get("hidden_methods", []),
        "recon_hypotheses": agent_intel.get("hypotheses", []),
        "tag_counts": dict(sorted(tag_counts.items())),
        "recommended_categories": _recommend_categories(result, tech_profile, analysis),
        "top_targets": [
            {
                "method": e.method,
                "url_template": e.url_template,
                "priority": e.priority,
                "tags": e.tags,
                "query_params": e.query_params,
                "body_params": e.body_params,
                "source": e.source,
            }
            for e in result[:20]
        ],
    }
    if root_base:
        try:
            from learning.target_memory import TargetMemory
            attack_surface["surface_drift"] = TargetMemory().diff_surface(root_base, attack_surface, endpoints=result)
        except Exception:
            pass
    dump_json(os.path.join(ctx.run_dir, "attack_surface.json"), attack_surface)
    return result
