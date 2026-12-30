"""Context-aware Goal -> ordered sub-tasks planner connected to Adaptive Recon & Traffic Profiles.

Inspects captured traffic AND adaptive recon intelligence (`attack_surface.json`,
`master_endpoints.json`, `js_analysis.json`, `recon_trace.json`) before composing
a target-tailored execution plan.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Optional

from llm.client import LLM

_JWT_TOKEN_RE = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*")
_IDOR_PATH_RE = re.compile(
    r"(?i)(/users?/|/orders?/|/accounts?/|/profile|/invoices?/|/tenants?/|/orgs?/|/docs?/|/files?/|/\d+(?:/|$))"
)
_IDOR_PARAM_RE = re.compile(r'(?i)(?:[?&]|")(id|user_?id|account_?id|org_?id|tenant_?id|order_?id|doc_?id|file_?id|profile_?id)')

PLANNER_SYSTEM = """You are a senior application-security researcher planning an
authorized Auth/OAuth/API/Web security assessment. Break the goal into small,
verifiable sub-tasks tailored to the target profile and recon intelligence.
Respond ONLY as JSON:
{"plan":[{"step":1,"task":"...","success_criteria":"..."}],"reasoning":"..."}"""


def build_target_profile(ctx) -> dict[str, Any]:
    """Summarize captured attack surface + adaptive recon outputs without sending traffic."""
    profile: dict[str, Any] = {
        "flows_a": 0, "flows_b": 0, "has_ab_users": False,
        "has_oauth": False, "has_par_jar": False, "has_dpop": False,
        "has_jwt": False, "has_graphql": False, "has_saml": False,
        "has_webauthn": False, "has_mfa": False,
        "has_html": False, "has_post_flows": False, "has_js": False,
        "has_dom_sinks": False, "has_upload": False, "has_admin_surface": False,
        "has_ssrf_surface": False, "has_injection_surface": False,
        "has_redirect_surface": False, "has_password_reset": False,
        "has_idor_surface": False, "has_auth_bypass_surface": False,
        "has_cookie_auth": False, "has_cache_surface": False,
        "has_takeover_surface": False, "has_websocket": False,
        "has_xml_surface": False, "has_traversal_surface": False,
        "has_commerce_surface": False, "has_deser_surface": False,
        "has_style_less_surface": False, "has_xs_leak_surface": False,
        "has_http2_surface": False, "has_cspt_surface": False,
        "has_modern_api_surface": False, "has_ai_surface": False,
        "has_webhook_surface": False, "has_native_oauth_surface": False,
        "frameworks": [], "tech_stack": [], "waf_cdn": [], "auth_schemes": [],
        "idp_providers": [], "recon_endpoints": 0, "has_openapi": False,
        "has_sourcemaps": False, "has_secrets": False,
        "recommended_categories": [], "tag_counts": {}, "js_params": [],
        "top_targets": [], "privileged_field_candidates": [], "hidden_form_params": [],
        "shadow_routes": [], "hidden_methods": [], "subdomains": {},
        "recon_hypotheses": [],
    }
    try:
        from capture.flow_store import FlowStore
        from parser.oauth_flow import parse as parse_oauth
        store = FlowStore(ctx.run_dir)
        fa = list(store.iter_flows("A"))
        fb = list(store.iter_flows("B"))
        profile["flows_a"] = len(fa)
        profile["flows_b"] = len(fb)
        profile["has_ab_users"] = bool(fa and fb)
        oa = parse_oauth(store, "A")
        profile["has_oauth"] = bool(oa.authorize_url or oa.token_url)
        profile["has_par_jar"] = bool(oa.par_url or oa.request_uri or oa.request_jwt)
        profile["has_dpop"] = bool(oa.dpop_proofs)
        profile["has_jwt"] = bool(oa.id_token or oa.bearer_jwts)
        fws: set[str] = set()
        for fr in fa + fb:
            p = (fr.path or "").lower()
            req_h = {k.lower(): str(v) for k, v in (fr.req_headers or {}).items()}
            resp_h = {k.lower(): str(v) for k, v in (fr.resp_headers or {}).items()}
            ct = resp_h.get("content-type", "").lower()
            body = fr.resp_body or ""
            if "cookie" in req_h or "set-cookie" in resp_h:
                profile["has_cookie_auth"] = True
            if any(k in resp_h for k in ("x-cache", "cf-cache-status", "age", "cache-control")):
                profile["has_cache_surface"] = True
            if not profile["has_jwt"]:
                if (
                    _JWT_TOKEN_RE.search(fr.url or "")
                    or _JWT_TOKEN_RE.search(fr.req_body or "")
                    or _JWT_TOKEN_RE.search(body)
                    or any(_JWT_TOKEN_RE.search(v) for v in req_h.values())
                    or any(_JWT_TOKEN_RE.search(v) for v in resp_h.values())
                ):
                    profile["has_jwt"] = True
            if _IDOR_PATH_RE.search(p) or _IDOR_PARAM_RE.search((fr.url or "") + " " + (fr.req_body or "")):
                profile["has_idor_surface"] = True
            if any(k in p for k in ("/login", "/signin", "/auth", "/token", "/admin", "/internal", "/api/")):
                profile["has_auth_bypass_surface"] = True
            if "html" in ct:
                profile["has_html"] = True
            if "javascript" in ct or p.endswith(".js"):
                profile["has_js"] = True
            if (fr.method or "").upper() in ("POST", "PUT", "PATCH"):
                profile["has_post_flows"] = True
            if "ng-app" in body or "ng-controller" in body:
                fws.add("angularjs")
            if "v-html" in body or "data-v-" in body:
                fws.add("vue")
            if "graphql" in p or "/gql" in p:
                profile["has_graphql"] = True
            if "saml" in p or "SAMLResponse" in (fr.req_body or "") or "SAMLResponse=" in (fr.url or ""):
                profile["has_saml"] = True
            if any(k in p for k in ("webauthn", "passkey", "fido2", "/assertion")):
                profile["has_webauthn"] = True
            if any(k in p for k in ("otp", "2fa", "mfa", "totp")):
                profile["has_mfa"] = True
            if any(k in p for k in ("upload", "avatar", "attachment", "import")):
                profile["has_upload"] = True
            if any(k in p for k in ("forgot", "reset-password", "recover", "password/new")):
                profile["has_password_reset"] = True
            if any(k in p for k in ("/admin", "/internal", "/debug", "/actuator")):
                profile["has_admin_surface"] = True
                profile["has_auth_bypass_surface"] = True
            if "websocket" in req_h.get("upgrade", "").lower() or "ws://" in body or "wss://" in body or any(w in p for w in ("/ws", "/socket.io", "/websocket")):
                profile["has_websocket"] = True
            if "xml" in req_h.get("content-type", "").lower() or "<?xml" in (fr.req_body or "").lower():
                profile["has_xml_surface"] = True
            if any(tp in (fr.url or "").lower() for tp in ("file=", "filepath=", "template=", "download=", "doc=", "path=")):
                profile["has_traversal_surface"] = True
            if any(cp in p for cp in ("/checkout", "/confirm", "/order", "/cart", "/redeem", "/billing")):
                profile["has_commerce_surface"] = True
            if any(dp in ((fr.url or "") + " " + (fr.req_body or "") + " " + str(req_h.get("cookie", ""))) for dp in ("rO0AB", "aced0005", "gASV", "__VIEWSTATE")):
                profile["has_deser_surface"] = True
            if (
                "css" in ct
                or any(k in p for k in ("/css", "/style", "/less", "/theme", "/preview"))
                or any(sp in (fr.url or "").lower() for sp in ("style=", "css=", "theme=", "less="))
            ):
                profile["has_style_less_surface"] = True
            if "cookie" in req_h and (
                any(sk in p for sk in ("/search", "/filter", "/query", "/find", "/lookup"))
                or any(sq in (fr.url or "").lower() for sq in ("q=", "query=", "search=", "filter=", "term="))
            ):
                profile["has_xs_leak_surface"] = True
            if "h2c" in req_h.get("upgrade", "").lower() or "h2c" in resp_h.get("upgrade", "").lower() or "h2=" in resp_h.get("alt-svc", "").lower() or "via" in resp_h:
                profile["has_http2_surface"] = True
            if (
                "next-action" in req_h
                or "rsc" in req_h
                or "text/x-component" in ct
                or "__NEXT_DATA__" in body
                or any(mk in p for mk in ("/api/trpc", "/trpc/", "/_next"))
                or "application/grpc" in ct
                or "text/event-stream" in ct
            ):
                profile["has_modern_api_surface"] = True
            if any(ak in p for ak in ("/chat/completions", "/api/chat", "/api/ask", "/api/ai", "/api/rag", "/api/agent", "/mcp", "/threads", "/conversations")):
                profile["has_ai_surface"] = True
            if any(wk in p for wk in ("/webhook", "/hooks/", "/callbacks/", "/jobs/", "/tasks/")) or any(
                sh in req_h for sh in ("x-hub-signature-256", "stripe-signature", "svix-signature", "x-webhook-signature")
            ):
                profile["has_webhook_surface"] = True
            if "redirect_uri=" in (fr.url or "").lower() and any(
                ns in (fr.url or "").lower() for ns in ("127.0.0.1", "localhost", "%3a%2f%2f")
            ):
                profile["has_native_oauth_surface"] = True

        js_path = os.path.join(ctx.run_dir, "js_analysis.json")
        if os.path.isfile(js_path):
            with open(js_path) as fh:
                js_data = json.load(fh) or {}
            profile["has_js"] = True
            if js_data.get("dom_sinks") or js_data.get("postmessage_issues") or js_data.get("xss_sinks"):
                profile["has_dom_sinks"] = True
            if js_data.get("cspt_sinks"):
                profile["has_cspt_surface"] = True
            if js_data.get("params"):
                profile["js_params"] = list(js_data.get("params") or [])[:40]
            for fw in js_data.get("frameworks", []) or []:
                fws.add(str(fw).lower())

        surf_path = os.path.join(ctx.run_dir, "attack_surface.json")
        if os.path.isfile(surf_path):
            with open(surf_path) as fh:
                surf = json.load(fh) or {}
            tp = surf.get("tech_profile") or {}
            profile["tech_stack"] = list(tp.get("technologies") or [])
            profile["waf_cdn"] = list(tp.get("waf_cdn") or [])
            profile["auth_schemes"] = list(tp.get("auth_schemes") or [])
            profile["idp_providers"] = list(surf.get("idp_providers") or tp.get("idp_providers") or [])
            for fw in profile["tech_stack"]:
                fws.add(str(fw).lower())
            profile["recon_endpoints"] = int(surf.get("endpoint_count", 0) or 0)
            specs = surf.get("discovered_specs") or {}
            profile["has_openapi"] = bool(specs.get("openapi"))
            profile["has_sourcemaps"] = bool(surf.get("exposed_sourcemaps"))
            profile["has_secrets"] = bool(surf.get("exposed_secrets"))
            profile["recommended_categories"] = list(surf.get("recommended_categories") or [])
            if surf.get("js_params") and not profile["js_params"]:
                profile["js_params"] = list(surf.get("js_params") or [])[:40]
            profile["top_targets"] = list(surf.get("top_targets") or [])[:15]
            profile["privileged_field_candidates"] = list(surf.get("privileged_field_candidates") or [])
            profile["hidden_form_params"] = list(surf.get("hidden_form_params") or [])
            profile["shadow_routes"] = list(surf.get("shadow_routes") or [])
            profile["hidden_methods"] = list(surf.get("hidden_methods") or [])
            profile["subdomains"] = dict(surf.get("subdomains") or {})
            profile["recon_hypotheses"] = list(surf.get("recon_hypotheses") or [])

            tag_counts = dict(surf.get("tag_counts") or {})
            profile["tag_counts"] = tag_counts
            if tag_counts.get("graphql") or surf.get("graphql_ops"):
                profile["has_graphql"] = True
            if tag_counts.get("oauth") or "oauth2_oidc" in profile["auth_schemes"]:
                profile["has_oauth"] = True
            if "jwt" in profile["auth_schemes"]:
                profile["has_jwt"] = True
            if tag_counts.get("state_change"):
                profile["has_post_flows"] = True
            if tag_counts.get("upload"):
                profile["has_upload"] = True
            if tag_counts.get("admin") or tag_counts.get("admin_surface"):
                profile["has_admin_surface"] = True
                profile["has_auth_bypass_surface"] = True
            if tag_counts.get("idor") or profile["privileged_field_candidates"] or profile["shadow_routes"]:
                profile["has_idor_surface"] = True
            if profile["hidden_methods"] or profile["shadow_routes"]:
                profile["has_auth_bypass_surface"] = True
            if (profile["subdomains"] or {}).get("hosts") or (profile["subdomains"] or {}).get("takeover_candidates"):
                profile["has_takeover_surface"] = True
            if tag_counts.get("ssrf") or tag_counts.get("ssrf_candidate"):
                profile["has_ssrf_surface"] = True
            if tag_counts.get("injection") or tag_counts.get("injection_candidate"):
                profile["has_injection_surface"] = True
            if tag_counts.get("redirect"):
                profile["has_redirect_surface"] = True
            if surf.get("websocket_urls"):
                profile["has_websocket"] = True
        profile["frameworks"] = sorted(fws)
    except Exception:
        pass
    return profile


def _tailored_default_plan(profile: Optional[dict[str, Any]] = None) -> dict:
    p = profile or {}
    steps = [
        {
            "step": 1,
            "task": "run adaptive recon, JS/manifest analysis, subdomain mapping and learn A/B identities",
            "success_criteria": "attack_surface.json, recon_trace.json and identities built",
        },
        {
            "step": 2,
            "task": "run passive Auth, OAuth, account-linking, JWT, BOPLA, CSRF, headers, CORS, SQLi/NoSQLi and XSS checks",
            "success_criteria": "passive findings and browser DOM findings collected",
        },
        {
            "step": 3,
            "task": "run active OAuth, account-linking, JWT, API auth bypass, login bypass, CORS, open-redirect, host-header and cache checks",
            "success_criteria": "active core auth/edge verdicts collected",
        },
    ]
    n = 4
    if p.get("has_ab_users") or p.get("has_idor_surface") or p.get("privileged_field_candidates"):
        steps.append({
            "step": n,
            "task": "run 3-way A/B swap BOLA/IDOR, BFLA, BOPLA, mass-assignment, session invalidation and stored XSS correlation checks",
            "success_criteria": "access-control and privilege-escalation verdict",
        })
        n += 1
    if p.get("has_graphql"):
        steps.append({
            "step": n,
            "task": "run GraphQL auth, introspection and batching checks",
            "success_criteria": "graphql verdict",
        })
        n += 1
    if p.get("has_saml") or p.get("has_webauthn") or p.get("has_mfa") or p.get("has_password_reset"):
        steps.append({
            "step": n,
            "task": "run MFA/OTP step-skip, password-reset host-poison, SAML and WebAuthn checks",
            "success_criteria": "federation/MFA verdict",
        })
        n += 1
    if p.get("has_html") or p.get("has_js") or p.get("has_dom_sinks") or p.get("has_cspt_surface") or p.get("frameworks") or p.get("has_websocket") or p.get("has_style_less_surface") or p.get("has_xs_leak_surface"):
        steps.append({
            "step": n,
            "task": "run multi-context XSS, CSPT/Cache-Deception, CSS/LESS injection, DOM sink, CSTI, XS-Leak headers, WebSocket CSWSH, prototype-pollution and CSRF checks",
            "success_criteria": "client-side/CSPT/XS-Leak/CSS/WebSocket execution verdict",
        })
        n += 1
    if (
        p.get("has_injection_surface")
        or p.get("has_ssrf_surface")
        or p.get("has_upload")
        or p.get("has_post_flows")
        or p.get("has_cookie_auth")
        or p.get("has_takeover_surface")
        or p.get("has_xml_surface")
        or p.get("has_traversal_surface")
        or p.get("has_style_less_surface")
        or p.get("has_http2_surface")
        or p.get("has_commerce_surface")
        or p.get("has_deser_surface")
        or p.get("has_secrets")
        or p.get("has_sourcemaps")
        or p.get("has_redirect_surface")
    ):
        steps.append({
            "step": n,
            "task": "run SQLi, NoSQLi, SSTI, polyglots, SSRF, CRLF, secrets, cloud, command, XXE, path-traversal, LESS LFI, http-smuggling, HTTP/2 posture, deserialization, business-logic, race-conditions, subdomain takeover and file upload checks",
            "success_criteria": "server-side input/upload/infra verdict",
        })
        n += 1

    if p.get("has_modern_api_surface") or p.get("has_ai_surface"):
        steps.append({
            "step": n,
            "task": "run modern-api Next.js RSC/Server-Action/tRPC/gRPC/SSE and ai-security LLM/RAG tenant & tool SSRF checks",
            "success_criteria": "modern API and AI/RAG tenant isolation verdict",
        })
        n += 1

    if p.get("has_webhook_surface") or p.get("has_native_oauth_surface"):
        steps.append({
            "step": n,
            "task": "run webhook-security HMAC/replay/SSRF and oauth-native loopback/custom-scheme checks",
            "success_criteria": "webhook and native OAuth verdict",
        })
        n += 1

    steps.append({
        "step": n,
        "task": "run deep-thinker lateral probes, CLI gap tools and attack-chain synthesis",
        "success_criteria": "verified chains synthesized and uncracked classes escalated",
    })
    n += 1
    steps.append({"step": n, "task": "generate report", "success_criteria": "report written"})
    return {
        "plan": steps,
        "reasoning": (
            f"recon-tailored plan (endpoints={p.get('recon_endpoints', 0)}, "
            f"oauth={p.get('has_oauth')}, jwt={p.get('has_jwt')}, ab={p.get('has_ab_users')}, "
            f"gql={p.get('has_graphql')}, saml={p.get('has_saml')}, mfa={p.get('has_mfa')}, "
            f"upload={p.get('has_upload')}, shadows={len(p.get('shadow_routes') or [])}, "
            f"tech={p.get('tech_stack', [])})."
        ),
    }


def create_plan(
    goal: str,
    llm: LLM | None = None,
    target_profile: Optional[dict[str, Any]] = None,
) -> dict:
    if llm and llm.available():
        prompt = f"Goal: {goal}"
        if target_profile:
            prompt += f"\nTarget profile: {json.dumps(target_profile)}"
        res = llm.json(PLANNER_SYSTEM, prompt, max_tokens=1400)
        if res and "plan" in res:
            return res
    return _tailored_default_plan(target_profile)
