"""Tech stack, framework, WAF/CDN, IdP, CSP/CORS origin, cloud storage, and auth fingerprinter.

Operates passively on captured FlowRecords or probed livecheck response metadata
without generating extra HTTP traffic.
"""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlparse

from core.models import FlowRecord

_WAF_CDN_HDRS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("cloudflare", "cf-ray", re.compile(r".+")),
    ("cloudflare", "server", re.compile(r"(?i)cloudflare")),
    ("cloudfront", "x-amz-cf-id", re.compile(r".+")),
    ("cloudfront", "via", re.compile(r"(?i)cloudfront")),
    ("akamai", "x-akamai-transformed", re.compile(r".+")),
    ("fastly", "x-served-by", re.compile(r"(?i)cache-")),
    ("vercel", "x-vercel-id", re.compile(r".+")),
    ("netlify", "x-nf-request-id", re.compile(r".+")),
    ("aws_waf", "x-amzn-errortype", re.compile(r"(?i)waf|forbidden")),
    ("aws_alb", "server", re.compile(r"(?i)awselb")),
    ("imperva", "x-cdn", re.compile(r"(?i)imperva|incapsula")),
    ("kong", "via", re.compile(r"(?i)kong")),
    ("kong", "x-kong-upstream-latency", re.compile(r".+")),
)

_SERVER_TECH_HDRS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("nginx", re.compile(r"(?i)nginx")),
    ("apache", re.compile(r"(?i)apache")),
    ("express", re.compile(r"(?i)express")),
    ("nextjs", re.compile(r"(?i)next\.js")),
    ("php", re.compile(r"(?i)php")),
    ("aspnet", re.compile(r"(?i)asp\.net")),
    ("werkzeug_flask", re.compile(r"(?i)werkzeug")),
    ("uvicorn_fastapi", re.compile(r"(?i)uvicorn")),
    ("gunicorn", re.compile(r"(?i)gunicorn")),
    ("spring_boot", re.compile(r"(?i)(?:spring|x-application-context)")),
    ("envoy", re.compile(r"(?i)envoy")),
    ("ruby_rails", re.compile(r"(?i)(?:phusion|puma|rails)")),
    ("go", re.compile(r"(?i)\bgin\b|\bfiber\b")),
)

_COOKIE_TECH_HINTS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("php", re.compile(r"(?i)\bphpsessid=")),
    ("java_spring", re.compile(r"(?i)\bjsessionid=")),
    ("django", re.compile(r"(?i)\b(?:csrftoken|sessionid)=")),
    ("rails", re.compile(r"(?i)\b_[a-z0-9_]+_session=")),
    ("express", re.compile(r"(?i)\bconnect\.sid=")),
    ("aspnet", re.compile(r"(?i)\basp\.net_sessionid=")),
    ("laravel", re.compile(r"(?i)\blaravel_session=")),
    ("cloudflare", re.compile(r"(?i)\b(?:__cf_bm|cf_clearance)=")),
    ("nextjs", re.compile(r"(?i)\b(?:__Secure-next-auth|next-auth)\.session-token=")),
)

_BODY_TECH_HINTS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("nextjs", re.compile(r"__NEXT_DATA__|/_next/static/")),
    ("nuxt", re.compile(r"__NUXT__|/_nuxt/")),
    ("react", re.compile(r"data-reactroot|__REACT_DEVTOOLS_GLOBAL_HOOK__|ReactDOM")),
    ("vue", re.compile(r"data-v-[0-9a-f]{4,}|__VUE__")),
    ("angularjs", re.compile(r"\bng-app\b|\bng-controller\b|\bangular\.module\b")),
    ("angular", re.compile(r"ng-version=|platformBrowserDynamic")),
    ("svelte", re.compile(r"__SVELTE__|svelte-[a-z0-9]+")),
    ("wordpress", re.compile(r"/wp-content/|/wp-includes/")),
    ("swagger_ui", re.compile(r"swagger-ui|SwaggerUIBundle")),
    ("graphiql", re.compile(r"GraphiQL|graphql-playground|ApolloServer")),
    ("csrf_meta", re.compile(r'name=["\']csrf-token["\']|__RequestVerificationToken')),
    ("spring_boot", re.compile(r"Whitelabel Error Page|/actuator/")),
)

_IDP_HINTS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("auth0", re.compile(r"(?i)(?:[a-z0-9.-]+\.auth0\.com|auth0-js|auth0\.com)")),
    ("okta", re.compile(r"(?i)(?:[a-z0-9.-]+\.okta(?:preview)?\.com|okta-signin)")),
    ("cognito", re.compile(r"(?i)(?:amazoncognito\.com|cognito-idp\.)")),
    ("keycloak", re.compile(r"(?i)(?:/realms/[a-z0-9_-]+/protocol/openid-connect|keycloak)")),
    ("clerk", re.compile(r"(?i)(?:clerk\.[a-z0-9.-]+|__clerk_db_jwt)")),
    ("supabase_auth", re.compile(r"(?i)(?:\.supabase\.co/auth/|sb-[a-z0-9]+-auth-token)")),
    ("firebase_auth", re.compile(r"(?i)(?:identitytoolkit\.googleapis\.com|firebaseapp\.com/__/auth)")),
    ("azure_entra", re.compile(r"(?i)login\.microsoftonline\.com")),
    ("google_oauth", re.compile(r"(?i)accounts\.google\.com/o/oauth2")),
)

_CLOUD_URL_RE = re.compile(
    r"(?i)https?://(?:[a-z0-9.-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com|"
    r"storage\.googleapis\.com/[a-z0-9._-]+|"
    r"[a-z0-9-]+\.blob\.core\.windows\.net|"
    r"[a-z0-9-]+\.firebaseio\.com)"
)
_NEXT_DATA_RE = re.compile(r'(?is)<script[^>]+id=["\']__NEXT_DATA__["\'][^>]*>(.*?)</script>')
_CSP_URL_HOST_RE = re.compile(r"(?i)https?://([a-z0-9.*\-]+\.[a-z]{2,})(?::\d+)?")


def _hdr_map(headers: dict[str, str] | None) -> dict[str, str]:
    return {k.lower(): str(v) for k, v in (headers or {}).items()}


def _parse_csp(csp_val: str) -> dict[str, Any]:
    directives: dict[str, list[str]] = {}
    hosts: set[str] = set()
    for part in (csp_val or "").split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        dname = tokens[0].lower()
        dvals = tokens[1:]
        directives[dname] = dvals
        for tok in dvals:
            m = _CSP_URL_HOST_RE.search(tok)
            if m:
                hosts.add(m.group(1).lower())
            elif "." in tok and not tok.startswith("'") and not tok.endswith(":"):
                cleaned = tok.lstrip("*.").split("/", 1)[0].split(":", 1)[0].lower()
                if cleaned and "." in cleaned:
                    hosts.add(cleaned)
    script_src = directives.get("script-src") or directives.get("default-src") or []
    return {
        "has_unsafe_inline": "'unsafe-inline'" in script_src,
        "has_unsafe_eval": "'unsafe-eval'" in script_src,
        "has_wildcard_script": "*" in script_src or any(s.startswith("https:") for s in script_src),
        "frame_ancestors": directives.get("frame-ancestors", []),
        "hosts": sorted(hosts),
    }


def fingerprint_flows(
    flows: list[FlowRecord],
    live_rows: list[dict[str, Any]] | None = None,
    js_analysis: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Derive tech stack, WAF/CDN, IdP providers, CSP/CORS origins, Next.js build metadata, and cloud assets."""
    waf_cdn: set[str] = set()
    technologies: set[str] = set()
    auth_schemes: set[str] = set()
    cloud_assets: set[str] = set()
    server_banners: set[str] = set()
    cookies_seen: set[str] = set()
    idp_providers: set[str] = set()
    external_origins: set[str] = set()
    cors_origins: set[str] = set()
    csp_flags: dict[str, Any] = {
        "observed": False,
        "unsafe_inline": False,
        "unsafe_eval": False,
        "wildcard_script": False,
        "missing_frame_ancestors": False,
    }
    nextjs_build: dict[str, Any] = {}

    def _scan_text_for_idps(text: str) -> None:
        if not text:
            return
        snippet = text[:80000]
        for idp, rx in _IDP_HINTS:
            if rx.search(snippet):
                idp_providers.add(idp)

    def _inspect_response(headers: dict[str, str], body: str, path: str = "") -> None:
        rh = _hdr_map(headers)
        for name, hdr_key, rx in _WAF_CDN_HDRS:
            val = rh.get(hdr_key, "")
            if val and rx.search(val):
                waf_cdn.add(name)

        for hdr_key in ("server", "x-powered-by", "x-generator", "via"):
            val = rh.get(hdr_key, "").strip()
            if val:
                server_banners.add(f"{hdr_key}: {val[:60]}")
                for tech, rx in _SERVER_TECH_HDRS:
                    if rx.search(val):
                        technologies.add(tech)

        csp_val = rh.get("content-security-policy", "")
        if csp_val:
            csp_flags["observed"] = True
            parsed_csp = _parse_csp(csp_val)
            csp_flags["unsafe_inline"] = csp_flags["unsafe_inline"] or parsed_csp["has_unsafe_inline"]
            csp_flags["unsafe_eval"] = csp_flags["unsafe_eval"] or parsed_csp["has_unsafe_eval"]
            csp_flags["wildcard_script"] = csp_flags["wildcard_script"] or parsed_csp["has_wildcard_script"]
            if not parsed_csp["frame_ancestors"]:
                csp_flags["missing_frame_ancestors"] = True
            external_origins.update(parsed_csp["hosts"])

        acao = rh.get("access-control-allow-origin", "").strip()
        if acao:
            cors_origins.add(acao)
            if acao.startswith(("http://", "https://")):
                h = urlparse(acao).hostname
                if h:
                    external_origins.add(h.lower())

        loc = rh.get("location", "")
        if loc:
            _scan_text_for_idps(loc)
            if loc.startswith(("http://", "https://")):
                h = urlparse(loc).hostname
                if h:
                    external_origins.add(h.lower())

        sc = rh.get("set-cookie", "")
        if sc:
            for tech, rx in _COOKIE_TECH_HINTS:
                if rx.search(sc):
                    technologies.add(tech)
            for seg in sc.split(";"):
                if "=" in seg and not seg.strip().lower().startswith(("path=", "domain=", "expires=", "max-age=", "samesite=")):
                    cname = seg.strip().split("=", 1)[0].split(",")[-1].strip()
                    if cname:
                        cookies_seen.add(cname)
            auth_schemes.add("cookie_session")

        if body:
            for tech, rx in _BODY_TECH_HINTS:
                if rx.search(body[:80000]):
                    technologies.add(tech)
            for cm in _CLOUD_URL_RE.findall(body[:80000]):
                cloud_assets.add(cm.split("?")[0])
            _scan_text_for_idps(body)
            if not nextjs_build and "__NEXT_DATA__" in body[:80000]:
                nd_m = _NEXT_DATA_RE.search(body[:80000])
                if nd_m:
                    try:
                        nd = json.loads(nd_m.group(1))
                        if isinstance(nd, dict) and nd.get("buildId"):
                            nextjs_build["buildId"] = str(nd["buildId"])
                            if nd.get("page"):
                                nextjs_build["page"] = str(nd["page"])
                            if isinstance(nd.get("query"), dict):
                                nextjs_build["query_keys"] = sorted(str(k) for k in nd["query"].keys())
                    except Exception:
                        pass

        low_p = path.lower()
        if "/graphql" in low_p or "/gql" in low_p:
            technologies.add("graphql")
        if any(k in low_p for k in ("/oauth", "/authorize", "/.well-known/openid")):
            auth_schemes.add("oauth2_oidc")
        if "/saml" in low_p:
            auth_schemes.add("saml")
        if any(k in low_p for k in ("webauthn", "passkey", "fido2")):
            auth_schemes.add("webauthn")
        _scan_text_for_idps(path)

    for fr in flows:
        reqh = _hdr_map(fr.req_headers)
        auth_h = reqh.get("authorization", "")
        if "bearer " in auth_h.lower():
            auth_schemes.add("bearer_jwt")
        if "dpop " in auth_h.lower() or "dpop" in reqh:
            auth_schemes.add("dpop")
        if reqh.get("cookie"):
            auth_schemes.add("cookie_session")
        if "x-api-key" in reqh or "api-key" in reqh:
            auth_schemes.add("api_key_header")
        if "SAMLResponse" in (fr.req_body or "") or "SAMLRequest" in (fr.url or ""):
            auth_schemes.add("saml")
        _scan_text_for_idps(fr.url or "")
        _inspect_response(fr.resp_headers or {}, fr.resp_body or "", fr.path or urlparse(fr.url or "").path)

    for row in live_rows or []:
        _inspect_response(row.get("headers") or {}, row.get("body_preview") or "", urlparse(row.get("url", "")).path)

    if js_analysis:
        for fw in js_analysis.get("frameworks") or []:
            technologies.add(str(fw).lower())
        for ca in js_analysis.get("cloud_assets") or []:
            cloud_assets.add(str(ca))
        if js_analysis.get("graphql_ops"):
            technologies.add("graphql")
        if js_analysis.get("oauth_insights"):
            auth_schemes.add("oauth2_oidc")
        for fu in js_analysis.get("endpoints") or []:
            if isinstance(fu, str) and fu.startswith(("http://", "https://")):
                h = urlparse(fu).hostname
                if h:
                    external_origins.add(h.lower())
                _scan_text_for_idps(fu)

    return {
        "technologies": sorted(technologies),
        "waf_cdn": sorted(waf_cdn),
        "auth_schemes": sorted(auth_schemes),
        "idp_providers": sorted(idp_providers),
        "cloud_assets": sorted(cloud_assets)[:20],
        "server_banners": sorted(server_banners)[:10],
        "session_cookies": sorted(cookies_seen)[:15],
        "csp_summary": csp_flags,
        "cors_origins": sorted(cors_origins)[:15],
        "external_origins": sorted(external_origins)[:40],
        "nextjs_build": nextjs_build,
    }
