# 403 & 401 Authorization Consistency Checks — deep

> Sources: HackTricks (403-and-401-bypasses), OWASP WSTG-ATHZ-02, OWASP API2:2023 / API5:2023, Next.js CVE-2025-29927.
> Tools: **nomore403**, **ffuf**, **httpx**. Janus: `api_auth_bypass`, `yaml_probe`, `deep_thinker`, `cli_expert` (`403-and-401-bypasses` chain).

## What
Reverse proxies, edge CDNs, framework middlewares (Next.js), and API gateways enforce path, token, IP, or method ACLs differently from backend application handlers. Parser, encoding, middleware-header, token-truthiness, or verb discrepancies expose `401`/`403` routes.

## Technique Categories
1. **Middleware Subrequest & Internal Auth Header Spoofing (`api_middleware_or_gateway_bypass`, CVE-2025-29927):**
   - `X-Middleware-Subrequest` (`middleware:middleware:...`, `src/middleware:...`, `pages/_middleware`), `X-Invoke-Path`, `X-Accel-Redirect`, `X-Forwarded-Prefix: /admin`, `X-Authenticated: true`, `X-Authenticated-User: admin`, `X-Internal-Service: true`, `X-Gateway-Auth: true`.
2. **Broken Auth Empty / Null Token Truthiness (`api_empty_token_truthiness_bypass`):**
   - Probe `Authorization: Bearer null`, `Bearer undefined`, `Bearer `, and empty `Basic Og==` gated strictly against a random bogus bearer token negative control.
3. **Path Normalization, Fullwidth Slash & Suffix Variants (`api_path_normalization_bypass`):**
   - `/public/../path`, `//path//`, `/path/`, `/path/.`, `/%2e/path`, `/%252e/path`, `/;/path`, `/.;/path`, `/..;/path`, `/path.json`, `/path.html`, `/path;jsessionid=1`, `/path%20`, `/path%09`, `/path;.css`, `/%2fpath`, Unicode fullwidth slash `/%ef%bc%8fpath`, case switching.
4. **URL, CDN IP, Scheme & Hop-by-Hop Headers (`api_header_url_override`, `api_ip_header_bypass`, `api_scheme_header_bypass`, `api_hop_by_hop_bypass`):**
   - URL overrides sent to `/` and target URL: `X-Original-URL`, `X-Rewrite-URL`, `X-Override-URL`.
   - Localhost/CDN/routing trust headers: `X-Forwarded-For`, `X-Originating-IP`, `X-Remote-IP`, `X-Remote-Addr`, `X-Client-IP`, `X-Real-IP`, `Forwarded-For`, `True-Client-IP`, `CF-Connecting-IP`, `Fastly-Client-IP`, `X-Cluster-Client-IP`, `Cluster-Client-IP`, `X-ProxyUser-Ip`, `X-Azure-ClientIP`, `X-Custom-IP-Authorization`, `Client-IP`, `X-Forwarded`, `X-Forwarded-Host: localhost`, `Host: 127.0.0.1`, RFC 7239 `Forwarded: for=127.0.0.1`, and `Referer: /admin`.
   - Scheme / TLS / port gates: `X-Forwarded-Proto: https`, `X-Forwarded-Scheme: https`, `X-Forwarded-SSL: on`, `Front-End-Https: on`, `X-Forwarded-Port: 443`.
   - **Hop-by-Hop Header Stripping (`Connection`):** send `Connection: close, X-Forwarded-For` / `Connection: close, X-Real-IP, True-Client-IP` / `Connection: close, X-Forwarded-Host` / `Connection: close, Cookie` to trick intermediate proxies into dropping security/IP headers before forwarding to the origin (validated against `Connection: close, X-AR-Bogus-Ctrl-9x` control).
5. **HTTP Verb Tampering & Method Overrides (`api_verb_tampering_bypass`, `api_verb_override_bypass`):**
   - Safe alternate verbs (`HEAD`, `OPTIONS`) and headers (`X-HTTP-Method-Override`, `X-Method-Override`, `X-HTTP-Method`).

## Methodology
1. Collect all `401`/`403` GET/HEAD flows from A/B sessions and test empty/null bearer truthiness against bogus-token controls.
2. Probe path normalization variants, Next.js/gateway middleware headers, URL override headers, CDN/IP/scheme/hop-by-hop `Connection` stripping headers, and verb tampering/overrides.
3. Validate every `200 OK` non-error hit against `_is_soft_404` negative controls so SPA catch-all routes are suppressed.

## Signals
Restricted `401`/`403` endpoint returns `200 OK` distinct from soft-404 and bogus-token controls under a mutated path, `X-Middleware-Subrequest`/`Bearer null`, trust header, alternate verb, or method override.

## Fix
Enforce authentication and role authz inside backend handlers/data layer rather than edge middleware alone; strip `X-Middleware-Subrequest`, `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-For`, `X-Authenticated-User`, `Forwarded`, and method-override headers at the edge; explicitly validate bearer token structure instead of truthiness; canonicalize URLs uniformly across proxy and app.
