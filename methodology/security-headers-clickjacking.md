# Security headers & clickjacking — deep

> Sources: OWASP Secure Headers Project, PortSwigger (clickjacking), HackTricks (`xs-search`, `css-injection`), MDN, xsleaks.dev.
> Tools: **securityheaders.com**, Burp Suite, Janus: `cors_headers` (passive CSP, XFO, COOP/CORP/COEP, Referrer-Policy, HSTS, XS-Leak isolation & active cross-site Fetch-Metadata / search-oracle differential audits).

## What
Missing or weak HTTP security response headers expose sensitive auth/consent pages to UI framing
(clickjacking), weaken XSS defense-in-depth (missing/unsafe CSP), leak authorization parameters via
`Referrer-Policy`, or weaken HTTPS downgrade protection (missing HSTS).

## Headers & Clickjacking Checks
1. **Framing Protection (`clickjacking_auth_page`):** Sensitive auth, OAuth consent, login, and account pages missing both `X-Frame-Options` (`DENY`/`SAMEORIGIN`) and CSP `frame-ancestors` (or setting `ALLOWALL`).
2. **Content-Security-Policy (`weak_csp`, `missing_csp`):** Missing CSP or permissive `'unsafe-inline'`, `'unsafe-eval'`, `data:` script sources, or wildcard `script-src *`.
3. **Referrer Leakage (`weak_referrer_policy_sensitive_url`):** URLs carrying `?code=`, `?token=`, or `?state=` without strict `Referrer-Policy` (`no-referrer` / `strict-origin-when-cross-origin`).
4. **Transport Hardening (`missing_hsts`):** HTTPS auth/API endpoints missing `Strict-Transport-Security`.

## Methodology
1. Inspect captured HTML responses on sensitive auth/consent/account routes for `X-Frame-Options` and CSP `frame-ancestors`.
2. Audit `Content-Security-Policy` directives for `'unsafe-inline'`, `'unsafe-eval'`, `data:`, and wildcard script sources.
3. Inspect query-token/OAuth callback responses for `Referrer-Policy` (`unsafe-url` / `no-referrer-when-downgrade` / missing).
4. Audit HTTPS endpoints for `Strict-Transport-Security` coverage.

## Signals
Sensitive auth/consent HTML pages lack both `X-Frame-Options` and CSP `frame-ancestors`; CSP enables `'unsafe-inline'` or `'unsafe-eval'`; token-bearing URLs omit strict `Referrer-Policy`; HTTPS auth endpoints omit HSTS.

## Remediation
Set `Content-Security-Policy` with explicit `frame-ancestors 'none'` (or `'self'`) and nonce/hash script policies (avoiding `'unsafe-inline'`/`'unsafe-eval'`), `X-Frame-Options: SAMEORIGIN`, `Strict-Transport-Security: max-age=31536000; includeSubDomains`, and `Referrer-Policy: no-referrer` or `strict-origin-when-cross-origin`.

---

## XS-Leaks & XS-Search Side-Channel Audit — Deep Connected Reference

When cross-origin isolation headers (`COOP`, `CORP`, `COEP`, `frame-ancestors`, `nosniff`, `SameSite`, and `Sec-Fetch-Site` Fetch Metadata) are missing on authenticated endpoints, cross-site pages can infer sensitive query outcomes or application states via browser side channels without needing CORS or XSS:

1. **Error / Status / Redirect & JavaScript Execution Oracles (`xs_leak_search_oracle`):**
   - `<script src=...>`, `<img src=...>`, or `<object>` `onload` vs `onerror` events leak whether an authenticated search/API returned `200` vs `404`/`400`/`500` or MIME type accepted by the parser (mitigated by `X-Content-Type-Options: nosniff` + `CORP: same-origin`).
2. **Timing, `performance.now()` + Heavy Task & Event-Loop Blocking (`lazy` Images):**
   - Measuring cross-origin navigation/resource duration (`performance.now()`) when matching queries trigger heavy DOM highlighting, large JSON payloads, or scroll/lazy-image layout shifts (`loading="lazy"`) that contend on the main event loop thread.
3. **Browser Connection Pool Saturation & Cross-Origin State:**
   - Contending on per-host TCP/HTTP socket limits from another origin lets attackers time whether an unrelated cross-origin endpoint issued slow DB work or subresource fetches.
4. **Cookie-Jar Size Oracles (`400`/`431`):**
   - Oversized subdomain/cookie-jar state triggers server `400 Bad Request` / `431` headers on targeted requests while leaving unaffected routes `200`, forming a cross-origin error-event oracle (`HttpOnly` does not prevent client `document.cookie` quota exhaustion on shared parent domains).
5. **Frame-Count & Window References (`window.frames.length`):**
   - Without `Cross-Origin-Opener-Policy: same-origin` (`COOP`) and `X-Frame-Options`/`CSP frame-ancestors`, opened popups/iframes leak `window.frames.length` (e.g. conditional result iframes vs zero-result pages).

### Safe Audit & Chaining Signals
- Janus safely checks `xs_leak_missing_isolation_headers` (`COOP`, `CORP`, `frame-ancestors` gaps), `xs_leak_cross_site_fetch_metadata_ignored` (`Sec-Fetch-Site: cross-site` accepted with `Cookie`), and non-destructive `xs_leak_search_oracle` (hit vs miss status/size divergence under `cross-site` requests) without running browser DoS floods.
- **Correlator Chain:** Connected via `chain_xs_leak_cross_origin_oracle` in `checks/correlator.py` when XS-Leak oracles pair with weak `SameSite`/framing/session findings.
