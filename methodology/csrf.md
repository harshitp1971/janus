# Cross-Site Request Forgery (CSRF) — deep

> Sources: PortSwigger (csrf) Academy, HackTricks, OWASP WSTG-SESS-05, Fetch Metadata (Sec-Fetch-Site).
> Tools: Burp Suite CSRF auditing, SameSite attribute inspector.
> Janus: `csrf_check` (passive cookie/token/entropy/double-submit/SameSite audit + safe active validation).

## What
A state-changing HTTP endpoint relies solely on ambient browser credentials (cookies) without an
unpredictable session-bound anti-CSRF token, strict `SameSite` policy, or server-side `Origin` /
`Sec-Fetch-Site` enforcement.

## Vulnerability Classes & Bypass Patterns
1. **Token Missing / Ignored / Unbound (`csrf_missing_token`, `csrf_token_not_validated`, `csrf_token_not_bound_to_session`):**
   - State-changing requests accept cookies without any anti-CSRF token or custom preflight header.
   - Server validates token syntax only, accepts omitted/empty tokens, or uses a global/shared token valid across User A and User B sessions.
2. **Token Leakage, Entropy & Double-Submit Weaknesses (`csrf_weak_or_static_token`, `csrf_double_submit_cookie_weakness`):**
   - Tokens transmitted in URL query strings leak via `Referer` headers and proxy logs.
   - Short (<12 chars), numeric, or cross-user identical tokens are predictable.
   - Unsigned double-submit cookies (`header == non-HttpOnly cookie` without `__Host-` + HMAC session binding) are weakened by cookie fixation.
3. **SameSite Weaknesses & Chromium Lax+POST Window (`csrf_samesite_implicit_lax_window`):**
   - `SameSite=None` permits cross-site credentialed POSTs; omitted `SameSite=` attributes leave freshly issued session cookies exposed to top-level cross-site POSTs during Chromium's 2-minute `Lax+POST` default window and in non-Lax browsers.
4. **Content-Type & Fetch-Metadata Gaps (`csrf_content_type_text_plain`, `csrf_cross_origin_accepted`, `csrf_method_override_bypass`):**
   - JSON endpoints without custom preflight headers that accept `Content-Type: text/plain` become CORS-simple requests without preflight.
   - Framework `_method` overrides (e.g., `POST ?_method=PUT`) can bypass method-specific CSRF middleware.
   - Cookie-authenticated state-changing `GET` routes bypass `SameSite=Lax` protections (`csrf_get_state_change`).
   - Unprotected form-urlencoded login endpoints setting non-Strict cookies expose Login CSRF (`csrf_login_form_unprotected`).

## Methodology
1. Inspect `Set-Cookie` posture (`SameSite=Strict`/`Lax`/omitted/`None`, `HttpOnly`, `__Host-` prefix) and correlate against captured state-changing requests.
2. Audit present anti-CSRF tokens passively for URL leakage, low entropy, cross-user reuse (A == B), and unsigned double-submit mirroring.
3. Differentially verify CSRF enforcement on non-destructive endpoints by comparing authenticated baseline against unauthenticated controls, omitted tokens, invalid dummy tokens, and User B token substitution.
4. Probe JSON endpoints lacking custom CORS headers with `Content-Type: text/plain` and verify cross-origin `Origin` / `Sec-Fetch-Site: cross-site` rejection.
5. Verify HTTP method semantics (`GET` state-changing routes and `POST` `_method` overrides) and unauthenticated form Login CSRF surfaces.

## Signals
Authenticated baseline returns 2xx while unauthenticated control returns 401/403, yet omitting/corrupting the CSRF token, swapping User B's token, downgrading `Content-Type` to `text/plain`, or sending `Origin: https://evil.example` with `Sec-Fetch-Site: cross-site` still succeeds identically; session cookies omit `SameSite` or use `SameSite=None`.

## Remediation
Require unpredictable CSPRNG tokens cryptographically bound (HMAC) to the user's session ID; set explicit `SameSite=Lax` or `SameSite=Strict` with `__Host-` prefix where possible; reject non-`application/json` `Content-Type`s (HTTP 415) on JSON APIs; enforce `Sec-Fetch-Site` and `Origin` allowlists as defense-in-depth; never execute state mutations on `GET` and disable arbitrary `_method` overrides.
