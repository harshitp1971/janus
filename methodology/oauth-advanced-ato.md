# OAuth Advanced Account-Takeover Chains (2024+) — deep

> Sources: Snyk "Hijacking OAuth flows via Cookie Tossing" (CVE-2024-21583, Nov 2024), Frans Rosén / Detectify "dirty dancing in sign-in OAuth flows", Innocenti et al. (redirect path confusion / parameter pollution, 2023), Palo Alto Unit 42 "current landscape of OAuth attacks". Tools: Burp, interactsh. Janus: `oauth_params` / `oauth_redirect` / `oauth_modern` / `code_binding` / `cors_headers`.
> See also: `oauth-redirect-uri`, `oauth-pkce-state`, `oauth-code-token-theft`, `oauth-mixup-linking`.

## What
Modern OAuth account takeovers rarely hinge on one broken check — they chain a **non-happy-path** flow quirk with a **code/token leak** primitive. This playbook collects the 2024-era chains that the per-RFC OAuth playbooks don't cover on their own.

## Techniques
1. **Cookie tossing on the OAuth flow (CVE-2024-21583)** — from a sibling/sub-domain (via subdomain XSS, a cookie-injection bug, or a shared parent domain), set a `state` / session / `oauth_*` cookie that the IdP or RP reads during callback, overwriting the victim's and binding the victim's `code` to the **attacker's** session → attacker ends up authenticated as the victim (or the victim is silently logged into the attacker's account). The GitPod fix used the `__Host-` cookie prefix.
2. **"Dirty dancing" / non-happy-path (Frans Rosén)** — deliberately break the dance (invalid `scope`, `response_type` swap, forced error pages, `prompt=none`, duplicated params) so the `code`/`token` lands on an error/intermediate page that leaks it via `Referer`, `postMessage`, or an open redirect → single-click ATO.
3. **Redirect-URI path confusion & parameter pollution** — path-normalization or duplicate `redirect_uri` / `client_id` differences between IdP and RP route the `code` to an attacker path on an otherwise-allowed host (extends `oauth-redirect-uri`).
4. **Cross-connector / cross-tenant client-ID confusion (Unit 42)** — a multi-tenant RP maps the returned token/`code` to the wrong connector/tenant, or trusts an attacker-chosen `client_id`/issuer, mixing identities (extends `oauth-mixup-linking`).
5. **Weak / replayable `state`** — guessable, missing, or reused `state` enables login CSRF: silently log the victim into the attacker's account (data capture) or vice versa.

## Methodology
1. Map the full flow and every redirect/callback hop; capture `authorize`, `token`, callback, and any error pages for both User A and User B.
2. Test **cookie tossing**: from an in-scope sibling/sub-domain you control, set the `state`/session/`oauth_*` cookie and run the victim flow — does the callback bind to your session? Check for `__Host-` / `__Secure-` prefixes and cookie `Domain` scoping.
3. Walk **non-happy paths**: swap `response_type`, drop/duplicate `state` / `redirect_uri` / `client_id`, force errors, `prompt=none` — watch where `code`/`token` ends up and whether it leaks via `Referer` / `postMessage` / open redirect.
4. Test **redirect-uri** path confusion + parameter pollution against the allowed hosts (coordinate with `oauth-redirect-uri`).
5. For multi-tenant RPs, test **client-id / issuer confusion** and connector mapping (coordinate with `oauth-mixup-linking`).
6. Confirm `state` is per-session, unguessable, single-use, and validated (login-CSRF check).

## Signals
Callback binds the victim's `code` to an attacker-set cookie/session; `code`/`token` leaks to an attacker path, `Referer`, or `postMessage` on a non-happy path; a duplicate / path-confused `redirect_uri` reaches an attacker path on an allowed host; `state` missing, guessable, or reused.

## Fix
Scope OAuth/session cookies with the `__Host-` prefix (no `Domain`, `Secure`, `Path=/`) so siblings can't toss them; exact-match `redirect_uri` (no path normalization, reject duplicates); bind the `code` to the initiating session plus PKCE; use a per-session, single-use, validated `state`; validate `iss` / `aud` / `client_id` on callback; set `Referrer-Policy: no-referrer` on callback pages and never reflect flow params. See `oauth-pkce-state` and `oauth-code-token-theft`.
