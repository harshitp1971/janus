# OAuth Modern Extensions — PAR, JAR, DPoP, form_post & Refresh Rotation — deep

> Sources: RFC 9700 (OAuth 2.0 Security BCP), RFC 9126 (PAR), RFC 9101 (JAR), RFC 9449 (DPoP),
> PortSwigger OAuth Research (2024–2026). Tools: **OAUTHScan**, **JWT Editor**, **DOM Invader**.
> Janus: `oauth_modern`, `bridge/analyzer`.

## What
Modern OAuth deployments harden authorization requests with Pushed Authorization Requests (PAR),
JWT-Secured Authorization Requests (JAR), Demonstrating Proof-of-Possession (DPoP), and
`response_mode=form_post`. Vulnerabilities arise from insecure fallbacks, parser mismatches,
missing `jti`/method/URI validation on DPoP proofs, `form_post` reflection, or missing refresh token
rotation.

## Where to look
- `/par` / `request_uri` parameter on `/authorize`
- `request` JWT parameter on `/authorize` (JAR)
- `DPoP` HTTP request header on `/token` and API resource servers
- `response_mode=form_post` callbacks & SPA `window.postMessage` handlers
- `/token` `grant_type=refresh_token` responses and reuse behavior

## Methodology
1. **PAR / JAR fallback & override:** If `/authorize` uses `request_uri` (PAR) or `request` (JAR), test whether the Authorization Server still accepts unsigned raw query params (`redirect_uri`, `scope`) directly or lets query params override the signed JAR/PAR payload.
2. **JAR signature tampering:** Decode the `request` JWT; test `alg:none`, `RS256->HS256` confusion, or expired `exp`/`nbf`.
3. **DPoP proof validation:** Inspect `DPoP` JWT headers (`alg`, `jwk`) and claims (`htm`, `htu`, `jti`, `iat`, `ath`). Reject `alg:none` and symmetric `HS*` algorithms (RFC 9449 §4.3), verify `jti` uniqueness across requests, and ensure private keys/tokens are kept out of `localStorage`.
4. **form_post & postMessage:** For `response_mode=form_post`, check reflection of `state`/`client_id` inside the auto-posting HTML form. For SPA callbacks, audit `window.addEventListener("message", ...)` for missing or substring-bypassable `event.origin` checks (`indexOf`/`startsWith`/`includes`) or `window.opener.postMessage(..., "*")`.
5. **Refresh token rotation:** Replay a previously used `refresh_token` at `/token`; verify whether the server rejects reuse and revokes the token family.

## Signals
- Unsigned query `redirect_uri`/`scope` overrides `request`/`request_uri`; `DPoP` proof accepted on mismatched `htm`/`htu` or duplicate `jti`; old `refresh_token` issues new access tokens; `postMessage` uses `"*"` or skips `event.origin`.

## Fix
Require PAR/JAR strictly (disable raw query fallback and enforce signature validation); validate DPoP `htm`, `htu`, `jti` uniqueness, and key thumbprint `cnf.jkt`; enforce strict `origin` checks in `postMessage`; implement Refresh Token Rotation with reuse detection.

