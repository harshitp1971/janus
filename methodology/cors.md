# CORS misconfiguration — deep

> Sources: PortSwigger (cors) Academy, HackTricks, OWASP WSTG-CLNT-07, CORS-RFC1918 (PNA).
> Tools: Burp Suite, **CORScanner**.
> Janus: `cors_headers` (passive CORS/PNA/Vary audit + active Origin allowlist, regex/parser bypass, scheme downgrade, and PNA preflight checks).

## What
Permissive `Access-Control-Allow-Origin` (ACAO) combined with `Access-Control-Allow-Credentials: true`
(ACAC) or overly broad Private Network Access (`Access-Control-Allow-Private-Network: true`) exposes
authenticated API data, tokens, or local-network endpoints to unauthorized origins.

## Vulnerability Patterns
1. **Wildcard or Reflected Arbitrary Origin + Credentials (`cors_wildcard_creds`, `cors_arbitrary_origin`, `cors_origin_reflected`):**
   - Server echoes untrusted `Origin: https://evil.example` with `ACAC: true`.
2. **Trusted `null` Origin (`cors_null_origin`, `cors_null_origin_trusted`):**
   - Sandboxed iframes, cross-origin redirects, and local contexts send `Origin: null`.
3. **Regex / Prefix / Suffix & Subdomain Bypass (`cors_origin_regex_bypass`, `cors_subdomain_wildcard_creds`):**
   - Flawed origin validation accepts `target.evil.example`, `eviltarget.com`, `target_.evil.example`, or trusts any arbitrary subdomain with credentials.
4. **Insecure Scheme & PNA Exposure (`cors_insecure_http_origin`, `cors_http_downgrade_trusted`, `cors_private_network_exposed`, `cors_private_network_preflight_open`):**
   - HTTPS endpoints trusting plaintext `http://` origins or responding `Access-Control-Allow-Private-Network: true` to untrusted external preflights.
5. **Caching Discrepancy (`cors_missing_vary_origin`):**
   - Dynamic ACAO responses missing `Vary: Origin` risk shared-cache cross-origin collisions.

## Methodology
1. Inspect captured responses passively for `ACAO: *`, `ACAO: null`, plaintext `http://` ACAO, missing `Vary: Origin`, and `Access-Control-Allow-Private-Network: true`.
2. Probe authenticated `GET` endpoints actively with `Origin: https://evil.example` and `Origin: null`, inspecting `ACAO` and `ACAC`.
3. When strict allowlisting blocks arbitrary origins, test dynamic suffix/prefix/backtick parser bypasses (`https://<host>.evil.example`, `https://evil<host>`), subdomain wildcarding, and `http://` scheme downgrade.
4. Issue `OPTIONS` preflight checks with `Access-Control-Request-Private-Network: true` against untrusted origins when supported.

## Signals
`Access-Control-Allow-Origin` reflects an untrusted/bypass Origin or `null` paired with `Access-Control-Allow-Credentials: true`; dynamic ACAO response omits `Vary: Origin`; PNA preflight returns `Access-Control-Allow-Private-Network: true` for untrusted origins.

## Remediation
Validate parsed Origin (`scheme`, `hostname`, `port`) against a strict exact-match allowlist; never reflect raw `Origin`, never trust `null` or plaintext `http://` origins with credentials, include `Vary: Origin` on dynamic CORS responses, and restrict `Access-Control-Allow-Private-Network` explicitly.
