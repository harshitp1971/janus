# Server-Side Request Forgery (SSRF) — deep

> Sources: PortSwigger (ssrf) Academy, HackTricks (ssrf), OWASP API7:2023.
> Tools: Burp Collaborator / **interactsh**, **SSRFmap**. Janus: `ssrf_surface` (multi-surface + recon SSRF discovery + OOB/RFC2606 diagnostic audit) + `oidc-ssrf`.

## What
The application fetches a URL controlled by user input across query params, nested JSON bodies,
form parameters, webhook/callback integrations, or OIDC registration/JWKS URIs without strict
outbound host/IP validation.

## Detection Architecture (Strictly Non-Destructive)
1. **Multi-Surface & Recon Discovery (`ssrf_surface`):**
   - Scan GET query params, recursively flattened JSON objects, `x-www-form-urlencoded` fields, SSRF-prone HTTP headers (`X-Webhook-URL`, `X-Callback-URL`, `X-Proxy-URL`, `X-Fetch-URL`, `X-WAP-Profile`, `Profile`, `Destination`, `Contact`), CSS/theme LESS inputs (`; @import (inline) "OOB";` -> `ssrf_less_import_oob`), and recon-discovered `"ssrf"` endpoints in `attack_surface.json`.
   - Identify OIDC fetch surfaces (`jwks_uri`, `request_uri`, `logo_uri`), active `X-WAP-Profile` OOB callbacks, and passive outbound client/DNS error leaks (`ssrf_outbound_error_leak`).
2. **Controlled Out-of-Band Callback Confirmation (`ssrf_oob_confirmed`, `ssrf_allowlist_parser_bypass_oob`):**
   - When an authorized collaborator (`ctx.oob.active`) is configured, inject isolated OOB callback URLs across GET/JSON/form URL inputs and verify DNS/HTTP interactions.
   - Test parser-differential allowlist handling safely using userinfo authority targeting ONLY the configured collaborator (`https://original.host@oob.host`).
3. **Diagnostic Non-OOB Outbound Error Check (`ssrf_outbound_fetch_confirmed`):**
   - Probe with RFC 2606 reserved `.invalid` host (`ar7k9z-nonexistent.invalid`) to identify explicit server-side HTTP client/DNS exception traces without probing internal networks.

## Methodology
1. Enumerate all URL-accepting parameters from captured GET, JSON, form, and recon endpoints.
2. Inspect captured responses passively for outbound fetch stack traces and unguarded `jwks_uri` / webhook settings.
3. Inject controlled OOB callback URLs and wait/poll `oob.poll_token()` across query, form, and nested JSON inputs.
4. When direct OOB fails due to host filtering, test authorized userinfo parser normalization pointing to the OOB host; otherwise inspect RFC 2606 `.invalid` client errors cleanly.

## Signals
Out-of-Band DNS/HTTP interaction received by `OOBManager`; outbound HTTP client / DNS `ENOTFOUND` error reflected on RFC 2606 `.invalid` domain probe; OIDC dynamic fetch callback observed.

## Remediation
Enforce explicit host and `https://` allowlists; resolve DNS and block loopback, link-local, and private IP ranges; disable automatic HTTP redirects on server-side fetchers; require IMDSv2 on cloud workloads.
