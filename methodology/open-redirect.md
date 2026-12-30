# Open redirect — deep

> Sources: PortSwigger, HackTricks (open-redirect), OWASP WSTG-CLNT-04.
> Tools: Burp Suite, **Oralyzer**.
> Janus: `open_redirect` (active server `Location` + client meta/JS sink + parser-differential probe) + [oauth-redirect-uri](oauth-redirect-uri.md).

## What
The application accepts a user-controlled URL in query parameters, POST form fields, or routing
logic and redirects the client off-domain without validating the parsed authority—enabling
credential phishing, OAuth `code`/`token` exfiltration chains, and SSRF allowlist bypasses.

## Target Surfaces & Bypass Differentials
1. **Known & Auto-Discovered Redirect Parameters:** `next`, `redirect`, `redirect_uri`, `redirect_url`, `return`, `returnTo`, `returnUrl`, `continue`, `dest`, `destination`, `go`, `goto`, `target`, `callback`, plus any query parameter reflected in a `3xx` `Location` header.
2. **Parser-Differential Bypasses:**
   - Protocol-relative (`//evil.example`), backslash/slash normalization (`/\evil.example`, `https:\\evil.example`), triple/quad-slash (`///evil.example`, `////evil.example`), scheme-without-slash (`https:evil.example`), whitespace/tab stripping (`/\t/evil.example`), percent-encoded slashes (`/%2f%2fevil.example`, `/%2f%5cevil.example`), userinfo authority (`https://target@evil.example`, `https://target\@evil.example`), and domain-suffix confusion (`https://target.evil.example`).
3. **Client-Side Redirect Sinks (`open_redirect_client_side`):**
   - `200 OK` responses reflecting off-domain destinations into `<meta http-equiv="refresh">` or JS `location` (`location.href`, `location.assign`, `location.replace`).

## Methodology
1. Identify query parameters and auth/login POST form fields matching redirect names or echoed in captured `3xx` `Location` responses (excluding OAuth `/authorize` handled separately).
2. Probe ordered URL and parser-differential variants (`https://evil.example`, `//`, `/\`, `https:\\`, `////`, `/\t/`, `@`, suffix confusion, `/%2f%2f`) cleanly.
3. Parse normalized `Location` / client sink authorities strictly with `urlparse` (stripping whitespace and normalizing leading authority slashes/backslashes) so same-origin query echoes (`/login?next=https://evil.example`) do not false-positive.
4. Assess OAuth/SSRF chaining impact when OAuth authorize flows exist on the same target.

## Signals
Normalized `Location` header authority or client `meta`/`location` destination resolves directly to `evil.example` (or subdomain `*.evil.example`), rather than remaining on a same-origin path query string.

## Remediation
Use server-side destination IDs instead of raw URLs, or parse destinations with a standard URL parser verifying exact hostname against a strict allowlist; block protocol-relative `//`, backslashes `\`, userinfo `@`, and non-HTTPS schemes; disable automatic redirect following in server-side HTTP clients.
