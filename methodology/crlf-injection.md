# CRLF Injection (`0d 0a`) & HTTP Response Splitting — Deep

> Sources: HackTricks (`pentesting-web/crlf-0d-0a.html`), OWASP WSTG-INPV-15 / CWE-113, PortSwigger HTTP Response Splitting research.
> Tools: **Janus `crlf`** (`crlf_passive`, `crlf_active`), **crlfuzz**, **httpx**, **nuclei**, **curl**.

## What
User input containing Carriage Return (`\r`, `0x0D`, `%0d`) and/or Line Feed (`\n`, `0x0A`, `%0a`) written unescaped into HTTP response headers (`Location`, `Set-Cookie`, custom headers) splits header boundaries:
- **CRLF Header Injection:** Injects arbitrary response headers (`Set-Cookie`, `Location`, `Access-Control-Allow-Origin`, `X-*`).
- **HTTP Response Splitting (Double-CRLF `\r\n\r\n`):** Escapes header section into the HTTP response body, enabling full response hijacking, cached/reflected XSS (`X-XSS-Protection: 0` + `Content-Type: text/html`), and proxy cache poisoning.

---

## 1. Delimiters, Encodings & Filter Bypasses
WAFs and naive sanitizer regexes often block `%0d%0a` literally while upstream proxies/runtimes decode alternate representations:
- **Standard / Single-byte:** `%0d%0a`, `%0a` (LF-only), `%0d` (CR-only)
- **Delimiter-prefixed:** `%3f%0d%0a` (query `?` prefix), `%23%0d%0a` (fragment `#`), `%20%0d%0a` (space prefix), `%0d%20%0a` (parser differential)
- **Double-encoded:** `%250d%250a`, `%250a` (upstream reverse-proxy + backend double URL-decode)
- **UTF-8 / Unicode character downcasting (Node.js / Java / proxy byte truncation):**
  - `U+560D` (`%E5%98%8D` -> `0x0D` `\r`) and `U+560A` (`%E5%98%8A` -> `0x0A` `\n`)
  - Both orders & standalone: `%E5%98%8D%E5%98%8A`, `%E5%98%8A%E5%98%8D`, `%E5%98%8A`, `%E5%98%8D`

---

## 2. High-Impact Exploitation & Cross-Vulnerability Escalation
1. **`Set-Cookie` Session Fixation & Cookie Tossing (`crlf_set_cookie_injection`):**
   Injecting `Set-Cookie: ar7k9z_ck=1; Path=/` fixes session cookies before login, bypasses CSRF double-submit cookies, or sets overlapping domain cookies.
2. **HTTP Response Splitting -> Reflected/Cached XSS (`crlf_response_splitting_confirmed`):**
   Pair double-CRLF (`%0d%0a%0d%0a`) with `X-XSS-Protection: 0` and `Content-Type: text/html` before injecting the body payload to bypass legacy header sanitizers and poison shared CDN caches.
3. **`Location` Redirect Hijack (`crlf_location_injection`):**
   Override or inject `Location: https://evil.example/` on 3xx responses (and chain into OAuth `redirect_uri` token leakage).
4. **CRLF-to-SSRF Text-Protocol Smuggling (`chain_ssrf_crlf_protocol_smuggling`):**
   When an SSRF sink speaks raw sockets or HTTP/1.1 (`http://`, `gopher://`, backend `curl`/`urllib`), CRLF characters inject raw newline commands into internal plain-text protocols (**Redis**, **Memcached**, **SMTP**, internal HTTP/1.1 smuggling).
5. **Log Injection / Forging & Proxy Cache Poisoning (`chain_crlf_session_cache_escalation`):**
   CRLF inside `Referer`, `User-Agent`, `X-Forwarded-Host`, URL path segments, or form inputs corrupts structured access logs or injects poisoned `Vary` / caching headers.

---

## Janus Methodology (Safe & Negative-Controlled)
1. **Passive (`crlf_passive`):** Flag disclosed CR/LF validation errors (`crlf_header_error_leak`), embedded multi-line headers (`crlf_passive_multiline_header`), and captured requests whose `%0d`/`%0a`/`%e5%98%8d` header injections appear in `Set-Cookie`/`Location`/response headers (`crlf_passive_header_reflection`).
2. **Negative Control First:** Before every active probe, send a clean baseline canary (`ar7k9z_ctrl`). Suppress if `X-Janus-CRLF`, `ar7k9z_ck=1`, `evil.ar7k9z.example`, or `ar7k9z_split_body` is already present.
3. **Multi-Surface Active Probing (`crlf_active`):** Test GET query parameters (prioritizing `next`, `url`, `redirect`, `lang`, `locale`, `theme`, `filename`), URL path segments, safe `POST x-www-form-urlencoded` fields, and `Referer`/`User-Agent`/`X-Forwarded-Host` headers across all 13 delimiter & Unicode variants.
4. **Sink Escalation:** Whenever arbitrary header injection passes (or via direct `Set-Cookie`/`Location` fallback when custom `X-*` names are filtered), explicitly confirm `Set-Cookie`, `Location`, and double-CRLF body splitting with strictly benign markers.

## Fix
- Reject (do not silently normalize) `\r`, `\n`, null bytes, and Unicode line-separator codepoints (`U+560A`, `U+560D`, `U+0085`, `U+2028`, `U+2029`) in all values destined for response headers or upstream requests.
- Use strict typed framework header APIs that enforce RFC 9110 header-field syntax rather than string concatenation; validate redirect targets against an exact origin allowlist.
