# Host header & routing-header injection — grandmaster deep methodology

> Sources: PortSwigger (Host Header Attacks, Connection-State Attacks, Dangling Markup), HackTricks, OWASP WSTG-CONF, RFC 7239.
> Tools: Burp Repeater, **param-miner**, **httpx**, **curl**, interactsh/OOB collaborator.
> Janus: `host_header` (passive + active forwarding/Host matrix, RFC 7239 multi-hop `Forwarded`, parser differentials, dangling markup breakout, internal vhost routing, raw duplicate/absolute-URI/keep-alive probes, cache poison confirmation, OOB routing SSRF) + `password_reset:host_poison`.

## What
Reverse proxies, CDNs, and backend frameworks frequently disagree on how `Host` or forwarding override headers are parsed, validated, or keyed — exposing password-reset link poisoning, shared cache poisoning, internal virtual-host bypasses, dangling markup HTML breakout, and routing-based SSRF.

## Attack Surfaces & Grandmaster Bypass Matrix
1. **Forwarding & URL Override Headers (`host_header_reflection`):**
   - `X-Forwarded-Host`, `X-Host`, `X-Forwarded-Server`, `X-HTTP-Host-Override`, `X-Original-Host`, `True-Client-Host`, `X-Forwarded-Port`, `Base-Url`, `X-Proxy-URL`.
   - RFC 7239 `Forwarded`: both standard (`host=...;proto=https`), quoted (`host="..."`), and multi-hop chained (`for=127.0.0.1;host="legit", host=evil`).
2. **Direct `Host` & Parser Differentials (`host_header_parser_bypass`):**
   - Direct untrusted `Host`, userinfo confusion (`target:@evil`, `target:80@evil`), non-numeric port (`target:evil`), suffix/prefix (`target.evil`), and dual comma value (`target, evil`).
3. **Ambiguous HTTP/1.1 Wire Requests (Proxy vs Origin Discrepancy):**
   - **Duplicate `Host` Headers:** Frontend checks 1st `Host`, backend reads 2nd (or vice versa).
   - **Absolute-Form Request-Line (`GET https://evil/path HTTP/1.1` + `Host: legit`):** Frontend validates `Host` header while backend constructs URLs from request line URI.
   - **Connection-State Keep-Alive Desync:** First request establishes validated vhost connection state (`Host: legit`); second request reuses socket with poisoned `Host: evil`.
4. **Dangling Markup / Attribute Breakout Escalation (`host_header_dangling_markup_xss`):**
   - Once reflection inside HTML/attributes is confirmed, test unescaped quotes (`" ar-dm="1`) allowing dangling attribute slurping (`<link href="//evil" ...`) to leak CSRF tokens or HTML contents.
5. **Internal Virtual Host Ambiguity (`host_header_internal_vhost_bypass`):**
   - Override `Host: localhost`, `Host: 127.0.0.1`, `Host: internal`, `Host: admin.localhost` and diff against a nonexistent bogus vhost control (`ar-nonexistent-vhost-9x.invalid`) to reject default catch-all virtual hosts.
6. **Cache-Key Poisoning & OOB Routing SSRF (`host_header_oob`):**
   - Follow up cacheable reflected responses with clean cache-busted verification (`?ar_hcb=...`) to confirm persistence; inject isolated OOB domains into `X-Forwarded-Host` and `Host` to confirm blind backend SSRF routing.

## Methodology
1. Check captured traffic passively for reflected forwarding headers (`host_header_passive.yaml`).
2. Sweep all captured GETs, safe reset/invite POSTs, and recon auth routes across forwarding overrides, RFC 7239 multi-hop, and parser differentials.
3. On reflected HTML responses, verify quote/attribute breakout (dangling markup). On cacheable responses, send a clean cache-busted follow-up to prove cache persistence.
4. Differential-test internal virtual hosts (`localhost`, `127.0.0.1`) against an explicit bogus-vhost negative control.
5. Probe raw HTTP/1.1 duplicate `Host`, absolute-URL request line, and persistent keep-alive connection-state switching against live listeners, plus OOB routing probes when `ctx.oob` is active.

## Signals
- Canary domain reflected in `Location`, `Refresh`, HTML link/canonical attributes, or password-reset links (confirmed persistent on follow-up when cacheable).
- Unescaped quote/attribute marker injected in HTML output.
- Internal `localhost`/`127.0.0.1` `Host` override exposes privileged status/body absent from both baseline and bogus-vhost control.
- Raw duplicate `Host`, absolute-form request line, or keep-alive second request reflects canary; OOB server records inbound DNS/HTTP routing callback.

## Remediation
Never construct URLs, redirects, or cache keys from request `Host` or forwarding headers — use fixed server configuration (`BASE_URL`); drop duplicate `Host` headers; enforce strict request-line vs `Host` normalization and reject unrecognized `Host` values with `400/421` at the edge proxy.
