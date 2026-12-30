# Web cache poisoning, cache deception & CPDoS — deep

> Sources: HackTricks (`cache-poisoning-via-url-discrepancies`, `cache-poisoning-to-dos`),
> PortSwigger Research ("Gotta Cache 'Em All" / Martin Doyhenard, James Kettle), CPDoS.org.
> Tools: **Param Miner** (Burp), **httpx**, **curl**, collaborator.
> Janus: `cache_poisoning` (passive cache-header audit + cache-busted active WCD/XFH/HMO checks), `cli_expert` (`web-cache-poisoning` chain).

## What
- **Web Cache Deception (WCD):** Tricks a CDN/reverse-proxy into caching a **private/authenticated**
  response under a URL that looks static (stealing user data, PII, or tokens).
- **Cache Poisoning via URL Discrepancies:** Exploits path-mapping delimiters or URL normalization
  mismatches between cache and origin so dynamic/unkeyed inputs get cached under static rules.
- **CPDoS (Cache Poisoning to DoS):** Forces an origin error (`400`/`403`/`405`/`500`) or empty
  response via unkeyed inputs so the cache serves the error to subsequent users.

> **Safety rule:** Always include a unique **cache-buster** (`?ar_cb=<unique>`) when probing live
> targets so you never poison or DoS shared production users.

---

## 1. Web Cache Deception & URL Discrepancies ("Gotta Cache 'Em All")

### Path Mapping & Delimiters
Caches and origins often disagree on delimiter characters (e.g. `;`, `?`, `#`, `!`, `%23`, `%3f`,
`%00`, `%0a`) vs static extensions (`.css`, `.js`, `.ico`, `.png`):
```text
/api/me/nonexistent.css
/api/me;nonexistent.css
/api/me%23.css
/api/me%3f.css
```
If the origin stops at the delimiter (serving `/api/me`) while the cache sees `.css` and stores the
authenticated response, an unauthenticated request to that same URL reads User A's private data.

### URL Normalization Discrepancies
- **Encoded dot-segments / slashes:** `/api/me%2f..%2fstatic/a.css` or `/static/..%2fapi/me`
  (cache resolves `..` differently from the origin, or vice versa).
- **Case sensitivity & double-encoding:** `/%2e%2e/`, `/API/ME` vs `/api/me`.
- **Chaining with unkeyed inputs:** Combine a URL discrepancy with `X-Forwarded-Host` / `X-Host`
  reflection so a dynamic endpoint is cached under a static rule with your injected host/payload.

### Wildcard Cache-Rule Escape via Inconsistent Decoding (Harel "wildcard WCD" / ChatGPT ATO, 2024)
Cache rules are often **wildcard-scoped** (cache everything under `/assets/*`, or any `*.js`). When the
cache and origin **decode/normalize the path differently**, a crafted URL can match the static wildcard
rule at the cache (so the response is cached) while the origin resolves it to a **dynamic, authenticated**
endpoint — escaping the rule's intended scope. Harel's ChatGPT ATO used inconsistent decoding + path
traversal to pull an authenticated endpoint under a cacheable wildcard path:
```text
/assets/..%2f..%2fapi/me          (cache matches /assets/* ; origin resolves /api/me)
/api/me%2f..%2f..%2fassets/x.js   (cache matches *.js      ; origin resolves /api/me)
/static/%2e%2e/account            (traversal decode depth differs cache vs origin)
```
Enumerate the cache's wildcard rules (static dirs, extensions) from `Cache-Control` / `X-Cache` behavior,
then traverse from a known-cached path into an authenticated endpoint using encoded `../` whose decode
depth the origin honors but the cache does not (or vice versa). Confirm with a cache-buster (`?ar_cb=...`),
then an unauthenticated clean read.

---

## 2. Cache Poisoning to DoS (CPDoS)
Three primary CPDoS primitives when caches store error responses (`400`/`405`/`500`):
1. **HHO (HTTP Header Oversize):** Send an oversized unkeyed header (`X-Oversized-Header: ...`)
   that the CDN forwards but the origin rejects with `400 Bad Request` — if cached, subsequent
   clean requests receive `400`.
2. **HMC (HTTP Meta Character):** Unkeyed header containing control characters (`\r`, `\n`, `\a`)
   passes through the cache and causes a cached origin `400`/`500` error.
3. **HMO (HTTP Method Override):** Send `X-HTTP-Method-Override: HEAD` (or `POST`/`DELETE`) on a
   `GET` request. If the origin responds with `405` or an empty `HEAD` body and the cache stores it
   against the `GET` cache key, clean `GET` requests receive the error/empty body.
4. **Hop-by-Hop (`Connection`) Stripping CPDoS (`cpdos_hop_by_hop`):** Send `Connection: close, X-Forwarded-Host` / `X-Forwarded-Proto` / `Host` / `Cookie` so an RFC-compliant intermediate proxy removes those headers, triggering a cacheable error, redirect, or alternate response under the normal URL cache key.
5. **Single-Byte `Range` Partial Cache Poisoning (`cache_poisoning_range_cpdos`):** Send `Range: bytes=0-0` on an isolated cache-busted URL; if `206 Partial Content` or the 1-byte truncated body persists on a subsequent clean `GET`, clean users receive broken/truncated content.

---

## Methodology (Cache-Busted & Safe)
1. **Identify cache behavior (passive):** Inspect `Cache-Control`, `CDN-Cache-Control`, `Surrogate-Control`, `Age`, `X-Cache`, `CF-Cache-Status`, `Cache-Status`, and `Vary`. Flag CDN-over-private discrepancies, authenticated routes lacking `no-store`/`private`, dynamic `Origin` reflection without `Vary: Origin`, and cached `4xx`/`5xx` responses.
2. **Test WCD safely across delimiter / normalization / wildcard-rule-escape matrix (`?ar_cb=...`):** Probe `;`, `%3b`, `%3f`, `%23`, encoded dot-segments, `/static/..%2f` prefixes, and wildcard-rule traversal (`/assets/..%2f..%2fapi/me`, `/api/me%2f..%2fassets/x.js`) as User A, then re-fetch cleanly without auth and compare against a soft-404 negative control.
3. **Test unkeyed special headers & CORS poisoning (`?ar_cb=...`):** Check `X-Forwarded-Host`, `X-Host`, `X-HTTP-Host-Override`, `X-Original-Host`, `X-Forwarded-Prefix`, `X-Forwarded-Port`, `X-Forwarded-Scheme`, `X-Forwarded-Proto`, `Front-End-Https`, `X-Original-URL`, `Forwarded`, and `Origin` reflection/persistence on clean follow-ups.
4. **Test parameter cloaking & Fat GET (`?ar_cb=...`):** Probe semicolon parameter cloaking (`?ar_cb=...&utm_content=1;callback=ar7k9z`) and GET message body parameter overrides against clean cache-busted follow-ups.
5. **Test CPDoS (`HMO`, Hop-by-Hop `Connection`, Single-Byte `Range`) safely (`?ar_cb=...`):** Check `X-HTTP-Method-Override: HEAD` / `X-Method-Override: POST`, Hop-by-Hop `Connection` header stripping against `Connection: close, X-AR-Bogus-Ctrl-9x`, and `Range: bytes=0-0` on isolated cache-busted URLs, then verify clean follow-up persistence.
6. **Chain Web Cache Deception + CSPT for Custom-Header ATO (Zere Method):** If an authenticated `/api/...` route relies on JS-attached `Authorization` or `X-Auth-Token` headers (blocking direct navigation WCD), pair Client-Side Path Traversal (`../../token.css`, `cspt_cache_deception_ato`) so the victim's own `fetch()` triggers caching under a static extension readable unauthenticated.

## Signals
Unauthenticated request retrieves User A's private response from a delimiter/normalization discrepancy URL; clean follow-up on `?ar_cb=...` still reflects `X-Forwarded-Host`, `X-Host`, dynamic `Origin`, cloaked/Fat-GET parameter, or serves a cached `4xx`/`5xx`/empty response after method override; `CDN-Cache-Control` overrides `Cache-Control: private`.

## Fix
Never cache authenticated responses (`Cache-Control: no-store, private`, matching `CDN-Cache-Control`); disable extension-only caching rules; normalize path delimiters consistently between CDN and origin; include `Origin` in `Vary` when CORS is dynamic; reject GET request bodies; never cache `4xx`/`5xx` responses; strip unkeyed override headers (`X-Forwarded-Host`, `X-Host`, `X-Original-URL`, `X-HTTP-Method-Override`) at the edge.
