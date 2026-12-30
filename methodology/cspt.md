# Client-Side Path Traversal / Manipulation (CSPT / CSPM) & WAF Encoding Levels — Grandmaster

> Sources: Matan Berson ("Bypassing WAFs to Exploit CSPT Using Encoding Levels", `https://matanber.com/blog/cspt-levels`), Erasec ("Client-Side Path Manipulation", `https://www.erasec.be/blog/client-side-path-manipulation/`), Zere ("Cache Deception + CSPT -> ATO", `https://zere.es/posts/cache-deception-cspt-account-takeover/`), HackTricks (`client-side-path-traversal.html`), Doyensec (`CSPT2CSRF`).
> Tools: **Janus `cspt`** (`cspt_dom_static`, `cspt_passive`, `cspt_active`), **Janus `cache_poisoning`**, **nuclei**, **httpx**.

## What
Client-Side Path Traversal / Manipulation (**CSPT** / **CSPM** / **OSRF**) occurs when untrusted input (`URLSearchParams`, SPA route segments, `location.hash`, `postMessage`, uploaded JSON) is concatenated into a **client-side** URL path used by `fetch()`, `axios`, Angular `HttpClient`, `$http`, `XMLHttpRequest`, or router helpers without segment encoding (`encodeURIComponent`).
Because the browser initiates the request inside the authenticated frontend app context, it automatically carries `SameSite=Strict` cookies AND JS-attached anti-CSRF/auth headers (`X-Xsrf-Token`, `X-Auth-Token`, `Authorization`).

---

## 1. Sources, Sinks & Trailing-Suffix Truncation (Erasec Method)
- **Sources:** `URLSearchParams`, `location.search`, `location.hash`, SPA route params (`useParams`, `router.query`, `ActivatedRoute`), `event.data`, `JSON.parse` / `FileReader` uploaded configs.
- **Sinks:** `fetch()`, `axios.*()`, Angular `this.http.*()`, `$http`, `xhr.open()`, `$.ajax()`, `router.push()`, `navigator.sendBeacon()`, and HTML hydration/HTMX attributes (`hx-get`, `data-url`).
- **Trailing-Suffix Truncation (`?ar=1` / `#ar`):** When the frontend builds `POST /invite/${inviteCode}/check`, injecting `../admin/action?ar=1` or `../admin/action#ar` converts the fixed `/check` tail into an ignored query parameter or URL fragment while retaining interceptor headers like **`X-Xsrf-Token`**.

---

## 2. WAF vs Application Encoding Levels Matrix (Matan Berson `cspt-levels`)

Define **Encoding Level** $L$ as the number of URL-decoding rounds applied before inspection or sink execution:
- Raw text (`a`) has level `0`; `%2e` / `%2f` has level `1`; `%252e` / `%252f` has level `2`; `%25252e` has level `3`.
- Static JS inference measures **`app_decoding_level`**: `URLSearchParams`/`location.search` gives base `L1`, and each `decodeURIComponent()` / `decodeURI()` wrapper before the sink increments $L_{app}$ (`L2`, `L3`, ...).

| Condition | Why naive `../` fails | Grandmaster Bypass Technique | Example & Normalization Trace |
| --- | --- | --- | --- |
| **WAF == App** (both `L1`) | WAF blocks literal `..` / negative depth at `L1` | **Double-encoded dots + slash (`%252e%252e%2f`)** | At `L1`, WAF & App both decode to `%2e%2e/` (no literal `..` string), while browser RFC 3986 path normalization resolves `%2e%2e` -> `..` inside `fetch()`! |
| **WAF < App** (`L1` WAF vs `L2` App) | Single `../` caught by WAF; `decodeURIComponent()` runs downstream | **Higher-level encoding (`..%252f`, `%252e%252e%252f`)** | WAF decodes `L1` -> `..%2f` (harmless single segment); JS `decodeURIComponent()` decodes `L2` -> `../` right before `fetch()`. |
| **WAF > App** (`L2` WAF vs `L1` App) | WAF decodes deep enough to flag negative path depth while multi-encoded traversal breaks App | **Depth-Neutralizing Padding (`a%252fa/../../`)** | At `L2`, WAF decodes `%252f` -> `a/a/../..` (**depth `+2 - 2 = 0`**, allowed!). At `L1`, App only decodes `a%2fa/../../` (`a%2fa` is 1 opaque folder + `../../` = **depth `-1`**, escapes!). |
| **Multi-layer proxy (`L3`)** | Double decode strips first layer at CDN/proxy | **Level-3 Triple Encoding (`%25252e%25252e%25252f`)** | Survives L1 proxy + L2 WAF while landing cleanly at client sink. |

---

## 3. High-Impact Chains

### A. Cache Deception + CSPT -> Custom-Header Account Takeover (`Zere` Technique)
1. Target API endpoints requiring JS headers (`X-Auth-Token`, `Authorization`, `X-API-Key`) reject direct top-level browser requests with `401`.
2. CSPT forces the victim browser's own `fetch()`/`axios` wrapper (attaching those auth headers automatically!) to load a traversal + static-extension cache-deception URL (`..%2ftoken.css`, `%252e%252e%2ftoken.css`, `a%252fa/../../token.css`, `;ar7k9z.css`).
3. Edge CDN caches the authenticated token payload under the public static key -> unauthenticated replay captures the victim's token (`chain_cspt_cache_deception_ato`).

### B. CSPT -> CSRF / Upload Gadget / Open Redirect / XSS (`CSPT2CSRF`)
- State-changing `POST`/`PUT`/`DELETE` client sinks bypass `SameSite=Strict` and `X-Xsrf-Token` via `../` + `?ar=` suffix truncation or uploaded JSON/config files (`chain_cspt_to_csrf_xss_redirect_takeover`).

---

## Janus Automated Methodology
1. **Static (`cspt_dom_static`):** `recon/js_analyze.py` tracks dynamic `fetch`/`axios`/`HttpClient`/`XHR`/`router` concatenation, skips `encodeURIComponent()`-wrapped sinks, flags `attaches_auth_headers`, `upload_gadget`, `has_trailing_suffix`, and computes **`app_decoding_level`**.
2. **Passive (`cspt_passive`):** Correlates two-hop `Referer`/query parameters interpolated into authenticated API path segments (`cspt_passive_flow_taint`) and live `../` proxy traces.
3. **Active (`cspt_active`):** Tests query AND SPA URL-path route CSPT sinks (`cspt_active_unencoded_path_sink`), probes Matan Berson's `WAF==App` (`%252e%252e%2f`), `WAF<App` (`..%252f`), `WAF>App` depth-neutralizing padding (`a%252fa/../../`), and Level-3 triple encoding (`cspt_waf_encoding_level_bypass`), plus verifies cache-busted (`?ar_cb=...`) Zere Cache Deception ATO paths against SPA catch-all controls (`cspt_cache_deception_ato`).

## Fix
1. Always encode individual path segments (`encodeURIComponent(seg)`) AND strictly allowlist segment syntax (`^[A-Za-z0-9_-]+$`, rejecting `.`, `/`, `%`, `;`, `?`, `#`); never call `decodeURIComponent()` after WAF inspection.
2. Prefer passing identifiers as structured query/JSON parameters rather than URL path segments; bind anti-CSRF tokens to explicit per-action signatures or avoid dynamic client route interpolation.
3. Disable CDN/edge static extension caching on authenticated origins (`Cache-Control: no-store, private`, consistent path canonicalization across CDN + origin).
