# HTTP request smuggling / desync — deep

> Sources: PortSwigger (request-smuggling + "Browser-Powered Desync", "HTTP/2") Academy, James
> Kettle research, HackTricks (`http-request-smuggling`, `http2-protocol-dos`), CISA/Cloudflare/Imperva HTTP/2 Advisories, RFC 9113.
> Tools: **Burp HTTP Request Smuggler** ext, **Turbo Intruder**, **curl --http2**, **openssl s_client -alpn h2**, `h2csmuggler`.
> Janus: `request_smuggling` (passive CL+TE & `h2c` upgrade audit + bounded CL.TE timing check + single-handshake non-destructive HTTP/2 `SETTINGS` hardening audit). HIGH care — never run flood/DoS probes against targets.

## What
Front-end and back-end disagree on where one request ends → attacker prefixes bytes onto the
**next** user's request. Impact: bypass front-end auth/WAF, poison the socket for other users,
steal their requests/cookies, mass cache poisoning. Only on chained proxies/CDN↔origin.

## Core variants (HTTP/1.1)
```
CL.TE  : front-end uses Content-Length, back-end uses Transfer-Encoding
TE.CL  : reverse
TE.TE  : both support TE but one can be tricked to ignore it (obfuscated TE header)
CL.CL  : duplicate Content-Length
```
TE obfuscations to desync TE.TE:
```
Transfer-Encoding: chunked\r\n
Transfer-Encoding : chunked        (space before colon)
Transfer-Encoding:\tchunked        (tab)
Transfer-Encoding: xchunked
Transfer-Encoding\r\n: chunked     (folded)
X: X[\n]Transfer-Encoding: chunked
```

## HTTP/2 desync (modern, most relevant 2024-2026)
- **H2.CL / H2.TE**: back-end downgrades H2→H1 and trusts a smuggled `content-length`/
  `transfer-encoding` carried in H2 (H2 should ignore them).
- **H2 request splitting** via CRLF in a header name/value (`foo: bar\r\nSmuggled: x`).
- **CRLF in H2 pseudo-headers** (`:path`, `:method`) if not validated.
- Burp "HTTP Request Smuggler" → "Smuggle probe" handles H2 cases; keep HTTP/2 on.

## Browser-powered / client-side desync (no proxy needed)
- A server that mishandles `Content-Length` on a POST to a static/redirect endpoint can be
  desynced by the **victim's own browser** → "pause"-based or client-side desync → stored XSS
  / cred theft via JS `fetch` keep-alive. Test with the "client-side desync" scanner.

## Methodology
1. Run Burp **Request Smuggler** "Smuggle probe" (timeout-based detection) across endpoints; it's
   the safest first pass. Keep concurrency low — desync affects real users.
2. Confirm with a **differential timing** test (CL.TE vs TE.CL probe) — don't blindly fire payloads
   at prod; a bad gadget can break other users. Prefer a staging/test host.
3. Pick an impact gadget: prefix a request to a protected path (`/admin`), capture the next
   user's request (reflect into a stored field), or poison the cache.
4. For H2, test downgrade and CRLF injection in headers/pseudo-headers.

## Signals
Time-delay on the probe (back-end waits for bytes that never come); your prefix appears on
another request's response; a protected path reached via smuggled prefix.

## Real variants
PortSwigger "@PortSwigger" classics; Netflix/CDN H2 downgrades; Cloudflare/Imperva desyncs;
2022-2024 browser-powered desync (Kettle).

## Fix
Use HTTP/2 end-to-end (no downgrade); reject ambiguous messages (both CL and TE, obfuscated TE);
normalize/validate headers at the front-end; disable back-end connection reuse where feasible.

---

## HTTP/2 Protocol DoS & Framing Exhaustion — Deep Defensive Audit Reference

HTTP/2 (RFC 9113) introduces binary framing, multiplexed streams over a single TCP connection, and stateful HPACK header compression. Several architectural vulnerabilities allow attackers to exhaust CPU/memory asymmetrically unless proxies and origins enforce strict frame, stream, and state limits:

### 1. Core HTTP/2 Protocol Vulnerability Classes
1. **HTTP/2 "Rapid Reset" (`CVE-2023-44487`):**
   - **Mechanism:** Clients send `HEADERS` (opening a stream) immediately followed by `RST_STREAM` (canceling it) in tight batches over one TCP connection.
   - **Why `SETTINGS_MAX_CONCURRENT_STREAMS` Fails Alone:** Because stream cancellation drops the active stream count immediately, static concurrency limits never trip, yet the server already allocated parser/application request work per frame (`O(1)` client cost vs `O(N)` server allocation).
2. **`CONTINUATION` Frame Flood (`CVE-2024-27983`, `CVE-2024-27316`, `CVE-2024-24786` family):**
   - **Mechanism:** Large HTTP/2 header blocks span a `HEADERS` frame followed by arbitrary `CONTINUATION` frames without setting the `END_HEADERS` flag.
   - **Impact:** Vulnerable stacks buffer/HPACK-decode unbounded Huffman-encoded headers in memory before request routing/access logging ever triggers, leading to OOM or CPU spikes.
3. **"MadeYouReset" (`CVE-2025-8671`, Aug 2025):**
   - **Mechanism:** Instead of client-sent `RST_STREAM`, malformed edge-case frames (invalid `WINDOW_UPDATE`, out-of-state `PRIORITY`, or frames on half-closed streams) force the *server* to emit `RST_STREAM`.
   - **State Flaw:** Rapid Reset defenses often rate-limited only client-initiated resets; vulnerable stacks clear stream quota upon server-initiated reset while backend request processing continues running unboundedly.
4. **HPACK Bomb, Empty/PING/SETTINGS Frame Floods & Zero-Window Exhaustion:**
   - **HPACK Expansion:** Repeated references to large dynamic-table entries (`SETTINGS_HEADER_TABLE_SIZE`) decompress small compressed bytes into megabytes of header strings.
   - **Control Frame Floods / Zero Window:** Excessive `PING`, `SETTINGS` (without ACKs), zero-byte `DATA`/`CONTINUATION` frames, or `SETTINGS_INITIAL_WINDOW_SIZE = 0` cause write stalls and thread starvation.
5. **Cleartext `Upgrade: h2c` Tunneling (`http2_h2c_upgrade_surface`):**
   - Reverse proxies forwarding `Connection: Upgrade, HTTP2-Settings` + `Upgrade: h2c` directly to an `h2c`-capable backend establish an uninspected raw HTTP/2 tunnel, bypassing edge path/ACL policies.

### 2. Safe, Non-Destructive Audit Methodology (Zero Floods)
1. **Single-Handshake `SETTINGS` Inspection (`inspect_http2_settings_posture`):**
   - Perform ONE normal TLS ClientHello advertising ALPN `h2`, send the RFC 9113 preface + empty `SETTINGS`, read the server's initial `SETTINGS` frame, and close cleanly.
   - Check `SETTINGS_MAX_CONCURRENT_STREAMS` (flag if omitted or `> 1000`), `SETTINGS_MAX_HEADER_LIST_SIZE` (flag if omitted or `> 65536`), `SETTINGS_HEADER_TABLE_SIZE`, and `SETTINGS_INITIAL_WINDOW_SIZE`.
2. **Passive Upgrade & Proxy Downgrade Audit:**
   - Check captured headers for `Upgrade: h2c` acceptance, `Alt-Svc: h2=...`, `Server` / `Via` edge-proxy stack versions against post-2023/2024/2025 patch advisories (`CVE-2023-44487`, `CVE-2024-27983`, `CVE-2025-8671`).
3. **Hardening & Defensive Controls (Nginx / Envoy / HAProxy / Origin):**
   - Terminate HTTP/2 at hardened edge proxies/CDNs rather than exposing raw language runtime H2 stacks directly; update `nghttp2`, Go `x/net/http2`, Node.js `http2`, Netty, Tomcat, Nginx, and Envoy to patched releases.
   - Enforce per-connection **sliding-window limits on both client-initiated and server-initiated `RST_STREAM` frames** (closing idle/abusive connections with `GOAWAY` / `ENHANCE_YOUR_CALM`).
   - Enforce explicit `SETTINGS_MAX_CONCURRENT_STREAMS` (e.g. `<= 100–256`), `SETTINGS_MAX_HEADER_LIST_SIZE` (e.g. `<= 16–32 KiB`), bounded `SETTINGS_HEADER_TABLE_SIZE`, strict incomplete-header timeouts on `CONTINUATION` frames, and strip `Upgrade: h2c` / `HTTP2-Settings` at the edge.
