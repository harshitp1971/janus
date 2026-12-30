# DNS Rebinding & SSRF Filter TOCTOU — deep

> Sources: NCC Group "State of DNS Rebinding in 2023" + Singularity of Origin (DEF CON 27), GitHub Security Lab "DNS rebinding attacks explained", OWASP SSRF Prevention Cheat Sheet. Tools: **Singularity of Origin** (nccgroup/singularity), `rbndr`, interactsh. Janus: agent/manual-guided; relates to `ssrf_surface` (SSRF surface discovery).

## What
DNS rebinding turns a **time-of-check / time-of-use** gap in name resolution into access to internal services. The attacker's domain first resolves to a harmless public IP (passing allowlist/validation), then **rebinds** (short TTL) to an internal target (`127.0.0.1`, `169.254.169.254`, RFC1918) for the actual request. It defeats SSRF filters that validate the *hostname / first resolution* but re-resolve at fetch time, and it lets a victim's **browser** reach internal/IoT/admin services that trust "local" callers.

## Techniques
1. **Classic rebind** — control a domain's authoritative DNS; serve a public A record with a very short TTL, then switch to `127.0.0.1` / an internal IP after validation.
2. **Multi-answer / `0.0.0.0`** — return both public and internal A records, or use `0.0.0.0` to reach `127.0.0.1` past `127.0.0.0/8` string filters; a `localhost` CNAME evades literal-IP checks.
3. **Server-side SSRF rebind** — when the server re-resolves the hostname for the outbound fetch, point it at cloud metadata (IMDSv2 needs the token header) or internal APIs.
4. **Browser-side rebind** — a malicious page repeatedly fetches `http://attacker-rebound/` to hit a service bound to localhost (dev servers, routers, Electron apps) lacking `Host`/origin checks.

## Methodology
1. Identify fetchers/validators that accept a **hostname** (not just an IP) — webhooks, URL imports, SSRF-prone params (see `ssrf`) — plus any localhost-bound service reachable from the browser.
2. Point an authorized rebinding domain (your Singularity instance) at the fetcher: serve a public IP for validation, then rebind to a benign internal canary / OOB IP.
3. Confirm the fetch reaches the rebound target non-destructively (OOB callback or a benign internal read), proving the validation re-resolves.
4. For browser-reachable local services, test whether they accept requests with a foreign `Host`/`Origin` (missing DNS-rebinding protection).

## Signals
A request validated against a public IP later reaches an internal IP after TTL expiry; an OOB/canary interaction originates from the rebound internal address; a localhost service responds to a request whose `Host` is the attacker's rebinding domain.

## Fix
Resolve the hostname **once**, validate the resulting IP (block loopback / link-local / RFC1918), and connect to **that pinned IP** — never re-resolve for the actual request. Enforce `Host`/`Origin` allowlists on internal and localhost-bound services, require auth on "local" admin endpoints, apply a minimum DNS TTL / DNS pinning, and use IMDSv2 on cloud workloads. See `ssrf`.
