# API Auth Bypass, BOLA, BOPLA & BFLA — deep

> Sources: OWASP API Security Top 10 (API1 BOLA, API2 Auth, API3 BOPLA, API5 BFLA, API6 Mass Assignment).
> Tools: **Autorize**, **ffuf**, **Arjun**. Janus: `idor_ato`, `bopla`, `mass_assignment`, `api_auth_bypass`, `priv_esc`.

## What
APIs fail across object-level, property-level, and function-level authorization boundaries:
BOLA/IDOR, excessive credential/PII exposure and mass assignment (BOPLA/API6), BFLA across admin
routes, and reverse-proxy/application path-normalization or header-trust discrepancies.

## Methodology
1. **3-way BOLA, Relay Global ID & Bypass Suite (`idor_ato`):** Replay User A object GET/HEAD and safe read/query POST/GraphQL flows (plus recon `idor`-tagged/`{id}` templates) as User B via 3-way diffing; forge Base64 Relay Global Node IDs (`Type:id`), flag predictable UUIDv1/ObjectId tokens, and on blocked (`401/403`) endpoints safely test HPP/array/case (`?id=B&id=A`, `?id[]=...`), JSON array-wrapping (`{"id":[B,A]}`), GraphQL batch arrays, `Content-Type: text/plain` / method-override differentials, API version/internal/suffix/path-norm fallbacks, identity override headers (`X-User-ID`, `X-Tenant-ID`, `X-Forwarded-User`), `*` wildcards, and `403` vs `404` existence oracles.
2. **BOPLA & Collection Audit (`bopla`):** Scan API JSON payloads passively for credential/key fields (excluding masked values and login/OAuth token issuers) plus multi-user PII/role collection leaks (`bopla_collection_pii_exposure`).
3. **Mass Assignment Schema Correlation (`mass_assignment`):** Correlate `GET` response model schemas and OpenAPI `body_params` against `POST`/`PUT`/`PATCH` update/create routes without auto-mutating live data.
4. **BFLA, Passive A/B Diff & Recon Forced Browsing (`api_auth_bypass`, `priv_esc`):** Replay privileged routes as User B and unauthenticated, probe uncaptured `"admin"` endpoints from `master_endpoints.json`, flag User B 2xx captures on admin routes, and test soft-404-filtered `401/403` normalization, URL override, IP/Forwarded/Referer, and verb-tampering bypasses.

## Signals
`B-as-A` or HPP/v1/header bypass returns User A markers; response exposes unmasked credentials or multi-user PII; update request accepts privileged fields; restricted `401/403` route returns `200 OK` (distinct from soft-404 control) under path/header/verb mutation.

## Fix
Enforce object ownership (`owner == caller`) and role authorization inside backend handlers; serialize responses with strict DTO allowlists and bind mutations via strict schema allowlists; canonicalize URLs consistently across proxy and app and strip untrusted `X-Original-URL`, `X-Forwarded-For`, and method-override headers.
