# IDOR / BOLA (broken object-level authorization) — deep

> Sources: OWASP API1:2023 (BOLA), PortSwigger Access Control research, HackTricks (IDOR / BOLA), HackerOne disclosed BOLA bypass reports.
> Tools: **Autorize**, **Auth Analyzer**, AuthMatrix, **ffuf**, **Arjun**. Janus: `idor_ato` (3-way A/B swap, Base64 Relay Global ID forging, UUIDv1/ObjectId predictability audit, safe read-POST/GraphQL/JSON-array-wrap & 401/403 filter bypass suite, recon correlation).

## What
An API or web endpoint resolves a client-supplied identifier (in path, query, JSON body, GraphQL variables, Base64 Relay node token, or trusted identity header) without enforcing server-side object ownership (`resource.owner_id == current_user.id`), letting User B read or enumerate User A's private objects.

## Detection Layers (`idor_ato`)
1. **Multi-Format Structural & Decoded ID Discovery:** Matches learned `resource_ids`/`emails`/`user_ids` alongside numeric IDs, UUIDs, 16-32 hex strings, prefixed IDs (`usr_...`, `ord_...`), comma-separated/array query IDs (`?ids=1,2`, `?id[]=1`), read-only JSON/GraphQL variable keys (`order_id`, `tenant_id`, `node`), and **Base64 / Base64url Relay Global Node IDs** (`VXNlcjoxMDAx` -> `User:1001`, `gid://app/User/101`).
2. **Predictable Identifier Analysis (`uuid_v1`, `mongodb_objectid`, `relay_global_id`):** Audits opaque-looking IDs on private routes for UUIDv1 timestamp/MAC bits, MongoDB 24-hex ObjectId 4-byte creation timestamps, and forgeable Base64 Relay node tokens.
3. **3-Way Semantic Verification & Recon Surface Correlation:** Compares `A-own`, `B-own`, and `B-as-A` across GET/HEAD, safe read/lookup `POST` / GraphQL `query` flows, and uncaptured recon `idor`-tagged or `{id}` template endpoints — suppressing static/public catalog responses where `A-own` and `B-own` match identically without victim markers.
4. **Base64 Relay Global ID Forging (`B` -> `A`):** Decodes Relay node IDs in User B's captured flows (`Type:<B_id>`), swaps `<B_id>` to Victim A's `user_id`/`account_id`/`resource_ids`, re-encodes, and replays as User B.
5. **Read-Only Bypass Probes on `401/403` Protected Routes:**
   - **HTTP Parameter Pollution & Array/Case Variations:** `?id=B&id=A`, `?id=A&id=B`, `?id[]=B&id[]=A`, uppercase `?ID=A`, comma `?id=B,A`
   - **API Version, Internal Prefix, Suffix & Path Normalization:** `/v3/`->`/v2/`, `/v2/`->`/v1/`, `/api/internal/...`, `.json`, `.xml`, `;.json`, trailing `/`, `/./id`, `%2fid`, unpadded/lowercase Base64 Relay variants
   - **Spoofable Identity Headers:** `X-User-ID`, `X-Account-ID`, `X-Customer-ID`, `X-Tenant-ID`, `X-Forwarded-User`, `X-Original-User`, `X-User`
   - **JSON Array Wrapping, Type Confusion & Content-Type Differential:** `{"id": [B, A]}`, `{"id": [A]}`, `{"id": {"id": A}}`, `Content-Type: text/plain` on raw JSON, and `X-HTTP-Method-Override: POST` on GET routes
   - **GraphQL Batch Array BOLA:** `[{"query": ..., "variables": ...}]` against `/graphql` endpoints
   - **Wildcard ID (`*`) & Object Existence Oracle (`403` vs `404`):** Tests `*` with negative control and compares `403` on valid victim ID against `404` on nonexistent ID

## Methodology
1. Capture User A and User B sessions and collect GET/HEAD, safe read/query `POST` / GraphQL `query` flows, plus recon `idor`-tagged / `{id}` template endpoints.
2. Execute 3-way A/B replay (`A-own` vs `B-own` vs `B-as-A`), forge Base64 Relay Global Node IDs from User B captures, and confirm User A markers with `B-own` negative control.
3. Where `B-as-A` returns `401/403`, run safe non-destructive bypass probes (HPP/array/case, API v1/internal/suffix/path-norm, spoofed identity headers, JSON array-wrap `[B, A]`, `text/plain` Content-Type downgrade, GraphQL batch array, `*`, and `403` vs `404` oracle) plus predictable UUIDv1/ObjectId classification.

## Signals
`B-as-A` (direct, Base64 Relay tamper, recon-hydrated, or HPP/array-wrap/version/suffix/path-norm/identity-header/GraphQL-batch bypass) returns `200 OK` leaking User A markers distinct from `B-own`; or protected object ID leaks existence via `403` vs `404` or predictable UUIDv1/ObjectId structure.

## Fix
Enforce `object.owner_id == session.user_id` inside every REST, JSON, and GraphQL resolver; reject duplicate HPP keys, array-wrapped scalar IDs, and untrusted `X-User-ID`/`X-Tenant-ID` client headers; apply uniform authz across API versions, internal prefixes, and content types; use random UUIDv4/CSPRNG identifiers and uniform `404`/`403` error status codes.
