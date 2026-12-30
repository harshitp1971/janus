# GraphQL security — deep

> Sources: PortSwigger (graphql) Academy, HackTricks (graphql), OWASP API4 / API9.
> Tools: **InQL**, **graphql-cop**, **clairvoyance**. Janus: `graphql_auth` (read-only introspection bypasses, field suggestions, unauth, alias/batching, GET CSRF & cross-user BOLA replay integrated with recon).

## What
GraphQL endpoints expose queries and mutations behind a single URL (`/graphql`, `/gql`, `/api/graphql`).
Weak configurations allow schema discovery (introspection or field suggestions), unauthenticated
execution, batch/alias rate-limit bypasses, GET CSRF, and resolver-level BOLA/IDOR.

## Detection Checks (`graphql_auth`)
1. **Target Discovery from Flows & Recon:** Combines captured GraphQL routes with `master_endpoints.json` and JS/SourceMap `graphql_ops` in `attack_surface.json`.
2. **Introspection & Filter Bypasses (`graphql_introspection`, `graphql_introspection_bypass`):**
   - Tests `{__schema{types{name}}}` via POST JSON, falling back to `GET ?query=...` and `POST Content-Type: application/graphql`, highlighting sensitive admin/mutation hints in returned schemas.
3. **Field Suggestion Leakage (`graphql_field_suggestions`):**
   - When introspection is blocked, sends benign typo `{__typenam}` to detect `"Did you mean"` hints (Clairvoyance vector).
4. **Unauthenticated Access & CSRF (`graphql_unauth`, `graphql_get_csrf_surface`):**
   - Strips auth headers to test unauthenticated query execution and checks `GET ?query={__typename}` acceptance on cookie-authenticated endpoints.
5. **Array Batching & Alias Amplification (`graphql_batching`, `graphql_alias_batching`):**
   - Tests small 2-item JSON arrays and 3-alias `{ a1:__typename a2:__typename a3:__typename }` execution.
6. **Cross-User BOLA Replay (`graphql_bola_idor`):**
   - Replays User A's captured non-introspection GraphQL read queries as User B via 3-way diffing.

## Methodology
1. Discover GraphQL URLs from flows, OpenAPI/JS recon, and `attack_surface.json`.
2. Probe introspection (POST JSON, GET query, `application/graphql`) and typo field-suggestion leaks.
3. Check unauthenticated execution, array/alias batching, GET CSRF support, and A/B resolver authorization.

## Signals
`__schema` returned (via POST or GET/`application/graphql`); `"Did you mean"` suggestions leaked; unauthenticated query succeeds; array or alias batch executes multiple operations cleanly; User B reads User A GraphQL records.

## Remediation
Disable introspection and field-suggestion errors in production; enforce per-resolver object/field authorization checks; apply query depth/cost analysis and cap aliases/batching; restrict GraphQL mutations to `POST` with `application/json` and CSRF protection.
