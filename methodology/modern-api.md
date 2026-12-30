# Modern API & Framework Surfaces (Next.js RSC, tRPC, gRPC-Web, SSE, GraphQL) — deep

> Sources: OWASP API Security Top 10 (2023), Next.js security advisories (CVE-2025-29927 middleware auth bypass), PortSwigger GraphQL Academy, tRPC / gRPC-Web docs.
> Janus: `modern_api` (`modern-api` category) + `graphql_auth`.

## What
Modern SPAs and gateways rely on Next.js Server Actions (`Next-Action`), React Server Components (`?_rsc=` / `RSC: 1` / `text/x-component`), SSR hydration (`__NEXT_DATA__`), tRPC batch routes (`/api/trpc/*`), gRPC-Web (`application/grpc-web`), SSE (`text/event-stream`), and GraphQL. When session / ownership checks sit in client routing or a middleware wrapper rather than inside the action / loader / resolver, attackers invoke them directly.

## Variants / advanced techniques
1. **Next.js middleware auth bypass (CVE-2025-29927)** — a crafted `x-middleware-subrequest` header makes Next.js skip middleware entirely, defeating middleware-only auth/redirects. Test protected routes with this header vs a negative control.
2. **Server Action abuse** — replay a captured `Next-Action` POST without auth cookies and with an adversarial `Origin`; actions frequently lack their own authz.
3. **RSC flight leak** — request `?_rsc=` / `RSC: 1` stripped of auth and diff the `text/x-component` stream for another user's data.
4. **GraphQL** — introspection (or field-suggestion leakage when introspection is off), **batching** (array of ops) and **aliasing** to brute-force / bypass rate limits / DoS, mutation BOLA/BFLA, and CSRF via `GET` or `x-www-form-urlencoded` (see `graphql`).
5. **tRPC** — `/api/trpc/a,b,c?batch=1` merges procedures; test each for a missing `protectedProcedure`.
6. **gRPC-Web / protobuf** — base64-framed bodies; strip auth, flip field numbers, test cross-tenant ids.
7. **Mass assignment / BOPLA** — modern ORMs bind JSON straight to models; add `role`, `isAdmin`, `ownerId` (see `access-control`).

## Detection Checks (`modern_api`)
1. **Passive:** flags `Next-Action`, `__NEXT_DATA__` with sensitive keys (`email`, `token`, `secret`, `role`), `application/grpc*`, `text/event-stream`, `/api/trpc/`.
2. **Active (non-destructive):** `modern_api_nextjs_server_action_unauth`, `modern_api_nextjs_rsc_unauth_leak`, `modern_api_{sse,grpc,trpc}_unauth_access`, and `modern_api_{sse,grpc,trpc}_ab_bola` (3-way A/B).

## Methodology
1. Fingerprint the stack from headers/markers (`Next-Action`, `RSC`, `x-powered-by`, `/api/trpc/`, grpc content-types).
2. For Next.js, test `x-middleware-subrequest` on every middleware-protected route against a negative control (CVE-2025-29927).
3. Replay Server Actions / RSC loads / tRPC procedures / gRPC calls stripped of auth and with an adversarial `Origin`.
4. Run 3-way A/B on each surface to prove cross-tenant reads (BOLA).
5. For GraphQL, attempt introspection, then batching / aliasing and mutation authz.
6. Test mass assignment by adding privileged fields to JSON bodies.

## Signals
Protected route returns authed content with `x-middleware-subrequest`; a Server Action / RSC / tRPC / gRPC call responds without auth or leaks another user's data under A/B; GraphQL batching/aliasing accepted; an added privileged field persists.

## Remediation
Enforce session + ownership **inside** every Server Action (`"use server"`), RSC loader, tRPC `protectedProcedure`, gRPC interceptor, SSE emitter, and GraphQL resolver — never in middleware alone. Patch Next.js (CVE-2025-29927) and strip `x-middleware-subrequest` at the edge. Disable GraphQL introspection + field suggestions in prod, cap batch/alias counts, require a CSRF-safe content type, and allowlist bindable fields.
