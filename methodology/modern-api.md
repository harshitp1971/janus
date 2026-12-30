# Modern API & Framework Surfaces (Next.js RSC, tRPC, gRPC-Web, SSE)

> Sources: OWASP API Security Top 10, Vercel/Next.js App Router security advisories, PortSwigger Web Security.
> Janus: `modern_api` (`modern-api` category).

## What
Modern SPAs and API gateways frequently rely on Next.js Server Actions (`Next-Action`), React Server Components (`?_rsc=` / `RSC: 1` / `text/x-component`), SSR hydration payloads (`__NEXT_DATA__`), tRPC batch routes (`/api/trpc/*`), gRPC-Web (`application/grpc-web`), and Server-Sent Events (`text/event-stream`). When session and ownership checks are placed only in client routing or middleware wrappers rather than inside the action/component loader, attackers can invoke actions or read sensitive flight streams directly.

## Detection Checks (`modern_api`)
1. **Passive Surface & Hydration Audit:**
   - Flags `Next-Action` Server Actions, `__NEXT_DATA__` serialization of sensitive keys (`email`, `token`, `secret`, `role`), `application/grpc*`, `text/event-stream`, and `/api/trpc/` routes.
2. **Active Non-Destructive Probes:**
   - `modern_api_nextjs_server_action_unauth`: Replays captured Server Actions without auth cookies and with an adversarial `Origin` header.
   - `modern_api_nextjs_rsc_unauth_leak`: Requests `?_rsc=` with `RSC: 1` stripped of auth credentials and verifies differential `text/x-component` or User A marker disclosure vs negative control.
   - `modern_api_{sse,grpc,trpc}_unauth_access` and `modern_api_{sse,grpc,trpc}_ab_bola`: Verifies unauthenticated access and 3-way A/B cross-user data leakage.

## Remediation
Validate session identity and resource ownership inside every Server Action (`"use server"`), RSC loader, tRPC procedure (`protectedProcedure`), gRPC interceptor, and SSE stream emitter, and enforce strict `Origin` verification.

