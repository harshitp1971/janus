# PKCE, state (CSRF) & nonce (deep)

> Sources: RFC 9700 §2.1/§4.7, OAuth 2.1 draft, CVE-2024-23647 (authentik PKCE downgrade),
> CVE-2026-73419 (Auth.js state/nonce not bound to provider). Janus: `oauth_params`.

## PKCE
### Missing PKCE
Code flow (esp. public clients / SPA / mobile) without `code_challenge` → a stolen auth
code can be exchanged without proof → code-interception ATO. Flag any `response_type=code`
with no `code_challenge`.

### PKCE downgrade (the subtle one)
The AS **also** accepts the non-PKCE path. Attack:
1. Observe a flow that uses `code_challenge`.
2. Start a flow with `code_challenge` but, at `/token`, **omit `code_verifier`** (or send a
   flow with no challenge at all). If a token is issued → downgrade works → PKCE protection
   bypassable. (RFC 9700: AS MUST block this.)

### Weak PKCE
`code_challenge_method=plain` (challenge == verifier, no hashing) → defeats the point. Or
`code_verifier` not actually compared.

## state (CSRF)
### Missing state
`/authorize` without `state` → the authorization response can be CSRF'd (login CSRF, forced
linking). Remove `state` and see if the flow completes.

### state not validated / not session-bound
- `state` present but the callback accepts a **wrong/old** `state` → not validated.
- `state` not bound to the user's session cookie → replayable across sessions.
- **Provider-binding bug (CVE-2026-73419):** in multi-provider apps, the state/nonce/PKCE
  check cookies aren't bound to the provider that created them → cross-provider linking.
- Test: replay the callback with no state cookie, with another session's state, or swap the
  provider while reusing state.

## nonce (OIDC)
- Missing `nonce` in `/authorize` for id_token flows → replay.
- `nonce` in the id_token not compared to the one sent → replay accepted.
- Reuse an old id_token with a stale nonce.

## Methodology
1. Decode the authorize request: is there `state`, `nonce`, `code_challenge`(+method)?
2. Remove `state` → flow completes? CSRF.
3. Omit `code_verifier` at `/token` after sending a challenge → token issued? Downgrade.
4. Replay callback with another session's `state`/`nonce` → accepted? Not bound.

## Tools
Burp Repeater, Janus `oauth_params` (state/pkce/mixup/nonce).

## Fix
Mandatory PKCE S256 for all clients; block the non-PKCE path (downgrade); `state` random,
single-use, bound to the session; `nonce` validated against the id_token; bind every
transaction to (provider, iss, client_id, redirect_uri, state, nonce, verifier).
