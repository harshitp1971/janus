# Scope, consent, silent auth, device flow, UserInfo (deep)

> Sources: RFC 9700, RFC 8628 (device grant), OIDC Core, PortSwigger, CVE-2026-1180-adjacent.
> Janus: `scope_consent`, `userinfo`.

## Scope escalation
- Request extra scopes at `/authorize` (e.g. add `admin`, `write`, `offline_access`) → is the
  wider scope granted? Compare **granted** scope (token response `scope`) vs **requested**.
- Refresh-token scope escalation: on `/token` with `grant_type=refresh_token`, request a
  **broader** `scope` than originally granted → if issued, escalation.
- Downgrade/omit scope to reach endpoints that only check presence of a token, not its scope.

## Consent / silent auth (prompt=none)
- Replay `/authorize` with `prompt=none` → is a token issued **without user interaction** for
  a scope the user didn't consent to? (silent auth abuse)
- Consent screen skipped for already-authorized clients → combined with a redirect_uri or
  mix-up bug = silent token theft.
- Re-consent not required when scope increases → scope upgrade without consent.

## Device authorization grant (RFC 8628)
App-side weakness only (phishing delivery is out of scope):
- Is the device flow **enabled** (`/device_authorization`)? If the app doesn't need it, it's
  extra attack surface (device-code phishing).
- **Weak binding:** `user_code` short/guessable; no rate-limit on code entry; `device_code`
  polling has no limit; the approval isn't bound to the requesting device.
- Test: request a device code, check `user_code` entropy, polling limits, and whether an
  approved code can be used from a different context.

## UserInfo endpoint (OIDC)
- **Unauthenticated:** `GET /userinfo` with **no** token → 200 + claims = broken (CVE-2026-1180
  class). Janus `userinfo` (active).
- **Token not bound to subject:** call `/userinfo` with **User B's** token → returns A's data?
- **Over-exposure:** returns more claims than the granted scope allows.

## Methodology
1. Scope: inject extra scopes; diff requested vs granted; try refresh-token escalation.
2. Consent: replay authorize with `prompt=none`; check silent issuance.
3. Device: enumerate `/device_authorization`; test user_code entropy + rate limits.
4. UserInfo: call with no token, with another user's token; check claim exposure.

## Tools
Burp, Janus `scope_consent` + `userinfo`.

## Fix
Grant only requested+consented scopes; require re-consent on scope increase; `prompt=none`
only for already-consented scopes; rate-limit + bind device flow; `/userinfo` requires a valid
access token and returns only scope-permitted claims.
