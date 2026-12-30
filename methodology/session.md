# Session management attacks — deep

> Sources: HackTricks (hacking-with-cookies), OWASP Session Management Cheat Sheet, RFC 9700 §4.14.
> Janus: `session_mgmt` (passive cookie flags/domain/URL-token/entropy/sequential/fixation) + `session_invalidation` (active logout lifecycle audit).

## Checks & Signals
1. **Cookie Security Flags & Scope (`cookie_flags`):**
   - Inspects multi-cookie `Set-Cookie` headers safely across User A & B for missing `HttpOnly`, `Secure` (HTTPS), `SameSite`, insecure `SameSite=None` without `Secure`, and overly broad parent `Domain=.root` scopes.
2. **Session/Credential Tokens in URL (`token_in_url`):**
   - Audits request URLs, redirect `Location` headers, and `Referer` headers for leaked session, auth code, or reset tokens.
3. **Token Entropy, Encoding & Sequential IDs (`entropy`):**
   - Detects short (`<12` chars), low-entropy (`<2.5` bits/char), numeric-only, Base64-decoded predictable structures (`user:ts`), and small sequential integer deltas across A/B cookies.
4. **Session Fixation (`fixation`):**
   - Verifies login `POST` rotates pre-existing session cookie IDs (flagging missing `Set-Cookie` OR `Set-Cookie` echoing the identical pre-login cookie value).
5. **Post-Logout Session Invalidation (`session_invalidation`):**
   - Captures baseline `200` on an authenticated Cookie or Bearer endpoint, triggers captured logout/revoke (`status < 400`), and verifies the previous session/token stops returning authenticated data.

## Methodology
1. Run `session_mgmt` passively over A/B flows to audit `Set-Cookie` flags, `Domain=`, URL/Referer token leakage, token entropy/Base64 predictability, and login cookie rotation.
2. Run `session_invalidation` actively to confirm server-side revocation on logout.

## Fix
Regenerate session identifiers upon every login and privilege change; apply `Secure; HttpOnly; SameSite=Lax/Strict` and `__Host-` prefix; omit broad parent `Domain=` attributes; generate >=128-bit CSPRNG session IDs; revoke sessions/JTIs server-side on logout and password reset.
