# WebAuthn, Passkeys & SSO Downgrade — deep

> Sources: W3C WebAuthn Level 2/3, PortSwigger Passkey Testing Research (2024–2026),
> OWASP Authentication Cheat Sheet. Tools: Burp WebAuthn recorder, Chrome DevTools WebAuthn tab.
> Janus: `webauthn_checks`.

## What
WebAuthn/Passkeys use origin-bound asymmetric cryptography to defeat phishing. Vulnerabilities
arise from flawed Relying Party (`rp.id`) / `origin` verification, missing challenge single-use
binding, user-verification (`uv`) bypass, or SSO policy downgrades to weaker factors.

## Where to look
- `/webauthn/register/*`, `/webauthn/authenticate/*`, `/passkeys/*`, `/fido2/*`
- `clientDataJSON` (`challenge`, `origin`, `type`), `authenticatorData` (`rpIdHash`, flags)
- Multi-step SSO/MFA login flows offering "Try another way" / SMS / recovery fallback

## Methodology
1. **Challenge & replay audit:** Inspect `publicKey.challenge` in CreationOptions/RequestOptions for >=16 bytes entropy (W3C WebAuthn §13.4.3) and verify challenges are single-use and never repeated across ceremonies.
2. **Origin & `rp.id` validation:** Inspect `publicKey.rp.id` / `rpId` for over-broad parent domain scope (`webauthn_checks`) and check `clientDataJSON.crossOrigin` for unexpected iframe relay.
3. **User Verification (`uv`) flag & nested options check:** Audit top-level and `authenticatorSelection.userVerification` (`discouraged` / `preferred`) and verify `authenticatorData` byte-32 flags (`UV=1`) on passwordless logins.
4. **SSO / MFA downgrade:** During a passkey/WebAuthn prompt, test forcing fallback endpoints (`/auth/otp`, `/login/password`, `mfa/sms`, `recovery`) to bypass hardware-backed MFA.

## Signals
- Same assertion/challenge accepted twice; loose `origin`/`rp.id` accepted; step-up/MFA requirement bypassed via fallback auth endpoint.

## Fix
Strictly verify `clientDataJSON.type`, `origin`, single-use `challenge` bound to session, `rpIdHash`, and `uv` flag; enforce MFA assurance level (`amr`/`acr`) server-side so fallback routes cannot bypass stronger policy.

