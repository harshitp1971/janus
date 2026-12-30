# Janus — Auth/OAuth Testing Methodology (living document)

> **Version:** 3.1 · **Last updated:** 2026-12-16 · 28 deep per-class playbooks in `methodology/`
>
> ⭐ **Read first:** [**Verification & Precision**](methodology/verification-and-precision.md) — the
> #1 discipline (2026 research): never submit a `heuristic` finding; confirm with a control↔test
> differential or OOB first. Covers the verdict model, precision anti-patterns, scope survival,
> recon chaining, and how to judge auth brute-force protection. Aligned to OWASP Top 10 **2025**
> (Security Misconfiguration #2, Software Supply Chain #3, Mishandling Exceptional Conditions).
> A per-vulnerability playbook: how to test, best tools, the Janus module that
> covers it, and the signal that confirms it. **This is a LIVING document** — every
> time you find a new bug or technique, add it (see §Update protocol). Grounded in
> OWASP WSTG 4.4/4.5/4.6/4.12 + Top-10, RFC 9700 (OAuth Security BCP), RFC 8725 (JWT BCP).
> v3.0 broadens Janus beyond auth — 14 web-vuln-class playbooks (XSS, header family,
> injection, SSRF/CSRF/redirect, GraphQL, upload, race) added below.

---

## Deep per-class playbooks (`methodology/`)

This file is the index + quick reference. Each class has a **deep playbook** with full
payloads, step-by-step, bypass variants, tools, signals, and fixes:

| OAuth / OIDC | JWT / Session / SSO | Classic auth / API Access control |
|---|---|---|
| [redirect_uri bypass](methodology/oauth-redirect-uri.md) | [JWT attacks](methodology/jwt.md) | [username enum + brute](methodology/username-enum-brute.md) |
| [code injection + token theft](methodology/oauth-code-token-theft.md) | [session management](methodology/session.md) | [password reset](methodology/password-reset.md) |
| [PKCE / state / nonce](methodology/oauth-pkce-state.md) | [IDOR / BOLA](methodology/idor.md) | [2FA / MFA / OTP](methodology/otp-mfa.md) |
| [mix-up / linking / nOAuth](methodology/oauth-mixup-linking.md) | [SAML SSO bypass](methodology/saml-sso.md) | [access control (priv-esc, mass-assign)](methodology/access-control.md) |
| [OIDC SSRF (registration)](methodology/oidc-ssrf.md) | [WebAuthn / Passkeys](methodology/webauthn-passkey.md) | [API auth bypass (BOLA/BOPLA/BFLA)](methodology/api-auth-bypass.md) |
| [scope / consent / device / UserInfo](methodology/oauth-scope-consent-device.md) | | [403 & 401 auth consistency](methodology/403-and-401-bypasses.md) |
| [PAR / JAR / DPoP / form_post](methodology/oauth-par-jar-dpop.md) | | |

### Web vuln classes (non-auth) — v3.0

Broader web-app surface beyond auth/OAuth. Same deep-playbook format:

| Injection / template | Request-path / headers | Cross-origin / forgery | Other |
|---|---|---|---|
| [XSS (reflected/stored/DOM)](methodology/xss.md) | [Host header injection](methodology/host-header-injection.md) | [CORS misconfig](methodology/cors.md) | [GraphQL](methodology/graphql.md) |
| [SQL / NoSQL injection](methodology/injection-sqli-nosqli.md) | [HTTP request smuggling](methodology/http-request-smuggling.md) | [CSRF](methodology/csrf.md) | [File upload](methodology/file-upload.md) |
| [SSTI](methodology/ssti.md) | [Web cache poisoning](methodology/web-cache-poisoning.md) | [SSRF](methodology/ssrf.md) | [Race conditions](methodology/race-conditions.md) |
| | | [Open redirect](methodology/open-redirect.md) | [Security headers + clickjacking](methodology/security-headers-clickjacking.md) |

Sourced from HackTricks, PayloadsAllTheThings, PortSwigger Academy, OWASP WSTG + Top-10, 0xn3va,
RFCs (9700/9207/8725/7591/8628), and 2024–2026 CVEs. Add a new deep file here when you cover
a new class.

## Update protocol (how this keeps upgrading)

When you find a new bug or a better technique:
1. **Add/refine the entry** below using the template (What · Test · Tools · Signal · Refs).
2. **Encode it as a signature** → add a YAML to `checks/knowledge/` (+ a detector in
   `checks/detectors/` if logic is new). That makes Janus test it automatically next time.
3. **Record the attempt** → it lands in `learning/memory.jsonl` (the agent reuses what worked).
4. Bump the version + date at the top, and note it in `benchmark/ledger.jsonl` if a lab proved it.

> Rule of thumb: **a finding you had to do by hand once becomes a signature so the tool
> does it for you next time.** That is how coverage compounds.

---

## Toolbox (best-in-class, 2026)

| Job | Janus | External best tool |
|-----|-----------|--------------------|
| Intercept / capture | mitmproxy (A/B by port) | Burp Suite, mitmproxy |
| Multi-user access control | `idor_ato` swap engine | **Autorize**, **Auth Analyzer**, AuthMatrix (Burp) |
| JWT analysis/attack | `jwt_checks`, `jwt_crack` | **JWT Editor** (Burp), **jwt_tool**, JWTLens |
| JWT secret cracking | `jwt_crack` (wordlist) | **hashcat** (`-m 16500`, rules) — offline, fastest |
| OAuth/OIDC scanning | `oauth_params`, `code_binding`, `oidc_ssrf` | **OAUTHScan** (Burp) |
| SAML | — (future) | **SAML Raider** (Burp) |
| Token refresh in replay | (session cookies) | **Burp Variables** |
| Recon / endpoints | wayback, gau, katana, httpx | same + **ffuf**, **Arjun** (param mining) |
| Reporting / scoring | `report`, `benchmark` | — |

**Workflow:** capture with your own browser (no bot-detection) → `analyze --passive`
(free, zero-traffic, finds the leads) → verify leads manually in Burp Repeater →
`analyze --target` for active checks (rate-limited, scope-bound).

---

## Methodology by vulnerability class

Template per entry — **What** · **Test** · **Tools** · **Signal** · **Janus**.

### OAUTH / OIDC

**redirect_uri bypass**
- Test: swap `redirect_uri` for attacker host, subdomain suffix, `@` userinfo, path
  traversal (`/../`, `%2e%2e`), parameter pollution, fragment/query confusion, backslash,
  wildcard abuse. Chain through an open redirect on an allowed host.
- Tools: Burp Repeater, OAUTHScan · Janus: `redirect_uri` (12 payloads, active)
- Signal: 302 toward attacker host, or code/token delivered off-domain.

**state / CSRF**
- Test: remove `state`; reuse it cross-session; check it is bound to the session cookie.
- Signal: auth completes without/with-wrong state. Janus: `oauth_params:state`.

**PKCE missing / downgrade**
- Test: code flow without `code_challenge`; then send a challenge but omit `code_verifier`
  at token exchange (downgrade). Tools: Burp · Janus: `oauth_params:pkce`.
- Signal: token issued without a valid verifier.

**Authorization code injection / not bound to client (CVE-2026-32245 class)**
- Test: exchange a captured code at `/token` with a **different** client_id, or inject a
  victim's code into your session. Janus: `code_binding:code_injection`.
- Signal: tokens issued for a code the client never requested.

**client / tenant confusion**
- Test: present a token minted for client A to client B; check `aud`/`iss` validation.
- Signal: `id_token.aud != authorize client_id` accepted. Janus: `code_binding:client_confusion`.

**mix-up (multi-IdP)**
- Test: with ≥2 IdPs, swap the authorization response between them; check `iss` (RFC 9207).
- Signal: no `iss` returned / not validated. Janus: `oauth_params:mixup`.

**nOAuth — unverified email claim**
- Test: log in via an IdP where you set `email` to the victim's with `email_verified:false`;
  see if accounts link by email. Janus: `oauth_params:noauth`.
- Signal: account linked/identified by an unverified email.

**authenticate-endpoint email trust (implicit-flow ATO)**
- Test: capture `POST /authenticate {email,token}`; resend with the victim's email.
- Signal: logged in as the victim. Janus: `authn_bypass`. (Solved: PortSwigger implicit-flow lab.)

**access-token theft via proxy page / open redirect**
- Test: point `redirect_uri` at an on-domain page that leaks `location.hash` (postMessage);
  host an exploit that reads it. (Solved: PortSwigger proxy-page lab.)
- Tools: exploit server · Janus: `token_theft` (future detector) + extension fragment read.

**scope escalation / prompt=none**
- Test: request extra scopes; replay authorize with `prompt=none` for silent tokens.
- Signal: granted > requested. Janus: `scope_consent`.

**SSRF via dynamic client registration**
- Test: register a client (`/reg`) with `logo_uri` / `jwks_uri` / `request_uri` /
  `sector_identifier_uri` = `http://169.254.169.254/...`; trigger the server fetch
  (`/client/<id>/logo`). Janus: `oidc-ssrf` CLI. (Solved: PortSwigger OIDC-SSRF lab → AWS keys.)
- Signal: server returns the SSRF target's content.

**unauthenticated UserInfo (CVE-2026-1180 class)**
- Test: call `/userinfo` with no token / another user's token. Janus: `userinfo` (active).

### JWT

**alg:none / confusion / jku·jwk·kid injection**
- Test: `alg:none`; RS256→HS256 (sign with the public key as HMAC secret); point `jku`/`jwk`
  at an attacker JWKS; `kid` path traversal (`../../dev/null`) + SQLi/command injection.
- Tools: **JWT Editor**, **jwt_tool** · Janus: `jwt_checks`.

**weak HMAC secret**
- Test: crack HS256 offline with **hashcat -m 16500** + rules/wordlists; Janus tries a
  wordlist inline. Janus: `jwt_crack`.
- Signal: signature verifies with a known secret → forge any token.

**claim validation (aud/iss/exp/nbf/nonce/jti)**
- Test: expired token still accepted; wrong aud; nonce replay; missing jti replay.
- Janus: `jwt_checks` (aud/nonce/exp).

### SESSION

**cookie flags / token-in-URL / fixation / weak id / logout**
- Test: check `Set-Cookie` for HttpOnly/Secure/SameSite; token in query string; session id
  **not regenerated** after login (fixation); short/low-entropy id; session valid after logout.
- Janus: `session_mgmt` (passive) + `session_invalidation` (active).

### CLASSIC AUTH

**username enumeration**
- Test: submit valid vs invalid usernames; diff response text / length / status / timing.
- Tools: Burp Intruder · Janus: `login-attack` (enum). (Solved: PortSwigger userenum lab.)

**password brute-force / credential stuffing**
- Test: brute a found username with a wordlist; respect rate limits & program policy.
- Janus: `login-attack` (brute).

**password reset**
- Test: Host/X-Forwarded-Host poisoning (reset link → attacker); token predictable/reuse/no-expiry;
  token leaked in response/URL. Tools: Burp + mailbox · Janus: `password_reset`.

**OTP / 2FA / MFA**
- Test: OTP leaked in response; brute (no rate limit?); reuse old code; skip the 2FA step;
  force downgrade to a weaker factor. Janus: `otp_mfa` (surface + leaks).

### ACCESS CONTROL

**IDOR (horizontal) / BOLA**
- Test: replay User A's resource request with User B's session; diff responses (3-way: A-own,
  B-own, B-as-A). Only GET auto-replayed; POST/GraphQL tested manually.
- Tools: **Autorize**, **Auth Analyzer** · Janus: `idor_ato` (A/B swap, GET-safe).

**vertical priv-esc / BFLA / forced browsing**
- Test: access admin/privileged paths as a low-priv user. Janus: `priv_esc`.

**mass assignment**
- Test: add `role`/`is_admin`/`user_id`/`email_verified` to an update request. Manual on live
  (mutates data). Janus: `mass_assignment` (flags surface).

---

## Out of automated scope (phishing / social — no scanner finds these)
Device-code phishing delivery, AiTM proxy phishing, consent-phishing delivery, infostealers,
SIM swap, CAPTCHA solving. Janus flags the **app-side weakness** (e.g. device flow enabled,
weak binding), never the human delivery.

---

## References
OWASP WSTG 4.4 (Authn), 4.5 (Authz), 4.6 (Session), 4.12 (API) · RFC 9700 (OAuth 2.0 Security BCP)
· RFC 8725 (JWT BCP) · RFC 9207 (iss) · PortSwigger Web Security Academy (OAuth/Auth/JWT).
Tools: Burp (JWT Editor, Autorize, Auth Analyzer, AuthMatrix, OAUTHScan, SAML Raider, Burp
Variables), jwt_tool, hashcat, ffuf, Arjun, gau, katana, httpx, mitmproxy.
