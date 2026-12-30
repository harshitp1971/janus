# Password reset attacks (deep)

> Sources: OWASP WSTG 11-16 (Host Header Injection), HackTricks, PortSwigger reset-poisoning
> lab, Kanboard GHSA-2ch5-gqjm-8p92. Janus: `password_reset`.

## 1. Reset-link poisoning (Host / header injection)
App builds the reset link from a request header → attacker rewrites the domain → victim's
token goes to the attacker.
```
# change Host
POST /forgot-password      Host: attacker.com
# override headers (when Host is validated)
X-Forwarded-Host: attacker.com
X-Host: attacker.com
X-Forwarded-Server: attacker.com
Forwarded: host=attacker.com
# dangling markup / port injection into userinfo position
Host: victim.com:@attacker.com
# two Host headers (parser differential: app uses one, validator the other)
Host: victim.com\r\nHost: attacker.com
# absolute URL in request line, or Host with path
```
- **Zero-click:** mail scanners/clients auto-fetch links → token leaks without a click.
- Confirm: the reset email/link (or the reflected response) contains `attacker.com`.

## 2. Token attacks
- **Predictable token:** sequential, timestamp-based, short, MD5(email/time), UUIDv1. Collect
  several (register multiple accounts) → analyse pattern.
- **Token reuse / no expiry:** reuse an old/already-used token; use after long delay.
- **Token not bound to user:** request reset for victim, complete it with **your** token (or
  swap the email/userid at the consume step) → takes over victim.
- **Token leak:** token in URL → Referer leak to third-party resources on the reset page;
  token returned in the HTTP response/JSON (Janus `password_reset:token_leak`).
- **IDOR at reset (`pwreset_unbound_identity_param`):** `POST /reset {token, user_id:<victim>}` or `email=victim` → resets victim via attacker's token.

## 3. Logic flaws & carbon-copy multi-recipient poisoning
- Reset **logs you in** without needing the old password / 2FA (→ 2FA bypass).
- No rate limit on token guessing (short tokens / `uuid_v1_predictable` → brute).
- Response reveals whether an email exists (`pwreset_account_enumeration`).
- Host / userinfo / override header poisoning (`X-Forwarded-Host`, `Host: target:@evil`, `X-Original-URL`).
- **Carbon-copy array / comma poisoning (`pwreset_multi_recipient_cc_poison`):** `{"email": ["victim@x.com", "attacker@x.com"]}` or comma-delimited string delivering victim's reset email to attacker too.

## Methodology
1. Trigger reset; capture `/forgot-password` and the consume request.
2. Replay with spoofed Host / `X-Forwarded-Host` / userinfo `:@` and JSON array/comma multi-recipient probes (Janus `host_poison`, active).
3. Inspect the token: entropy, UUIDv1 predictability, expiry, reuse, and reset-consume identity binding (`pwreset_unbound_identity_param`).
4. Check response for token leak + user enumeration; check rate limit.

## Tools
Burp Repeater/Intruder, Janus `password_reset` + mailbox module (fetch real token).

## Fix
Build links from a hardcoded/allowlisted canonical URL (never headers); random single-use
short-expiry tokens bound to the user; no token in response; rate-limit; generic responses.
