# 2FA / MFA / OTP bypass (deep)

> Sources: HackTricks (2fa-bypass), SecureLayer7, PortSwigger 2FA labs, OWASP WSTG 4.4.
> Janus: `otp_mfa` (passive leaks + active step-skip, type-confusion & rate-limit check), `mailbox/otp_extract`.

## 1. Flow skipping / direct, Referer & header bypasses
- After step 1 (password), request the **post-2FA endpoint directly** (`mfa_step_skip_confirmed`) — if blocked, test spoofing `Referer` to the MFA URL (`mfa_referer_step_skip_confirmed`) or trust headers (`X-MFA-Verified: true`, `X-2FA-Passed: true`, `X-Skip-MFA: true` -> `mfa_header_bypass_confirmed`).
- Unprotected MFA management (`otp_unprotected_mfa_management`): `/mfa/disable` or `/backup-codes` succeeding without password/TOTP step-up confirmation.
- The session only stores a `2fa_passed` boolean → set it via another flow.

## 2. Response / JSON / form type-confusion manipulation
```
# flip server flag echoed alongside session creds (otp_client_verdict_exposure)
{"verify":false} -> {"verify":true}   {"2fa":"fail"} -> "success"   status 4xx -> replay as 200
# remove / empty / coerce the OTP param (otp_validation_bypass)
otp=         (blank)        remove the parameter entirely
otp=null  otp=0 (int)  otp=true   otp=[] (empty array)   otp=["000000"]   otp[]=000000
```

## 3. Brute force & rate-limit bypass
- Short code (4–6 digits) + **no rate limit** → brute (Burp Intruder; Janus could wrap).
- **Reset the attempt counter** by resending/regenerating a code between guesses.
- **Decoy/race** requests to confuse the limiter; send concurrently.
- Spoof `X-Forwarded-For`/`X-Real-IP` = victim IP when "remember me"/limit is IP-based.
- **Response is the same length** for right/wrong → use diffing; **timing** side-channel.

## 4. Code reuse / weak generation
- **Reuse:** a valid OTP still accepted after logout+relogin, or a code not invalidated after
  use; use **your own** account's valid OTP against the **victim** (server only checks "a valid
  OTP exists", not whose).
- **Predictable OTP:** generated from data you hold (timestamp, user id) → reproduce it.
- OTP **leaked in the response** body/headers (Janus `otp_mfa:otp_leak`) or sent to a
  user-controlled field.

## 5. Recovery / alternate paths (logic)
- **Password reset logs you in** without 2FA.
- **OAuth / social login** path never invokes 2FA.
- **Backup codes** weak/enumerable; "remember this device" cookie guessable/forgeable.
- **Downgrade:** force a weaker factor (passkey → OTP → email → security question).
- **Disable 2FA** endpoint lacks re-auth; or enroll a NEW attacker factor without the current one.

## Methodology
1. Capture the 2FA step; identify where state is enforced (server vs UI).
2. Try direct access / force-browse. Then response/param manipulation. Then brute + limiter
   bypass. Then reuse (own code vs victim). Then recovery paths (reset/OAuth/backup/downgrade).
3. Check OTP entropy, expiry, single-use, and rate limit explicitly.

## Out of scope (user-targeting, not app bugs)
MFA-fatigue push spam, AiTM phishing proxies, SIM swap.

## Tools
Burp Repeater/Intruder/Turbo Intruder, Janus `otp_mfa`.

## Fix
Enforce MFA server-side on every authed request; single-use, short-expiry, rate-limited codes;
bind the code to the session+user; re-auth to change/disable factors; no weak downgrade.
