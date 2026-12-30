# Username enumeration & credential attacks (deep)

> Sources: PortSwigger auth labs (solved: userenum via different responses), OWASP WSTG 4.3/4.4,
> HackTricks. Janus: `login-attack` (enum + brute).

## Username enumeration — signals to diff
Submit valid vs invalid usernames (with a dummy password) and diff the response by:
- **Error text:** "Invalid username" vs "Incorrect password" (the classic).
- **Status code / redirect** difference.
- **Response length** (even 1-byte differences — Janus groups by (status,len,error)).
- **Timing:** valid users hash the password (slower) → time side-channel even when text is same.
- **Account lockout:** only valid users get locked after N tries.
- **Other vectors:** registration ("email taken"), password reset ("email sent" vs "not found"),
  OAuth/login-with-email, API responses, verbose JSON.

Janus `login-attack` posts each username with a probe password and flags the outlier
(the response that differs from the crowd).

## Password brute / spraying / stuffing
- **Brute:** found username + password wordlist. Watch rate limits, lockout, CAPTCHA.
- **Spraying:** one common password across many usernames (avoids lockout).
- **Stuffing:** breached email:password combos (scope/authorization sensitive — labs/own only).
- Success signal: `302` to `/my-account` / absence of the error marker (Janus `_is_success`).

## Rate-limit / lockout bypass (to enable brute)
- IP rotation header spoof (`X-Forwarded-For`), case/format variation of the username,
  null byte, add whitespace, change endpoint (mobile/api), reset counter via re-request,
  race conditions.

## Default / weak credentials
Try vendor defaults (admin:admin, admin:password), and the app's own seed/test creds.

## Methodology
1. Find the login + its error behaviour. Enumerate usernames (text/len/status/timing/lockout).
2. For a valid user, brute the password (respect policy); or spray a common password.
3. If rate-limited, test limiter bypasses (don't evade WAF on bug bounty — back off).

## Tools
Burp Intruder (Cluster bomb / Sniper), `ffuf`, Hydra, Janus `login-attack`.

## Fix
Identical generic responses + constant time for valid/invalid; rate-limit + lockout + CAPTCHA;
MFA; breached-password check (HIBP); no default creds.
