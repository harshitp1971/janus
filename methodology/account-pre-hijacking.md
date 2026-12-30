# Account Pre-Hijacking (pre-registration attacks) — deep

> Sources: Sudhodanan & Paverd, "Pre-hijacked accounts: An Empirical Study of Security Failures in User Account Creation on the Web" (USENIX Security 2022; arXiv 2205.10174), Microsoft MSRC. Tools: Burp, two test identities. Janus: agent/manual-guided; relates to `oauth-mixup-linking` (account linking) and `password-reset`.

## What
Account pre-hijacking: the attacker creates or primes an account using the **victim's email before the victim signs up**, in a way that survives the victim's later registration/recovery — so the attacker keeps access once the victim starts using the account. The attacker never compromises the victim's email or IdP. Sudhodanan & Paverd found **35 of 75** popular services vulnerable. Root cause: account-creation and recovery flows fail to invalidate attacker-planted state, and classic↔federated routes merge on an **unverified** email.

## The five variants
1. **Classic-Federated Merge (CFM)** — attacker registers a classic (password) account on the victim's email; the victim later uses "Sign in with Google/SSO" on that email and the service **merges** both into one account → the attacker's password still works.
2. **Unexpired Session** — attacker registers and keeps a **live session**; the victim later resets the password to take over, but the attacker's pre-existing session is **not invalidated** → attacker stays logged in.
3. **Trojan Identifier** — attacker registers with the victim's email plus an **attacker-controlled secondary identifier** (phone, TOTP, recovery email, linked OAuth); the victim resets the password, but the trojan identifier persists → attacker recovers through it.
4. **Unexpired Email-Change (UEC)** — attacker registers, starts an **email change to the attacker's address** (left pending/unconfirmed); the victim takes over the account; later the pending change **completes** → control flips back to the attacker.
5. **Non-Verifying IdP (NV)** — mirror of CFM: attacker uses a **non-verifying IdP** to create a federated account on the victim's email; the victim later registers via a classic/other route → merge.

## Methodology (use two test identities you own: "attacker" and a "victim" email you control)
1. As attacker, **register with the victim's email** (classic) and check whether an unverified/unclaimed email yields a usable account.
2. Simulate the victim's takeover: run a **password reset** on that email and complete it.
3. After reset, check whether the **attacker still has access**: old session still valid (Unexpired Session); old password still works after a federated sign-in merged the accounts (CFM/NV); an attacker secondary identifier / OAuth link survived (Trojan Identifier).
4. Before the victim's takeover, start a **pending email change** to an attacker address; after the takeover, see whether it still completes (UEC).
5. Test the **classic↔federated merge**: create via one route, sign in via the other on the same email, and confirm whether they fuse without re-verifying ownership.

## Signals
After a victim-style password reset, an attacker session or password still authenticates; an attacker-linked IdP/phone/recovery identifier survives the reset; a pre-started email change completes post-takeover; classic and federated logins on the same email merge without email re-verification.

## Fix
Require **verified email ownership before an account is usable** (no actions or merges on unverified accounts). On every password reset / recovery, **invalidate all existing sessions and all secondary identifiers / IdP links** and cancel any pending email change. Never auto-merge classic and federated accounts without re-verifying the email at merge time. See `oauth-mixup-linking` and `password-reset`.
