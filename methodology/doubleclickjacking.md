# DoubleClickjacking & UI Timing Redress — deep

> Sources: Paulos Yibelo "DoubleClickjacking" (Dec 2024), The Hacker News / Bitdefender / SecurityAffairs coverage (Jan 2025), OWASP Clickjacking Defense Cheat Sheet. Tools: manual PoC page, Burp. Janus: relates to `cors_headers` (`clickjacking_auth_page` framing audit) — but note framing headers alone do **not** stop this attack.

## What
DoubleClickjacking (Paulos Yibelo, 2024) is a timing-based successor to clickjacking that **defeats `X-Frame-Options`, CSP `frame-ancestors`, and `SameSite` cookies**. Instead of framing the target, it abuses the gap between the two clicks of a double-click: the victim double-clicks what looks like a CAPTCHA/consent on the attacker page, and between the first `mousedown` and the second click the attacker swaps the top window to the real target so the second click lands on a sensitive button (OAuth "Authorize", "Delete account", wallet "Confirm", extension permission grant). Because the victim clicks the **legitimate site directly** — no iframe, no cross-site request — classic anti-framing and SameSite defenses don't apply.

## Attack flow
1. The attacker page shows a lure ("double-click to verify you're human") and, on the first `mousedown`, uses `window.open()` / `window.opener.location` to open or redirect the top window to the sensitive target page.
2. The attacker window closes itself the instant before the second click's `mouseup`, so the second click is delivered to the now-foregrounded legitimate action button.
3. The sensitive action (OAuth consent, settings change, approval) executes with the victim's real session.

## Methodology (authorized targets / your own app)
1. Inventory **one-click sensitive actions** on authenticated pages: OAuth/consent "Authorize", "Confirm payment", "Delete", "Add key", "Grant permission", wallet/extension approvals.
2. For each, check whether the action completes with a **single click** on a predictably positioned element, and whether the page honors `window.opener.location` navigation or rapid `blur`→`focus` — it is a DoubleClickjacking candidate even when `X-Frame-Options` / `frame-ancestors` are set.
3. Build a benign PoC that opens the target, times a window swap on `mousedown`, and confirms the second click reaches the sensitive control — prove reachability; never perform the destructive action against other users.
4. Do not mark a target "safe" just because anti-framing headers are present — this class is independent of framing.

## Signals
A sensitive action fires from a single click on a static-position button; the page honors `window.opener.location` navigation or does not gate critical buttons behind a gesture — exploitable by the double-click swap even with `X-Frame-Options` / `frame-ancestors` / `SameSite` set.

## Fix
Anti-framing headers do **not** mitigate this. Apply **client-side gating** (Yibelo's recommended fix): disable critical buttons by default and enable them only after a genuine user gesture (`mousemove` / `keydown`) on the real page, or require a second confirmation step / re-authentication for sensitive actions. Also block opener access (`rel="noopener"`, `Cross-Origin-Opener-Policy: same-origin`) and add step-up confirmation on OAuth consent. Keep classic clickjacking defenses (`frame-ancestors 'none'`, `X-Frame-Options`) for the framing variant — see `security-headers-clickjacking`.
