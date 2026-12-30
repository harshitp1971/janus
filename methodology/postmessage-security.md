# Cross-Window Messaging (postMessage) Security — deep

> Sources: OWASP WSTG "Testing Web Messaging", PortSwigger ("controlling the web message source"), Intigriti "Exploiting postMessage vulnerabilities", Detectify "pitfalls of postMessage". Tools: Burp DOM Invader, PostMessage-Tracker. Janus: relates to `xss` / `xss_context` (DOM sinks) and recon `js_analyze` (handler discovery).

## What
`window.postMessage` lets windows/iframes of different origins talk. Two recurring bug classes: a **receiver** that doesn't properly validate `event.origin` (or validates it but then sinks `event.data` unsafely), and a **sender** that posts sensitive data with a wildcard `targetOrigin: '*'`. Result: DOM XSS, cross-origin token/data theft, or message-driven CSRF-like actions.

## Techniques
1. **Missing origin check** — the handler acts on any message; an attacker iframe/popup posts a payload and the handler runs it.
2. **Weak origin check** — `origin.indexOf('trusted.com') > -1` or an unanchored regex passes `trusted.com.attacker.com` / `attacker-trusted.com`; a `null` origin (sandboxed iframe, `data:`) bypasses naive checks.
3. **Validated origin but unsafe sink** — handler trusts `event.origin`, then does `el.innerHTML = event.data` / `eval` / `location = data` → DOM XSS or open redirect even with a correct origin check.
4. **Wildcard sender leak** — `postMessage(secret, '*')` delivers the secret to whatever origin currently frames/opened the window (the attacker hosts that frame).
5. **Chained origin trust** — an XSS on one allowlisted sender origin pivots into the receiver.

## Methodology
1. Enumerate `addEventListener('message', …)` handlers and `postMessage(` calls (recon JS analysis / DOM Invader).
2. For each receiver, send a message from an unexpected origin and check whether it acts (missing check); probe lookalike / `null` origins (weak check).
3. For handlers that validate origin, trace `event.data` into DOM sinks (`innerHTML`, `eval`, `document.write`, `location`, `src`) for XSS/redirect.
4. For senders, inspect `targetOrigin` — a `'*'` carrying tokens/PII is a leak; host an iframe to receive it.
5. Prove impact with a benign canary (marker into the sink / token to your canary origin), never a live payload against others.

## Signals
A handler acts on a message from an attacker origin; a lookalike/`null` origin passes the check; `event.data` reaches `innerHTML`/`eval`/`location`; a sender posts sensitive data with `targetOrigin: '*'`.

## Fix
Validate `event.origin` with **strict equality against an allowlist** (never substring/regex), and still treat `event.data` as untrusted — use `textContent`, schema-validate, never `innerHTML`/`eval`. Senders must set an explicit `targetOrigin`, never `'*'`, for sensitive data. Add a strict CSP as defence-in-depth. See `xss`.
