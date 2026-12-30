# DOM Clobbering & Scriptless HTML Gadgets — deep

> Sources: OWASP DOM Clobbering Prevention Cheat Sheet, PortSwigger (DOM clobbering; "Hypertext mischief language"), "The DOMino Effect" (USENIX Security 2025), Cure53 DOMPurify audits. Tools: **Burp**, DOMPurify test harness. Janus: relates to `xss` / `xss_context` (client-side sink analysis) and `prototype_pollution`.

## What
DOM clobbering turns **non-script HTML** (markup allowed through a sanitizer or a markup-only injection point) into a code-execution or logic-abuse primitive. Named elements (`id=` / `name=`) are exposed as properties on `document` and `window`, so injected markup can overwrite ("clobber") global variables, config objects, and even some DOM APIs that application JS trusts. It is the go-to escalation when you have HTML injection but **not** script injection (CSP, sanitizer, or markdown-only contexts).

## Primitives
1. **Global variable clobbering** — `<a id=config>` makes `window.config` resolve to that element; `<a id=x name=y>` builds nested access (`x.y`).
2. **Collection shadowing** — two elements sharing an `id`/`name` form an HTMLCollection; `.value`, `.href`, `.src`, `.name`, and `.innerText` become attacker-influenced strings many sinks read.
3. **API clobbering** — forms/inputs named after properties (`<form><input name=attributes>`) shadow real DOM methods/props (e.g. `insertBefore`, `childNodes`), which has bypassed sanitizer self-checks (recent DOMPurify CVEs).
4. **Gadget chains** — a clobbered value flows into an existing sink: `script.src`, `innerHTML`, `location`, an `eval`-adjacent config, or a framework base URL → XSS / open redirect / config tampering. Research tooling has found hundreds of such gadgets across top sites.

## Methodology
1. Find a **markup-only** injection point (sanitized HTML field, markdown renderer, SVG, cached HTML) where `<a>`/`<form>`/`<img>`/`<iframe>` with `id`/`name` survive but `<script>`/event handlers do not.
2. Enumerate globals the app reads before they are defined (`window.X`, `config.Y`, `CONFIG`, analytics / base-URL objects) — these are clobber targets; source maps and JS analysis help (see `secrets-exposure`).
3. Inject a benign clobber (`<a id=TARGET name=prop href="https://ar7k9z.example">`) and confirm the app's JS now reads your value instead of the intended one.
4. Chain into a sink: aim a clobbered base/script URL at a benign canary host, or flip a feature/role flag object, and observe the behavioural change — no live payload needed to prove control.
5. Where a sanitizer is in use, test known clobbering bypasses (duplicate-name collections, property-name shadowing) against its version.

## Signals
App JS reads an attacker-controlled element property as if it were a config/global; a clobbered URL changes a `src`/`href`/redirect to the canary; sanitizer self-checks misbehave under property-name shadowing.

## Fix
Enable DOMPurify `SANITIZE_DOM` (on by default) or the Sanitizer API configured to strip `name`/`id`; never trust `document.<name>` / `window.<name>` lookups — declare globals explicitly and read config from `const`/modules, not the DOM; type-check values read from elements; and apply a strict CSP as defence-in-depth.
