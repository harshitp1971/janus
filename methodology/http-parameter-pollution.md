# HTTP Parameter Pollution (HPP) & Parameter Cloaking — deep

> Sources: OWASP WSTG-INPV-04 (HPP), PortSwigger, Imperva HPP, HackTricks. Tools: Burp, **Arjun**, **param-miner**. Janus: relates to `api_auth_bypass` (HPP IDOR), `sqli` (HPP injection split), `cache_poisoning` (semicolon param cloaking).

## What
When a request carries the **same parameter twice** — or in two locations (query + body + path + JSON) — servers, frameworks, and WAFs disagree on which value wins (first, last, concatenated, or array). That discrepancy bypasses input validation/WAFs, confuses authorization and business logic, and poisons caches.

## Parsing matrix (who wins on `?id=A&id=B`)
- PHP/Apache, ASP.NET: **last** (`B`); ASP classic concatenates (`A,B`).
- Python (Flask/Django `getlist`), Node (`qs` → array), Ruby/Rack: often **first** (`A`) or an **array**.
- JSP/Tomcat: **first**; Perl/mod_perl: array. A front **WAF** may inspect one occurrence while the **origin** uses the other.

## Techniques
1. **WAF bypass (split payload)** — `?id=1&id=' OR 1=1--` so the WAF sees a benign occurrence and the app sees the malicious one (pairs with `sqli` / `xss`).
2. **Authz / logic bypass** — duplicate an identity/ownership param (`?user=victim&user=attacker`, `?id[]=mine&id[]=yours`) so the check reads one and the action uses the other (pairs with `api-auth-bypass` IDOR).
3. **Cross-location pollution** — same key in query and body/JSON/path; the validated layer and the executing layer read different locations.
4. **Semicolon cloaking / Fat GET** — `?a=1;b=2` or a GET body so the cache keys on one view while the origin parses another (pairs with `web-cache-poisoning`).
5. **Array / type confusion** — `id[]=` / `id[$ne]=` flips a scalar into an array/operator (pairs with `nosqli`).

## Methodology
1. For each sensitive parameter (ids, roles, amounts, redirect/URLs, search), send it **twice** with differing values and observe which the response reflects/acts on.
2. Place the duplicate across locations (query vs body vs JSON vs path) and compare.
3. If a WAF blocks a payload, split it across duplicate occurrences and retest.
4. On authz/ownership params, test first-vs-last and array forms against a negative control.
5. On cached routes, test semicolon cloaking / Fat GET with a cache-buster (see `web-cache-poisoning`).

## Signals
A duplicate / array / cross-location parameter changes the response, bypasses a WAF block, flips an authorization decision, or is cached inconsistently versus a single-value control.

## Fix
Canonicalize parameters: reject duplicate keys (or define one deterministic precedence) consistently across WAF, framework, and origin; validate and type-check after canonicalization; prefer a single source (don't silently merge query + body); and normalize delimiters (`;`) between cache and origin.
