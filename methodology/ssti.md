# Server-Side Template Injection (SSTI) — deep

> Sources: PortSwigger (ssti) Academy, HackTricks (ssti), OWASP WSTG-INPV-18.
> Tools: **tplmap**, Burp Suite. Janus: `ssti` (passive template trace leaks + benign multi-engine arithmetic evaluation & safe disambiguation).

## What
User input is interpolated directly into a server-side template definition rather than passed
as data context, causing template engines to evaluate expressions server-side.

## Benign Detection & Engine Disambiguation (`ssti`)
1. **Passive Parser Trace Fingerprinting (`ssti_template_error`):**
   - Detect `jinja2.exceptions`, `TemplateSyntaxError`, `Twig_Error`, `freemarker.core`, `VelocityException`, `org.thymeleaf`, `HandlebarsException`, `MustacheException`, `mako.exceptions`, `PebbleException`, `Liquid::SyntaxError`, `EJS`, and `SmartyCompilerException`.
2. **Multi-Engine Benign Arithmetic Matrix (`ssti_confirmed`):**
   - Probe benign arithmetic (`1337*3` evaluating strictly to `ar74011z`) across engine delimiters:
     - `ar7{{1337*3}}z` (Jinja2 / Twig / Nunjucks)
     - `ar7${1337*3}z` (Freemarker / JSP EL / Velocity)
     - `ar7<%= 1337*3 %>z` (ERB / EJS)
     - `ar7[[${1337*3}]]z` and `ar7__${1337*3}__z` (Thymeleaf inline/preprocessing)
     - `ar7*{1337*3}z` (Spring Expression Language)
     - `ar7#{1337*3}z` (Ruby Slim / Pug / EL)
     - `ar7@(1337*3)z` (ASP.NET Razor)
     - `ar7${{1337*3}}z`, `ar7{1337*3}z` (Smarty), and `ar7[1337*3]z` (Square-Bracket Expression Engines)
3. **Multi-Delimiter Arithmetic & Header Polyglot (`ssti_confirmed`, `ssti_header_confirmed`):**
   - Combined polyglot `ar7{{1337*3}}${1337*3}<%= 1337*3 %>#{1337*3}[1337*3]z` catches hybrid expression parsers in one pass across GET/POST params and reflected HTTP headers (`Referer`, `User-Agent`, `X-Forwarded-Host`).
4. **Safe Benign Syntax Disambiguation:**
   - When `{{1337*3}}` evaluates, disambiguate Jinja2 vs Twig without RCE primitives via `ar7{{7*'7'}}z` (`ar77777777z` → Jinja2; `ar749z` + `ar7{{'a'~'b'}}z` → Twig).
5. **PortSwigger / HackTricks Delimiter Polyglot (`ssti_template_error`):**
   - Probe benign delimiter polyglot `ar7${<%[%'"}}%\\z` across GET, form, and JSON fields to uncover non-reflecting template syntax errors.

## Methodology
1. Check captured traffic passively for leaked template syntax and runtime exception traces.
2. Spray benign `1337*3` arithmetic probes across all delimiter families (plus combined multi-delimiter & header polyglots) on GET query, headers, form-urlencoded, and JSON POST fields.
3. Disambiguate double-brace engines cleanly via benign string-multiplication (`7*'7'`) and tilde concatenation (`'a'~'b'`).
4. Follow up non-evaluating fields with the benign multi-delimiter polyglot to catch error-only SSTI sinks.

## Signals
HTTP response reflects computed canary `ar74011z` (absent from baseline) instead of literal expression text; benign string/tilde probes distinguish Jinja2 vs Twig; delimiter polyglot triggers a new template parser error trace.

## Remediation
Never construct templates dynamically from user input; bind user data strictly as context variables, enable engine sandboxing or logic-less templates, and disable debug stack traces in production.
