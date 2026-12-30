# SQL & NoSQL / ORM / Search DSL injection — deep

> Sources: OWASP WSTG-INPV-05, PortSwigger Web Security Academy (SQLi / Blind / Time / Header / Cookie / JSONB / HQL / GraphQL & NoSQLi `$regex` extraction / `$expr` / `$where`), HackTricks, Mongoose `CVE-2024-53900` / `CVE-2025-23061`, Prisma/Sequelize filter patterns.
> Tools: **sqlmap**, **NoSQLMap**, **ffuf**, Burp Suite. Janus: `sqli` + `nosqli` + `deep_thinker` (passive DBMS/ORM/surface auditing + multi-layer differential probing).

## SQL injection (`sqli` — Non-Destructive Verification)

### Detection Techniques (`sqli`)
1. **DBMS & ORM Error Fingerprinting (`sqli_error_leak`, `sqli_error_based`):**
   - Detect MySQL, PostgreSQL, MSSQL, Oracle, SQLite, Hibernate/HQL/JPQL, Prisma, Sequelize, TypeORM, SQLAlchemy, and H2 error traces across GET query params, form bodies, deep nested JSON (`filter`, `variables`, `where`), **inline GraphQL `query` string arguments** (`sqli_graphql_arg_error_based`), XML leaf nodes (`sqli_xml_error_based`), **HTTP Cookies** (`sqli_cookie_error_based`), and HTTP headers (`X-Forwarded-For`, `User-Agent`, `Referer` -> `sqli_header_error_based`).
2. **Backslash Escape Breakout & PostgreSQL JSONB/Cast Probing (`sqli_backslash_escape_bypass`, `sqli_jsonb_cast_error`):**
   - Probe `\'` to bypass naive quote-backslash escaping that leaves backslashes unescaped, plus `'::jsonb` and `'::int` to expose dynamic PostgreSQL JSONB containment/casting concatenation.
3. **Quote Balance, Multi-Quote Context Breakout & WAF Bypass Evasions (`sqli_quote_differential`, `sqli_error_based`, `sqli_waf_bypass_boolean`, `sqli_double_url_encode_bypass`):**
   - Compare `'` (5xx) vs `''` (200), probe double-quote (`"`) and parenthesis breakout (`')`) when single `'` produces no error, and when WAF blocks unbalanced quotes (`403`/`406`), probe inline-comment boolean predicates (`/**/AND/**/1=1` vs `1=2`) AND raw double-URL-encoded (`%2527`) boolean queries.
4. **4-Way Numeric Arithmetic, Scientific Notation & String Concatenation (`sqli_numeric_arithmetic_diff`, `sqli_scientific_notation_eval`, `sqli_string_concat_diff`):**
   - Compare baseline against `n+1-1` vs shifted `n+9000-1`, scientific notation (`5e0` vs `9005e0`), and dialect concatenation (`'||'`, `'+'`, `' '`) gated strictly by invalid controls across GET, JSON, GraphQL args, and forms.
5. **Boolean, Cookie Boolean & `ORDER BY` Column Identifiers (`sqli_boolean_differential`, `sqli_cookie_boolean_diff`, `sqli_order_by_case`):**
   - Test true-vs-false predicates across GET, JSON, GraphQL args, forms, and non-auth cookies; detect dynamic `ORDER BY` sort params (`sort`, `order_by`, `col`) using ANSI `(CASE WHEN 1=1 THEN 1 ELSE 1/0 END)` vs `1=2` gated by invalid-column controls.
6. **Jitter-Resistant Time-Based Blind & Safe OOB SQLi (`sqli_time_based_blind`, `sqli_oob_callback`):**
   - Verify bounded 2-second sleep differentials (`SLEEP(2)`, `pg_sleep(2)`, `WAITFOR DELAY '0:0:2'`) against `0s` controls and repeat trials, plus `OOBManager` non-destructive lookups (`xp_dirtree` / `HTTPURIType`).

---

## NoSQL / ORM / Search DSL injection (`nosqli`)

### Detection Techniques (`nosqli`)
1. **Deep JSON Operator Matrix & Array Type Confusion (`nosqli_auth_bypass`, `nosqli_array_type_confusion`, `nosqli_json_error`, `nosqli_json_boolean_diff`):**
   - Probe 3-level nested JSON & GraphQL variables (`filter`, `where`, `variables`, `populate`) across safe JSON POST endpoints with `$ne`, `$gt`, `$nin`, `$exists`, `$regex`, and `$elemMatch`, plus JSON array wrapping (`["impossible", {"$ne": ...}]`) when dict operators are blocked directly.
2. **Aggregation `$expr`, JSON `$where`, Mongoose `populate` & ORM Filters (`nosqli_expr_injection`, `nosqli_where_js_injection`, `nosqli_mongoose_populate_smuggle`, `nosqli_orm_filter_injection`):**
   - Probe `$expr` (`{"$expr": {"$eq": [1, 1]}}`), top-level JSON `$where`, Prisma/TypeORM filter operators (`{"not": ...}` vs `{"equals": ...}`), and Mongoose `.populate()` bracket smuggling (`param[match][$where]=1==1`, `CVE-2024-53900` / `CVE-2025-23061`).
3. **CouchDB Mango & Elasticsearch Query DSL (`nosqli_couchdb_mango_selector`, `nosqli_elasticsearch_dsl_injection`):**
   - Test CouchDB Mango selectors (`{"selector": {"_id": {"$gt": null}}}` vs `$eq`) and Elasticsearch `query_string` DSL parser triggers on search/index APIs.
4. **Form-to-JSON Content-Type Upgrade, Bracket Operators & `$regex` Character Bisection:**
   - Test GET/form bracket operators (`[$ne]`, `[$gt]`, `[$regex]`, `[$nin]`, `[$exists]`, `[$expr]`), Content-Type `application/json` upgrades, and `$regex` character-range bisection (`^[a-mA-M0-9]` vs `^[n-zN-Z]`) to confirm character-by-character blind extraction oracles.
5. **MongoDB `$where` JS Boolean & Bounded Timing (`nosqli_time_based_js`) & Error Leaks (`nosqli_error_leak`):**
   - Single/double/numeric JS predicates plus repeated `sleep(2000)` vs `sleep(0)` differentials; error fingerprinting across MongoDB, Mongoose, Prisma, CouchDB, Elasticsearch, DynamoDB, and Redis.

## Methodology
1. Inspect responses passively for SQL/NoSQL/ORM/DSL error traces, `ORDER BY` params, deep JSON inputs, and `populate`/`filter`/`where` objects.
2. Probe GET, deep JSON, GraphQL inline args, form, XML, Cookie, and HTTP headers for error leaks, backslash breakouts, JSONB casts, and WAF comment/double-URL bypasses.
3. Run negative-control-gated SQL arithmetic, scientific notation, concatenation, `ORDER BY CASE`, repeated 2s sleep, and OOB lookup checks.
4. Run deep JSON operators, array wraps, `$expr`, `$where`, ORM `not`/`equals`, CouchDB/Elasticsearch DSL, form-to-JSON CT upgrade, Mongoose `populate[match][$where]`, `$regex` bisection, and `sleep(2000)` timing probes.
5. Let `deep_thinker` synthesize missed surfaces and hand off verified candidates to **sqlmap** or **NoSQLMap**.

## Signals
New DBMS/NoSQL/ORM/ES error triggered by quote/backslash/cast/cookie/header/XML/operator probe; arithmetic, scientific notation, concat, or `ORDER BY CASE` matches baseline while invalid control diverges; WAF comment or `%2527` boolean diverges; repeated 2s sleep diverges from `0s` control; `$ne`/`$nin`/`$expr`/`not`/`populate[match][$where]`/`selector` diverges cleanly; `$regex` bisection confirms character oracle.

## Remediation
Use parameterized prepared statements, native JSONB bindings, and strict column allowlists for `ORDER BY`; synchronize URL decoding depth between WAF and backend; enforce strict primitive schemas (`z.string()`) rejecting objects/`$`/dot keys (`express-mongo-sanitize`); keep Mongoose (`>=8.9.5`) and Prisma patched against operator smuggling; disable `$where` JS evaluation and sanitize Elasticsearch/CouchDB query inputs.
