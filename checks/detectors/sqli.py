"""Safe SQL injection detector (passive DB/ORM error & surface audit + active differential probes).

Zero destructive SQL or mass data extraction:
  - Passive: DBMS & ORM (MySQL, Postgres, MSSQL, Oracle, SQLite, Hibernate/JPQL, Prisma,
    Sequelize, TypeORM, SQLAlchemy, H2) error leak detection (`sqli_error_leak`) plus
    unparameterizable `ORDER BY`/`SORT` clause surface hints (`sqli_sort_order_surface`).
  - Active (scope-gated via SafeClient):
      1) Quote-balance syntax error & status differential (`'` vs `''`) across GET, form,
         deep nested JSON, GraphQL inline query args, XML leaf nodes, HTTP Cookies, and
         HTTP headers (`X-Forwarded-For`, `User-Agent`, `Referer`).
      2) Backslash-escape breakout (`\\'`) and PostgreSQL JSONB/type cast (`'::jsonb`, `'::int`).
      3) 4-way numeric arithmetic equivalence (`n+1-1` vs shifted control), scientific notation
         bypass (`5e0` vs `9005e0`), and string concatenation equivalence (`'||'`, `'+'`, `' '`).
      4) Safe boolean differential (`' AND '1'='1` vs `'='2` / `AND 1=1` vs `AND 1=2`),
         plus inline-comment (`/**/AND/**/1=1`) and raw double-URL-encoded (`%2527`) WAF evasion.
      5) `ORDER BY` / sort-parameter conditional `(CASE WHEN 1=1 THEN 1 ELSE 1/0 END)`
         vs `1=2` divergence gated by invalid-column negative control.
      6) Jitter-resistant bounded time-based blind SQLi (`SLEEP(2)` / `pg_sleep(2)` /
         `WAITFOR DELAY '0:0:2'` vs `0`-delay control, repeated) & safe OOB lookup.
"""
from __future__ import annotations

import json
import re
import time
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlparse, urlunparse

from checks.base import CheckInput
from checks.common import (
    build_evidence,
    clean_req_headers,
    collect_flows,
    hdr_map,
    make_finding,
    parse_cookie_pairs,
    responses_near_identical,
)
from core.http import SafeClient, batch_requests
from core.models import Confidence, Finding, Severity
from engine.diff import _is_error_body

_now = time.monotonic

_DBMS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("mysql", re.compile(r"(?i)(you have an error in your sql syntax|warning:\s*mysql|mysqli_|mariadb server version)")),
    ("mssql", re.compile(r"(?i)(unclosed quotation mark|microsoft ole db provider|odbc sql server driver|sqlserverexception|incorrect syntax near)")),
    ("postgresql", re.compile(r"(?i)(pg_query\(\)|psycopg2|pg::syntaxerror|syntax error at or near|unterminated quoted string|invalid input syntax for type)")),
    ("oracle", re.compile(r"(?i)(quoted string not properly terminated|ora-\d{5})")),
    ("sqlite", re.compile(r"(?i)(sqlite3::|sqlite\.exception|sqlite3\.operationalerror|unrecognized token:)")),
    ("orm_prisma_sequelize_sqlalchemy", re.compile(r"(?i)(PrismaClientKnownRequestError|SequelizeDatabaseError|QueryFailedError|sqlalchemy\.exc\.(?:Operational|Programming)Error|JdbcSQLSyntaxErrorException|invalid json text)")),
    ("hibernate_generic", re.compile(r"(?i)(sqlstate\[|querysyntaxexception|org\.hibernate\.hql)")),
)
_DESTRUCTIVE_PATH_RE = re.compile(
    r"(?i)(?:^|[/_-])(delete|remove|destroy|drop|logout|signout|revoke|transfer|pay|checkout|purchase)(?:$|[/_-])"
)
_STATIC_SKIP_RE = re.compile(r"(?i)\.(?:css|js|png|jpe?g|gif|webp|woff2?|ico|map|svg)$")
_SORT_PARAM_RE = re.compile(r"(?i)^(sort|sort_?by|order|order_?by|group_?by|col|column|dir|direction)$")
_XML_LEAF_RE = re.compile(r"<([A-Za-z_][\w.-]{0,40})>([^<>\r\n]{1,80})</\1>")
_GQL_INLINE_ARG_RE = re.compile(r'([A-Za-z_]\w{0,32})\s*:\s*"([^"\\\r\n]{1,80})"')
_SENSITIVE_SKIP_KEYS = frozenset({"csrf", "csrf_token", "_csrf", "xsrf", "token", "access_token", "id_token"})
_AUTH_COOKIE_HINT_RE = re.compile(r"(?i)^(sid|sess|session|auth|token|jwt|access|refresh|csrf)")
_STORED_WRITE_PATH_RE = re.compile(
    r"(?i)(profile|settings|account|user|note|comment|org|team|invoice|order|create|update|edit|bio|label|ticket|feedback|address)"
)
_STORED_READ_PATH_RE = re.compile(
    r"(?i)(profile|dashboard|settings|admin|report|export|invoice|receipt|order|user|me|account|search|view|preview|summary)"
)


def _detect_dbms_error(text: str) -> tuple[str, str] | None:
    """Return `(dbms_hint, matched_snippet)` if response exposes a SQL/ORM error."""
    body = text or ""
    if not body:
        return None
    for dbms, pat in _DBMS_PATTERNS:
        m = pat.search(body)
        if m:
            return dbms, m.group(0)
    return None


def _sqli_finding(
    ci: CheckInput,
    *,
    fid: str,
    title: str,
    severity: str,
    confidence: str,
    endpoint: str,
    classification: str,
    methodology: str,
    param: str = "",
    false_positive_assessment: str = "",
    reproduction_steps: str = "",
    remediation: str = "",
    extra: dict[str, Any] | None = None,
    poc: str = "",
    notes: str = "",
) -> Finding:
    ev = build_evidence(
        classification=classification,
        methodology=methodology,
        target=endpoint,
        param=param,
        false_positive_assessment=false_positive_assessment,
        reproduction_steps=reproduction_steps,
        remediation=remediation or "Use parameterized prepared statements, strict ORM/HQL bind parameters, JSONB parameterization, and static allowlists for ORDER BY identifiers.",
        extra=extra,
    )
    return make_finding(
        ci.signature,
        fid=fid,
        title=title,
        category="injection-sqli-nosqli",
        severity=severity,
        confidence=confidence,
        endpoint=endpoint,
        default_ref="OWASP WSTG-INPV-05",
        evidence=ev,
        poc=poc,
        notes=notes,
    )


def run_passive(ci: CheckInput) -> list[Finding]:
    """Detect leaked SQL/ORM error traces and unparameterizable sort/order surfaces."""
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for fr in collect_flows(ci):
        ep = (fr.path or "").split("?")[0]
        if ("err", ep) not in seen:
            hit = _detect_dbms_error(fr.resp_body or "")
            if hit:
                dbms_hint, snippet = hit
                seen.add(("err", ep))
                out.append(_sqli_finding(
                    ci,
                    fid="sqli_error_leak",
                    title=f"SQL error message leaked in response ({ep})",
                    severity=Severity.HIGH.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    classification=f"Passive DBMS Error Leak ({dbms_hint})",
                    methodology="passive_dbms_error_fingerprint",
                    extra={"match": snippet, "dbms_hint": dbms_hint, "endpoint": ep},
                    notes="Database/ORM error reflected in HTTP response — strong SQL injection indicator.",
                ))
        p = urlparse(fr.url or "")
        for k, v in parse_qsl(p.query, keep_blank_values=True):
            if _SORT_PARAM_RE.match(k) and v and ("sort", f"{ep}:{k}") not in seen:
                seen.add(("sort", f"{ep}:{k}"))
                out.append(_sqli_finding(
                    ci,
                    fid="sqli_sort_order_surface",
                    title=f"Dynamic ORDER BY / sort parameter `{k}` at {ep}",
                    severity=Severity.INFO.value,
                    confidence=Confidence.MEDIUM.value,
                    endpoint=ep,
                    param=k,
                    classification="Unparameterizable SQL Identifier Surface",
                    methodology="passive_sort_identifier_discovery",
                    extra={"param": k, "value": v},
                    notes="Column/sort identifiers cannot use prepared placeholders — enforce a strict server-side column allowlist.",
                ))
    return out


def _probe_order_by_sqli(
    ci: CheckInput, ep: str, k: str, orig_v: str, r_base, get_val_fn,
) -> list[Finding]:
    """Safely detect `ORDER BY ${col}` injection via ANSI `CASE WHEN 1=1 THEN 1 ELSE 1/0 END`."""
    if not _SORT_PARAM_RE.match(k) or not orig_v:
        return []
    _, r_bad_col = get_val_fn(f"{orig_v}_ar_badcol", f"sqli:sort_invalid_col:{k}")
    if r_bad_col is None or (r_bad_col.status_code == 200 and responses_near_identical(r_base, r_bad_col, len_tol=20)):
        return []
    u_t, r_t = get_val_fn("(CASE WHEN 1=1 THEN 1 ELSE 1/0 END)", f"sqli:order_case_t:{k}")
    _, r_f = get_val_fn("(CASE WHEN 1=2 THEN 1 ELSE 1/0 END)", f"sqli:order_case_f:{k}")
    if (
        r_t is not None and r_f is not None
        and r_t.status_code == 200 and not _is_error_body(r_t.text or "")
        and responses_near_identical(r_base, r_t, len_tol=35)
        and (r_f.status_code >= 500 or not responses_near_identical(r_t, r_f, len_tol=35))
    ):
        return [_sqli_finding(
            ci,
            fid="sqli_order_by_case",
            title=f"ORDER BY conditional SQL evaluation (`CASE WHEN`) on '{k}' at {ep}",
            severity=Severity.CRITICAL.value,
            confidence=Confidence.HIGH.value,
            endpoint=ep,
            param=k,
            classification="ORDER BY Identifier SQL Injection",
            methodology="active_order_by_case_zero_div_diff",
            false_positive_assessment=f"Invalid column `{orig_v}_ar_badcol` diverged while true CASE matched baseline and false 1/0 branch failed.",
            extra={"param": k, "true_status": r_t.status_code, "false_status": r_f.status_code},
            poc=u_t,
            notes="Dynamic sort/column identifier evaluated raw SQL CASE expression inside ORDER BY.",
        )]
    return []


def _probe_time_based_sqli(
    ci: CheckInput, ep: str, k: str, orig_v: str, base_elapsed: float, get_val_fn,
) -> list[Finding]:
    """Bounded jitter-resistant time-based blind check (verified with 0s control + repeat)."""
    if base_elapsed >= 0.8:
        return []
    is_num = orig_v.isdigit() and 1 <= len(orig_v) <= 6
    candidates = (
        ("mysql_sleep", f"{orig_v} AND SLEEP(2)", f"{orig_v} AND SLEEP(0)") if is_num
        else ("mysql_sleep_quoted", f"{orig_v}' AND SLEEP(2)-- -", f"{orig_v}' AND SLEEP(0)-- -"),
        ("pg_sleep", f"{orig_v}; SELECT pg_sleep(2)--", f"{orig_v}; SELECT pg_sleep(0)--") if is_num
        else ("pg_sleep_quoted", f"{orig_v}' AND (SELECT 1 FROM pg_sleep(2)) IS NULL--", f"{orig_v}' AND (SELECT 1 FROM pg_sleep(0)) IS NULL--"),
        ("mssql_waitfor", f"{orig_v}; WAITFOR DELAY '0:0:2'--", f"{orig_v}; WAITFOR DELAY '0:0:0'--") if is_num
        else ("mssql_waitfor_quoted", f"{orig_v}'; WAITFOR DELAY '0:0:2'--", f"{orig_v}'; WAITFOR DELAY '0:0:0'--"),
    )
    threshold = max(1.8, base_elapsed * 3.0)
    for dialect, delay_payload, zero_payload in candidates:
        t0 = _now()
        u_d, r_d = get_val_fn(delay_payload, f"sqli:time_{dialect}:{k}")
        d1 = _now() - t0
        if r_d is None or d1 < threshold:
            continue
        tz = _now()
        r_z = get_val_fn(zero_payload, f"sqli:time_zero_{dialect}:{k}")[1]
        dz = _now() - tz
        if r_z is None or dz >= min(1.0, threshold * 0.6):
            continue
        t1 = _now()
        r_d2 = get_val_fn(delay_payload, f"sqli:time_confirm_{dialect}:{k}")[1]
        d2 = _now() - t1
        if r_d2 is not None and d2 >= threshold:
            return [_sqli_finding(
                ci,
                fid="sqli_time_based_blind",
                title=f"Time-based blind SQL injection ({dialect}) on '{k}' at {ep}",
                severity=Severity.CRITICAL.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                param=k,
                classification=f"Time-Based Blind SQL Injection ({dialect})",
                methodology="active_bounded_time_delay_differential",
                false_positive_assessment=f"Baseline={base_elapsed:.2f}s, 0s control={dz:.2f}s, delayed trials={d1:.2f}s / {d2:.2f}s.",
                extra={"param": k, "dialect": dialect, "delay_1_s": round(d1, 2), "delay_2_s": round(d2, 2), "zero_ctrl_s": round(dz, 2)},
                poc=u_d,
                notes="Database sleep function executed across verified repeat trials while 0-second control returned fast.",
            )]
    return []


def _probe_scalar_differential(
    ci: CheckInput, ep: str, k: str, orig_v: str, r_base, get_val_fn,
    *, is_post: bool = False, baseline_err=None,
) -> list[Finding]:
    """Negative-control-gated numeric arith, scientific notation, concat, boolean, backslash, & JSONB cast."""
    # 1) Numeric arithmetic equivalence (`5` vs `6-1`), scientific notation (`5e0`), & boolean (`AND 1=1` vs `1=2`)
    if orig_v.isdigit() and 1 <= len(orig_v) <= 6:
        n = int(orig_v)
        u_eq, r_eq = get_val_fn(f"{n + 1}-1", f"sqli:num_arith_eq:{k}")
        _, r_diff = get_val_fn(f"{n + 9000}-1", f"sqli:num_arith_diff:{k}")
        if (
            r_eq is not None and r_diff is not None
            and not _is_error_body(r_eq.text or "")
            and responses_near_identical(r_base, r_eq, len_tol=30)
            and not responses_near_identical(r_eq, r_diff, len_tol=30)
        ):
            return [_sqli_finding(
                ci,
                fid="sqli_numeric_arithmetic_diff",
                title=f"Numeric arithmetic SQL evaluation on '{k}' at {ep}",
                severity=Severity.HIGH.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                param=k,
                classification="Numeric Blind SQL Injection",
                methodology="active_post_arithmetic_diff" if is_post else "active_arithmetic_equivalence_diff",
                false_positive_assessment=(
                    f"Non-numeric control '{orig_v}ar7z9_nomatch' and '{n + 9000}-1' diverged from baseline while '{n + 1}-1' matched baseline."
                ),
                extra={"param": k, "baseline": orig_v, "equiv_probe": f"{n + 1}-1"},
                poc=u_eq,
                notes="Arithmetic expression was evaluated server-side inside a SQL query.",
            )]

        u_sci, r_sci = get_val_fn(f"{orig_v}e0", f"sqli:num_sci:{k}")
        _, r_sci_d = get_val_fn(f"{n + 9000}e0", f"sqli:num_sci_d:{k}")
        if (
            r_sci is not None and r_sci_d is not None
            and r_sci.status_code == 200 and not _is_error_body(r_sci.text or "")
            and responses_near_identical(r_base, r_sci, len_tol=30)
            and not responses_near_identical(r_sci, r_sci_d, len_tol=30)
        ):
            return [_sqli_finding(
                ci,
                fid="sqli_scientific_notation_eval",
                title=f"Scientific notation SQL numeric evaluation (`{orig_v}e0`) on '{k}' at {ep}",
                severity=Severity.HIGH.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                param=k,
                classification="Numeric Parser / Scientific Notation SQL Evaluation",
                methodology="active_scientific_notation_equivalence",
                extra={"param": k, "probe": f"{orig_v}e0"},
                poc=u_sci,
                notes="Server/DB evaluated numeric scientific notation (`1e0`) despite rejecting arbitrary non-numeric controls.",
            )]

        u_bt, r_bt = get_val_fn(f"{orig_v} AND 1=1", f"sqli:num_bool_t:{k}")
        _, r_bf = get_val_fn(f"{orig_v} AND 1=2", f"sqli:num_bool_f:{k}")
        if (
            r_bt is not None and r_bf is not None
            and r_bt.status_code == 200 and not _is_error_body(r_bt.text or "")
            and responses_near_identical(r_base, r_bt, len_tol=30)
            and not responses_near_identical(r_bt, r_bf, len_tol=35)
        ):
            return [_sqli_finding(
                ci,
                fid="sqli_boolean_differential",
                title=f"Boolean blind SQL injection (`AND 1=1` vs `AND 1=2`) on '{k}' at {ep}",
                severity=Severity.CRITICAL.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                param=k,
                classification="Boolean-Based Blind SQL Injection",
                methodology="active_boolean_tautology_diff",
                extra={"param": k, "true_len": len(r_bt.text or ""), "false_len": len(r_bf.text or "")},
                poc=u_bt,
                notes="True SQL condition matched baseline while false condition diverged significantly.",
            )]

    # 2) String concatenation & quoted boolean checks for alphanumeric strings
    elif len(orig_v) >= 3 and orig_v.isalnum():
        split_at = len(orig_v) // 2
        left, right = orig_v[:split_at], orig_v[split_at:]
        for op_name, expr in (
            ("sql_pipe_concat", f"{left}'||'{right}"),
            ("mssql_plus_concat", f"{left}'+'{right}"),
            ("mysql_space_concat", f"{left}' '{right}"),
        ):
            u_cat, r_cat = get_val_fn(expr, f"sqli:{op_name}:{k}")
            if (
                r_cat is not None and r_cat.status_code == 200
                and not _is_error_body(r_cat.text or "")
                and responses_near_identical(r_base, r_cat, len_tol=30)
            ):
                return [_sqli_finding(
                    ci,
                    fid="sqli_string_concat_diff",
                    title=f"SQL string concatenation injection ({op_name}) on '{k}' at {ep}",
                    severity=Severity.CRITICAL.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    param=k,
                    classification=f"String Concatenation SQL Injection ({op_name})",
                    methodology="active_string_concat_equivalence",
                    false_positive_assessment=(
                        f"Control '{orig_v}ar7z9_nomatch' differed from baseline while concatenated '{expr}' reproduced exact baseline."
                    ),
                    extra={"param": k, "concat_expr": expr, "operator": op_name},
                    poc=u_cat,
                    notes="SQL string concatenation evaluated inside query string literal.",
                )]

        u_st, r_st = get_val_fn(f"{orig_v}' AND '1'='1", f"sqli:str_bool_t:{k}")
        _, r_sf = get_val_fn(f"{orig_v}' AND '1'='2", f"sqli:str_bool_f:{k}")
        if (
            r_st is not None and r_sf is not None
            and r_st.status_code == 200 and not _is_error_body(r_st.text or "")
            and responses_near_identical(r_base, r_st, len_tol=30)
            and not responses_near_identical(r_st, r_sf, len_tol=35)
        ):
            return [_sqli_finding(
                ci,
                fid="sqli_boolean_differential",
                title=f"Boolean blind SQL injection (`' AND '1'='1` vs `'='2`) on '{k}' at {ep}",
                severity=Severity.CRITICAL.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                param=k,
                classification="Boolean-Based Blind SQL Injection",
                methodology="active_quoted_boolean_diff",
                extra={"param": k, "true_len": len(r_st.text or ""), "false_len": len(r_sf.text or "")},
                poc=u_st,
                notes="Quoted boolean condition diverged between true and false SQL predicates.",
            )]

    # 3) Backslash escape breakout (`\'`) and PostgreSQL JSONB/cast error probes
    u_bs, r_bs = get_val_fn(f"{orig_v}\\'", f"sqli:backslash_quote:{k}")
    if r_bs is not None:
        bs_hit = _detect_dbms_error(r_bs.text or "")
        if bs_hit and not baseline_err:
            dbms_hint, snippet = bs_hit
            return [_sqli_finding(
                ci,
                fid="sqli_backslash_escape_bypass",
                title=f"Backslash quote escape SQL injection (`\\'`) on '{k}' at {ep}",
                severity=Severity.CRITICAL.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                param=k,
                classification=f"Backslash-Escape Breakout SQLi ({dbms_hint})",
                methodology="active_backslash_quote_breakout",
                extra={"param": k, "match": snippet, "dbms_hint": dbms_hint, "status": r_bs.status_code},
                poc=u_bs,
                notes="Single-quote escaping left literal backslashes unescaped, allowing `\\'` to break out of quotes.",
            )]

    for cast_expr in (f"{orig_v}'::jsonb", f"{orig_v}'::int"):
        u_c, r_c = get_val_fn(cast_expr, f"sqli:cast:{k}")
        if r_c is not None:
            c_hit = _detect_dbms_error(r_c.text or "")
            if c_hit and not baseline_err:
                dbms_hint, snippet = c_hit
                return [_sqli_finding(
                    ci,
                    fid="sqli_jsonb_cast_error",
                    title=f"PostgreSQL JSONB/type-cast SQL injection (`'::`) on '{k}' at {ep}",
                    severity=Severity.CRITICAL.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    param=k,
                    classification=f"Type-Cast / JSONB SQL Injection ({dbms_hint})",
                    methodology="active_postgres_jsonb_cast_probe",
                    extra={"param": k, "probe": cast_expr, "match": snippet, "dbms_hint": dbms_hint},
                    poc=u_c,
                    notes="PostgreSQL cast syntax triggered a native DBMS type-cast syntax error.",
                )]
    return []


def _raw_double_encode_url(p, params: list[tuple[str, str]], idx: int, orig_v: str, raw_suffix: str) -> str:
    """Build URL preserving literal `%2527` double URL encoding on param `idx`."""
    parts: list[str] = []
    for i, (pk, pv) in enumerate(params):
        ek = quote(pk, safe="")
        if i == idx:
            parts.append(f"{ek}={quote(orig_v, safe='')}{raw_suffix}")
        else:
            parts.append(f"{ek}={quote(pv, safe='')}")
    return urlunparse(p._replace(query="&".join(parts)))


def _probe_param_get(
    ci: CheckInput,
    client: SafeClient,
    fr,
    p,
    params: list[tuple[str, str]],
    idx: int,
    hdrs: dict[str, str],
) -> list[Finding]:
    """Run quote-balance, WAF comment/double-URL bypass, ORDER BY, arith/sci/concat/boolean, time, & OOB."""
    k, orig_v = params[idx]
    ep = p.path
    baseline_err = _detect_dbms_error(fr.resp_body or "")

    def _get_val(new_val: str, reason: str):
        mut = [(pk, new_val if i == idx else pv) for i, (pk, pv) in enumerate(params)]
        u = urlunparse(p._replace(query=urlencode(mut)))
        try:
            return u, client.get(u, headers=hdrs, reason=reason)
        except Exception:
            return u, None

    u_err, r_err = _get_val(f"{orig_v}'", f"sqli:single_quote:{k}")
    _, r_bal = _get_val(f"{orig_v}''", f"sqli:balanced_quote:{k}")
    if r_err is None:
        return []

    err_hit = _detect_dbms_error(r_err.text or "")
    if err_hit and not baseline_err:
        dbms_hint, snippet = err_hit
        return [_sqli_finding(
            ci,
            fid="sqli_error_based",
            title=f"Error-based SQL injection on '{k}' at {ep}",
            severity=Severity.CRITICAL.value,
            confidence=Confidence.HIGH.value,
            endpoint=ep,
            param=k,
            classification=f"Error-Based SQL Injection ({dbms_hint})",
            methodology="active_single_quote_dbms_error",
            false_positive_assessment="DBMS error trace appeared on single-quote probe while absent in baseline response.",
            reproduction_steps=f"Supply unbalanced quote in GET param '{k}' at {ep}.",
            extra={"param": k, "match": snippet, "dbms_hint": dbms_hint, "status": r_err.status_code},
            poc=u_err,
            notes="Single-quote probe triggered a SQL syntax/driver error.",
        )]

    if r_err.status_code >= 500 and r_bal is not None and r_bal.status_code == 200 and fr.status == 200:
        return [_sqli_finding(
            ci,
            fid="sqli_quote_differential",
            title=f"SQL quote-balance anomaly (' -> {r_err.status_code}, '' -> 200) on '{k}' at {ep}",
            severity=Severity.HIGH.value,
            confidence=Confidence.MEDIUM.value,
            endpoint=ep,
            param=k,
            classification="SQL Quote Syntax Anomaly",
            methodology="active_quote_balance_differential",
            extra={"param": k, "single_quote_status": r_err.status_code, "double_quote_status": r_bal.status_code},
            poc=u_err,
            notes="Unbalanced quote caused 5xx while escaped '' returned 200 OK.",
        )]

    # Multi-quote / parenthesis context breakout (`"`, `')`) when bare `'` returned no DBMS error
    if not baseline_err:
        for pq_suffix, pq_mode in (('"', "double_quote"), ("')", "paren_single_quote")):
            u_pq, r_pq = _get_val(f"{orig_v}{pq_suffix}", f"sqli:{pq_mode}:{k}")
            pq_hit = _detect_dbms_error(r_pq.text or "") if r_pq is not None else None
            if pq_hit:
                dbms_hint, snippet = pq_hit
                return [_sqli_finding(
                    ci,
                    fid="sqli_error_based",
                    title=f"Error-based SQL injection ({pq_mode}) on '{k}' at {ep}",
                    severity=Severity.CRITICAL.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    param=k,
                    classification=f"Error-Based SQL Injection ({dbms_hint})",
                    methodology=f"active_{pq_mode}_dbms_error",
                    extra={"param": k, "match": snippet, "dbms_hint": dbms_hint, "status": r_pq.status_code},
                    poc=u_pq,
                    notes=f"SQL context breakout (`{pq_suffix}`) triggered a DBMS syntax/driver error.",
                )]

    t0 = _now()
    _, r_base = _get_val(orig_v, f"sqli:baseline:{k}")
    base_elapsed = _now() - t0
    if r_base is None or r_base.status_code != 200 or _is_error_body(r_base.text or ""):
        return []

    _, r_miss = _get_val(f"{orig_v}ar7z9_nomatch", f"sqli:neg_ctrl:{k}")
    if r_miss is None or responses_near_identical(r_base, r_miss, len_tol=25):
        return []

    # WAF bypasses when unbalanced quote returned 403/406: inline comments + raw double URL encoding (%2527)
    if r_err.status_code in (403, 406):
        t_waf, f_waf = (
            (f"{orig_v}/**/AND/**/1=1", f"{orig_v}/**/AND/**/1=2") if orig_v.isdigit()
            else (f"{orig_v}'/**/AND/**/'1'='1", f"{orig_v}'/**/AND/**/'1'='2")
        )
        u_wt, r_wt = _get_val(t_waf, f"sqli:waf_bool_t:{k}")
        _, r_wf = _get_val(f_waf, f"sqli:waf_bool_f:{k}")
        if (
            r_wt is not None and r_wf is not None
            and r_wt.status_code == 200 and not _is_error_body(r_wt.text or "")
            and responses_near_identical(r_base, r_wt, len_tol=30)
            and not responses_near_identical(r_wt, r_wf, len_tol=35)
        ):
            return [_sqli_finding(
                ci,
                fid="sqli_waf_bypass_boolean",
                title=f"WAF-evaded boolean blind SQL injection (`/**/` comments) on '{k}' at {ep}",
                severity=Severity.CRITICAL.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                param=k,
                classification="WAF-Evaded Boolean Blind SQL Injection",
                methodology="active_inline_comment_waf_boolean_diff",
                extra={"param": k, "waf_blocked_status": r_err.status_code},
                poc=u_wt,
                notes="Plain quote triggered WAF block, while inline-comment boolean predicate diverged cleanly.",
            )]

        u_dt = _raw_double_encode_url(p, params, idx, orig_v, "%2527%20AND%20%25271%2527=%25271")
        u_df = _raw_double_encode_url(p, params, idx, orig_v, "%2527%20AND%20%25271%2527=%25272")
        try:
            r_dt = client.get(u_dt, headers=hdrs, reason=f"sqli:double_url_t:{k}")
            r_df = client.get(u_df, headers=hdrs, reason=f"sqli:double_url_f:{k}")
        except Exception:
            r_dt, r_df = None, None
        if (
            r_dt is not None and r_df is not None
            and r_dt.status_code == 200 and not _is_error_body(r_dt.text or "")
            and responses_near_identical(r_base, r_dt, len_tol=30)
            and not responses_near_identical(r_dt, r_df, len_tol=35)
        ):
            return [_sqli_finding(
                ci,
                fid="sqli_double_url_encode_bypass",
                title=f"Double URL-encoded (`%2527`) boolean SQL injection on '{k}' at {ep}",
                severity=Severity.CRITICAL.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                param=k,
                classification="Double-Encoded WAF Bypass SQL Injection",
                methodology="active_double_url_encode_boolean_diff",
                extra={"param": k, "waf_blocked_status": r_err.status_code},
                poc=u_dt,
                notes="Gateway WAF blocked `%27` while backend double-decoded `%2527` into SQL syntax.",
            )]

    for probe in (
        lambda: _probe_order_by_sqli(ci, ep, k, orig_v, r_base, _get_val),
        lambda: _probe_scalar_differential(ci, ep, k, orig_v, r_base, _get_val, is_post=False, baseline_err=baseline_err),
        lambda: _probe_time_based_sqli(ci, ep, k, orig_v, base_elapsed, _get_val),
    ):
        res = probe()
        if res:
            return res

    # Safe benign OOB DNS/HTTP lookup only when OOBManager is enabled
    oob = getattr(ci.ctx, "oob", None)
    if oob and oob.active:
        oob_url, oob_tok = oob.generate_url(f"sqli_{k}")
        oob_host = urlparse(oob_url).netloc or oob_url
        for dialect, oob_payload in (
            ("mssql_dirtree", f"{orig_v}'; EXEC master..xp_dirtree '\\\\{oob_host}\\a'--"),
            ("oracle_http", f"{orig_v}'||HTTPURIType('{oob_url}').getclob()||'"),
        ):
            _get_val(oob_payload, f"sqli:oob_{dialect}:{k}")
            hits = oob.poll_token(oob_tok)
            if hits:
                return [_sqli_finding(
                    ci,
                    fid="sqli_oob_callback",
                    title=f"Out-of-Band SQL injection ({dialect}) confirmed on '{k}' at {ep}",
                    severity=Severity.CRITICAL.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    param=k,
                    classification=f"Out-of-Band Blind SQL Injection ({dialect})",
                    methodology="active_oob_sql_lookup_probe",
                    extra={"param": k, "dialect": dialect, "hits": len(hits)},
                    poc=oob_payload,
                    notes="Database engine initiated an external lookup to our controlled OOB listener.",
                )]
    return []


def _collect_nested_json_scalars(obj: Any, path: tuple[str | int, ...] = (), depth: int = 0) -> list[tuple[tuple[str | int, ...], str, str]]:
    """Collect up to 8 scalar string leaf targets inside JSON dicts (including nested `filter`/`variables`)."""
    if depth > 2:
        return []
    items: list[tuple[tuple[str | int, ...], str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if len(items) >= 8:
                break
            if str(k).lower() in _SENSITIVE_SKIP_KEYS:
                continue
            if isinstance(v, str) and str(k) != "query":
                items.append((path + (k,), str(k), v))
            elif isinstance(v, dict) and str(k).lower() in ("filter", "filters", "where", "variables", "criteria", "input", "data", "search"):
                items.extend(_collect_nested_json_scalars(v, path + (k,), depth + 1))
    return items[:8]


def _set_json_path(obj: Any, path: tuple[str | int, ...], val: Any) -> Any:
    if not path:
        return val
    clone = dict(obj)
    clone[path[0]] = _set_json_path(clone[path[0]], path[1:], val)
    return clone


def _probe_graphql_inline_args(
    ci: CheckInput, client: SafeClient, fr, ep: str, obj: dict[str, Any], hdrs: dict[str, str], baseline_err, seen: set[tuple[str, str]],
) -> list[Finding]:
    """Probe inline string literals inside read-only GraphQL `query` strings."""
    q_txt = str(obj.get("query") or "")
    if not q_txt or re.search(r"(?i)\bmutation\b", q_txt):
        return []
    out: list[Finding] = []
    for m in list(_GQL_INLINE_ARG_RE.finditer(q_txt))[:4]:
        arg_name, orig_v = m.group(1), m.group(2)
        if (ep, f"gql:{arg_name}") in seen:
            continue
        seen.add((ep, f"gql:{arg_name}"))

        def _post_gql(new_v: str, reason: str, _m=m, _an=arg_name):
            escaped = new_v.replace('"', '\\"')
            mut_q = q_txt[:_m.start()] + f'{_an}: "{escaped}"' + q_txt[_m.end():]
            payload = dict(obj, query=mut_q)
            try:
                return f"GraphQL arg `{_an}={new_v}`", client.post(fr.url, headers=hdrs, content=json.dumps(payload).encode(), reason=reason)
            except Exception:
                return f"GraphQL arg `{_an}`", None

        _, r_err = _post_gql(f"{orig_v}'", f"sqli:gql_quote:{arg_name}")
        hit = _detect_dbms_error(r_err.text or "") if r_err is not None else None
        if hit and not baseline_err:
            dbms_hint, snippet = hit
            out.append(_sqli_finding(
                ci,
                fid="sqli_graphql_arg_error_based",
                title=f"GraphQL argument SQL injection (`{arg_name}`) at {ep}",
                severity=Severity.CRITICAL.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                param=arg_name,
                classification=f"GraphQL Argument SQL Injection ({dbms_hint})",
                methodology="active_graphql_inline_arg_quote",
                extra={"param": arg_name, "match": snippet, "dbms_hint": dbms_hint, "status": r_err.status_code},
                notes="Single-quote inside inline GraphQL string argument triggered a SQL syntax error.",
            ))
            continue
        _, r_base = _post_gql(orig_v, f"sqli:gql_base:{arg_name}")
        _, r_miss = _post_gql(f"{orig_v}ar7z9_nomatch", f"sqli:gql_neg:{arg_name}")
        if (
            r_base is not None and r_base.status_code == 200 and not _is_error_body(r_base.text or "")
            and r_miss is not None and not responses_near_identical(r_base, r_miss, len_tol=25)
        ):
            out.extend(_probe_scalar_differential(ci, ep, arg_name, orig_v, r_base, _post_gql, is_post=True, baseline_err=baseline_err))
    return out


def _probe_post_body(
    ci: CheckInput,
    client: SafeClient,
    fr,
    ep: str,
    seen: set[tuple[str, str]],
) -> list[Finding]:
    """Safely probe form, deep nested JSON, GraphQL inline args, and XML POST bodies."""
    if not hasattr(client, "post") or _DESTRUCTIVE_PATH_RE.search(ep):
        return []
    raw = fr.req_body or ""
    if not raw:
        return []
    reqh = hdr_map(fr.req_headers)
    req_ct = reqh.get("content-type", "").lower()
    hdrs = clean_req_headers(fr.req_headers)
    baseline_err = _detect_dbms_error(fr.resp_body or "")
    out: list[Finding] = []

    if "json" in req_ct or raw.lstrip().startswith("{"):
        try:
            obj = json.loads(raw)
        except Exception:
            return []
        if not isinstance(obj, dict):
            return []
        if "query" in obj and ("graphql" in ep.lower() or "gql" in ep.lower() or isinstance(obj.get("query"), str)):
            out.extend(_probe_graphql_inline_args(ci, client, fr, ep, obj, hdrs, baseline_err, seen))
        targets = _collect_nested_json_scalars(obj)
        for jpath, k, v in targets:
            dotted = ".".join(str(x) for x in jpath)
            if (ep, dotted) in seen:
                continue
            seen.add((ep, dotted))

            def _post_json(new_val: str, reason: str, _jp=jpath):
                payload = _set_json_path(obj, _jp, new_val)
                try:
                    return f"POST {ep} ({dotted}={new_val})", client.post(fr.url, headers=hdrs, content=json.dumps(payload).encode(), reason=reason)
                except Exception:
                    return f"POST {ep}", None

            try:
                _, r_err = _post_json(f"{v}'", f"sqli:json_quote:{dotted}")
                if r_err is not None:
                    hit = _detect_dbms_error(r_err.text or "")
                    if hit and not baseline_err:
                        dbms_hint, snippet = hit
                        out.append(_sqli_finding(
                            ci,
                            fid="sqli_error_based",
                            title=f"Error-based SQL injection on JSON field '{dotted}' at {ep}",
                            severity=Severity.CRITICAL.value,
                            confidence=Confidence.HIGH.value,
                            endpoint=ep,
                            param=dotted,
                            classification=f"Error-Based JSON SQL Injection ({dbms_hint})",
                            methodology="active_post_json_single_quote",
                            extra={"param": dotted, "match": snippet, "dbms_hint": dbms_hint, "status": r_err.status_code},
                            notes="Single-quote in JSON field triggered a SQL syntax/driver error.",
                        ))
                        continue

                _, r_base = _post_json(v, f"sqli:json_base:{dotted}")
                _, r_miss = _post_json(f"{v}ar7z9_nomatch", f"sqli:json_neg:{dotted}")
                if r_base is None or r_base.status_code != 200 or _is_error_body(r_base.text or ""):
                    continue
                if r_err is not None and r_err.status_code >= 500:
                    _, r_bal = _post_json(f"{v}''", f"sqli:json_bal:{dotted}")
                    if r_bal is not None and r_bal.status_code == 200:
                        out.append(_sqli_finding(
                            ci,
                            fid="sqli_quote_differential",
                            title=f"SQL quote-balance anomaly (' -> {r_err.status_code}, '' -> 200) on JSON field '{dotted}' at {ep}",
                            severity=Severity.HIGH.value,
                            confidence=Confidence.MEDIUM.value,
                            endpoint=ep,
                            param=dotted,
                            classification="SQL Quote Syntax Anomaly",
                            methodology="active_post_json_quote_balance",
                            extra={"param": dotted, "single_quote_status": r_err.status_code},
                            notes="JSON field quote imbalance caused 5xx while escaped '' returned 200.",
                        ))
                        continue
                if r_miss is None or responses_near_identical(r_base, r_miss, len_tol=25):
                    continue
                out.extend(_probe_order_by_sqli(ci, ep, dotted, v, r_base, _post_json))
                out.extend(_probe_scalar_differential(ci, ep, dotted, v, r_base, _post_json, is_post=True, baseline_err=baseline_err))
            finally:
                if _STORED_WRITE_PATH_RE.search(ep):
                    _post_json(v, f"sqli:json_restore:{dotted}")

    elif "xml" in req_ct or raw.lstrip().startswith("<"):
        m = _XML_LEAF_RE.search(raw)
        if m and (ep, f"xml:{m.group(1)}") not in seen:
            tag, val = m.group(1), m.group(2)
            seen.add((ep, f"xml:{tag}"))
            mut_xml = raw.replace(m.group(0), f"<{tag}>{val}'</{tag}>", 1)
            try:
                rx = client.post(fr.url, headers=hdrs, content=mut_xml.encode(), reason=f"sqli:xml_quote:{tag}")
            except Exception:
                rx = None
            hit = _detect_dbms_error(rx.text or "") if rx is not None else None
            if hit and not baseline_err:
                dbms_hint, snippet = hit
                out.append(_sqli_finding(
                    ci,
                    fid="sqli_xml_error_based",
                    title=f"Error-based SQL injection on XML element `<{tag}>` at {ep}",
                    severity=Severity.CRITICAL.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    param=tag,
                    classification=f"Error-Based XML SQL Injection ({dbms_hint})",
                    methodology="active_post_xml_single_quote",
                    extra={"param": tag, "match": snippet, "dbms_hint": dbms_hint, "status": rx.status_code},
                    notes="Single-quote inside XML leaf element triggered a SQL syntax/driver error.",
                ))

    elif "x-www-form-urlencoded" in req_ct or "=" in raw:
        pairs = parse_qsl(raw, keep_blank_values=True)
        for idx, (k, pv) in enumerate(pairs[:5]):
            if (ep, k) in seen or k.lower() in _SENSITIVE_SKIP_KEYS:
                continue
            seen.add((ep, k))

            def _post_form(new_val: str, reason: str, _i=idx):
                mut_pairs = [(pk, new_val if j == _i else val) for j, (pk, val) in enumerate(pairs)]
                try:
                    return f"POST {ep} ({k}={new_val})", client.post(fr.url, headers=hdrs, content=urlencode(mut_pairs).encode(), reason=reason)
                except Exception:
                    return f"POST {ep}", None

            try:
                _, r = _post_form(f"{pv}'", f"sqli:form_quote:{k}")
                hit = _detect_dbms_error(r.text or "") if r is not None else None
                if hit and not baseline_err:
                    dbms_hint, snippet = hit
                    out.append(_sqli_finding(
                        ci,
                        fid="sqli_error_based",
                        title=f"Error-based SQL injection on form field '{k}' at {ep}",
                        severity=Severity.CRITICAL.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        param=k,
                        classification=f"Error-Based Form SQL Injection ({dbms_hint})",
                        methodology="active_post_form_single_quote",
                        extra={"param": k, "match": snippet, "dbms_hint": dbms_hint, "status": r.status_code},
                        notes="Single-quote in form parameter triggered a SQL syntax/driver error.",
                    ))
                    continue
                _, r_base = _post_form(pv, f"sqli:form_base:{k}")
                _, r_miss = _post_form(f"{pv}ar7z9_nomatch", f"sqli:form_neg:{k}")
                if (
                    r_base is not None and r_base.status_code == 200 and not _is_error_body(r_base.text or "")
                    and r_miss is not None and not responses_near_identical(r_base, r_miss, len_tol=25)
                ):
                    out.extend(_probe_scalar_differential(ci, ep, k, pv, r_base, _post_form, is_post=True, baseline_err=baseline_err))
            finally:
                if _STORED_WRITE_PATH_RE.search(ep):
                    _post_form(pv, f"sqli:form_restore:{k}")
    return out


def _probe_http_header_and_cookie_sqli(ci: CheckInput, client: SafeClient, flows: list[Any]) -> list[Finding]:
    """Probe logged HTTP headers (`XFF`, `UA`, `Referer`) and Cookie parameters for DBMS errors / boolean SQLi."""
    out: list[Finding] = []
    tested_eps: set[str] = set()
    for fr in flows:
        if fr.method.upper() != "GET" or fr.status != 200:
            continue
        p = urlparse(fr.url)
        ep = p.path or (fr.path or "").split("?")[0]
        if ep in tested_eps or _STATIC_SKIP_RE.search(ep) or _DESTRUCTIVE_PATH_RE.search(ep):
            continue
        tested_eps.add(ep)
        baseline_err = _detect_dbms_error(fr.resp_body or "")
        base_hdrs = clean_req_headers(fr.req_headers)

        # 1) HTTP Header single-quote SQLi (batched)
        if not baseline_err:
            hdr_probes = (
                ("X-Forwarded-For", "127.0.0.1'"),
                ("User-Agent", "Mozilla/5.0'"),
                ("Referer", "https://example.com/'"),
            )
            hdr_reqs: list[tuple[str, str, dict[str, Any]]] = []
            for hname, hval in hdr_probes:
                mh = dict(base_hdrs)
                mh[hname] = hval
                hdr_reqs.append(("GET", fr.url, {"headers": mh, "reason": f"sqli:hdr:{hname}"}))
            hdr_resps = batch_requests(ci.ctx, hdr_reqs, client=client)
            for (hname, hval), rh in zip(hdr_probes, hdr_resps):
                hit = _detect_dbms_error(rh.text or "") if rh is not None else None
                if hit:
                    dbms_hint, snippet = hit
                    out.append(_sqli_finding(
                        ci,
                        fid="sqli_header_error_based",
                        title=f"HTTP header SQL injection (`{hname}`) at {ep}",
                        severity=Severity.CRITICAL.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        param=hname,
                        classification=f"HTTP Header SQL Injection ({dbms_hint})",
                        methodology="active_header_single_quote_error",
                        extra={"header": hname, "match": snippet, "dbms_hint": dbms_hint, "status": rh.status_code},
                        poc=f"GET {fr.url} with header `{hname}: {hval}`.",
                        notes=f"Database error surfaced when HTTP header `{hname}` contained an unbalanced quote.",
                    ))
                    break

        # 2) Cookie parameter SQLi (error-based + non-auth preference cookie boolean diff)
        ck_hdr = hdr_map(fr.req_headers).get("cookie", "")
        if ck_hdr and not baseline_err:
            pairs = parse_cookie_pairs(ck_hdr)
            for idx, (ck, cv) in enumerate(pairs[:3]):
                def _send_ck(new_val: str, reason: str, _i=idx):
                    mc = "; ".join(f"{k}={new_val if j == _i else v}" for j, (k, v) in enumerate(pairs))
                    mh = dict(base_hdrs)
                    mh["Cookie"] = mc
                    try:
                        return client.get(fr.url, headers=mh, reason=reason)
                    except Exception:
                        return None

                rc_err = _send_ck(f"{cv}'", f"sqli:ck_quote:{ck}")
                ck_hit = _detect_dbms_error(rc_err.text or "") if rc_err is not None else None
                if ck_hit:
                    dbms_hint, snippet = ck_hit
                    out.append(_sqli_finding(
                        ci,
                        fid="sqli_cookie_error_based",
                        title=f"Cookie parameter SQL injection (`{ck}`) at {ep}",
                        severity=Severity.CRITICAL.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        param=f"cookie:{ck}",
                        classification=f"Cookie SQL Injection ({dbms_hint})",
                        methodology="active_cookie_single_quote_error",
                        extra={"cookie": ck, "match": snippet, "dbms_hint": dbms_hint, "status": rc_err.status_code},
                        poc=f"GET {fr.url} with `Cookie: {ck}={cv}'`.",
                        notes=f"Database error surfaced when Cookie `{ck}` carried an unbalanced quote.",
                    ))
                    break
                if not _AUTH_COOKIE_HINT_RE.match(ck):
                    rc_base = _send_ck(cv, f"sqli:ck_base:{ck}")
                    rc_miss = _send_ck(f"{cv}ar7z_nomatch", f"sqli:ck_miss:{ck}")
                    if (
                        rc_base is not None and rc_base.status_code == 200 and not _is_error_body(rc_base.text or "")
                        and rc_miss is not None and rc_miss.status_code == 200
                        and not responses_near_identical(rc_base, rc_miss, len_tol=25)
                    ):
                        rc_t = _send_ck(f"{cv}' AND '1'='1", f"sqli:ck_bt:{ck}")
                        rc_f = _send_ck(f"{cv}' AND '1'='2", f"sqli:ck_bf:{ck}")
                        if (
                            rc_t is not None and rc_f is not None
                            and rc_t.status_code == 200 and not _is_error_body(rc_t.text or "")
                            and responses_near_identical(rc_base, rc_t, len_tol=30)
                            and not responses_near_identical(rc_t, rc_f, len_tol=35)
                        ):
                            out.append(_sqli_finding(
                                ci,
                                fid="sqli_cookie_boolean_diff",
                                title=f"Boolean blind SQL injection via Cookie `{ck}` at {ep}",
                                severity=Severity.CRITICAL.value,
                                confidence=Confidence.HIGH.value,
                                endpoint=ep,
                                param=f"cookie:{ck}",
                                classification="Cookie Boolean-Based Blind SQL Injection",
                                methodology="active_cookie_boolean_diff",
                                extra={"cookie": ck, "true_len": len(rc_t.text or ""), "false_len": len(rc_f.text or "")},
                                poc=f"GET {fr.url} with `Cookie: {ck}={cv}' AND '1'='1`.",
                                notes=f"Cookie `{ck}` evaluated quoted SQL boolean predicates.",
                            ))
                            break
        if len(tested_eps) >= 8:
            break
    return out


def _send_write_field(client: SafeClient, fr, jpath: tuple[str | int, ...], key: str, val: str, is_json: bool, obj: Any, pairs: list[tuple[str, str]], idx: int, reason: str):
    hdrs = clean_req_headers(fr.req_headers)
    method = fr.method.upper()
    if is_json:
        content = json.dumps(_set_json_path(obj, jpath, val)).encode()
        hdrs.setdefault("Content-Type", "application/json")
    else:
        mut = [(pk, val if j == idx else pv) for j, (pk, pv) in enumerate(pairs)]
        content = urlencode(mut).encode()
        hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
    try:
        if method == "POST" and hasattr(client, "post"):
            return client.post(fr.url, headers=hdrs, content=content, reason=reason)
        return client.request(method, fr.url, headers=hdrs, content=content, reason=reason)
    except Exception:
        return None


def _probe_second_order_sqli(ci: CheckInput, client: SafeClient, flows: list[Any]) -> list[Finding]:
    """Detect Second-Order Stored SQLi (`POST/PUT/PATCH write A -> GET read B`)."""
    out: list[Finding] = []
    read_candidates: list[Any] = []
    seen_reads: set[str] = set()
    for fr in flows:
        if fr.method.upper() != "GET" or fr.status != 200:
            continue
        ep = (urlparse(fr.url).path or (fr.path or "")).split("?")[0]
        if ep in seen_reads or _STATIC_SKIP_RE.search(ep) or _DESTRUCTIVE_PATH_RE.search(ep):
            continue
        if _detect_dbms_error(fr.resp_body or ""):
            continue
        seen_reads.add(ep)
        read_candidates.append(fr)

    # Prioritize profile/admin/dashboard/export read routes first
    read_candidates.sort(key=lambda r: 0 if _STORED_READ_PATH_RE.search(r.path or "") else 1)
    read_candidates = read_candidates[:4]
    if not read_candidates:
        return out

    baseline_reads: dict[str, Any] = {}
    for rfr in read_candidates:
        try:
            rb = client.get(rfr.url, headers=clean_req_headers(rfr.req_headers), reason="sqli:2nd_read_base")
        except Exception:
            rb = None
        if rb is not None and rb.status_code == 200 and not _detect_dbms_error(rb.text or ""):
            baseline_reads[rfr.url] = rb
    if not baseline_reads:
        return out

    writes_checked = 0
    for wfr in flows:
        if writes_checked >= 3:
            break
        wm = wfr.method.upper()
        wep = (urlparse(wfr.url).path or (wfr.path or "")).split("?")[0]
        if wm not in ("POST", "PUT", "PATCH") or not wfr.req_body:
            continue
        if _DESTRUCTIVE_PATH_RE.search(wep) or not (_STORED_WRITE_PATH_RE.search(wep) or wm in ("PUT", "PATCH")):
            continue

        req_ct = hdr_map(wfr.req_headers).get("content-type", "").lower()
        raw = wfr.req_body or ""
        is_json = ("json" in req_ct or raw.lstrip().startswith("{"))
        targets: list[tuple[tuple[str | int, ...], str, str, int]] = []
        obj: Any = None
        pairs: list[tuple[str, str]] = []
        if is_json:
            try:
                obj = json.loads(raw)
            except Exception:
                obj = None
            if not isinstance(obj, dict):
                continue
            for jp, k, v in _collect_nested_json_scalars(obj)[:2]:
                targets.append((jp, k, v, -1))
        elif "x-www-form-urlencoded" in req_ct or "=" in raw:
            pairs = parse_qsl(raw, keep_blank_values=True)
            for idx, (k, v) in enumerate(pairs[:2]):
                if k.lower() not in _SENSITIVE_SKIP_KEYS:
                    targets.append(((), k, v, idx))
        if not targets:
            continue

        writes_checked += 1
        hit_found = False
        for jp, k, orig_v, idx in targets:
            if hit_found:
                break
            _send_write_field(client, wfr, jp, k, f"{orig_v}'ar7so", is_json, obj, pairs, idx, f"sqli:2nd_write:{k}")
            try:
                for rfr in read_candidates:
                    if rfr.url not in baseline_reads:
                        continue
                    rep_read = (urlparse(rfr.url).path or (rfr.path or "")).split("?")[0]
                    try:
                        rr = client.get(rfr.url, headers=clean_req_headers(rfr.req_headers), reason=f"sqli:2nd_read:{k}")
                    except Exception:
                        continue
                    if rr is None:
                        continue
                    db_hit = _detect_dbms_error(rr.text or "")
                    if db_hit:
                        dbms_hint, snippet = db_hit
                        out.append(_sqli_finding(
                            ci,
                            fid="sqli_second_order_confirmed",
                            title=f"Second-order SQL injection: '{wep}' ({k}) triggered {dbms_hint} error on '{rep_read}'",
                            severity=Severity.CRITICAL.value,
                            confidence=Confidence.HIGH.value,
                            endpoint=rep_read,
                            param=k,
                            classification=f"Second-Order Stored SQL Injection ({dbms_hint})",
                            methodology="active_second_order_stored_quote_error",
                            extra={
                                "write_endpoint": wep,
                                "read_endpoint": rep_read,
                                "param": k,
                                "dbms_hint": dbms_hint,
                                "match": snippet,
                                "status": rr.status_code,
                            },
                            poc=f"Store single-quote canary in {wm} {wep} (`{k}`), then fetch GET {rep_read}.",
                            notes="Stored input concatenated unsafely into a downstream SQL query on another route.",
                        ))
                        hit_found = True
                        break
                    if rr.status_code >= 500:
                        _send_write_field(client, wfr, jp, k, f"{orig_v}''ar7so", is_json, obj, pairs, idx, f"sqli:2nd_ctrl:{k}")
                        try:
                            rr_bal = client.get(rfr.url, headers=clean_req_headers(rfr.req_headers), reason=f"sqli:2nd_read_ctrl:{k}")
                        except Exception:
                            rr_bal = None
                        if rr_bal is not None and rr_bal.status_code == 200 and not _detect_dbms_error(rr_bal.text or ""):
                            out.append(_sqli_finding(
                                ci,
                                fid="sqli_second_order_confirmed",
                                title=f"Second-order SQL quote-balance anomaly: '{wep}' ({k}) -> '{rep_read}'",
                                severity=Severity.CRITICAL.value,
                                confidence=Confidence.MEDIUM.value,
                                endpoint=rep_read,
                                param=k,
                                classification="Second-Order Stored SQL Syntax Anomaly",
                                methodology="active_second_order_stored_quote_balance",
                                extra={"write_endpoint": wep, "read_endpoint": rep_read, "param": k, "err_status": rr.status_code},
                                notes="Downstream GET failed with 5xx on stored unbalanced quote and recovered cleanly on escaped ''.",
                            ))
                            hit_found = True
                            break
            finally:
                _send_write_field(client, wfr, jp, k, orig_v, is_json, obj, pairs, idx, f"sqli:2nd_restore:{k}")
    return out


def run_active(ci: CheckInput) -> list[Finding]:
    """Run active safe SQLi differential, ORDER BY, JSON/GraphQL/XML/form POST, Cookie, header, time, OOB & second-order."""
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    client = SafeClient(ci.ctx)

    try:
        flows = collect_flows(ci, include_recon=True)
        out.extend(_probe_second_order_sqli(ci, client, flows))
        for fr in flows:
            method = fr.method.upper()
            p = urlparse(fr.url)
            ep = p.path or (fr.path or "").split("?")[0]
            if _STATIC_SKIP_RE.search(ep) or _DESTRUCTIVE_PATH_RE.search(ep):
                continue

            if method == "GET":
                params = parse_qsl(p.query, keep_blank_values=True)
                if not params:
                    continue
                hdrs = clean_req_headers(fr.req_headers)
                for idx, (k, _orig_v) in enumerate(params):
                    if (ep, k) in seen:
                        continue
                    seen.add((ep, k))
                    out.extend(_probe_param_get(ci, client, fr, p, params, idx, hdrs))
            elif method == "POST":
                out.extend(_probe_post_body(ci, client, fr, ep, seen))

            if len(seen) >= 22:
                break

        out.extend(_probe_http_header_and_cookie_sqli(ci, client, flows))
    finally:
        client.close()
    return out


def run(ci: CheckInput) -> list[Finding]:
    if ci.signature.get("detector_fn") == "active":
        return run_active(ci)
    return run_passive(ci)
