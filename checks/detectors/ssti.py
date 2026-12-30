"""Safe Server-Side Template Injection (SSTI) detector.

Zero RCE / gadget chains:
  - Passive (`detector_fn: passive`): fingerprints template parser stack traces across
    Jinja2, Twig, Freemarker, Thymeleaf, Velocity, ERB, Handlebars, Mako, Pebble, EJS, Smarty.
  - Active (`detector_fn: active`, scope-gated via SafeClient):
      1) Benign multi-engine arithmetic evaluation probes (`ar7{{1337*3}}z`, `${1337*3}`,
         `<%= 1337*3 %>`, `[[${1337*3}]]`, `__${1337*3}__`, `*{1337*3}`, `#{1337*3}`,
         `@(1337*3)`, `${{1337*3}}`, `{1337*3}`) verifying `ar74011z` in HTTP response body.
      2) Safe benign syntax disambiguation for double-brace engines (`{{7*'7'}}`,
         `{{'a'~'b'}}`, `{{'a'+'b'}}`) to distinguish Jinja2 vs Twig without RCE primitives.
      3) PortSwigger benign delimiter polyglot (`${<%[%'"}}%\\`) error-based confirmation.
      4) Supports GET query params plus non-destructive form/JSON POST body fields.
"""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from checks.base import CheckInput
from checks.common import build_evidence, clean_req_headers, collect_flows, hdr_map, make_finding
from core.http import SafeClient
from core.models import Confidence, Finding, Severity

_TPL_ERR_RE = re.compile(
    r"(?i)(jinja2\.exceptions|TemplateSyntaxError|UndefinedError|Twig_Error|Twig\\Error|"
    r"freemarker\.core|VelocityException|org\.thymeleaf|HandlebarsException|MustacheException|"
    r"mako\.exceptions|PebbleException|Liquid::SyntaxError|while compiling ejs|SmartyCompilerException)"
)
_PROBES: tuple[tuple[str, str], ...] = (
    ("jinja_twig", "ar7{{1337*3}}z"),
    ("freemarker_el", "ar7${1337*3}z"),
    ("erb", "ar7<%= 1337*3 %>z"),
    ("thymeleaf_inline", "ar7[[${1337*3}]]z"),
    ("thymeleaf_preproc", "ar7__${1337*3}__z"),
    ("spring_sel", "ar7*{1337*3}z"),
    ("ruby_slim_pug", "ar7#{1337*3}z"),
    ("razor_dotnet", "ar7@(1337*3)z"),
    ("double_el", "ar7${{1337*3}}z"),
    ("smarty", "ar7{1337*3}z"),
    ("square_bracket_expr", "ar7[1337*3]z"),
)
_EVAL_MARKER = "ar74011z"
_ARITH_POLYGLOT = "ar7{{1337*3}}${1337*3}<%= 1337*3 %>#{1337*3}[1337*3]z"
_POLYGLOT_PROBE = "ar7${<%[%'\"}}\\z"
_DESTRUCTIVE_PATH_RE = re.compile(
    r"(?i)(?:^|[/_-])(delete|remove|destroy|drop|logout|signout|revoke|transfer|pay|checkout|purchase)(?:$|[/_-])"
)
_STATIC_SKIP_RE = re.compile(r"(?i)\.(?:css|js|png|jpe?g|gif|webp|woff2?|ico|map|svg)$")
_STORED_WRITE_RE = re.compile(
    r"(?i)(profile|settings|account|user|note|comment|org|team|invoice|template|edit|update|bio|name|label)"
)
_STORED_READ_RE = re.compile(
    r"(?i)(profile|dashboard|settings|preview|invoice|report|export|user|me|account|render|view|summary)"
)


def _ssti_finding(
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
        remediation=(
            remediation
            or "Never pass user input as template source; treat input strictly as template data context and enable sandboxing."
        ),
        extra=extra,
    )
    return make_finding(
        ci.signature,
        fid=fid,
        title=title,
        category="ssti",
        severity=severity,
        confidence=confidence,
        endpoint=endpoint,
        default_ref="OWASP WSTG-INPV-18",
        evidence=ev,
        poc=poc,
        notes=notes,
    )


def run_passive(ci: CheckInput) -> list[Finding]:
    """Detect leaked template engine stack traces in captured flows."""
    out: list[Finding] = []
    seen: set[str] = set()
    for fr in collect_flows(ci):
        ep = (fr.path or "").split("?")[0]
        if ep in seen:
            continue
        m = _TPL_ERR_RE.search(fr.resp_body or "")
        if m:
            seen.add(ep)
            out.append(_ssti_finding(
                ci,
                fid="ssti_template_error",
                title=f"Template engine error leaked in response ({ep})",
                severity=Severity.MEDIUM.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                classification="Passive Template Parser Error Trace",
                methodology="passive_template_error_fingerprint",
                extra={"match": m.group(0), "endpoint": ep},
                notes="Server exposed template parser error trace.",
            ))
    return out


def _disambiguate_brace_engine(send_fn, param_name: str) -> str | None:
    """Safely differentiate Jinja2 vs Twig/Nunjucks using benign arithmetic/string probes."""
    r1 = send_fn("ar7{{7*'7'}}z", f"ssti:disambig_mul:{param_name}")
    t1 = (r1.text or "") if r1 is not None else ""
    if "ar77777777z" in t1:
        return "jinja2"
    if "ar749z" in t1:
        r2 = send_fn("ar7{{'a'~'b'}}z", f"ssti:disambig_tilde:{param_name}")
        if r2 is not None and "ar7abz" in (r2.text or ""):
            return "twig"
    r3 = send_fn("ar7{{'a'+'b'}}z", f"ssti:disambig_plus:{param_name}")
    if r3 is not None and "ar7abz" in (r3.text or ""):
        return "jinja2_or_nunjucks"
    return None


def _run_ssti_on_param(
    ci: CheckInput,
    *,
    ep: str,
    param_name: str,
    baseline_body: str,
    send_fn,
) -> tuple[list[Finding], dict[str, Any]]:
    """Run benign SSTI math evaluation, disambiguation, and polyglot syntax probes on one input."""
    found: list[Finding] = []
    if _EVAL_MARKER in baseline_body:
        return found, {}

    for engine_hint, payload in _PROBES:
        url_or_ref, r = send_fn(payload, f"ssti:{engine_hint}:{param_name}")
        if r is not None and _EVAL_MARKER in (r.text or ""):
            disambig = None
            if engine_hint == "jinja_twig":
                disambig = _disambiguate_brace_engine(
                    lambda val, rsn: send_fn(val, rsn)[1],
                    param_name,
                )
            label = f"{engine_hint}/{disambig}" if disambig else engine_hint
            found.append(_ssti_finding(
                ci,
                fid="ssti_confirmed",
                title=f"Server-Side Template Injection ({label}): '{param_name}' evaluated arithmetic at {ep}",
                severity=Severity.CRITICAL.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                param=param_name,
                classification=f"Confirmed SSTI ({label})",
                methodology="active_benign_arithmetic_evaluation",
                false_positive_assessment=(
                    "Benign expression 1337*3 evaluated server-side to exact canary 'ar74011z' (absent from baseline)."
                ),
                reproduction_steps=f"Supply '{payload}' in '{param_name}' at {ep} and observe evaluated 'ar74011z'.",
                extra={
                    "param": param_name,
                    "probe": payload,
                    "evaluated_marker": _EVAL_MARKER,
                    "engine_hint": engine_hint,
                    "engine_disambiguated": disambig,
                },
                poc=url_or_ref,
                notes="Benign arithmetic expression inside template delimiters was evaluated server-side.",
            ))
            return found, {"hit": True}

    # Combined multi-delimiter arithmetic polyglot fallback (catches mixed/hybrid expression parsers)
    if "4011" not in baseline_body:
        url_ap, r_ap = send_fn(_ARITH_POLYGLOT, f"ssti:arith_polyglot:{param_name}")
        ap_body = (r_ap.text or "") if r_ap is not None else ""
        if "ar74011" in ap_body or ("4011" in ap_body and ap_body.count("1337*3") < 5):
            found.append(_ssti_finding(
                ci,
                fid="ssti_confirmed",
                title=f"Server-Side Template Injection (multi-delimiter polyglot): '{param_name}' evaluated arithmetic at {ep}",
                severity=Severity.CRITICAL.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                param=param_name,
                classification="Confirmed SSTI (Multi-Delimiter Polyglot)",
                methodology="active_benign_multi_delimiter_polyglot",
                false_positive_assessment="Combined multi-delimiter arithmetic expression 1337*3 evaluated server-side to 4011 (absent from baseline).",
                reproduction_steps=f"Supply '{_ARITH_POLYGLOT}' in '{param_name}' at {ep} and observe evaluated 4011.",
                extra={"param": param_name, "probe": _ARITH_POLYGLOT, "evaluated_marker": "4011"},
                poc=url_ap,
                notes="Multi-delimiter arithmetic polyglot was evaluated server-side.",
            ))
            return found, {"hit": True}

    # Polyglot template syntax error probe (when math didn't directly evaluate/reflect)
    if not _TPL_ERR_RE.search(baseline_body):
        url_or_ref, r_poly = send_fn(_POLYGLOT_PROBE, f"ssti:polyglot:{param_name}")
        if r_poly is not None:
            m = _TPL_ERR_RE.search(r_poly.text or "")
            if m:
                found.append(_ssti_finding(
                    ci,
                    fid="ssti_template_error",
                    title=f"SSTI polyglot triggered template engine error on '{param_name}' at {ep}",
                    severity=Severity.HIGH.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    param=param_name,
                    classification="Error-Based SSTI Polyglot Anomaly",
                    methodology="active_delimiter_polyglot_error_probe",
                    extra={"param": param_name, "match": m.group(0), "probe": _POLYGLOT_PROBE},
                    poc=url_or_ref,
                    notes="Benign multi-delimiter polyglot triggered a server-side template parser error.",
                ))
    return found, {}


def _probe_header_ssti(ci: CheckInput, client: SafeClient, flows: list[Any]) -> list[Finding]:
    """Probe reflected HTTP headers (`Referer`, `User-Agent`, `X-Forwarded-Host`) using SSTI polyglots."""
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
        hdrs = clean_req_headers(fr.req_headers)
        base_body = fr.resp_body or ""
        for hname in ("Referer", "User-Agent", "X-Forwarded-Host"):
            if "4011" not in base_body:
                h = dict(hdrs)
                h[hname] = _ARITH_POLYGLOT
                try:
                    rh = client.get(fr.url, headers=h, reason=f"ssti:hdr_polyglot:{hname}")
                except Exception:
                    rh = None
                hbody = (rh.text or "") if rh is not None else ""
                if "ar74011" in hbody or ("4011" in hbody and hbody.count("1337*3") < 5):
                    out.append(_ssti_finding(
                        ci,
                        fid="ssti_header_confirmed",
                        title=f"Header-based SSTI evaluated via `{hname}` at {ep}",
                        severity=Severity.CRITICAL.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        param=hname,
                        classification="Confirmed Header-Based SSTI",
                        methodology="active_header_ssti_polyglot",
                        extra={"header": hname, "probe": _ARITH_POLYGLOT, "evaluated_marker": "4011"},
                        poc=f"GET {fr.url} with header `{hname}: {_ARITH_POLYGLOT}`.",
                        notes="HTTP header value was compiled/evaluated server-side as template code.",
                    ))
                    break
        if len(tested_eps) >= 3:
            break
    return out


def _probe_second_order_ssti(ci: CheckInput, client: SafeClient, flows: list[Any]) -> list[Finding]:
    """Detect Second-Order Stored SSTI (`POST/PUT/PATCH write A -> GET render B`)."""
    out: list[Finding] = []
    read_candidates: list[Any] = []
    seen_r: set[str] = set()
    for fr in flows:
        if fr.method.upper() != "GET" or fr.status != 200:
            continue
        ep = (urlparse(fr.url).path or (fr.path or "")).split("?")[0]
        if ep in seen_r or _STATIC_SKIP_RE.search(ep) or _DESTRUCTIVE_PATH_RE.search(ep):
            continue
        if _EVAL_MARKER in (fr.resp_body or ""):
            continue
        seen_r.add(ep)
        read_candidates.append(fr)

    read_candidates.sort(key=lambda r: 0 if _STORED_READ_RE.search(r.path or "") else 1)
    read_candidates = read_candidates[:4]
    if not read_candidates:
        return out

    clean_reads: list[tuple[Any, str]] = []
    for rfr in read_candidates:
        try:
            rb = client.get(rfr.url, headers=clean_req_headers(rfr.req_headers), reason="ssti:2nd_read_base")
        except Exception:
            rb = None
        if rb is not None and rb.status_code == 200 and _EVAL_MARKER not in (rb.text or ""):
            clean_reads.append((rfr, urlparse(rfr.url).path or (rfr.path or "").split("?")[0]))
    if not clean_reads:
        return out

    writes_checked = 0
    for wfr in flows:
        if writes_checked >= 3:
            break
        wm = wfr.method.upper()
        wep = (urlparse(wfr.url).path or (wfr.path or "")).split("?")[0]
        if wm not in ("POST", "PUT", "PATCH") or not wfr.req_body:
            continue
        if _DESTRUCTIVE_PATH_RE.search(wep) or not (_STORED_WRITE_RE.search(wep) or wm in ("PUT", "PATCH")):
            continue

        req_ct = hdr_map(wfr.req_headers).get("content-type", "").lower()
        raw = wfr.req_body or ""
        whdrs = clean_req_headers(wfr.req_headers)
        fields: list[tuple[str, str]] = []
        is_json = ("json" in req_ct or raw.lstrip().startswith("{"))
        obj: Any = None
        form_params: list[tuple[str, str]] = []
        if is_json:
            try:
                obj = json.loads(raw)
            except Exception:
                obj = None
            if not isinstance(obj, dict):
                continue
            fields = [(k, v) for k, v in list(obj.items())[:2] if isinstance(v, str)]
        elif "x-www-form-urlencoded" in req_ct or "=" in raw:
            form_params = parse_qsl(raw, keep_blank_values=True)
            fields = [(k, v) for k, v in form_params[:2] if k.lower() not in ("csrf", "csrf_token", "_csrf", "password")]
        if not fields:
            continue

        writes_checked += 1

        def _write_val(fk: str, val: str, rsn: str) -> None:
            if is_json:
                mut = dict(obj)
                mut[fk] = val
                body = json.dumps(mut).encode()
            else:
                mut_p = [(pk, val if pk == fk else pv) for pk, pv in form_params]
                body = urlencode(mut_p).encode()
            try:
                if wm == "POST" and hasattr(client, "post"):
                    client.post(wfr.url, headers=whdrs, content=body, reason=rsn)
                else:
                    client.request(wm, wfr.url, headers=whdrs, content=body, reason=rsn)
            except Exception:
                pass

        for fk, orig_v in fields:
            found_field = False
            try:
                for eng_hint, probe_expr in _PROBES[:3]:
                    if found_field:
                        break
                    _write_val(fk, probe_expr, f"ssti:2nd_write:{eng_hint}:{fk}")
                    for rfr, rep_read in clean_reads:
                        try:
                            rr = client.get(rfr.url, headers=clean_req_headers(rfr.req_headers), reason=f"ssti:2nd_read:{fk}")
                        except Exception:
                            continue
                        if rr is not None and _EVAL_MARKER in (rr.text or "") and probe_expr not in (rr.text or ""):
                            out.append(_ssti_finding(
                                ci,
                                fid="ssti_second_order_confirmed",
                                title=f"Second-order SSTI ({eng_hint}): '{wep}' ({fk}) evaluated on '{rep_read}'",
                                severity=Severity.CRITICAL.value,
                                confidence=Confidence.HIGH.value,
                                endpoint=rep_read,
                                param=fk,
                                classification=f"Confirmed Second-Order Stored SSTI ({eng_hint})",
                                methodology="active_second_order_stored_arithmetic_evaluation",
                                extra={
                                    "write_endpoint": wep,
                                    "read_endpoint": rep_read,
                                    "param": fk,
                                    "probe": probe_expr,
                                    "evaluated_marker": _EVAL_MARKER,
                                    "engine_hint": eng_hint,
                                },
                                poc=f"Save '{probe_expr}' via {wm} {wep} (`{fk}`), then fetch GET {rep_read}.",
                                notes="Stored user input was compiled and evaluated server-side as template code on another endpoint.",
                            ))
                            found_field = True
                            break
            finally:
                _write_val(fk, orig_v, f"ssti:2nd_restore:{fk}")
            if found_field:
                break
    return out


def run_active(ci: CheckInput) -> list[Finding]:
    """Run active benign arithmetic, polyglot, and second-order SSTI probes."""
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    client = SafeClient(ci.ctx)

    try:
        flows = collect_flows(ci, include_recon=True)
        out.extend(_probe_second_order_ssti(ci, client, flows))
        out.extend(_probe_header_ssti(ci, client, flows))
        for fr in flows:
            method = fr.method.upper()
            p = urlparse(fr.url)
            ep = p.path or (fr.path or "").split("?")[0]
            if _STATIC_SKIP_RE.search(ep) or _DESTRUCTIVE_PATH_RE.search(ep):
                continue
            hdrs = clean_req_headers(fr.req_headers)
            baseline_body = fr.resp_body or ""

            if method == "GET":
                params = parse_qsl(p.query, keep_blank_values=True)
                if not params:
                    continue
                for idx, (k, _v) in enumerate(params):
                    if (ep, k) in seen:
                        continue
                    seen.add((ep, k))

                    def _send_get(payload: str, reason: str, _idx: int = idx, _params=params, _p=p):
                        mut = [(pk, payload if i == _idx else pv) for i, (pk, pv) in enumerate(_params)]
                        u = urlunparse(_p._replace(query=urlencode(mut)))
                        try:
                            return u, client.get(u, headers=hdrs, reason=reason)
                        except Exception:
                            return u, None

                    findings, _ = _run_ssti_on_param(
                        ci, ep=ep, param_name=k, baseline_body=baseline_body, send_fn=_send_get,
                    )
                    out.extend(findings)

            elif method == "POST" and hasattr(client, "post") and fr.req_body:
                req_ct = hdr_map(fr.req_headers).get("content-type", "").lower()
                raw = fr.req_body or ""
                if "json" in req_ct or raw.lstrip().startswith("{"):
                    try:
                        obj = json.loads(raw)
                    except Exception:
                        obj = None
                    if isinstance(obj, dict):
                        for k, v in list(obj.items())[:5]:
                            if not isinstance(v, str) or (ep, k) in seen:
                                continue
                            seen.add((ep, k))

                            def _send_json(payload: str, reason: str, _k: str = k, _obj=obj):
                                mut = dict(_obj)
                                mut[_k] = payload
                                try:
                                    return fr.url, client.post(
                                        fr.url, headers=hdrs, content=json.dumps(mut).encode(), reason=reason,
                                    )
                                except Exception:
                                    return fr.url, None

                            findings, _ = _run_ssti_on_param(
                                ci, ep=ep, param_name=k, baseline_body=baseline_body, send_fn=_send_json,
                            )
                            _send_json(v, f"ssti:restore:{k}")
                            out.extend(findings)
                elif "x-www-form-urlencoded" in req_ct or "=" in raw:
                    form_params = parse_qsl(raw, keep_blank_values=True)
                    for idx, (k, orig_v) in enumerate(form_params[:5]):
                        if (ep, k) in seen:
                            continue
                        seen.add((ep, k))

                        def _send_form(payload: str, reason: str, _idx: int = idx, _fp=form_params):
                            mut = [(pk, payload if i == _idx else pv) for i, (pk, pv) in enumerate(_fp)]
                            try:
                                return fr.url, client.post(
                                    fr.url, headers=hdrs, content=urlencode(mut).encode(), reason=reason,
                                )
                            except Exception:
                                return fr.url, None

                        findings, _ = _run_ssti_on_param(
                            ci, ep=ep, param_name=k, baseline_body=baseline_body, send_fn=_send_form,
                        )
                        _send_form(orig_v, f"ssti:restore:{k}")
                        out.extend(findings)

            if len(seen) >= 15:
                break
    finally:
        client.close()
    return out


def run(ci: CheckInput) -> list[Finding]:
    if ci.signature.get("detector_fn") == "active":
        return run_active(ci)
    return run_passive(ci)
