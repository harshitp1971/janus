"""Multi-surface XSS discovery detector (passive, stored A/B, static DOM, active canary).

Detection modes (selected via YAML `detector_fn`):
  - passive:    Multi-occurrence reflection checks across query, path, POST form/JSON,
                headers, cookies, and multipart filenames; cross-flow A/B stored
                correlation; MIME-sniffing gaps; CSTI; inline DOM sinks; static CSP nonces.
  - dom_static: Correlates external JS analysis (`js_analysis.json`) for DOM sources/sinks,
                framework sinks, postMessage listeners, and DOM clobbering.
  - active:     Scope-gated benign canaries across query, batched JS/hidden param mining,
                path, headers, cookies, safe POST forms/JSON, multipart upload filenames,
                cross-page stored re-verification, CSTI math probes (`ar7{{7*7}}z`),
                URL-scheme probes, mXSS/sanitizer differentials, static CSP nonce checks,
                OOB Blind XSS surface mapping, and optional Playwright DOM/postMessage checks.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urlparse, urlunparse

from checks.base import CheckInput
from checks.detectors.xss_context import (
    SurvivalProfile,
    analyze_html_script_gadgets,
    analyze_xss_defenses,
    build_xss_evidence,
    detect_mxss_differential,
    evaluate_best_reflection,
    extract_csp_nonces,
)
from core.http import SafeClient, batch_requests
from core.models import Confidence, Finding, FlowRecord, Severity

CANARY_PREFIX = "ar7k9z"
CANARY_SUFFIX = "z9k7"
CANARY_PROBE = "ar7k9z'\"<>"
CANARY_BOUNDED = f"{CANARY_PREFIX}'\"<>{CANARY_SUFFIX}"
STRUCTURAL_TAG_PROBE = 'ar7k9z<ar-probe data-ar="1">'
HTML_HEADING_PROBE = f"{CANARY_PREFIX}<b><h1>{CANARY_SUFFIX}</h1></b>"
CSS_PROBE = f"{CANARY_PREFIX}--ar:1;}}{CANARY_SUFFIX}"
MXSS_PROBE = f'{CANARY_PREFIX}<svg><style><ar-probe data-ar="1"></style></svg>{CANARY_SUFFIX}'
SCRIPT_CHARS_PROBE = "ar7k9z`\\${};'\""
URL_SCHEME_PROBE = "ar7k9z:probe"
CSTI_PROBE = "ar7{{7*7}}z"
CSTI_EVAL_MARKER = "ar749z"

_META_CHARS_ANY = "<>\"'`"
_STATIC_EXT_RE = re.compile(r"(?i)\.(js|css|png|jpe?g|gif|webp|svg|woff2?|ico|map|pdf)$")
_DESTRUCTIVE_PATH_RE = re.compile(r"(?i)(logout|signout|delete|remove|destroy|pay|checkout|transfer|password|reset)")
_PERSISTENT_FIELD_RE = re.compile(r"(?i)^(comment|feedback|ticket|bio|about|message|note|description|title|name|company|address|signature)$")
_FILENAME_RE = re.compile(r'filename="([^"]+)"', re.I)
_NG_APP_RE = re.compile(r"(?i)\bng-(?:app|controller|bind|model)\b")
_VUE_APP_RE = re.compile(r"(?i)\b(?:v-html|v-bind|v-model|data-v-[a-f0-9]+|id=['\"]app['\"])")
_INLINE_SINK_RE = re.compile(r"\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write(?:ln)?|eval|Function)\b")
_INLINE_SRC_RE = re.compile(r"\b(location\.(?:href|search|hash|pathname)|document\.(?:URL|referrer)|window\.name|postMessage)\b")
_SESSION_COOKIE_RE = re.compile(r"(?i)(session|sid|sess|auth|token|jwt|csrf|xsrf|jsessionid|phpsessid)")
_STORED_RENDER_HINT_RE = re.compile(r"(?i)(comment|feed|post|profile|dashboard|message|ticket|user|list|view|home)")
_SKIP_HDRS = {"content-length", "host", "connection", "accept-encoding"}
_REFLECT_HDR_CANDIDATES = ("Referer", "X-Forwarded-Host", "X-Forwarded-For", "User-Agent")
_MINE_SHORTLIST = (
    "q", "search", "query", "msg", "message", "error", "err", "name",
    "title", "callback", "debug", "preview", "redirect", "next", "lang", "theme",
    "style", "css", "less",
)
_SKIP_PASSIVE_HDRS = {
    "host", "connection", "accept", "accept-encoding", "accept-language",
    "content-length", "content-type", "cookie", "authorization",
    "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "sec-fetch-site",
    "sec-fetch-mode", "sec-fetch-dest", "upgrade-insecure-requests",
}


def _hdr_map(headers: dict[str, str] | None) -> dict[str, str]:
    return {k.lower(): v for k, v in (headers or {}).items()}


def _clean_req_headers(headers: dict[str, str] | None) -> dict[str, str]:
    return {k: v for k, v in (headers or {}).items() if k.lower() not in _SKIP_HDRS}


def _is_html_like_ct(ct: str) -> bool:
    low = (ct or "").lower()
    if not low:
        return True
    return any(tok in low for tok in ("html", "svg", "xml"))


def _is_sniffable_non_html(ct: str) -> bool:
    low = (ct or "").lower()
    return (not low) or ("text/plain" in low) or ("octet-stream" in low)


def _flatten_json_strings(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            items.extend(_flatten_json_strings(v, key))
    elif isinstance(obj, list):
        for idx, v in enumerate(obj[:10]):
            items.extend(_flatten_json_strings(v, f"{prefix}[{idx}]"))
    elif isinstance(obj, str):
        items.append((prefix or "body", obj))
    return items


def _parse_cookie_pairs(cookie_hdr: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for part in (cookie_hdr or "").split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip()
        if k:
            pairs.append((k, unquote(v.strip())))
    return pairs


def _extract_flow_inputs(fr: FlowRecord) -> list[tuple[str, str, str]]:
    """Return list of (surface, param_name, value) from a FlowRecord."""
    inputs: list[tuple[str, str, str]] = []
    p = urlparse(fr.url or "")
    for k, v in parse_qsl(p.query, keep_blank_values=True):
        inputs.append(("query", k, v))
    for seg in (p.path or "").split("/"):
        val = unquote(seg)
        if val and not _STATIC_EXT_RE.search(val):
            inputs.append(("path", "path_segment", val))

    body = fr.req_body or ""
    req_ct = _hdr_map(fr.req_headers).get("content-type", "").lower()
    if body:
        if "multipart/form-data" in req_ct:
            for fn in _FILENAME_RE.findall(body):
                inputs.append(("upload_filename", "filename", fn))
        elif "json" in req_ct or body.lstrip().startswith(("{", "[")):
            try:
                parsed = json.loads(body)
                for k, v in _flatten_json_strings(parsed):
                    inputs.append(("post_json", k, v))
            except Exception:
                pass
        elif "form" in req_ct or ("=" in body and "<" not in body[:20]):
            for k, v in parse_qsl(body, keep_blank_values=True):
                inputs.append(("post_form", k, v))

    for hk, hv in (fr.req_headers or {}).items():
        low_hk = hk.lower()
        if low_hk == "cookie" and hv:
            for ck, cv in _parse_cookie_pairs(hv):
                inputs.append(("cookie", ck, cv))
            continue
        if low_hk in _SKIP_PASSIVE_HDRS:
            continue
        if hv:
            inputs.append(("header", hk, hv))
    return inputs


def _collect_all_flows(ci: CheckInput) -> list[FlowRecord]:
    flows = list(ci.store.iter_flows("A"))
    if ci.identities and "B" in ci.identities:
        flows.extend(list(ci.store.iter_flows("B")))
    elif not flows:
        flows = list(ci.store.iter_flows(None))
    return flows


def _load_js_analysis(ci: CheckInput) -> dict[str, Any]:
    js_path = os.path.join(ci.ctx.run_dir, "js_analysis.json")
    if not os.path.isfile(js_path):
        return {}
    try:
        with open(js_path) as fh:
            return json.load(fh) or {}
    except Exception:
        return {}


def _detect_context(body: str, marker: str) -> str:
    """Backward-compatible wrapper returning normalized context label."""
    from checks.detectors.xss_context import analyze_reflection
    return analyze_reflection(body, marker).context


def _finding(
    sig: dict[str, Any],
    *,
    fid: str,
    title: str,
    severity: str,
    confidence: str,
    endpoint: str,
    evidence: dict[str, Any],
    poc: str = "",
    notes: str = "",
) -> Finding:
    return Finding(
        id=fid,
        title=title,
        category="xss",
        severity=severity,
        confidence=confidence,
        endpoint=endpoint,
        rfc9700_ref=sig.get("rfc9700_ref", "OWASP WSTG-INPV-01"),
        evidence=evidence,
        poc=poc,
        notes=notes,
    )


def _passive_reflections(ci: CheckInput, flows: list[FlowRecord]) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()
    for fr in flows:
        body = fr.resp_body or ""
        if not body:
            continue
        rh = _hdr_map(fr.resp_headers)
        ct = rh.get("content-type", "")
        ep = (fr.path or "").split("?")[0]
        defense = analyze_xss_defenses(fr.resp_headers, body)
        is_html = _is_html_like_ct(ct)

        for surface, param, val in _extract_flow_inputs(fr):
            if len(val) < 4 or not any(ch in val for ch in _META_CHARS_ANY):
                continue
            if val not in body:
                continue
            key = (surface, ep, param)
            if key in seen:
                continue
            seen.add(key)

            if not is_html:
                if _is_sniffable_non_html(ct) and not defense.nosniff and "<" in val and ">" in val:
                    ev = build_xss_evidence(
                        classification="potential_injection",
                        methodology=f"passive_{surface}_mime_sniff",
                        param=param,
                        source=f"{surface}:{param}",
                        sink="http_response_sniffable",
                        context="non_html_mime",
                        survival=SurvivalProfile(True, [c for c in "<>" if c in val], sanitization_behavior="unencoded"),
                        defense=defense,
                        false_positive_assessment="Unencoded <> reflected in sniffable response without X-Content-Type-Options: nosniff.",
                        remediation="Set an explicit Content-Type and X-Content-Type-Options: nosniff.",
                    )
                    out.append(_finding(
                        ci.signature,
                        fid="xss_mime_sniff_passive",
                        title=f"Unencoded <> in sniffable {ct or 'missing-CT'} response: {ep} ({param})",
                        severity=Severity.MEDIUM.value,
                        confidence=Confidence.MEDIUM.value,
                        endpoint=ep,
                        evidence=ev,
                        notes="Missing nosniff allows MIME confusion on reflected HTML tags.",
                    ))
                continue

            rctx, surv, brk, meta = evaluate_best_reflection(
                body, val, val, defense, content_type=ct,
            )
            gadgets = analyze_html_script_gadgets(body, defense)
            if not brk.breakout_possible:
                if not defense.has_explicit_charset and rctx.context in ("html_body", "html_attribute_double", "html_attribute_single", "svg_xml"):
                    out.append(_finding(
                        ci.signature,
                        fid="xss_missing_charset_risk",
                        title=f"Reflecting HTML lacks charset declaration (encoding-differential risk): {ep} ({param})",
                        severity=Severity.LOW.value,
                        confidence=Confidence.MEDIUM.value,
                        endpoint=ep,
                        evidence=build_xss_evidence(
                            classification="potential_reflection",
                            methodology="passive_charset_differential_audit",
                            param=param,
                            source=f"{surface}:{param}",
                            sink=rctx.context,
                            context=rctx.context,
                            survival=surv,
                            defense=defense,
                            false_positive_assessment="Content-Type and <meta> omit explicit charset on a reflecting HTML response (ISO-2022-JP / encoding-sniffing exposure).",
                            remediation="Set `Content-Type: text/html; charset=utf-8` and `<meta charset='utf-8'>`.",
                        ),
                        notes="Explicit UTF-8 charset missing on reflecting HTML page.",
                    ))
                continue
            fid = (
                "xss_ssr_hydration" if rctx.context == "ssr_json_script"
                else ("xss_cookie_reflected_passive" if surface == "cookie"
                else ("xss_filename_reflected_passive" if surface == "upload_filename"
                else ("xss_csp_base_uri_hijack" if gadgets["base_uri_hijack_risk"] and defense.mitigated_inline_script
                else ("xss_dangling_markup" if rctx.context == "html_body" and "<" in val and ">" not in val and gadgets["has_downstream_secrets"]
                else "xss_reflected_passive"))))
            )
            sev = Severity.HIGH.value if fid in ("xss_ssr_hydration", "xss_csp_base_uri_hijack") else brk.severity
            ev = build_xss_evidence(
                classification=brk.classification,
                methodology=f"passive_{surface}_reflection",
                param=param,
                source=f"{surface}:{param}",
                sink=rctx.context,
                context=rctx.context,
                survival=surv,
                defense=defense,
                false_positive_assessment=brk.false_positive_assessment,
                reproduction_steps=f"Observed {fr.method} {ep} reflecting `{param}` unencoded into {rctx.context}.",
                remediation=brk.remediation,
                extra={"surface": surface, "user": fr.user or "A", **gadgets, **meta},
            )
            out.append(_finding(
                ci.signature,
                fid=fid,
                title=f"Unencoded {surface} input reflected in {rctx.context}: {ep} ({param})",
                severity=sev,
                confidence=brk.confidence,
                endpoint=ep,
                evidence=ev,
                notes=f"{surface} parameter reflected unencoded into {rctx.context}.",
            ))
    return out


def _passive_stored_ab(ci: CheckInput, flows: list[FlowRecord]) -> list[Finding]:
    """Correlate User A/B mutating inputs with later rendered HTML/SVG responses."""
    out: list[Finding] = []
    submitted: list[tuple[int, str, str, str, str, str]] = []
    for idx, fr in enumerate(flows):
        if fr.method.upper() not in ("POST", "PUT", "PATCH"):
            continue
        src_ep = (fr.path or "").split("?")[0]
        for surface, param, val in _extract_flow_inputs(fr):
            if surface not in ("post_form", "post_json", "upload_filename"):
                continue
            has_meta = any(c in val for c in _META_CHARS_ANY)
            if len(val) < (4 if has_meta else 7):
                continue
            if val.lower() in ("true", "false", "null", "undefined", "password"):
                continue
            submitted.append((idx, fr.user or "A", src_ep, param, val, surface))

    if not submitted:
        return out

    seen: set[tuple[str, str, str]] = set()
    for r_idx, fr in enumerate(flows):
        if fr.status not in (200, 201):
            continue
        body = fr.resp_body or ""
        if not body:
            continue
        rh = _hdr_map(fr.resp_headers)
        ct = rh.get("content-type", "")
        if not _is_html_like_ct(ct):
            continue
        render_ep = (fr.path or "").split("?")[0]
        defense = analyze_xss_defenses(fr.resp_headers, body)

        for s_idx, src_user, src_ep, param, val, surface in submitted:
            if s_idx == r_idx and src_ep == render_ep:
                continue
            if val not in body:
                continue
            key = (src_ep, render_ep, param)
            if key in seen:
                continue
            has_meta = any(c in val for c in _META_CHARS_ANY)
            cross_user = (fr.user or "A") != src_user
            rctx, surv, brk, meta = evaluate_best_reflection(
                body, val, val, defense, content_type=ct,
            )

            if has_meta:
                if not brk.breakout_possible:
                    continue
                seen.add(key)
                ev = build_xss_evidence(
                    classification=brk.classification,
                    methodology="passive_stored_ab_correlation",
                    param=param,
                    source=f"{src_user}:{surface}:{src_ep}:{param}",
                    sink=f"{fr.user or 'A'}:{render_ep}:{rctx.context}",
                    context=rctx.context,
                    survival=surv,
                    defense=defense,
                    false_positive_assessment=brk.false_positive_assessment,
                    reproduction_steps=f"Submit `{param}` at {src_ep} as user {src_user}; observe unencoded render at {render_ep} as user {fr.user or 'A'}.",
                    remediation=brk.remediation,
                    extra={"cross_user": cross_user, "source_endpoint": src_ep, "render_endpoint": render_ep, **meta},
                )
                out.append(_finding(
                    ci.signature,
                    fid="xss_stored_passive",
                    title=f"{'Cross-user ' if cross_user else ''}Stored unencoded reflection in {rctx.context}: {src_ep} -> {render_ep} ({param})",
                    severity=Severity.HIGH.value if not defense.mitigated_inline_script else Severity.MEDIUM.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=render_ep,
                    evidence=ev,
                    notes="Submitted payload persisted across requests without context encoding.",
                ))
            elif rctx.context in ("event_handler_attribute", "script_code", "script_string_single", "script_string_double", "script_template_literal", "url_attribute") and (rctx.context != "url_attribute" or rctx.at_start):
                seen.add(key)
                ev = build_xss_evidence(
                    classification="potential_reflection",
                    methodology="passive_stored_surface_correlation",
                    param=param,
                    source=f"{src_user}:{surface}:{src_ep}:{param}",
                    sink=f"{fr.user or 'A'}:{render_ep}:{rctx.context}",
                    context=rctx.context,
                    defense=defense,
                    false_positive_assessment="Stored benign value reached a high-risk HTML/JS/URL context; test with benign meta-characters.",
                    remediation="Apply context-specific encoding and scheme validation before rendering stored fields.",
                    extra={"cross_user": cross_user, "source_endpoint": src_ep, "render_endpoint": render_ep, **meta},
                )
                out.append(_finding(
                    ci.signature,
                    fid="xss_stored_surface_passive",
                    title=f"Stored input reaches risky {rctx.context} sink: {src_ep} -> {render_ep} ({param})",
                    severity=Severity.MEDIUM.value,
                    confidence=Confidence.MEDIUM.value,
                    endpoint=render_ep,
                    evidence=ev,
                    notes="Stored value lands inside executable JS or scheme-controllable URL context.",
                ))
    return out


def _passive_csti_and_inline_dom(ci: CheckInput, flows: list[FlowRecord]) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for fr in flows:
        body = fr.resp_body or ""
        if not body:
            continue
        rh = _hdr_map(fr.resp_headers)
        ct = rh.get("content-type", "")
        if not _is_html_like_ct(ct):
            continue
        ep = (fr.path or "").split("?")[0]
        defense = analyze_xss_defenses(fr.resp_headers, body)

        is_ng = bool(_NG_APP_RE.search(body))
        is_vue = bool(_VUE_APP_RE.search(body))
        if is_ng or is_vue:
            fw = "angularjs" if is_ng else "vue"
            for surface, param, val in _extract_flow_inputs(fr):
                if "{{" in val and "}}" in val and val in body and ("csti", ep) not in seen:
                    seen.add(("csti", ep))
                    ev = build_xss_evidence(
                        classification="potential_injection",
                        methodology="passive_csti_reflection",
                        param=param,
                        source=f"{surface}:{param}",
                        sink=f"{fw}_template",
                        context=f"{fw}_template",
                        defense=defense,
                        false_positive_assessment=f"Template delimiters '{{{{...}}}}' reflected unencoded inside {fw}-enabled page.",
                        remediation="Avoid reflecting raw user data inside client-side template scopes; disable template parsing on untrusted regions (`ng-non-bindable` / `v-pre`).",
                    )
                    out.append(_finding(
                        ci.signature,
                        fid="xss_csti_passive",
                        title=f"Client-Side Template Injection reflection ({fw}): {ep} ({param})",
                        severity=Severity.HIGH.value if is_ng else Severity.MEDIUM.value,
                        confidence=Confidence.MEDIUM.value,
                        endpoint=ep,
                        evidence=ev,
                        notes=f"Unencoded template delimiters reflected inside {fw} markup.",
                    ))

        if not defense.trusted_types_enforced:
            src_m = _INLINE_SRC_RE.search(body)
            sink_m = _INLINE_SINK_RE.search(body)
            if src_m and sink_m and ("inline_dom", ep) not in seen:
                seen.add(("inline_dom", ep))
                ev = build_xss_evidence(
                    classification="confirmed_unsafe_flow",
                    methodology="passive_html_inline_dom_sink",
                    source=src_m.group(0),
                    sink=sink_m.group(0),
                    context="dom_inline_script",
                    defense=defense,
                    false_positive_assessment="Captured HTML mixes a DOM source and sink without Trusted Types; trace variable flow manually or via Playwright.",
                    remediation="Replace unsafe HTML/eval sinks with `textContent`/safe DOM APIs and enforce `require-trusted-types-for 'script'`.",
                )
                out.append(_finding(
                    ci.signature,
                    fid="xss_dom_inline_surface",
                    title=f"DOM source ({src_m.group(0)}) + sink ({sink_m.group(0)}) in captured HTML: {ep}",
                    severity=Severity.MEDIUM.value,
                    confidence=Confidence.LOW.value,
                    endpoint=ep,
                    evidence=ev,
                    notes="Captured page contains both DOM input source and dangerous sink without Trusted Types.",
                ))
    return out


def _passive_csp_nonce_reuse(ci: CheckInput, flows: list[FlowRecord]) -> list[Finding]:
    """Detect static/reused CSP nonces across captured responses on the same host."""
    out: list[Finding] = []
    seen_nonces: dict[tuple[str, str], list[str]] = {}
    for fr in flows:
        nonces = extract_csp_nonces(fr.resp_headers, fr.resp_body or "")
        ep = (fr.path or "").split("?")[0]
        host = fr.host or urlparse(fr.url or "").hostname or ""
        for nc in nonces:
            seen_nonces.setdefault((host, nc), []).append(ep)

    reported: set[tuple[str, str]] = set()
    for (host, nc), eps in seen_nonces.items():
        if len(eps) < 2 or (host, nc) in reported:
            continue
        reported.add((host, nc))
        ep = eps[0]
        out.append(_finding(
            ci.signature,
            fid="xss_csp_static_nonce",
            title=f"Static/reused CSP nonce detected across {len(eps)} responses ({ep})",
            severity=Severity.MEDIUM.value,
            confidence=Confidence.HIGH.value,
            endpoint=ep,
            evidence=build_xss_evidence(
                classification="confirmed_unsafe_flow",
                methodology="passive_csp_nonce_reuse_audit",
                source="Content-Security-Policy",
                sink="script-src",
                context="csp_policy",
                false_positive_assessment=f"CSP nonce repeated {len(eps)} times across captured responses; predictable/static nonces can be reused in injected <script nonce=...>.",
                remediation="Generate a fresh cryptographically random (128-bit+) CSP nonce per HTTP response and disable caching on HTML with nonces.",
                extra={"host": host, "nonce_preview": nc[:10] + "...", "occurrences": len(eps), "endpoints": sorted(set(eps))[:5]},
            ),
            notes="CSP nonce did not rotate across responses.",
        ))
    return out


def run_passive(ci: CheckInput) -> list[Finding]:
    flows = _collect_all_flows(ci)
    return (
        _passive_reflections(ci, flows)
        + _passive_stored_ab(ci, flows)
        + _passive_csti_and_inline_dom(ci, flows)
        + _passive_csp_nonce_reuse(ci, flows)
    )


def run_dom_static(ci: CheckInput) -> list[Finding]:
    """Read recon/js_analysis.json (zero network requests) to surface JS DOM XSS leads."""
    out: list[Finding] = []
    analysis = _load_js_analysis(ci)
    if not analysis:
        return out

    seen: set[tuple[str, str, str]] = set()
    for item in analysis.get("dom_sinks", []) or []:
        url = item.get("file", "")
        ep = urlparse(url).path or url
        sink = item.get("sink", "")
        sources = item.get("sources", [])
        key = ("sink", ep, sink)
        if key in seen:
            continue
        seen.add(key)
        sev = Severity.MEDIUM.value if sources else Severity.LOW.value
        conf = Confidence.MEDIUM.value if sources else Confidence.LOW.value
        ev = build_xss_evidence(
            classification="confirmed_unsafe_flow" if sources else "potential_reflection",
            methodology="static_js_source_to_sink",
            source=", ".join(sources) if sources else "unknown_js_input",
            sink=sink,
            context="dom_javascript",
            false_positive_assessment="Static regex match in JS bundle; verify data reachability from untrusted source to sink.",
            remediation="Sanitize untrusted inputs with DOMPurify or use safe DOM text APIs + enforce Trusted Types.",
            extra={"file": url, "snippet": item.get("snippet", ""), "frameworks": analysis.get("frameworks", [])},
        )
        out.append(_finding(
            ci.signature,
            fid="xss_dom_sink_js",
            title=f"JS DOM sink '{sink}'{' with source ' + sources[0] if sources else ''} in {ep}",
            severity=sev,
            confidence=conf,
            endpoint=ep,
            evidence=ev,
            notes="Static JS analysis identified DOM XSS sink surface.",
        ))

    for pm in analysis.get("postmessage_issues", []) or []:
        url = pm.get("file", "")
        ep = urlparse(url).path or url
        key = ("pm", ep, pm.get("issue", "missing_origin"))
        if key in seen:
            continue
        seen.add(key)
        ev = build_xss_evidence(
            classification="confirmed_unsafe_flow",
            methodology="static_js_postmessage_audit",
            source="window.postMessage(event.data)",
            sink=pm.get("sink", "message_handler"),
            context="dom_postmessage",
            false_positive_assessment="Message listener found without explicit `event.origin` validation in same file.",
            remediation="Validate `event.origin` against an exact origin allowlist before processing `event.data`.",
            extra={"file": url, "snippet": pm.get("snippet", "")},
        )
        out.append(_finding(
            ci.signature,
            fid="xss_postmessage_js",
            title=f"postMessage listener missing origin check in {ep}",
            severity=Severity.MEDIUM.value,
            confidence=Confidence.MEDIUM.value,
            endpoint=ep,
            evidence=ev,
            notes="External JS registers a message listener without apparent origin validation.",
        ))

    for clob in analysis.get("dom_clobbering_hints", []) or []:
        url = clob.get("file", "")
        ep = urlparse(url).path or url
        pattern = clob.get("pattern", "")
        key = ("clob", ep, pattern)
        if key in seen:
            continue
        seen.add(key)
        ev = build_xss_evidence(
            classification="potential_injection",
            methodology="static_js_dom_clobbering_audit",
            source="named_html_element_id_or_name",
            sink=pattern,
            context="dom_clobbering",
            false_positive_assessment="Global/document property lookup pattern can be shadowed by attacker-controlled HTML id/name elements.",
            remediation="Use `Object.prototype.hasOwnProperty`, `const` local modules, or strict `instanceof` checks instead of global `window.*` fallbacks.",
            extra={"file": url, "snippet": clob.get("snippet", "")},
        )
        out.append(_finding(
            ci.signature,
            fid="xss_dom_clobbering_surface",
            title=f"Potential DOM clobbering pattern ({pattern}) in {ep}",
            severity=Severity.LOW.value,
            confidence=Confidence.LOW.value,
            endpoint=ep,
            evidence=ev,
            notes="JS references fallback global/DOM lookup susceptible to DOM clobbering if HTML injection exists.",
        ))

    for sg in analysis.get("script_gadgets", []) or []:
        url = sg.get("file", "")
        ep = urlparse(url).path or url
        gad = sg.get("gadget", "")
        key = ("gadget", ep, gad)
        if key in seen:
            continue
        seen.add(key)
        ev = build_xss_evidence(
            classification="confirmed_unsafe_flow",
            methodology="static_js_script_gadget_audit",
            source="dom_data_attribute_or_config",
            sink=gad,
            context="dom_script_gadget",
            false_positive_assessment="JS reads DOM dataset/attribute or configures permissive DOMPurify options.",
            remediation="Avoid reading HTML data-* attributes into sinks and keep DOMPurify defaults strict.",
            extra={"file": url, "snippet": sg.get("snippet", "")},
        )
        out.append(_finding(
            ci.signature,
            fid="xss_script_gadget_js",
            title=f"JS script-gadget / permissive sanitizer ({gad}) in {ep}",
            severity=Severity.MEDIUM.value,
            confidence=Confidence.LOW.value,
            endpoint=ep,
            evidence=ev,
            notes="Static JS pattern matches CSP/Trusted-Types script-gadget or permissive sanitizer configuration.",
        ))

    return out


def _follow_up_context_probe(
    client,
    mutate_fn,
    hdrs: dict[str, str],
    rctx,
    param: str,
) -> dict[str, Any]:
    """Run benign context-specific follow-up probes (tag/JS/scheme/mXSS differential)."""
    extra: dict[str, Any] = {}
    ctx_name = rctx.context

    if ctx_name in ("html_body", "svg_xml", "srcdoc_attribute", "html_attribute_double", "html_attribute_single", "html_attribute_unquoted"):
        probe_url, post_kw = mutate_fn(STRUCTURAL_TAG_PROBE)
        try:
            r2 = client.post(probe_url, headers=hdrs, reason=f"xss_followup_tag:{param}", **post_kw) if post_kw else client.get(probe_url, headers=hdrs, reason=f"xss_followup_tag:{param}")
        except Exception:
            r2 = None
        if r2 is not None:
            b2 = r2.text or ""
            extra["structural_tag_survived"] = STRUCTURAL_TAG_PROBE in b2
            stripped_or_enc = ("&lt;ar-probe" in b2.lower()) or (CANARY_PREFIX in b2 and "<ar-probe" not in b2.lower())
            extra["tag_stripped_or_encoded"] = stripped_or_enc
            if stripped_or_enc and ctx_name == "html_body":
                h_url, h_kw = mutate_fn(HTML_HEADING_PROBE)
                try:
                    rh = client.post(h_url, headers=hdrs, reason=f"xss_followup_html:{param}", **h_kw) if h_kw else client.get(h_url, headers=hdrs, reason=f"xss_followup_html:{param}")
                except Exception:
                    rh = None
                if rh is not None and f"<b><h1>{CANARY_SUFFIX}</h1></b>" in (rh.text or ""):
                    extra["html_markup_survived"] = True
            # When an HTML sanitizer appears active, test one inert foreign-namespace mXSS differential probe
            if stripped_or_enc and ctx_name in ("html_body", "svg_xml"):
                mx_url, mx_kw = mutate_fn(MXSS_PROBE)
                try:
                    rmx = client.post(mx_url, headers=hdrs, reason=f"xss_followup_mxss:{param}", **mx_kw) if mx_kw else client.get(mx_url, headers=hdrs, reason=f"xss_followup_mxss:{param}")
                except Exception:
                    rmx = None
                if rmx is not None and CANARY_PREFIX in (rmx.text or ""):
                    diff = detect_mxss_differential(rmx.text or "", CANARY_PREFIX, CANARY_SUFFIX)
                    if diff["differential_detected"]:
                        extra["mxss_differential"] = diff
    elif ctx_name.startswith("script_"):
        probe_url, post_kw = mutate_fn(SCRIPT_CHARS_PROBE)
        try:
            r2 = client.post(probe_url, headers=hdrs, reason=f"xss_followup_js:{param}", **post_kw) if post_kw else client.get(probe_url, headers=hdrs, reason=f"xss_followup_js:{param}")
        except Exception:
            r2 = None
        if r2 is not None:
            from checks.detectors.xss_context import classify_char_survival
            surv2 = classify_char_survival(r2.text or "", CANARY_PREFIX, SCRIPT_CHARS_PROBE)
            extra["js_delimiters_survived"] = surv2.surviving_chars
            extra["js_sanitization"] = surv2.sanitization_behavior
    elif ctx_name in ("style_block", "style_attribute", "css_stylesheet"):
        probe_url, post_kw = mutate_fn(CSS_PROBE)
        try:
            r2 = client.post(probe_url, headers=hdrs, reason=f"xss_followup_css:{param}", **post_kw) if post_kw else client.get(probe_url, headers=hdrs, reason=f"xss_followup_css:{param}")
        except Exception:
            r2 = None
        if r2 is not None:
            b2 = r2.text or ""
            extra["css_declaration_survived"] = f"{CANARY_PREFIX}--ar:1;" in b2
            extra["css_selector_breakout_survived"] = f"--ar:1;}}{CANARY_SUFFIX}" in b2
    elif ctx_name == "url_attribute" and rctx.at_start:
        probe_url, post_kw = mutate_fn(URL_SCHEME_PROBE)
        try:
            r2 = client.post(probe_url, headers=hdrs, reason=f"xss_followup_scheme:{param}", **post_kw) if post_kw else client.get(probe_url, headers=hdrs, reason=f"xss_followup_scheme:{param}")
        except Exception:
            r2 = None
        if r2 is not None:
            extra["custom_scheme_survived"] = URL_SCHEME_PROBE in (r2.text or "")
    return extra


def _evaluate_active_response(
    ci: CheckInput,
    client,
    resp,
    *,
    ep: str,
    param: str,
    surface: str,
    test_url: str,
    mutate_fn,
    hdrs: dict[str, str],
    follow_up: bool,
    verify_browser: bool,
) -> Finding | None:
    if resp is None:
        return None
    ct = _hdr_map(dict(resp.headers or {})).get("content-type", "").lower()
    body = resp.text or ""
    if not body or CANARY_PREFIX not in body:
        return None

    defense = analyze_xss_defenses(dict(resp.headers), body)
    is_css_ct = "css" in ct
    if not _is_html_like_ct(ct) and not is_css_ct:
        if _is_sniffable_non_html(ct) and not defense.nosniff and CANARY_PROBE in body:
            from checks.detectors.xss_context import classify_char_survival
            surv = classify_char_survival(body, CANARY_PREFIX, CANARY_PROBE)
            ev = build_xss_evidence(
                classification="potential_injection",
                methodology=f"active_{surface}_mime_sniff",
                param=param,
                source=f"{surface}:{param}",
                sink="http_response_sniffable",
                context="non_html_mime",
                survival=surv,
                defense=defense,
                false_positive_assessment="Benign <> canary reflected in sniffable response without X-Content-Type-Options: nosniff.",
                remediation="Set an explicit non-HTML Content-Type and `X-Content-Type-Options: nosniff`.",
            )
            return _finding(
                ci.signature,
                fid="xss_mime_sniff_reflection",
                title=f"Unencoded canary in sniffable response ({ct or 'missing-CT'}): '{param}' at {ep}",
                severity=Severity.MEDIUM.value,
                confidence=Confidence.MEDIUM.value,
                endpoint=ep,
                evidence=ev,
                poc=test_url,
                notes="Reflected <> without nosniff header.",
            )
        return None

    rctx, surv, brk, meta = evaluate_best_reflection(
        body, CANARY_PREFIX, CANARY_PROBE, defense, content_type=ct,
    )
    if not surv.raw_present and follow_up:
        b_url, b_kw = mutate_fn(CANARY_BOUNDED)
        try:
            rb = client.post(b_url, headers=hdrs, reason=f"xss_bounded_probe:{param}", **b_kw) if b_kw else client.get(b_url, headers=hdrs, reason=f"xss_bounded_probe:{param}")
        except Exception:
            rb = None
        if rb is not None and CANARY_PREFIX in (rb.text or ""):
            b_body = rb.text or ""
            rctx, surv, brk, meta = evaluate_best_reflection(
                b_body, CANARY_PREFIX, CANARY_PROBE, defense, content_type=ct, suffix=CANARY_SUFFIX,
            )

    gadgets = analyze_html_script_gadgets(body, defense)
    extra: dict[str, Any] = {
        "surface": surface,
        "canary_survived": CANARY_PROBE if surv.raw_present else "",
        **gadgets,
        **meta,
    }
    if follow_up and (brk.breakout_possible or rctx.context in ("html_body", "svg_xml", "style_block", "style_attribute", "css_stylesheet")):
        extra.update(_follow_up_context_probe(client, mutate_fn, hdrs, rctx, param))
        if extra.get("css_selector_breakout_survived") or extra.get("css_declaration_survived"):
            if not brk.breakout_possible or rctx.context == "css_stylesheet":
                brk.breakout_possible = True
            brk.classification = "potential_injection"
            brk.confidence = Confidence.HIGH.value
            brk.false_positive_assessment += (
                " CSS property/selector syntax (`--ar:1;}`) survived unescaped; risks attribute-selector "
                "secret exfiltration (`[value^=...]`), UI redressing, and LESS/Sass `@import` escalation."
            )
        if extra.get("tag_stripped_or_encoded") and rctx.context in ("html_body", "svg_xml"):
            if extra.get("html_markup_survived"):
                brk.false_positive_assessment += " Custom <ar-probe> tag was stripped, yet HTML formatting markup (`<b><h1>`) survived unescaped (HTML Injection)."
            else:
                brk.confidence = Confidence.LOW.value
                brk.false_positive_assessment += " Follow-up benign <ar-probe> tag was stripped/encoded; HTML sanitizer may be active."
        if extra.get("custom_scheme_survived"):
            brk.false_positive_assessment += f" Custom URI scheme (`{URL_SCHEME_PROBE}`) survived unvalidated in `{rctx.attribute}`."

    mxss_diff = extra.get("mxss_differential")
    if isinstance(mxss_diff, dict) and mxss_diff.get("differential_detected"):
        ev = build_xss_evidence(
            classification="potential_injection",
            methodology=f"active_{surface}_mxss_differential",
            param=param,
            source=f"{surface}:{param}",
            sink=rctx.context,
            context=rctx.context,
            survival=surv,
            defense=defense,
            false_positive_assessment="Foreign-namespace probe (`<svg><style><ar-probe>`) mutated/leaked past HTML sanitizer.",
            remediation="Sanitize using an up-to-date mXSS-hardened DOM sanitizer (DOMPurify) with SAFE_FOR_TEMPLATES/namespace checks.",
            extra=extra,
        )
        return _finding(
            ci.signature,
            fid="xss_sanitizer_differential",
            title=f"Sanitizer/mXSS namespace differential on '{param}' at {ep}",
            severity=Severity.MEDIUM.value,
            confidence=Confidence.MEDIUM.value,
            endpoint=ep,
            evidence=ev,
            poc=test_url,
            notes="Inert foreign-namespace markup mutated after sanitization.",
        )

    browser_ev = None
    classification = brk.classification
    if verify_browser and brk.breakout_possible and surface == "query":
        try:
            from agent.browser import BrowserVerify
            bv = BrowserVerify(ci.ctx)
            if bv.available():
                try:
                    tag_url, _ = mutate_fn(STRUCTURAL_TAG_PROBE)
                    browser_ev = bv.verify_dom_xss(tag_url, canary_prefix=CANARY_PREFIX)
                    if browser_ev.get("inert_tag_parsed"):
                        classification = "confirmed_unsafe_flow"
                        brk.confidence = Confidence.HIGH.value
                finally:
                    bv.close()
        except Exception:
            pass

    if not brk.breakout_possible:
        if not defense.has_explicit_charset and rctx.context in ("html_body", "html_attribute_double", "html_attribute_single", "svg_xml") and surv.sanitization_behavior in ("html_entity_encoded", "partial_unencoded"):
            return _finding(
                ci.signature,
                fid="xss_missing_charset_risk",
                title=f"Entity-encoded HTML lacks explicit charset (encoding-differential risk): '{param}' at {ep}",
                severity=Severity.LOW.value,
                confidence=Confidence.MEDIUM.value,
                endpoint=ep,
                evidence=build_xss_evidence(
                    classification="potential_reflection",
                    methodology=f"active_{surface}_charset_audit",
                    param=param,
                    source=f"{surface}:{param}",
                    sink=rctx.context,
                    context=rctx.context,
                    survival=surv,
                    defense=defense,
                    false_positive_assessment="HTML entity encoding is used without declaring charset in Content-Type or <meta charset> (ISO-2022-JP / encoding-differential risk).",
                    remediation="Set `Content-Type: text/html; charset=utf-8` and `<meta charset='utf-8'>`.",
                    extra=extra,
                ),
                poc=test_url,
                notes="Missing charset on entity-encoded HTML response.",
            )
        if not ci.signature.get("include_safe_reflections", False):
            return None
        fid = "xss_filtered_reflection"
        title = f"Filtered reflection ({rctx.context}, {surv.sanitization_behavior}): '{param}' at {ep}"
    elif rctx.context == "css_stylesheet" or (
        rctx.context in ("style_block", "style_attribute")
        and (extra.get("css_declaration_survived") or extra.get("css_selector_breakout_survived"))
        and not ({"<", "/", ">"} <= set(surv.surviving_chars))
    ):
        fid = "css_injection_reflected"
        brk.severity = Severity.HIGH.value if extra.get("css_selector_breakout_survived") else Severity.MEDIUM.value
        title = f"CSS Injection ({rctx.context}, {surface}): parameter '{param}' at {ep}"
    elif rctx.context == "ssr_json_script":
        fid = "xss_ssr_hydration"
        brk.severity = Severity.HIGH.value
        title = f"SSR Hydration JSON <script> breakout (<> unescaped): '{param}' at {ep}"
    elif gadgets["base_uri_hijack_risk"] and defense.mitigated_inline_script and rctx.context in ("html_body", "svg_xml"):
        fid = "xss_csp_base_uri_hijack"
        brk.severity = Severity.HIGH.value
        brk.false_positive_assessment += " CSP omits base-uri while page uses relative <script src>, enabling <base href> hijacking."
        title = f"XSS + CSP base-uri relative script hijack ({rctx.context}): '{param}' at {ep}"
    elif rctx.context == "html_body" and "<" in surv.surviving_chars and ">" not in surv.surviving_chars and gadgets["has_downstream_secrets"]:
        fid = "xss_dangling_markup"
        title = f"Dangling markup injection ('<' unencoded near form/token): '{param}' at {ep}"
    elif surv.raw_present:
        fid = (
            "xss_reflected" if surface in ("query", "mining")
            else ("xss_cookie_reflected" if surface == "cookie" else (
                "xss_filename_reflected" if surface == "upload_filename" else f"xss_{surface}_reflected"
            ))
        )
        title = f"Reflected XSS ({rctx.context}, {surface}): parameter '{param}' at {ep}"
    else:
        fid = "xss_partial_reflection"
        title = f"Partial XSS reflection ({rctx.context}, chars={''.join(surv.surviving_chars)}): '{param}' at {ep}"

    ev = build_xss_evidence(
        classification=classification,
        methodology=f"active_{surface}_canary",
        param=param,
        source=f"{surface}:{param}",
        sink=rctx.context,
        context=rctx.context,
        survival=surv,
        defense=defense,
        browser_evidence=browser_ev,
        false_positive_assessment=brk.false_positive_assessment,
        reproduction_steps=f"Send benign canary via {surface} `{param}` to {ep}; observe context `{rctx.context}`.",
        remediation=brk.remediation,
        extra=extra,
    )
    return _finding(
        ci.signature,
        fid=fid,
        title=title,
        severity=brk.severity,
        confidence=brk.confidence,
        endpoint=ep,
        evidence=ev,
        poc=test_url,
        notes="Canary reflected with context-breaking meta-characters unencoded." if brk.breakout_possible else "Reflected input was safely encoded for its context.",
    )


def _candidate_mining_params(ci: CheckInput, js_analysis: dict[str, Any]) -> list[str]:
    ordered: list[str] = []
    for p in js_analysis.get("params", []) or []:
        if p and p not in ordered:
            ordered.append(p)
    for ep in ci.endpoints or []:
        u = getattr(ep, "url_template", "") or (ep.get("url_template", "") if isinstance(ep, dict) else "")
        for k, _v in parse_qsl(urlparse(u).query):
            if k and k not in ordered:
                ordered.append(k)
    for p in _MINE_SHORTLIST:
        if p not in ordered:
            ordered.append(p)
    return ordered[:24]


def _check_csp_nonce_active(
    ci: CheckInput,
    client,
    fr: FlowRecord,
    resp,
    ep: str,
    hdrs: dict[str, str],
    checked_eps: set[str],
) -> Finding | None:
    if resp is None or ep in checked_eps:
        return None
    n1 = extract_csp_nonces(dict(resp.headers), resp.text or "")
    if not n1:
        return None
    checked_eps.add(ep)
    try:
        r2 = client.get(fr.url, headers=hdrs, reason=f"xss_csp_nonce_check:{ep}")
    except Exception:
        return None
    if r2 is None:
        return None
    n2 = extract_csp_nonces(dict(r2.headers), r2.text or "")
    shared = [n for n in n1 if n in n2]
    if not shared:
        return None
    return _finding(
        ci.signature,
        fid="xss_csp_static_nonce",
        title=f"Static/reused CSP nonce detected across live requests ({ep})",
        severity=Severity.MEDIUM.value,
        confidence=Confidence.HIGH.value,
        endpoint=ep,
        evidence=build_xss_evidence(
            classification="confirmed_unsafe_flow",
            methodology="active_csp_nonce_rotation_check",
            source="Content-Security-Policy",
            sink="script-src",
            context="csp_policy",
            false_positive_assessment="Two consecutive GET requests returned the identical CSP nonce value.",
            remediation="Generate a fresh cryptographic nonce per HTTP response and avoid shared CDN/page caching of nonced HTML.",
            extra={"nonce_preview": shared[0][:10] + "..."},
        ),
        poc=fr.url,
        notes="CSP nonce failed to rotate between consecutive requests.",
    )


def run_active(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    seen_q: set[tuple[str, str]] = set()
    max_params = int(ci.signature.get("max_params", 20))
    surfaces = set(ci.signature.get("surfaces") or [
        "query", "mining", "path", "headers", "cookie", "post", "upload", "csti", "blind_surface", "dom_active",
    ])
    follow_up = bool(ci.signature.get("follow_up_probes", True))
    verify_browser = bool(ci.signature.get("verify_browser", False))
    probe_post = bool(ci.signature.get("probe_post", True))

    flows = list(ci.store.iter_flows("A"))
    js_analysis = _load_js_analysis(ci)
    checked_nonce_eps: set[str] = set()
    client = SafeClient(ci.ctx)

    try:
        # 1) Query parameter probes (+ CSTI arithmetic + CSP nonce rotation check)
        if "query" in surfaces:
            for fr in flows:
                if fr.method.upper() != "GET":
                    continue
                p = urlparse(fr.url)
                params = parse_qsl(p.query, keep_blank_values=True)
                if not params:
                    continue
                ep = p.path
                hdrs = _clean_req_headers(fr.req_headers)
                for idx, (k, _v) in enumerate(params):
                    if (ep, k) in seen_q:
                        continue
                    seen_q.add((ep, k))

                    def _mut_q(val: str, _params=params, _idx=idx, _k=k, _p=p):
                        m = list(_params)
                        m[_idx] = (_k, val)
                        return urlunparse(_p._replace(query=urlencode(m))), None

                    test_url, _ = _mut_q(CANARY_PROBE)
                    try:
                        r = client.get(test_url, headers=hdrs, reason=f"xss_canary:{k}")
                    except Exception:
                        continue
                    fd = _evaluate_active_response(
                        ci, client, r, ep=ep, param=k, surface="query",
                        test_url=test_url, mutate_fn=_mut_q, hdrs=hdrs,
                        follow_up=follow_up, verify_browser=verify_browser,
                    )
                    if fd is not None:
                        out.append(fd)

                    nonce_fd = _check_csp_nonce_active(ci, client, fr, r, ep, hdrs, checked_nonce_eps)
                    if nonce_fd is not None:
                        out.append(nonce_fd)

                    if "csti" in surfaces and r is not None and (
                        _NG_APP_RE.search(r.text or "") or _VUE_APP_RE.search(r.text or "")
                    ):
                        csti_url, _ = _mut_q(CSTI_PROBE)
                        try:
                            rc = client.get(csti_url, headers=hdrs, reason=f"xss_csti:{k}")
                        except Exception:
                            rc = None
                        if rc is not None and _is_html_like_ct(rc.headers.get("content-type", "")):
                            cbody = rc.text or ""
                            if CSTI_EVAL_MARKER in cbody or CSTI_PROBE in cbody:
                                evaluated = CSTI_EVAL_MARKER in cbody
                                fw = "angularjs" if _NG_APP_RE.search(cbody) else "vue"
                                def_p = analyze_xss_defenses(dict(rc.headers), cbody)
                                out.append(_finding(
                                    ci.signature,
                                    fid="xss_csti_confirmed" if evaluated else "xss_csti_candidate",
                                    title=f"Client-Side Template Injection ({fw}{' evaluated' if evaluated else ''}): '{k}' at {ep}",
                                    severity=Severity.HIGH.value if evaluated else Severity.MEDIUM.value,
                                    confidence=Confidence.HIGH.value if evaluated else Confidence.MEDIUM.value,
                                    endpoint=ep,
                                    evidence=build_xss_evidence(
                                        classification="confirmed_unsafe_flow" if evaluated else "potential_injection",
                                        methodology="active_csti_math_probe",
                                        param=k,
                                        source=f"query:{k}",
                                        sink=f"{fw}_template",
                                        context=f"{fw}_template",
                                        defense=def_p,
                                        false_positive_assessment="Expression `7*7` evaluated to `49`." if evaluated else "Unencoded `{{7*7}}` reflected inside template container; verify client-side evaluation in browser.",
                                        remediation="Disable client-side template compilation on untrusted DOM regions or encode curly braces (`&#123;&#123;`).",
                                    ),
                                    poc=csti_url,
                                    notes="Benign arithmetic template probe detected CSTI surface.",
                                ))
                    if len(seen_q) >= max_params:
                        break
                if len(seen_q) >= max_params:
                    break

        # 2) Batched JS-discovered & hidden parameter mining on HTML GET routes
        if "mining" in surfaces:
            mine_params = _candidate_mining_params(ci, js_analysis)
            mined_eps: set[str] = set()
            for fr in flows:
                if fr.method.upper() != "GET" or fr.status != 200:
                    continue
                ct = _hdr_map(fr.resp_headers).get("content-type", "")
                if not ct or "html" not in ct.lower():
                    continue
                p = urlparse(fr.url)
                ep = p.path or "/"
                if ep in mined_eps or _STATIC_EXT_RE.search(ep):
                    continue
                mined_eps.add(ep)
                existing_keys = {k for k, _ in parse_qsl(p.query, keep_blank_values=True)}
                candidates = [mp for mp in mine_params if mp not in existing_keys and (ep, mp) not in seen_q]
                hdrs = _clean_req_headers(fr.req_headers)
                for chunk_start in range(0, min(len(candidates), 12), 6):
                    chunk = candidates[chunk_start: chunk_start + 6]
                    base_qs = parse_qsl(p.query, keep_blank_values=True)
                    batch_qs = list(base_qs) + [(mp, f"{CANARY_PREFIX}_m{chunk_start + j}") for j, mp in enumerate(chunk)]
                    batch_url = urlunparse(p._replace(query=urlencode(batch_qs)))
                    try:
                        rb = client.get(batch_url, headers=hdrs, reason=f"xss_param_mine:{ep}")
                    except Exception:
                        continue
                    if rb is None or not _is_html_like_ct(rb.headers.get("content-type", "")):
                        continue
                    nonce_fd = _check_csp_nonce_active(ci, client, fr, rb, ep, hdrs, checked_nonce_eps)
                    if nonce_fd is not None:
                        out.append(nonce_fd)
                    btext = rb.text or ""
                    for j, mp in enumerate(chunk):
                        tok = f"{CANARY_PREFIX}_m{chunk_start + j}"
                        if tok not in btext or (ep, mp) in seen_q:
                            continue
                        seen_q.add((ep, mp))

                        def _mut_m(val: str, _base=base_qs, _mp=mp, _p=p):
                            return urlunparse(_p._replace(query=urlencode(list(_base) + [(_mp, val)]))), None

                        m_url, _ = _mut_m(CANARY_PROBE)
                        try:
                            rm = client.get(m_url, headers=hdrs, reason=f"xss_mined_canary:{mp}")
                        except Exception:
                            continue
                        fd = _evaluate_active_response(
                            ci, client, rm, ep=ep, param=mp, surface="mining",
                            test_url=m_url, mutate_fn=_mut_m, hdrs=hdrs,
                            follow_up=follow_up, verify_browser=verify_browser,
                        )
                        if fd is not None:
                            out.append(fd)
                if len(mined_eps) >= 5:
                    break

        # 3) URL path segment probing on HTML GET flows
        if "path" in surfaces:
            tested_paths: set[str] = set()
            for fr in flows:
                if fr.method.upper() != "GET" or fr.status != 200:
                    continue
                ct = _hdr_map(fr.resp_headers).get("content-type", "")
                if not _is_html_like_ct(ct):
                    continue
                p = urlparse(fr.url)
                ep = p.path or "/"
                if ep in tested_paths or _STATIC_EXT_RE.search(ep):
                    continue
                tested_paths.add(ep)
                hdrs = _clean_req_headers(fr.req_headers)

                def _mut_path(val: str, _p=p):
                    base_p = _p.path.rstrip("/")
                    return urlunparse(_p._replace(path=f"{base_p}/{val}")), None

                test_url, _ = _mut_path(CANARY_PROBE)
                try:
                    r = client.get(test_url, headers=hdrs, reason="xss_path_canary")
                except Exception:
                    continue
                fd = _evaluate_active_response(
                    ci, client, r, ep=ep, param="path_segment", surface="path",
                    test_url=test_url, mutate_fn=_mut_path, hdrs=hdrs,
                    follow_up=follow_up, verify_browser=False,
                )
                if fd is not None:
                    out.append(fd)
                if len(tested_paths) >= 5:
                    break

        # 4) Reflected header probing (Referer, X-Forwarded-Host) on HTML GET flows
        if "headers" in surfaces:
            tested_hdr_eps: set[str] = set()
            for fr in flows:
                if fr.method.upper() != "GET" or fr.status != 200:
                    continue
                ct = _hdr_map(fr.resp_headers).get("content-type", "")
                if not ct or "html" not in ct.lower():
                    continue
                ep = (fr.path or "").split("?")[0]
                if ep in tested_hdr_eps:
                    continue
                tested_hdr_eps.add(ep)
                base_hdrs = _clean_req_headers(fr.req_headers)
                hdr_reqs: list[tuple[str, str, dict[str, Any]]] = []
                hdr_metas: list[tuple[str, dict[str, str]]] = []
                for hname in _REFLECT_HDR_CANDIDATES:
                    h = dict(base_hdrs)
                    h[hname] = CANARY_PROBE
                    hdr_metas.append((hname, h))
                    hdr_reqs.append(("GET", fr.url, {"headers": h, "reason": f"xss_header_canary:{hname}"}))
                hdr_resps = batch_requests(ci.ctx, hdr_reqs, client=client)
                for (hname, h), r in zip(hdr_metas, hdr_resps):
                    nonce_fd = _check_csp_nonce_active(ci, client, fr, r, ep, base_hdrs, checked_nonce_eps)
                    if nonce_fd is not None:
                        out.append(nonce_fd)
                    fd = _evaluate_active_response(
                        ci, client, r, ep=ep, param=hname, surface="header",
                        test_url=fr.url, mutate_fn=lambda v, _u=fr.url: (_u, None),
                        hdrs=h, follow_up=False, verify_browser=False,
                    )
                    if fd is not None:
                        out.append(fd)
                if len(tested_hdr_eps) >= 5:
                    break

        # 5) Cookie reflection probing on HTML GET flows (preserves auth cookies)
        if "cookie" in surfaces:
            tested_ck_eps: set[str] = set()
            for fr in flows:
                if fr.method.upper() != "GET" or fr.status != 200:
                    continue
                ct = _hdr_map(fr.resp_headers).get("content-type", "")
                if not ct or "html" not in ct.lower():
                    continue
                ep = (fr.path or "").split("?")[0]
                if ep in tested_ck_eps:
                    continue
                req_ck = _hdr_map(fr.req_headers).get("cookie", "")
                resp_sc = _hdr_map(fr.resp_headers).get("set-cookie", "")
                if not req_ck and not resp_sc:
                    continue
                tested_ck_eps.add(ep)
                base_hdrs = _clean_req_headers(fr.req_headers)
                non_sess = [k for k, _ in _parse_cookie_pairs(req_ck) if not _SESSION_COOKIE_RE.search(k)]
                probe_cookies = [("ar_xss_ck", False)] + [(k, True) for k in non_sess[:2]]
                for ck_name, mutate_existing in probe_cookies:
                    h = dict(base_hdrs)
                    if mutate_existing:
                        pairs = [(k, CANARY_PROBE if k == ck_name else v) for k, v in _parse_cookie_pairs(req_ck)]
                        h["Cookie"] = "; ".join(f"{k}={v}" for k, v in pairs)
                    else:
                        h["Cookie"] = f"{req_ck}; {ck_name}={CANARY_PROBE}" if req_ck else f"{ck_name}={CANARY_PROBE}"
                    try:
                        r = client.get(fr.url, headers=h, reason=f"xss_cookie_canary:{ck_name}")
                    except Exception:
                        continue
                    fd = _evaluate_active_response(
                        ci, client, r, ep=ep, param=ck_name, surface="cookie",
                        test_url=fr.url, mutate_fn=lambda v, _u=fr.url: (_u, None),
                        hdrs=h, follow_up=False, verify_browser=False,
                    )
                    if fd is not None:
                        out.append(fd)
                if len(tested_ck_eps) >= 5:
                    break

        # 6) Safe POST form/JSON & multipart upload + cross-page stored verification
        html_get_candidates = [
            g for g in flows
            if g.method.upper() == "GET" and g.status == 200
            and "html" in (_hdr_map(g.resp_headers).get("content-type", "")).lower()
        ]
        html_get_candidates.sort(key=lambda g: (0 if _STORED_RENDER_HINT_RE.search(g.path or "") else 1, g.path or ""))

        if ("post" in surfaces or "upload" in surfaces) and probe_post and hasattr(client, "post"):
            tested_post: set[tuple[str, str]] = set()
            for fr in flows:
                if fr.method.upper() != "POST":
                    continue
                ep = (fr.path or "").split("?")[0]
                if _DESTRUCTIVE_PATH_RE.search(ep) or not fr.req_body:
                    continue
                hdrs = _clean_req_headers(fr.req_headers)
                req_ct = _hdr_map(fr.req_headers).get("content-type", "").lower()

                if "multipart/form-data" in req_ct and "upload" in surfaces and ("upload", ep) not in tested_post:
                    tested_post.add(("upload", ep))
                    boundary = "----ar7k9zBoundary"
                    mp_body = (
                        f'--{boundary}\r\n'
                        f'Content-Disposition: form-data; name="file"; filename="{CANARY_PROBE}.txt"\r\n'
                        f'Content-Type: text/plain\r\n\r\nar7k9z\r\n--{boundary}--\r\n'
                    ).encode()
                    mp_hdrs = dict(hdrs)
                    mp_hdrs["Content-Type"] = f"multipart/form-data; boundary={boundary}"
                    try:
                        ru = client.post(fr.url, headers=mp_hdrs, content=mp_body, reason="xss_upload_filename")
                    except Exception:
                        ru = None
                    fd_u = _evaluate_active_response(
                        ci, client, ru, ep=ep, param="filename", surface="upload_filename",
                        test_url=fr.url, mutate_fn=lambda v, _u=fr.url: (_u, None),
                        hdrs=mp_hdrs, follow_up=False, verify_browser=False,
                    )
                    if fd_u is not None:
                        out.append(fd_u)
                    continue

                if "post" not in surfaces:
                    continue
                is_json = "json" in req_ct or fr.req_body.lstrip().startswith("{")
                if is_json:
                    try:
                        payload_obj = json.loads(fr.req_body)
                    except Exception:
                        continue
                    if not isinstance(payload_obj, dict):
                        continue
                    fields = [(k, v) for k, v in payload_obj.items() if isinstance(v, str)]
                else:
                    fields = parse_qsl(fr.req_body, keep_blank_values=True)

                for fk, _fv in fields:
                    if (ep, fk) in tested_post:
                        continue
                    tested_post.add((ep, fk))

                    def _mut_post(val: str, _is_json=is_json, _fr=fr, _fk=fk):
                        if _is_json:
                            obj = json.loads(_fr.req_body)
                            obj[_fk] = val
                            return _fr.url, {"content": json.dumps(obj).encode()}
                        pairs = [(k, val if k == _fk else v) for k, v in parse_qsl(_fr.req_body, keep_blank_values=True)]
                        return _fr.url, {"content": urlencode(pairs).encode()}

                    _, post_kw = _mut_post(CANARY_PROBE)
                    try:
                        r = client.post(fr.url, headers=hdrs, reason=f"xss_post_canary:{fk}", **post_kw)
                    except Exception:
                        continue
                    if r is None:
                        continue
                    fd = _evaluate_active_response(
                        ci, client, r, ep=ep, param=fk, surface="post",
                        test_url=fr.url, mutate_fn=_mut_post, hdrs=hdrs,
                        follow_up=follow_up, verify_browser=False,
                    )
                    if fd is not None:
                        out.append(fd)
                    elif r.status_code in (301, 302, 303):
                        loc = r.headers.get("location") or ""
                        redir_url = urljoin_safe(fr.url, loc) if loc else ""
                        if redir_url and ci.ctx.scope.allowed(redir_url):
                            try:
                                rg = client.get(redir_url, headers=hdrs, reason=f"xss_stored_verify:{fk}")
                            except Exception:
                                rg = None
                            fd_st = _evaluate_active_response(
                                ci, client, rg, ep=urlparse(redir_url).path, param=fk, surface="stored_post",
                                test_url=redir_url, mutate_fn=_mut_post, hdrs=hdrs,
                                follow_up=False, verify_browser=False,
                            )
                            if fd_st is not None:
                                fd_st.id = "xss_stored_active"
                                fd_st.title = f"Stored XSS after POST ({ep} -> {fd_st.endpoint}): '{fk}'"
                                out.append(fd_st)
                    elif r.status_code in (200, 201) and html_get_candidates:
                        # Cross-page stored check: re-fetch top captured HTML GET pages on same host
                        host = fr.host or urlparse(fr.url).hostname or ""
                        checked_g: set[str] = set()
                        for g in html_get_candidates:
                            g_host = g.host or urlparse(g.url).hostname or ""
                            if host and g_host and g_host != host:
                                continue
                            g_ep = (g.path or "").split("?")[0]
                            if g_ep in checked_g:
                                continue
                            checked_g.add(g_ep)
                            try:
                                rg = client.get(g.url, headers=_clean_req_headers(g.req_headers), reason=f"xss_stored_crosspage:{fk}")
                            except Exception:
                                rg = None
                            fd_st = _evaluate_active_response(
                                ci, client, rg, ep=g_ep, param=fk, surface="stored_post",
                                test_url=g.url, mutate_fn=_mut_post, hdrs=hdrs,
                                follow_up=False, verify_browser=False,
                            )
                            if fd_st is not None:
                                fd_st.id = "xss_stored_active"
                                fd_st.title = f"Stored XSS across pages ({ep} -> {g_ep}): '{fk}'"
                                out.append(fd_st)
                                break
                            if len(checked_g) >= 3:
                                break
                    if len(tested_post) >= 5:
                        break
                if len(tested_post) >= 5:
                    break

        # 7) Pure client-side #fragment & postMessage DOM verification (optional Playwright)
        if "dom_active" in surfaces and verify_browser:
            try:
                from agent.browser import BrowserVerify
                bv = BrowserVerify(ci.ctx)
                if bv.available():
                    try:
                        dom_tested: set[str] = set()
                        for fr in flows:
                            if fr.method.upper() != "GET" or fr.status != 200:
                                continue
                            ct = _hdr_map(fr.resp_headers).get("content-type", "")
                            if not ct or "html" not in ct.lower():
                                continue
                            ep = (fr.path or "").split("?")[0]
                            if ep in dom_tested:
                                continue
                            dom_tested.add(ep)
                            res_frag = bv.verify_dom_xss(fr.url, canary_prefix=CANARY_PREFIX, fragment_probe=STRUCTURAL_TAG_PROBE)
                            if res_frag.get("inert_tag_parsed"):
                                out.append(_finding(
                                    ci.signature,
                                    fid="xss_dom_fragment_confirmed",
                                    title=f"DOM XSS verified via URL fragment in browser ({ep})",
                                    severity=Severity.HIGH.value,
                                    confidence=Confidence.HIGH.value,
                                    endpoint=ep,
                                    evidence=build_xss_evidence(
                                        classification="confirmed_unsafe_flow",
                                        methodology="active_browser_fragment_dom_probe",
                                        source="location.hash",
                                        sink="dom_mutation",
                                        context="dom_javascript",
                                        browser_evidence=res_frag,
                                        false_positive_assessment="Inert <ar-probe data-ar='1'> parsed into live DOM from location.hash.",
                                        remediation="Sanitize fragment values with DOMPurify or render via textContent + enforce Trusted Types.",
                                    ),
                                    poc=f"{fr.url.split('#', 1)[0]}#{STRUCTURAL_TAG_PROBE}",
                                    notes="Confirmed client-side DOM injection from URL fragment in headless browser.",
                                ))
                            res_pm = bv.verify_postmessage_dom(fr.url, canary_prefix=CANARY_PREFIX)
                            if res_pm.get("inert_tag_parsed"):
                                out.append(_finding(
                                    ci.signature,
                                    fid="xss_dom_postmessage_confirmed",
                                    title=f"DOM XSS verified via postMessage in browser ({ep})",
                                    severity=Severity.HIGH.value,
                                    confidence=Confidence.HIGH.value,
                                    endpoint=ep,
                                    evidence=build_xss_evidence(
                                        classification="confirmed_unsafe_flow",
                                        methodology="active_browser_postmessage_dom_probe",
                                        source="window.postMessage(event.data)",
                                        sink="dom_mutation",
                                        context="dom_postmessage",
                                        browser_evidence=res_pm,
                                        false_positive_assessment="Inert <ar-probe data-ar='1'> sent via postMessage was parsed into live DOM.",
                                        remediation="Validate event.origin strictly and avoid innerHTML/document.write on event.data.",
                                    ),
                                    poc=fr.url,
                                    notes="Confirmed postMessage-to-DOM injection in headless browser.",
                                ))
                            if len(dom_tested) >= 3:
                                break
                    finally:
                        bv.close()
            except Exception:
                pass

        # 8) Blind XSS candidate surface lead (OOB-correlated, never injects <script>)
        if "blind_surface" in surfaces and ci.ctx.oob.active:
            seen_blind: set[tuple[str, str]] = set()
            for fr in flows:
                if fr.method.upper() not in ("POST", "PUT", "PATCH"):
                    continue
                ep = (fr.path or "").split("?")[0]
                for surface, fk, _fv in _extract_flow_inputs(fr):
                    if surface not in ("post_form", "post_json"):
                        continue
                    leaf = fk.split(".")[-1]
                    if not _PERSISTENT_FIELD_RE.match(leaf) or (ep, fk) in seen_blind:
                        continue
                    seen_blind.add((ep, fk))
                    oob_url, tok = ci.ctx.oob.generate_url("bxss")
                    out.append(_finding(
                        ci.signature,
                        fid="xss_blind_surface_oob",
                        title=f"Blind XSS candidate persistent input '{fk}' at {ep}",
                        severity=Severity.INFO.value,
                        confidence=Confidence.LOW.value,
                        endpoint=ep,
                        evidence=build_xss_evidence(
                            classification="potential_reflection",
                            methodology="blind_xss_oob_surface_mapping",
                            param=fk,
                            source=f"{surface}:{fk}",
                            sink="async_admin_or_second_order_render",
                            context="blind_persistent_field",
                            false_positive_assessment="Persistent-looking input field identified; requires manual/authorized OOB callback verification in admin/backoffice panels.",
                            remediation="HTML-encode all user-supplied fields in internal admin, support, and reporting views and enforce strict CSP.",
                            extra={"oob_callback_url": oob_url, "oob_token": tok},
                        ),
                        notes="Candidate persistent field for authorized OOB Blind XSS verification.",
                    ))
                    break
    finally:
        client.close()
    return out


def urljoin_safe(base: str, loc: str) -> str:
    from urllib.parse import urljoin
    return urljoin(base, loc)


def run(ci: CheckInput) -> list[Finding]:
    fn = (ci.signature.get("detector_fn") or "").lower()
    if fn == "passive":
        return run_passive(ci)
    if fn == "dom_static":
        return run_dom_static(ci)
    return run_active(ci)
