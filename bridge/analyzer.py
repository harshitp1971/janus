"""Analyze a DOM/storage snapshot sent by the browser extension.

Finds things the proxy can't see: implicit-flow access tokens in the URL
fragment or localStorage, JWTs in client storage, tokens exposed to JS,
postMessage issues, DOM-XSS sources/sinks, unsafe URI attributes, DOM clobbering,
CSTI markers, and missing Trusted Types / meta-CSP coverage.
"""
from __future__ import annotations

import re

from checks.detectors.xss_context import analyze_html_script_gadgets, analyze_xss_defenses, build_xss_evidence
from core.models import Confidence, Finding, Severity

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*")
TOKEN_KEY_RE = re.compile(r"(?i)(access_?token|id_?token|refresh_?token|auth|bearer|jwt|session|secret|api_?key)")
FRAG_TOKEN_RE = re.compile(r"(?i)(access_token|id_token|token)=([A-Za-z0-9._\-]+)")
POSTMSG_WILDCARD_RE = re.compile(r"postMessage\([^)]*['\"]\*['\"]", re.I)
MSG_LISTENER_RE = re.compile(r"(?:addEventListener\(\s*['\"]message['\"]|\.onmessage\s*=)", re.I)
DOM_SINK_RE = re.compile(
    r"\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write(?:ln)?|eval|Function|dangerouslySetInnerHTML)\b"
)
DOM_SOURCE_RE = re.compile(
    r"\b(location\.(?:href|search|hash|pathname)|document\.(?:URL|referrer)|window\.name|"
    r"postMessage|WebSocket|EventSource|BroadcastChannel)\b"
)
SCRIPT_GADGET_RE = re.compile(r"(?:\.dataset\.[A-Za-z0-9_]+|\.getAttribute\s*\(\s*['\"]data-[A-Za-z0-9_-]+['\"])")
SSR_HYDRATION_UNESCAPED_RE = re.compile(
    r'<script[^>]+id=["\']__(?:NEXT_DATA|NUXT_DATA)__["\'][^>]*>[^<]*\\?["\'][^"\']*<',
    re.I,
)
DOM_CLOBBER_RE = re.compile(r"\b(?:window|self|globalThis)\.[A-Za-z_][A-Za-z0-9_]*\s*\|\|\s*")
PROTO_POLLUTION_RE = re.compile(r"(?:__proto__|constructor\.prototype|Object\.assign\s*\(|deepMerge)")
NG_CSTI_RE = re.compile(r"(?i)\bng-(?:app|controller|bind)\b")


def _f(title, cat, sev, conf, ev, notes="", fid=None):
    return Finding(
        id=fid or ("dom_" + cat),
        title=title,
        category=cat,
        severity=sev,
        confidence=conf,
        evidence=ev,
        notes=notes,
    )


def analyze(snapshot: dict) -> list[Finding]:
    out: list[Finding] = []
    url = snapshot.get("url", "")
    frag = snapshot.get("fragment", "") or ""
    ls = snapshot.get("localStorage", {}) or {}
    ss = snapshot.get("sessionStorage", {}) or {}

    # 1) implicit-flow token in the URL fragment (proxy NEVER sees this)
    for m in FRAG_TOKEN_RE.finditer(frag):
        out.append(_f("OAuth token in URL fragment (implicit flow)", "oauth-flow",
                      Severity.MEDIUM.value, Confidence.HIGH.value,
                      {"param": m.group(1), "where": "location.hash", "url": url},
                      "Implicit flow exposes the token client-side (history/referrer/JS). "
                      "Prefer authorization code + PKCE."))

    # 2) tokens / JWTs in client storage
    for store_name, store in (("localStorage", ls), ("sessionStorage", ss)):
        for k, v in store.items():
            v = str(v)
            if JWT_RE.search(v):
                out.append(_f(f"JWT stored in {store_name}", "jwt",
                              Severity.MEDIUM.value, Confidence.HIGH.value,
                              {"key": k, "store": store_name},
                              "JWT readable by any JS (XSS -> token theft). Consider httpOnly cookie."))
            elif TOKEN_KEY_RE.search(k):
                out.append(_f(f"Sensitive value in {store_name}['{k}']", "client-storage",
                              Severity.LOW.value, Confidence.MEDIUM.value,
                              {"key": k, "store": store_name},
                              "Auth-related data exposed to JS/XSS."))

    # 3) JWT anywhere in the DOM text
    dom_text = snapshot.get("dom_sample", "") or ""
    if JWT_RE.search(dom_text):
        out.append(_f("JWT present in page DOM", "jwt", Severity.LOW.value,
                      Confidence.MEDIUM.value, {"where": "DOM"},
                      "Token rendered into the page is exposed to client-side scripts."))

    # 4) forms that post credentials over a non-HTTPS action
    for form in snapshot.get("forms", []) or []:
        action = (form.get("action") or "").lower()
        has_pw = any((i.get("type") == "password") for i in form.get("inputs", []))
        if has_pw and action.startswith("http://"):
            out.append(_f("Password form posts over HTTP", "transport",
                          Severity.HIGH.value, Confidence.HIGH.value,
                          {"action": action}, "Credentials sent in cleartext."))

    # 5) postMessage & DOM-XSS sink surface in inline scripts / DOM
    inline = snapshot.get("inline_scripts", "") or ""
    script_blob = inline + "\n" + dom_text
    meta_csp_list = snapshot.get("meta_csp", []) or []
    pseudo_hdrs = {"Content-Security-Policy": "; ".join(meta_csp_list)} if meta_csp_list else {}
    defense = analyze_xss_defenses(pseudo_hdrs, dom_text)

    if POSTMSG_WILDCARD_RE.search(script_blob):
        out.append(_f("Wildcard postMessage(..., '*') in page script", "oauth-modern",
                      Severity.HIGH.value, Confidence.MEDIUM.value, {"url": url},
                      "Any framing/opener origin can receive messages (OAuth token theft risk)."))

    if MSG_LISTENER_RE.search(script_blob) and ".origin" not in script_blob:
        ev = build_xss_evidence(
            classification="confirmed_unsafe_flow",
            methodology="dom_snapshot_postmessage_audit",
            source="window.postMessage(event.data)",
            sink="message_event_listener",
            context="dom_postmessage",
            defense=defense,
            false_positive_assessment="Message listener found in DOM/inline script without `.origin` check.",
            remediation="Validate `event.origin` against an explicit origin allowlist before handling `event.data`.",
            extra={"url": url},
        )
        out.append(_f("postMessage listener without origin check", "xss",
                      Severity.MEDIUM.value, Confidence.MEDIUM.value, ev,
                      "Verify message listener strictly validates event.origin before reading event.data.",
                      fid="dom_xss_postmessage"))

    sink_m = DOM_SINK_RE.search(inline)
    src_m = DOM_SOURCE_RE.search(script_blob)
    if sink_m and src_m:
        ev = build_xss_evidence(
            classification="confirmed_unsafe_flow",
            methodology="dom_snapshot_source_to_sink",
            source=src_m.group(0),
            sink=sink_m.group(0),
            context="dom_inline_script",
            defense=defense,
            false_positive_assessment="Inline script contains both DOM source and sink; Trusted Types is "
                                      + ("enforced." if defense.trusted_types_enforced else "not enforced via meta CSP."),
            remediation="Replace HTML/eval sinks with `textContent`/safe DOM APIs and enforce Trusted Types.",
            extra={"url": url, "trusted_types_api": bool(snapshot.get("trusted_types"))},
        )
        out.append(_f("DOM XSS source-to-sink pattern in inline script", "xss",
                      Severity.MEDIUM.value, Confidence.MEDIUM.value, ev,
                      "Inline script references location/postMessage alongside HTML/eval sink.",
                      fid="dom_xss_sink"))

    # 6) Unsafe URI attributes / iframe srcdoc in live DOM
    for link in snapshot.get("unsafe_links", []) or []:
        attr = link.get("attr", "")
        val = link.get("value", "")
        ev = build_xss_evidence(
            classification="confirmed_unsafe_flow",
            methodology="dom_snapshot_unsafe_uri_attribute",
            source=f"<{link.get('tag', 'el')} {attr}>",
            sink=attr,
            context="srcdoc_attribute" if attr == "srcdoc" else "url_attribute",
            defense=defense,
            false_positive_assessment=f"Rendered DOM element contains `{attr}` with active scheme/srcdoc.",
            remediation="Allowlist `https:`/`http:`/relative URLs and sanitize/avoid `iframe[srcdoc]`.",
            extra={"url": url, "sample": val},
        )
        out.append(_f(f"Unsafe DOM {attr} attribute on <{link.get('tag', 'element')}>", "xss",
                      Severity.HIGH.value if attr != "srcdoc" else Severity.MEDIUM.value,
                      Confidence.HIGH.value, ev,
                      "Live DOM contains javascript:/data:text/html URI or inline srcdoc.",
                      fid="dom_xss_unsafe_link"))

    # 7) DOM Clobbering & Prototype-Pollution gadget hints in inline scripts
    clob_m = DOM_CLOBBER_RE.search(inline)
    if clob_m:
        ev = build_xss_evidence(
            classification="potential_injection",
            methodology="dom_snapshot_clobbering_audit",
            source="named_dom_element",
            sink=clob_m.group(0).strip(),
            context="dom_clobbering",
            defense=defense,
            false_positive_assessment="Global fallback (`window.X || ...`) can be clobbered by HTML elements if user markup reaches the DOM.",
            remediation="Use block-scoped variables or strict `instanceof` checks instead of `window.*` fallbacks.",
            extra={"url": url},
        )
        out.append(_f(f"DOM clobbering fallback pattern ({clob_m.group(0).strip()})", "xss",
                      Severity.LOW.value, Confidence.LOW.value, ev,
                      "Global property fallback in inline script may be shadowed by HTML id/name attributes.",
                      fid="dom_xss_clobbering"))

    if PROTO_POLLUTION_RE.search(inline) and src_m:
        ev = build_xss_evidence(
            classification="potential_injection",
            methodology="dom_snapshot_prototype_pollution_surface",
            source=src_m.group(0),
            sink="object_merge_or_prototype_access",
            context="dom_javascript",
            defense=defense,
            false_positive_assessment="Merge/prototype access observed alongside URL/postMessage source.",
            remediation="Block `__proto__`, `constructor`, and `prototype` keys during query/JSON object merges (`Object.create(null)`).",
            extra={"url": url},
        )
        out.append(_f("Client-side prototype pollution surface near DOM source", "xss",
                      Severity.LOW.value, Confidence.LOW.value, ev,
                      "Verify recursive query/JSON parsers sanitize __proto__/constructor keys.",
                      fid="dom_xss_proto_pollution"))

    # 8) CSTI indicator in rendered DOM
    if NG_CSTI_RE.search(dom_text) and ("{{" in frag or "{{" in url):
        ev = build_xss_evidence(
            classification="potential_injection",
            methodology="dom_snapshot_csti_audit",
            source="url_or_fragment",
            sink="angularjs_template",
            context="angularjs_template",
            defense=defense,
            false_positive_assessment="AngularJS template directives present while URL/fragment contains `{{`.",
            remediation="Upgrade away from AngularJS 1.x or isolate user content with `ng-non-bindable`.",
            extra={"url": url},
        )
        out.append(_f("AngularJS CSTI surface with template delimiters in URL", "xss",
                      Severity.MEDIUM.value, Confidence.MEDIUM.value, ev,
                      "Verify whether URL/fragment template expressions evaluate inside ng-app.",
                      fid="dom_xss_csti"))

    # 9) Script gadgets, importmap/base-uri hijack & SSR hydration unescaped data
    if SCRIPT_GADGET_RE.search(inline) and sink_m:
        ev = build_xss_evidence(
            classification="confirmed_unsafe_flow",
            methodology="dom_snapshot_script_gadget_audit",
            source="DOM data-* attribute",
            sink=sink_m.group(0),
            context="dom_script_gadget",
            defense=defense,
            false_positive_assessment="Script reads `data-*` attribute alongside a DOM sink (CSP/Trusted-Types script gadget surface).",
            remediation="Sanitize attribute-derived strings before passing to HTML/eval sinks.",
            extra={"url": url},
        )
        out.append(_f("DOM script-gadget pattern (data-* -> sink) in inline script", "xss",
                      Severity.MEDIUM.value, Confidence.LOW.value, ev,
                      "HTML injection into data-* attributes may reach an execution sink even under strict CSP.",
                      fid="dom_xss_script_gadget"))

    gadgets = analyze_html_script_gadgets(dom_text, defense)
    if gadgets["base_uri_hijack_risk"]:
        ev = build_xss_evidence(
            classification="potential_injection",
            methodology="dom_snapshot_base_uri_audit",
            source="meta_csp_missing_base_uri",
            sink="relative_script_src",
            context="csp_policy",
            defense=defense,
            false_positive_assessment="Meta CSP lacks `base-uri` while page loads relative `<script src>` paths.",
            remediation="Add `base-uri 'self'` or `base-uri 'none'` to Content-Security-Policy.",
            extra={"url": url},
        )
        out.append(_f("CSP missing base-uri with relative <script src> in DOM", "xss",
                      Severity.MEDIUM.value, Confidence.MEDIUM.value, ev,
                      "HTML injection of <base href> can hijack relative script loads when base-uri is omitted.",
                      fid="dom_xss_base_uri_risk"))

    ssr_blob = "\n".join(snapshot.get("ssr_hydration") or [])
    if SSR_HYDRATION_UNESCAPED_RE.search(dom_text) or SSR_HYDRATION_UNESCAPED_RE.search(ssr_blob):
        ev = build_xss_evidence(
            classification="potential_injection",
            methodology="dom_snapshot_ssr_hydration_audit",
            source="__NEXT_DATA__/__NUXT_DATA__",
            sink="ssr_json_script",
            context="ssr_json_script",
            defense=defense,
            false_positive_assessment="Unescaped '<' detected inside SSR hydration JSON script block.",
            remediation="Escape '<' and '>' as \\u003c / \\u003e in serialized SSR JSON props.",
            extra={"url": url},
        )
        out.append(_f("Unescaped '<' inside SSR hydration JSON script block", "xss",
                      Severity.MEDIUM.value, Confidence.MEDIUM.value, ev,
                      "SSR hydration state contains raw '<' which risks </script> breakout.",
                      fid="dom_xss_ssr_hydration"))

    # 10) Client-Side Path Traversal (CSPT) sinks inside captured inline DOM scripts
    if inline:
        try:
            from recon.js_analyze import CSPT_CONCAT_SINK_RE, CSPT_TEMPLATE_SINK_RE
            for pat in (CSPT_TEMPLATE_SINK_RE, CSPT_CONCAT_SINK_RE):
                m_cspt = pat.search(inline)
                if m_cspt and "encodeURIComponent(" not in m_cspt.group(0):
                    out.append(_f(
                        f"Client-Side Path Traversal (CSPT) sink in inline script (`{m_cspt.group('sink')}`)",
                        "cspt",
                        Severity.MEDIUM.value,
                        Confidence.MEDIUM.value,
                        {"sink": m_cspt.group("sink"), "snippet": m_cspt.group(0)[:140], "url": url, "where": "inline_script"},
                        "Inline JS constructs client HTTP request URL dynamically without `encodeURIComponent`; check for `..%2f` / CSPT2CSRF / Cache Deception.",
                        fid="dom_cspt_fetch_sink",
                    ))
                    break
        except Exception:
            pass

    return out
