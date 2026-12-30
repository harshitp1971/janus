"""XSS context parser, sanitization profiler, CSP/Trusted-Types correlator, and evidence builder.

Pure analysis helpers (zero network I/O) shared across passive/active/DOM XSS detectors.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from core.models import Confidence, Severity

URL_ATTRS = {
    "href", "src", "action", "formaction", "data", "poster",
    "xlink:href", "cite", "background", "codebase", "longdesc",
}
RAW_TEXT_TAGS = {"textarea", "title", "noscript", "xmp", "plaintext"}
FOREIGN_NS_TAGS = {"svg", "math"}
CDN_GADGET_HINTS = (
    "ajax.googleapis.com",
    "cdnjs.cloudflare.com",
    "cdn.jsdelivr.net",
    "unpkg.com",
    "code.jquery.com",
)
_META_CSP_RE = re.compile(
    r"""<meta[^>]+http-equiv\s*=\s*["']?Content-Security-Policy["']?[^>]+content\s*=\s*["']([^"']+)["']""",
    re.I,
)
_META_CHARSET_RE = re.compile(r"""<meta[^>]+charset\s*=\s*["']?[a-z0-9_-]+""", re.I)
_CT_CHARSET_RE = re.compile(r"""charset\s*=\s*["']?[a-z0-9_-]+""", re.I)
_REL_SCRIPT_SRC_RE = re.compile(r"""<script\b[^>]*\bsrc\s*=\s*["'](?!(?:https?:)?//|data:|blob:)([^"']+)["']""", re.I)
_IMPORTMAP_RE = re.compile(r"""<script\b[^>]*\btype\s*=\s*["']importmap["']""", re.I)
_ES_MODULE_RE = re.compile(r"""<script\b[^>]*\btype\s*=\s*["']module["']""", re.I)
_SSR_JSON_ATTR_RE = re.compile(r"""(?:type\s*=\s*["']application/(?:ld\+)?json["']|id\s*=\s*["']__(?:NEXT_DATA|NUXT_DATA)__["'])""", re.I)
_DOWNSTREAM_SECRET_RE = re.compile(r"""(?i)(?:\bcsrf\b|\bnonce\s*=|<form\b|\btoken\b)""")
_SET_COOKIE_RE = re.compile(r"^\s*([^=;\s]+)\s*=", re.I)
_META_CHARS = "<>\"'`/()=:;{}$\\"


@dataclass
class ReflectionContext:
    """Exact parser/lexical location of a reflected marker."""
    context: str
    tag: str = ""
    attribute: str = ""
    quote: str = ""
    at_start: bool = False
    in_foreign_namespace: bool = False
    snippet: str = ""


@dataclass
class DefenseProfile:
    """Security headers & CSP/Trusted-Types posture for a response."""
    has_csp: bool = False
    csp_raw: str = ""
    csp_report_only: bool = False
    has_meta_csp: bool = False
    unsafe_inline: bool = False
    unsafe_eval: bool = False
    wildcard_script: bool = False
    missing_base_uri: bool = False
    missing_object_src: bool = False
    trusted_types_enforced: bool = False
    trusted_types_report_only: bool = False
    cdn_gadget_hosts: list[str] = field(default_factory=list)
    nosniff: bool = False
    has_explicit_charset: bool = True
    content_type: str = ""
    non_httponly_cookies: list[str] = field(default_factory=list)
    csp_weaknesses: list[str] = field(default_factory=list)
    mitigated_inline_script: bool = False

    def to_summary(self) -> dict[str, Any]:
        return {
            "has_csp": self.has_csp,
            "csp_report_only": self.csp_report_only,
            "has_meta_csp": self.has_meta_csp,
            "unsafe_inline": self.unsafe_inline,
            "unsafe_eval": self.unsafe_eval,
            "wildcard_script": self.wildcard_script,
            "missing_base_uri": self.missing_base_uri,
            "missing_object_src": self.missing_object_src,
            "trusted_types_enforced": self.trusted_types_enforced,
            "trusted_types_report_only": self.trusted_types_report_only,
            "cdn_gadget_hosts": self.cdn_gadget_hosts,
            "nosniff": self.nosniff,
            "has_explicit_charset": self.has_explicit_charset,
            "csp_weaknesses": self.csp_weaknesses,
            "mitigated_inline_script": self.mitigated_inline_script,
            "non_httponly_cookies": self.non_httponly_cookies,
        }


@dataclass
class SurvivalProfile:
    """Which meta-characters survived unencoded vs how they were transformed."""
    raw_present: bool
    surviving_chars: list[str] = field(default_factory=list)
    encoded_forms: dict[str, list[str]] = field(default_factory=dict)
    sanitization_behavior: str = "unencoded"


@dataclass
class BreakoutAssessment:
    """Risk verdict derived from ReflectionContext + SurvivalProfile + DefenseProfile."""
    classification: str
    severity: str
    confidence: str
    breakout_possible: bool
    false_positive_assessment: str
    remediation: str


def _hdr_map(headers: dict[str, str] | None) -> dict[str, str]:
    return {k.lower(): v for k, v in (headers or {}).items()}


def _is_html_mime(content_type: str) -> bool:
    ct = (content_type or "").lower()
    if not ct:
        return True
    return any(tok in ct for tok in ("text/html", "application/xhtml+xml", "image/svg+xml", "text/xml", "application/xml"))


def _is_xml_svg_mime(content_type: str) -> bool:
    ct = (content_type or "").lower()
    return any(tok in ct for tok in ("image/svg+xml", "text/xml", "application/xml"))


def _scan_js_state(script_chunk: str) -> str:
    """Determine lexical JS state at the end of `script_chunk`."""
    state = "code"
    escape = False
    i = 0
    n = len(script_chunk)
    while i < n:
        ch = script_chunk[i]
        nxt = script_chunk[i + 1] if i + 1 < n else ""
        if state == "code":
            if ch == "/" and nxt == "/":
                state = "line_comment"
                i += 2
                continue
            if ch == "/" and nxt == "*":
                state = "block_comment"
                i += 2
                continue
            if ch == "'":
                state = "single"
            elif ch == '"':
                state = "double"
            elif ch == "`":
                state = "template"
        elif state == "line_comment":
            if ch in ("\n", "\r"):
                state = "code"
        elif state == "block_comment":
            if ch == "*" and nxt == "/":
                state = "code"
                i += 2
                continue
        elif state in ("single", "double", "template"):
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif (state == "single" and ch == "'") or (state == "double" and ch == '"') or (state == "template" and ch == "`"):
                state = "code"
        i += 1
    return {
        "single": "script_string_single",
        "double": "script_string_double",
        "template": "script_template_literal",
    }.get(state, "script_code")


def analyze_reflection(
    body: str,
    marker: str,
    content_type: str = "",
    *,
    offset: int | None = None,
) -> ReflectionContext:
    """Classify the exact HTML/SVG/attribute/JS/CSS/URL context where `marker` reflects."""
    if not body or not marker:
        return ReflectionContext(context="unknown")
    idx = offset if offset is not None else body.find(marker)
    if idx < 0 or idx >= len(body):
        return ReflectionContext(context="unknown")

    snippet = body[max(0, idx - 60): min(len(body), idx + len(marker) + 60)].strip()
    if content_type and "css" in content_type.lower():
        return ReflectionContext(context="css_stylesheet", snippet=snippet)
    if content_type and not _is_html_mime(content_type):
        return ReflectionContext(context="non_html_mime", snippet=snippet)

    xml_mime = _is_xml_svg_mime(content_type)
    window_start = max(0, idx - 32768)
    prefix = body[window_start:idx]

    in_comment = False
    in_tag = False
    is_closing_tag = False
    tag_phase = "name"  # name | ws | attr_name | eq | attr_val
    cur_tag = ""
    cur_attr = ""
    attr_quote = ""
    attr_val_len = 0
    tag_stack: list[str] = []
    tag_open_pos = -1
    script_open_tag = ""
    script_start = -1
    style_start = -1

    i = 0
    n = len(prefix)
    while i < n:
        ch = prefix[i]
        if in_comment:
            if prefix.startswith("-->", i):
                in_comment = False
                i += 3
                continue
            i += 1
            continue

        if tag_stack and tag_stack[-1] == "script":
            close_m = re.match(r"</script\b[^>]*>", prefix[i:], re.I)
            if close_m:
                tag_stack.pop()
                script_start = -1
                i += close_m.end()
                continue
            i += 1
            continue

        if tag_stack and tag_stack[-1] == "style":
            close_m = re.match(r"</style\b[^>]*>", prefix[i:], re.I)
            if close_m:
                tag_stack.pop()
                style_start = -1
                i += close_m.end()
                continue
            i += 1
            continue

        if tag_stack and tag_stack[-1] in RAW_TEXT_TAGS:
            end_tag = f"</{tag_stack[-1]}"
            if prefix[i:i + len(end_tag)].lower() == end_tag:
                gt = prefix.find(">", i)
                if gt != -1:
                    tag_stack.pop()
                    i = gt + 1
                    continue
            i += 1
            continue

        if not in_tag:
            if prefix.startswith("<!--", i):
                in_comment = True
                i += 4
                continue
            if ch == "<" and i + 1 < n and (prefix[i + 1].isalpha() or prefix[i + 1] in ("/", "!")):
                in_tag = True
                tag_open_pos = i
                is_closing_tag = prefix[i + 1] == "/"
                tag_phase = "name"
                cur_tag = ""
                cur_attr = ""
                attr_quote = ""
                attr_val_len = 0
                i += 2 if is_closing_tag else 1
                continue
            i += 1
            continue

        # Inside <tag ...>
        if tag_phase == "name":
            if ch.isalnum() or ch in ("-", "_", ":"):
                cur_tag += ch.lower()
            elif ch == ">":
                if not is_closing_tag and cur_tag in ("script", "style", *RAW_TEXT_TAGS, *FOREIGN_NS_TAGS):
                    tag_stack.append(cur_tag)
                    if cur_tag == "script":
                        script_start = i + 1
                        script_open_tag = prefix[max(0, tag_open_pos): i + 1]
                    elif cur_tag == "style":
                        style_start = i + 1
                elif is_closing_tag and cur_tag in tag_stack:
                    while tag_stack and tag_stack.pop() != cur_tag:
                        pass
                in_tag = False
            elif ch.isspace():
                tag_phase = "ws"
            elif ch == "/" and i + 1 < n and prefix[i + 1] == ">":
                in_tag = False
                i += 2
                continue
        elif tag_phase == "ws":
            if ch == ">":
                if not is_closing_tag and not prefix[:i].rstrip().endswith("/") and cur_tag in ("script", "style", *RAW_TEXT_TAGS, *FOREIGN_NS_TAGS):
                    tag_stack.append(cur_tag)
                    if cur_tag == "script":
                        script_start = i + 1
                        script_open_tag = prefix[max(0, tag_open_pos): i + 1]
                    elif cur_tag == "style":
                        style_start = i + 1
                elif is_closing_tag and cur_tag in tag_stack:
                    while tag_stack and tag_stack.pop() != cur_tag:
                        pass
                in_tag = False
            elif not ch.isspace() and ch != "/":
                tag_phase = "attr_name"
                cur_attr = ch.lower()
                attr_val_len = 0
        elif tag_phase == "attr_name":
            if ch.isalnum() or ch in ("-", "_", ":"):
                cur_attr += ch.lower()
            elif ch == "=":
                tag_phase = "eq"
            elif ch.isspace():
                tag_phase = "ws"
            elif ch == ">":
                in_tag = False
        elif tag_phase == "eq":
            if ch in ('"', "'"):
                attr_quote = ch
                tag_phase = "attr_val"
                attr_val_len = 0
            elif ch == ">":
                in_tag = False
            elif not ch.isspace():
                attr_quote = ""
                tag_phase = "attr_val"
                attr_val_len = 1
        elif tag_phase == "attr_val":
            if attr_quote:
                if ch == attr_quote:
                    tag_phase = "ws"
                    cur_attr = ""
                    attr_quote = ""
                else:
                    attr_val_len += 1
            else:
                if ch.isspace():
                    tag_phase = "ws"
                    cur_attr = ""
                elif ch == ">":
                    in_tag = False
                else:
                    attr_val_len += 1
        i += 1

    in_foreign = xml_mime or any(t in FOREIGN_NS_TAGS for t in tag_stack)

    if in_comment:
        return ReflectionContext(context="html_comment", in_foreign_namespace=in_foreign, snippet=snippet)

    if tag_stack and tag_stack[-1] == "script":
        if _SSR_JSON_ATTR_RE.search(script_open_tag):
            return ReflectionContext(context="ssr_json_script", tag="script", attribute=script_open_tag[:80], snippet=snippet)
        js_chunk = prefix[max(0, script_start):]
        ctx = _scan_js_state(js_chunk)
        return ReflectionContext(context=ctx, tag="script", snippet=snippet)

    if tag_stack and tag_stack[-1] == "style":
        return ReflectionContext(context="style_block", tag="style", snippet=snippet)

    if tag_stack and tag_stack[-1] in RAW_TEXT_TAGS:
        return ReflectionContext(context="html_raw_text", tag=tag_stack[-1], snippet=snippet)

    if in_tag:
        if tag_phase in ("attr_val", "eq") and cur_attr:
            at_start = attr_val_len == 0
            if cur_attr.startswith("on"):
                return ReflectionContext(
                    context="event_handler_attribute", tag=cur_tag, attribute=cur_attr,
                    quote=attr_quote, at_start=at_start, in_foreign_namespace=in_foreign, snippet=snippet,
                )
            if cur_attr == "srcdoc":
                return ReflectionContext(
                    context="srcdoc_attribute", tag=cur_tag, attribute=cur_attr,
                    quote=attr_quote, at_start=at_start, in_foreign_namespace=in_foreign, snippet=snippet,
                )
            if cur_attr == "style":
                return ReflectionContext(
                    context="style_attribute", tag=cur_tag, attribute=cur_attr,
                    quote=attr_quote, at_start=at_start, in_foreign_namespace=in_foreign, snippet=snippet,
                )
            if cur_attr in URL_ATTRS:
                return ReflectionContext(
                    context="url_attribute", tag=cur_tag, attribute=cur_attr,
                    quote=attr_quote, at_start=at_start, in_foreign_namespace=in_foreign, snippet=snippet,
                )
            if attr_quote == '"':
                ctx = "html_attribute_double"
            elif attr_quote == "'":
                ctx = "html_attribute_single"
            else:
                ctx = "html_attribute_unquoted"
            return ReflectionContext(
                context=ctx, tag=cur_tag, attribute=cur_attr,
                quote=attr_quote, at_start=at_start, in_foreign_namespace=in_foreign, snippet=snippet,
            )
        return ReflectionContext(
            context="html_attribute_unquoted", tag=cur_tag, attribute=cur_attr,
            in_foreign_namespace=in_foreign, snippet=snippet,
        )

    if in_foreign:
        return ReflectionContext(context="svg_xml", tag=tag_stack[-1] if tag_stack else "svg",
                                 in_foreign_namespace=True, snippet=snippet)

    return ReflectionContext(context="html_body", snippet=snippet)


_ENCODED_SEQ_RE = re.compile(
    r"(?:&quot;|&#34;|&#x0*22;|&apos;|&#39;|&#x0*27;|&lt;|&#60;|&#x0*3c;|"
    r"&gt;|&#62;|&#x0*3e;|%3[ce]|%22|%27|%60|\\u003[ce]|\\x3[ce]|\\['\"\\<>`])",
    re.I,
)


def _clip_template_tail(tail: str, rctx: ReflectionContext | None) -> str:
    """Trim surrounding page-template closing syntax when no explicit canary suffix exists."""
    if rctx is None:
        return tail
    ctx = rctx.context
    if ctx == "html_attribute_double":
        m = re.search(r'"(?=\s+[a-zA-Z_:-]+\s*=|\s*/?>|\s*$)', tail)
        if m:
            return tail[:m.start()]
    elif ctx == "html_attribute_single":
        m = re.search(r"'(?=\s+[a-zA-Z_:-]+\s*=|\s*/?>|\s*$)", tail)
        if m:
            return tail[:m.start()]
    elif ctx == "html_body":
        m = re.search(r"</[a-zA-Z]", tail)
        if m:
            return tail[:m.start()]
    elif ctx in ("script_string_single", "script_string_double", "script_template_literal", "ssr_json_script"):
        m = re.search(r"</script\b", tail, re.I)
        if m:
            tail = tail[:m.start()]
        q = "'" if ctx == "script_string_single" else ("`" if ctx == "script_template_literal" else '"')
        qm = re.search(rf"(?<!\\){re.escape(q)}(?=\s*[;,\)\n\r}}]|$)", tail)
        if qm:
            return tail[:qm.start()]
    return tail


def find_all_reflection_offsets(body: str, marker: str, limit: int = 25) -> list[int]:
    """Return byte/char offsets for every occurrence of `marker` in `body`."""
    if not body or not marker:
        return []
    offsets: list[int] = []
    start = 0
    step = max(1, len(marker))
    while len(offsets) < limit:
        pos = body.find(marker, start)
        if pos < 0:
            break
        offsets.append(pos)
        start = pos + step
    return offsets


def classify_char_survival(
    body: str,
    prefix: str,
    probe: str,
    *,
    suffix: str = "",
    rctx: ReflectionContext | None = None,
    offset: int | None = None,
) -> SurvivalProfile:
    """Measure which XSS meta-characters survived unencoded vs encoded/stripped."""
    if not body or not prefix:
        return SurvivalProfile(raw_present=False, sanitization_behavior="not_reflected")
    idx = offset if offset is not None else body.find(prefix)
    if idx < 0:
        return SurvivalProfile(raw_present=False, sanitization_behavior="not_reflected")
    if body.startswith(probe, idx):
        chars = [ch for ch in _META_CHARS if ch in probe]
        return SurvivalProfile(raw_present=True, surviving_chars=chars, sanitization_behavior="unencoded")
    if offset is None and probe in body:
        chars = [ch for ch in _META_CHARS if ch in probe]
        return SurvivalProfile(raw_present=True, surviving_chars=chars, sanitization_behavior="unencoded")

    after = body[idx + len(prefix):]
    if suffix and suffix in after[:96]:
        tail = after[: after.index(suffix)]
    else:
        tail = _clip_template_tail(after[:48], rctx)

    encoded: dict[str, list[str]] = {}
    html_ent = [tok for tok in ("&lt;", "&gt;", "&quot;", "&#34;", "&#x22;", "&#39;", "&#x27;", "&apos;", "&#x3c;", "&#x3e;") if tok in tail.lower()]
    if html_ent:
        encoded["html_entity"] = html_ent
    url_ent = [tok for tok in ("%3c", "%3e", "%22", "%27", "%60") if tok in tail.lower()]
    if url_ent:
        encoded["url_encoded"] = url_ent
    js_esc = [tok for tok in ("\\'", '\\"', "\\<", "\\>", "\\`", "\\u003c", "\\u003e", "\\x3c") if tok in tail.lower()]
    if js_esc:
        encoded["js_escaped"] = js_esc

    # Mask encoded/escaped sequences so '&quot;' or '\'' does not match raw '"' / '''
    raw_scan = _ENCODED_SEQ_RE.sub(" ", tail)
    probe_meta = [ch for ch in probe if ch in _META_CHARS]
    surviving = [ch for ch in probe_meta if ch in raw_scan]

    if surviving:
        behavior = "partial_unencoded"
    elif "html_entity" in encoded:
        behavior = "html_entity_encoded"
    elif "js_escaped" in encoded:
        behavior = "js_escaped"
    elif "url_encoded" in encoded:
        behavior = "url_encoded"
    else:
        behavior = "stripped_or_alnum_only"

    return SurvivalProfile(
        raw_present=False,
        surviving_chars=surviving,
        encoded_forms=encoded,
        sanitization_behavior=behavior,
    )


def _parse_csp_directives(csp: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in (csp or "").split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        directives[tokens[0].lower()] = tokens[1:]
    return directives


def analyze_xss_defenses(headers: dict[str, str] | None, body: str = "") -> DefenseProfile:
    """Inspect CSP, Report-Only CSP, meta CSP, Trusted Types, nosniff, and cookies."""
    rh = _hdr_map(headers)
    ct = rh.get("content-type", "").lower()
    nosniff = "nosniff" in rh.get("x-content-type-options", "").lower()
    has_explicit_charset = bool(_CT_CHARSET_RE.search(ct) or (body and _META_CHARSET_RE.search(body[:4096])))

    csp_hdr = rh.get("content-security-policy", "").strip()
    csp_ro = rh.get("content-security-policy-report-only", "").strip()
    meta_csp = ""
    if body:
        m = _META_CSP_RE.search(body[:20000])
        if m:
            meta_csp = m.group(1).strip()

    effective_csp = csp_hdr or meta_csp
    has_csp = bool(effective_csp)
    report_only_only = bool(not effective_csp and csp_ro)
    directives = _parse_csp_directives(effective_csp or csp_ro)

    script_src = directives.get("script-src") or directives.get("default-src") or []
    script_joined = " ".join(s.lower() for s in script_src)

    unsafe_inline = "'unsafe-inline'" in script_joined
    unsafe_eval = "'unsafe-eval'" in script_joined
    wildcard = any(tok in ("*", "http:", "https:", "data:") for tok in script_src)
    missing_base = bool(directives) and "base-uri" not in directives
    missing_obj = bool(directives) and "object-src" not in directives and "default-src" not in directives
    tt_tokens = [t.lower() for t in directives.get("require-trusted-types-for", [])]
    tt_enforced = bool(effective_csp) and "'script'" in tt_tokens
    tt_ro = bool(csp_ro) and "'script'" in [t.lower() for t in _parse_csp_directives(csp_ro).get("require-trusted-types-for", [])]

    cdn_hosts = [h for h in CDN_GADGET_HINTS if h in script_joined]

    weaknesses: list[str] = []
    if not has_csp and not csp_ro:
        weaknesses.append("missing_csp")
    elif report_only_only:
        weaknesses.append("csp_report_only_not_enforced")
    if unsafe_inline:
        weaknesses.append("unsafe_inline")
    if unsafe_eval:
        weaknesses.append("unsafe_eval")
    if wildcard:
        weaknesses.append("wildcard_or_broad_scheme_script_src")
    if missing_base:
        weaknesses.append("missing_base_uri")
    if missing_obj:
        weaknesses.append("missing_object_src")
    if cdn_hosts:
        weaknesses.append(f"cdn_allowlist_review:{','.join(cdn_hosts)}")
    if not tt_enforced:
        weaknesses.append("missing_trusted_types")

    non_httponly: list[str] = []
    for k, v in (headers or {}).items():
        if k.lower() == "set-cookie" and "httponly" not in v.lower():
            cm = _SET_COOKIE_RE.match(v)
            if cm:
                non_httponly.append(cm.group(1))

    mitigated = bool(
        has_csp
        and not report_only_only
        and bool(script_src)
        and not unsafe_inline
        and not wildcard
        and not cdn_hosts
    )

    return DefenseProfile(
        has_csp=has_csp,
        csp_raw=(effective_csp or csp_ro)[:300],
        csp_report_only=report_only_only,
        has_meta_csp=bool(meta_csp),
        unsafe_inline=unsafe_inline,
        unsafe_eval=unsafe_eval,
        wildcard_script=wildcard,
        missing_base_uri=missing_base,
        missing_object_src=missing_obj,
        trusted_types_enforced=tt_enforced,
        trusted_types_report_only=tt_ro,
        cdn_gadget_hosts=cdn_hosts,
        nosniff=nosniff,
        has_explicit_charset=has_explicit_charset,
        content_type=ct,
        non_httponly_cookies=non_httponly,
        csp_weaknesses=weaknesses,
        mitigated_inline_script=mitigated,
    )


def _remediation_for(ctx_name: str) -> str:
    if ctx_name == "ssr_json_script":
        return "Escape '<', '>', and '/' as Unicode sequences (\\u003c, \\u003e) when serializing SSR JSON inside <script> tags (e.g., Next.js __NEXT_DATA__)."
    if ctx_name.startswith("script_"):
        return "Avoid interpolating user data directly into <script> blocks; serialize via safe JSON data attributes (`<script type='application/json'>` or `JSON.parse`) and enforce nonce-based CSP."
    if ctx_name == "url_attribute":
        return "Validate URL schemes against an explicit allowlist (`https:`, `http:`, relative paths) before placing user input in href/src/action attributes."
    if ctx_name in ("event_handler_attribute", "srcdoc_attribute"):
        return "Never interpolate untrusted input into inline event handlers or iframe srcdoc; attach event listeners via JS and enforce strict CSP + Trusted Types."
    if ctx_name == "non_html_mime":
        return "Set explicit Content-Type (e.g., application/json; charset=utf-8) and `X-Content-Type-Options: nosniff` on API/non-HTML responses."
    if ctx_name in ("css_stylesheet", "style_block", "style_attribute"):
        return (
            "Never interpolate unvalidated user input into CSS stylesheets, `<style>` blocks, `style` attributes, "
            "or LESS/Sass compiler sources; allowlist safe tokens/hex colors strictly (`^#[0-9a-fA-F]{3,6}$`) and "
            "disable `@import` filesystem/network access in CSS preprocessors."
        )
    return "Apply context-aware output encoding (HTML entity encoding for body/attributes), enforce strict nonce-based CSP without `unsafe-inline`, and adopt Trusted Types for DOM sinks."


def assess_breakout(ctx: ReflectionContext, survival: SurvivalProfile, defense: DefenseProfile) -> BreakoutAssessment:
    """Determine if surviving meta-characters can actually break out of `ctx.context`."""
    c = ctx.context
    chars = set(survival.surviving_chars)
    breakout = False
    sev = Severity.LOW.value
    conf = Confidence.LOW.value
    fp_note = ""

    if c in ("script_code", "event_handler_attribute"):
        breakout = True
        sev = Severity.HIGH.value
        conf = Confidence.HIGH.value
        fp_note = f"Input lands directly in executable JS context ({c})."
    elif c in ("html_body", "svg_xml", "srcdoc_attribute"):
        if "<" in chars and ">" in chars:
            breakout = True
            sev, conf = Severity.HIGH.value, Confidence.HIGH.value
            fp_note = f"Angle brackets <> survived unencoded inside {c}."
        elif "<" in chars:
            breakout = True
            sev, conf = Severity.MEDIUM.value, Confidence.MEDIUM.value
            fp_note = f"Opening '<' survived unencoded inside {c}; partial tag / dangling markup injection possible."
        else:
            fp_note = f"Angle brackets were encoded/stripped ({survival.sanitization_behavior}); tag injection blocked."
    elif c == "ssr_json_script":
        if {"<", ">"} <= chars or {"<", "/", ">"} <= chars:
            breakout = True
            sev, conf = Severity.HIGH.value, Confidence.HIGH.value
            fp_note = "Unencoded '<' and '>' inside SSR JSON <script> block allows '</script>' tag breakout even if JSON quotes are escaped."
        else:
            fp_note = "Angle brackets inside SSR JSON <script> block are escaped/blocked."
    elif c == "html_raw_text":
        if {"<", "/", ">"} <= chars:
            breakout = True
            sev, conf = Severity.HIGH.value, Confidence.MEDIUM.value
            fp_note = f"Closing tag characters '</>' survived inside <{ctx.tag or 'raw'}>."
        else:
            fp_note = "Closing tag sequence blocked inside raw-text element."
    elif c == "html_comment":
        if ">" in chars:
            breakout = True
            sev, conf = Severity.MEDIUM.value, Confidence.MEDIUM.value
            fp_note = "'>' survived inside HTML comment; comment breakout possible if '--' is permitted."
        else:
            fp_note = "Comment breakout blocked because '>' did not survive."
    elif c == "html_attribute_double":
        if '"' in chars:
            breakout = True
            sev, conf = Severity.HIGH.value, Confidence.HIGH.value
            fp_note = 'Double quote (") survived inside double-quoted attribute.'
        else:
            fp_note = 'Double quote (") was encoded/stripped; attribute breakout blocked despite other chars.'
    elif c == "html_attribute_single":
        if "'" in chars:
            breakout = True
            sev, conf = Severity.HIGH.value, Confidence.HIGH.value
            fp_note = "Single quote (') survived inside single-quoted attribute."
        else:
            fp_note = "Single quote (') was encoded/stripped; attribute breakout blocked."
    elif c == "html_attribute_unquoted":
        if any(ch in chars for ch in ('"', "'", ">", "=", "/")) or survival.raw_present:
            breakout = True
            sev, conf = Severity.MEDIUM.value, Confidence.MEDIUM.value
            fp_note = "Unquoted attribute allows space/delimiter breakout without quotes."
    elif c == "url_attribute":
        if ctx.at_start:
            breakout = True
            sev, conf = Severity.HIGH.value, Confidence.MEDIUM.value
            fp_note = f"Input controls start of URL attribute ({ctx.attribute}); verify URI scheme allowlist."
        elif (ctx.quote and ctx.quote in chars) or (not ctx.quote and ">" in chars):
            breakout = True
            sev, conf = Severity.HIGH.value, Confidence.HIGH.value
            fp_note = f"Quote delimiter survived inside URL attribute ({ctx.attribute})."
        else:
            fp_note = "Input is mid-URL and attribute delimiter is encoded."
    elif c == "script_string_single":
        if "'" in chars or {"<", "/", ">"} <= chars or "\\" in chars:
            breakout = True
            sev, conf = Severity.HIGH.value, Confidence.HIGH.value
            fp_note = "Single-quote, backslash, or '</script>' breakout characters survived in JS string."
        else:
            fp_note = "JS single-quoted string delimiters appear escaped/encoded."
    elif c == "script_string_double":
        if '"' in chars or {"<", "/", ">"} <= chars or "\\" in chars:
            breakout = True
            sev, conf = Severity.HIGH.value, Confidence.HIGH.value
            fp_note = "Double-quote, backslash, or '</script>' breakout characters survived in JS string."
        else:
            fp_note = "JS double-quoted string delimiters appear escaped/encoded."
    elif c == "script_template_literal":
        if "`" in chars or {"$", "{"} <= chars or {"<", "/", ">"} <= chars:
            breakout = True
            sev, conf = Severity.HIGH.value, Confidence.HIGH.value
            fp_note = "Backtick (`), template interpolation (${), or '</script>' survived in JS template literal."
        else:
            fp_note = "Template literal breakout delimiters appear escaped/encoded."
    elif c in ("style_block", "style_attribute", "css_stylesheet"):
        has_tag_breakout = c != "css_stylesheet" and ({"<", "/", ">"} <= chars or (ctx.quote and ctx.quote in chars))
        has_css_syntax = (";" in chars and ":" in chars) or "}" in chars
        if has_tag_breakout:
            breakout = True
            sev, conf = Severity.MEDIUM.value, Confidence.MEDIUM.value
            fp_note = f"Style/HTML breakout characters survived in {c}."
        elif has_css_syntax:
            breakout = True
            sev = Severity.MEDIUM.value if c == "style_attribute" else Severity.HIGH.value
            conf = Confidence.MEDIUM.value
            fp_note = f"CSS declaration/selector syntax (`;`, `:`, `}}`) survived unencoded in {c}."
        else:
            fp_note = "Style block breakout blocked."
    elif c == "non_html_mime":
        if not defense.nosniff and {"<", ">"} <= chars:
            breakout = True
            sev, conf = Severity.MEDIUM.value, Confidence.MEDIUM.value
            fp_note = f"Unencoded <> reflected in {defense.content_type or 'missing Content-Type'} without nosniff."
        else:
            fp_note = "Non-HTML MIME response protected by Content-Type / nosniff or encoded output."

    if breakout and defense.mitigated_inline_script and sev == Severity.HIGH.value:
        sev = Severity.MEDIUM.value
        fp_note += " Mitigating factor: strict non-inline CSP observed (verify script-src gadgets/DOM sinks)."

    classification = "potential_injection" if breakout else "potential_reflection"
    return BreakoutAssessment(
        classification=classification,
        severity=sev,
        confidence=conf,
        breakout_possible=breakout,
        false_positive_assessment=fp_note,
        remediation=_remediation_for(c),
    )


_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_CONF_RANK = {"high": 3, "medium": 2, "low": 1}
_CSP_NONCE_RE = re.compile(r"['\"]?nonce-([A-Za-z0-9+/=_-]{6,})['\"]?", re.I)


def evaluate_best_reflection(
    body: str,
    prefix: str,
    probe: str,
    defense: DefenseProfile,
    *,
    content_type: str = "",
    suffix: str = "",
) -> tuple[ReflectionContext, SurvivalProfile, BreakoutAssessment, dict[str, Any]]:
    """Evaluate every occurrence of `prefix` in `body` and pick the riskiest context."""
    offsets = find_all_reflection_offsets(body, prefix, limit=25)
    if not offsets:
        rctx = ReflectionContext(context="unknown")
        surv = SurvivalProfile(raw_present=False, sanitization_behavior="not_reflected")
        brk = assess_breakout(rctx, surv, defense)
        return rctx, surv, brk, {"reflection_count": 0, "all_contexts": []}

    best: tuple[tuple[int, int, int, int], ReflectionContext, SurvivalProfile, BreakoutAssessment] | None = None
    contexts_seen: list[str] = []
    for off in offsets:
        rctx = analyze_reflection(body, prefix, content_type=content_type, offset=off)
        surv = classify_char_survival(body, prefix, probe, suffix=suffix, rctx=rctx, offset=off)
        brk = assess_breakout(rctx, surv, defense)
        if rctx.context not in contexts_seen:
            contexts_seen.append(rctx.context)
        score = (
            1 if brk.breakout_possible else 0,
            _SEV_RANK.get(brk.severity, 0),
            _CONF_RANK.get(brk.confidence, 0),
            1 if surv.raw_present else 0,
        )
        if best is None or score > best[0]:
            best = (score, rctx, surv, brk)

    assert best is not None
    _, best_rctx, best_surv, best_brk = best
    meta = {"reflection_count": len(offsets), "all_contexts": contexts_seen}
    return best_rctx, best_surv, best_brk, meta


def extract_csp_nonces(headers: dict[str, str] | None, body: str = "") -> list[str]:
    """Extract CSP script/style nonce values from headers and <meta> CSP."""
    rh = _hdr_map(headers)
    blobs = [rh.get("content-security-policy", ""), rh.get("content-security-policy-report-only", "")]
    if body:
        m = _META_CSP_RE.search(body[:20000])
        if m:
            blobs.append(m.group(1))
    nonces: list[str] = []
    for blob in blobs:
        for val in _CSP_NONCE_RE.findall(blob or ""):
            if val not in nonces:
                nonces.append(val)
    return nonces


def analyze_html_script_gadgets(body: str, defense: DefenseProfile) -> dict[str, bool]:
    """Detect CSP base-uri hijack, importmap, ES module, and dangling-markup surfaces."""
    head = (body or "")[:30000]
    return {
        "has_relative_script_src": bool(_REL_SCRIPT_SRC_RE.search(head)),
        "has_import_map": bool(_IMPORTMAP_RE.search(head)),
        "has_es_module": bool(_ES_MODULE_RE.search(head)),
        "has_downstream_secrets": bool(_DOWNSTREAM_SECRET_RE.search(head)),
        "base_uri_hijack_risk": bool(defense.has_csp and defense.missing_base_uri and _REL_SCRIPT_SRC_RE.search(head)),
    }


def detect_mxss_differential(body: str, prefix: str, suffix: str = "") -> dict[str, Any]:
    """Inspect inert foreign-namespace probe (`<svg><style><ar-probe ...></style></svg>`)
    for sanitizer mutation/leakage differentials (non-executing structural check).
    """
    if not body or prefix not in body:
        return {"differential_detected": False, "reason": "not_reflected"}
    after = body.split(prefix, 1)[1]
    slice_txt = after[: after.index(suffix)] if (suffix and suffix in after[:200]) else after[:160]
    low = slice_txt.lower()
    has_probe_tag = "<ar-probe" in low
    has_svg = "<svg" in low
    has_style = "<style" in low
    style_closed = "</style>" in low

    # If the sanitizer stripped <svg> or </style> or re-emitted <ar-probe outside <style>,
    # that signals parser/re-serialization mutation across foreign namespaces.
    mutated = bool(has_probe_tag and (not has_svg or not has_style or (has_style and not style_closed) or low.find("<ar-probe") > low.find("</style>") > -1))
    return {
        "differential_detected": mutated,
        "probe_tag_survived": has_probe_tag,
        "svg_retained": has_svg,
        "style_retained": has_style,
        "snippet": slice_txt[:160],
    }


def build_xss_evidence(
    *,
    classification: str,
    methodology: str,
    param: str = "",
    source: str = "",
    sink: str = "",
    context: str = "",
    survival: SurvivalProfile | None = None,
    defense: DefenseProfile | None = None,
    browser_evidence: dict[str, Any] | None = None,
    false_positive_assessment: str = "",
    reproduction_steps: str = "",
    remediation: str = "",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Produce a standardized evidence payload across all XSS detection modes."""
    ev: dict[str, Any] = {
        "classification": classification,
        "methodology": methodology,
        "context": context or "unknown",
    }
    if param:
        ev["param"] = param
    if source:
        ev["source"] = source
    if sink:
        ev["sink"] = sink
    if survival is not None:
        ev["sanitization_behavior"] = survival.sanitization_behavior
        ev["surviving_chars"] = survival.surviving_chars
        if survival.encoded_forms:
            ev["encoded_forms"] = survival.encoded_forms
    if defense is not None:
        ev["csp_status"] = "report_only" if defense.csp_report_only else ("present" if defense.has_csp else "missing")
        ev["trusted_types"] = "enforced" if defense.trusted_types_enforced else (
            "report_only" if defense.trusted_types_report_only else "missing"
        )
        ev["defense_profile"] = defense.to_summary()
    if browser_evidence:
        ev["browser_evidence"] = browser_evidence
    if false_positive_assessment:
        ev["false_positive_assessment"] = false_positive_assessment
    if reproduction_steps:
        ev["reproduction_steps"] = reproduction_steps
    if remediation:
        ev["remediation"] = remediation
    if extra:
        ev.update(extra)
    return ev
