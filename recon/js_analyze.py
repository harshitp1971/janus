"""Deep JavaScript & SourceMap analyzer.

Extracts:
  - Absolute/relative API endpoints, WebSocket endpoints, and HTTP-method-aware routes.
  - Query parameters, JS router parameters, and JSON payload body keys.
  - Entropy-filtered vendor secrets (AWS, GitHub, Slack, Stripe, Google, JWTs, private keys)
    and cloud storage assets (S3, GCS, Azure Blob, Firebase).
  - GraphQL query/mutation/subscription operation names and variables.
  - SourceMap v3 (`sourceMappingURL` + optional `.js.map` probe) recovery and inspection.
  - DOM-XSS sources/sinks, postMessage checks, DOM clobbering, script gadgets, OAuth hints.
"""
from __future__ import annotations

import json
import math
import re
from typing import Any
from urllib.parse import urljoin, urlparse

from core.config import RunContext
from core.http import SafeClient
from core.models import FlowRecord

try:
    import jsbeautifier
    _BEAUTIFY = True
except Exception:
    _BEAUTIFY = False

ENDPOINT_RE = re.compile(r"""["'`](/[A-Za-z0-9_\-/.:]{2,}(?:\?[^"'`]*)?)["'`]""")
REL_API_RE = re.compile(r"""["'`]((?:api|v\d+|graphql|auth|oauth|admin)/[A-Za-z0-9_\-/.:{}$]{2,})["'`]""")
FULL_URL_RE = re.compile(r"""["'`]((?:https?|wss?)://[^"'`\s]+)["'`]""")
PARAM_RE = re.compile(r"""[?&]([A-Za-z0-9_]{2,})=""")
SEARCH_PARAM_GET_RE = re.compile(r"""(?:searchParams|URLSearchParams)\s*(?:\([^)]*\))?\.get\(\s*["']([A-Za-z0-9_\-]{2,})["']""")

METHOD_CALL_RE = re.compile(
    r"""(?is)(?:axios\.(get|post|put|patch|delete)|\.(get|post|put|patch|delete))\s*\(\s*[`"'']([^`"'\s]+)[`"'']"""
)
FETCH_OPT_RE = re.compile(
    r"""(?is)fetch\s*\(\s*[`"'']([^`"'\s]+)[`"'']\s*,\s*\{[^}]{0,220}?method\s*:\s*["'](GET|POST|PUT|PATCH|DELETE)["']"""
)
XHR_OPEN_RE = re.compile(
    r"""(?is)\.open\s*\(\s*["'](GET|POST|PUT|PATCH|DELETE)["']\s*,\s*[`"'']([^`"'\s]+)[`"'']"""
)
WS_URL_RE = re.compile(r"""["'`](wss?://[^"'`\s]+)["'`]""")
NEXT_MANIFEST_ROUTE_RE = re.compile(r"""["'](/[A-Za-z0-9_\-\[\]/]+)["']""")
STORAGE_OP_RE = re.compile(
    r"""\b(localStorage|sessionStorage)\.(?:getItem|setItem|removeItem)\s*\(\s*["']([^"']+)["']"""
)
GRAPHQL_OP_RE = re.compile(
    r"""\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]*)\))?"""
)

# High-confidence vendor & credential signatures
_VENDOR_SECRETS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("github_token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{20,})\b")),
    ("slack_token", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b")),
    ("stripe_live_key", re.compile(r"\b((?:sk|rk)_live_[0-9a-zA-Z]{16,})\b")),
    ("google_api_key", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b")),
    ("private_key_block", re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----)")),
    ("hardcoded_jwt", re.compile(r"\b(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b")),
)
SECRET_RE = re.compile(
    r"""(?i)(client_secret|api[_-]?key|access[_-]?token|authorization|bearer|aws_secret|"""
    r"""private[_-]?key|client_id|webhook_secret)["'`:=\s]{1,4}["']?([A-Za-z0-9_\-\.]{8,})["']?"""
)
_SECRET_PLACEHOLDER_RE = re.compile(r"(?i)(your_|example|placeholder|changeme|xxxxxx|dummy|process\.env|import\.meta|undefined)")
_CLOUD_ASSET_RE = re.compile(
    r"(?i)(https?://(?:[a-z0-9.-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com|"
    r"storage\.googleapis\.com/[a-z0-9._-]+|"
    r"[a-z0-9-]+\.blob\.core\.windows\.net|"
    r"[a-z0-9-]+\.firebaseio\.com)|s3://[a-z0-9._-]+)"
)

OAUTH_HINT_RE = re.compile(
    r"(?i)(authorize|/oauth|redirect_uri|code_challenge|response_type|id_token|"
    r"localStorage|sessionStorage|implicit|nonce)"
)
DOM_SOURCE_RE = re.compile(
    r"\b(location\.(?:href|search|hash|pathname)|document\.(?:URL|documentURI|referrer|cookie)|"
    r"window\.name|URLSearchParams|event\.data|postMessage|localStorage|sessionStorage|"
    r"WebSocket|EventSource|BroadcastChannel|ws\.onmessage|sse\.onmessage)\b"
)
DOM_SINK_RE = re.compile(
    r"(\.innerHTML\s*=|\.outerHTML\s*=|\.insertAdjacentHTML\s*\(|document\.write(?:ln)?\s*\(|"
    r"\beval\s*\(|new\s+Function\s*\(|"
    # setTimeout/setInterval are eval-like ONLY with a string first arg; a function arg
    # (setTimeout(function(){...}) / setTimeout(fn, ...)) is safe and was the #1 false positive.
    r"set(?:Timeout|Interval)\s*\(\s*['\"]|"
    r"createContextualFragment\s*\(|dangerouslySetInnerHTML\b|\bv-html\b|\bx-html\b|"
    r"bypassSecurityTrust(?:Html|Script|Url)\s*\(|\$sce\.trustAsHtml\s*\(|"
    r"(?:marked\.parse|markdownit|showdown\.Converter)\b|"
    # jQuery .html() is an HTML sink; .append()/.prepend() matched Headers.append /
    # FormData.append / array ops (unrelated) -> dropped to kill noise.
    r"\.\s*html\s*\([^)]+\)|"
    r"(?:window\.)?location\.(?:href\s*=|assign\s*\(|replace\s*\()|"
    r"\.setAttribute\s*\(\s*['\"](?:href|src|action|formaction|on\w+)['\"])"
)
SCRIPT_GADGET_ATTR_RE = re.compile(
    r"(?:\.dataset\.[A-Za-z0-9_]+|\.getAttribute\s*\(\s*['\"]data-[A-Za-z0-9_-]+['\"]|\.(?:innerText|textContent))"
)
PERMISSIVE_SANITIZER_RE = re.compile(
    r"DOMPurify\.sanitize\([^)]*(?:ADD_TAGS|ADD_ATTR|ALLOW_UNKNOWN_PROTOCOLS|SAFE_FOR_TEMPLATES\s*:\s*false)"
)
POSTMSG_LISTENER_RE = re.compile(r"(?:addEventListener\s*\(\s*['\"]message['\"]|\.onmessage\s*=)")
DOM_CLOBBER_RE = re.compile(
    r"\b(?:window|self|globalThis)\.([A-Za-z_][A-Za-z0-9_]*)\s*\|\|\s*|"
    r"\bdocument\.currentScript\b"
)
CSPT_TEMPLATE_SINK_RE = re.compile(
    r"(?is)(?<![A-Za-z0-9_])(?P<sink>fetch|axios\.(?:get|post|put|patch|delete|request)|axios|"
    r"(?:this\.)?http\.(?:get|post|put|patch|delete|request)|\$http\.(?:get|post|put|delete)|"
    r"router\.(?:push|replace)|history\.pushState|navigator\.sendBeacon|"
    r"\$\.(?:ajax|get|post)|xhr\.open)\s*(?:<[^>]{1,40}>)?\s*\(\s*(?:[^`()]{0,80}?,\s*)?`(?P<tmpl>[^`]{1,220}\$\{[^`]{1,80}\}[^`]{0,160})`"
)
CSPT_CONCAT_SINK_RE = re.compile(
    r"(?is)(?<![A-Za-z0-9_])(?P<sink>fetch|axios\.(?:get|post|put|patch|delete|request)|"
    r"(?:this\.)?http\.(?:get|post|put|patch|delete|request)|\$http\.(?:get|post|put|delete)|"
    r"xhr\.open|\$\.(?:get|post))\s*(?:<[^>]{1,40}>)?\s*\(\s*"
    r"(?:[^\"'()]{0,60}?,\s*)?[\"'](?P<prefix>/[^\"'\s]{1,120})[\"']\s*\+\s*(?P<expr>[A-Za-z_$][A-Za-z0-9_.$\[\]()]{1,80})"
)
CSPT_SOURCE_RE = re.compile(
    r"\b(location\.(?:search|hash|pathname|href)|URLSearchParams|searchParams\.get|"
    r"useParams|useSearchParams|router\.query|route\.params|ActivatedRoute|"
    r"match\.params|window\.name|event\.data|postMessage|JSON\.parse|FileReader|"
    r"localStorage|sessionStorage)\b"
)
CSPT_AUTH_HDR_RE = re.compile(
    r"(?i)(X-Auth-Token|X-Xsrf-Token|X-CSRF-Token|Authorization|X-API-Key|X-Session-Token|credentials\s*:\s*['\"]include['\"]|withCredentials\s*:\s*true)"
)
CSPT_UPLOAD_GADGET_RE = re.compile(r"(?i)(JSON\.parse|FileReader|readAsText|multipart|import|upload|\.json\()")
_CSPT_METHOD_HINT_RE = re.compile(r"(?is)(?:axios\.|\.\s*|\bmethod\s*:\s*['\"]|open\s*\(\s*['\"])(GET|POST|PUT|PATCH|DELETE)")
FRAMEWORK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("react", re.compile(r"(?:dangerouslySetInnerHTML|ReactDOM|createRoot|__REACT_DEVTOOLS_GLOBAL_HOOK__)")),
    ("vue", re.compile(r"(?:\bVue\b|__VUE__|createApp\s*\(|\bv-html\b)")),
    ("angularjs", re.compile(r"(?:\bangular\.module\b|\$sce\.trustAsHtml|\bng-app\b)")),
    ("angular", re.compile(r"(?:bypassSecurityTrustHtml|DomSanitizer|platformBrowserDynamic)")),
    ("jquery", re.compile(r"(?:\$\([^)]+\)\.(?:html|append)\(|\bjQuery\b)")),
    ("dompurify", re.compile(r"\bDOMPurify\.sanitize\b")),
    ("htmx", re.compile(r"\b(?:htmx|hx-get|hx-post|hx-swap)\b")),
    ("alpinejs", re.compile(r"\b(?:x-data|x-html|Alpine\.)\b")),
    ("markdown", re.compile(r"\b(?:marked\.parse|markdownit|showdown)\b")),
    ("nextjs", re.compile(r"(?:__NEXT_DATA__|/_next/static|next/router)")),
)
_STATIC_EXT_FILTER = re.compile(r"(?i)\.(?:png|jpe?g|gif|webp|svg|woff2?|ico|css)$")


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(s))
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _mask_secret(val: str) -> str:
    if len(val) <= 10:
        return val[:4] + "..."
    return f"{val[:6]}...{val[-4:]}"


def _beautify(js: str) -> str:
    if _BEAUTIFY and len(js) <= 250000:
        try:
            return jsbeautifier.beautify(js)
        except Exception:
            return js
    return js


def analyze_js_text(js_text: str, url: str = "") -> dict[str, Any]:
    """Pure static JS analysis helper (offline testable)."""
    beautified = _beautify(js_text or "")

    endpoints = {
        ep for ep in ENDPOINT_RE.findall(beautified)
        if not ep.startswith("//") and not _STATIC_EXT_FILTER.search(ep.split("?", 1)[0])
    }
    for rel in REL_API_RE.findall(beautified):
        endpoints.add("/" + rel.lstrip("/"))

    full_urls = set(FULL_URL_RE.findall(beautified))
    params = set(PARAM_RE.findall(beautified)) | set(SEARCH_PARAM_GET_RE.findall(beautified))

    # Method-aware endpoint attribution (fetch/axios)
    method_endpoints: list[dict[str, Any]] = []
    seen_me: set[tuple[str, str]] = set()
    for m in METHOD_CALL_RE.finditer(beautified):
        verb = (m.group(1) or m.group(2) or "GET").upper()
        path = m.group(3).strip()
        if _STATIC_EXT_FILTER.search(path.split("?", 1)[0]):
            continue
        if (verb, path) not in seen_me:
            seen_me.add((verb, path))
            method_endpoints.append({"method": verb, "path": path, "source_file": url})
            if path.startswith("/"):
                endpoints.add(path)
    for m in FETCH_OPT_RE.finditer(beautified):
        path = m.group(1).strip()
        verb = m.group(2).upper()
        if (verb, path) not in seen_me:
            seen_me.add((verb, path))
            method_endpoints.append({"method": verb, "path": path, "source_file": url})
            if path.startswith("/"):
                endpoints.add(path)
    for m in XHR_OPEN_RE.finditer(beautified):
        verb = m.group(1).upper()
        path = m.group(2).strip()
        if (verb, path) not in seen_me:
            seen_me.add((verb, path))
            method_endpoints.append({"method": verb, "path": path, "source_file": url})
            if path.startswith("/"):
                endpoints.add(path)

    # Next.js _buildManifest.js / _ssgManifest.js route arrays
    if "__BUILD_MANIFEST" in (js_text or "") or "_buildManifest" in url or "sortedPages" in (js_text or ""):
        for rm in NEXT_MANIFEST_ROUTE_RE.finditer(js_text or ""):
            route_p = rm.group(1).strip()
            if not _STATIC_EXT_FILTER.search(route_p) and not route_p.startswith("/_next"):
                endpoints.add(route_p)

    websocket_urls = sorted({w for w in WS_URL_RE.findall(beautified)})
    storage_ops = sorted({f"{sm.group(1)}.{sm.group(2)}" for sm in STORAGE_OP_RE.finditer(beautified)})[:30]

    # Secrets (vendor patterns + entropy-gated generic secrets)
    secrets: list[dict[str, Any]] = []
    seen_sec: set[tuple[str, str]] = set()
    for kind, rx in _VENDOR_SECRETS:
        for vm in rx.finditer(beautified):
            val = vm.group(1)
            prev = _mask_secret(val)
            if (kind, prev) not in seen_sec:
                seen_sec.add((kind, prev))
                secrets.append({
                    "file": url,
                    "kind": kind,
                    "confidence": "high",
                    "value_preview": prev,
                })
    for name, val in SECRET_RE.findall(beautified):
        if _SECRET_PLACEHOLDER_RE.search(val):
            continue
        ent = _shannon_entropy(val)
        if name.lower() in ("client_id",) or ent >= 2.8 or len(val) >= 16:
            prev = _mask_secret(val)
            kind = name.lower()
            if (kind, prev) not in seen_sec:
                seen_sec.add((kind, prev))
                secrets.append({
                    "file": url,
                    "kind": kind,
                    "confidence": "high" if ent >= 3.4 else "medium",
                    "entropy": round(ent, 2),
                    "value_preview": prev,
                })

    cloud_assets = sorted({c.split("?")[0] for c in _CLOUD_ASSET_RE.findall(beautified)})

    # GraphQL query/mutation operations
    graphql_ops: list[dict[str, Any]] = []
    seen_gql: set[tuple[str, str]] = set()
    for gm in GRAPHQL_OP_RE.finditer(beautified):
        op_type, op_name = gm.group(1).lower(), gm.group(2)
        vars_raw = gm.group(3) or ""
        g_vars = re.findall(r"\$([A-Za-z_][A-Za-z0-9_]*)", vars_raw)
        if (op_type, op_name) not in seen_gql:
            seen_gql.add((op_type, op_name))
            graphql_ops.append({"op_type": op_type, "name": op_name, "variables": g_vars, "file": url})
            params.update(g_vars)

    source_maps: list[str] = []
    sm = re.search(r"sourceMappingURL=([^\s*]+)", js_text or "")
    if sm:
        sm_ref = sm.group(1).strip()
        if not sm_ref.startswith("data:"):
            source_maps.append(urljoin(url, sm_ref) if url else sm_ref)

    hits = OAUTH_HINT_RE.findall(beautified)
    oauth_insights = [{"file": url, "hints": sorted(set(h.lower() for h in hits))}] if hits else []

    frameworks = sorted({fw for fw, rx in FRAMEWORK_PATTERNS if rx.search(beautified)})
    file_sources = sorted(set(DOM_SOURCE_RE.findall(beautified)))

    dom_sinks: list[dict[str, Any]] = []
    seen_sinks: set[str] = set()
    for m in DOM_SINK_RE.finditer(beautified):
        sink_tok = m.group(0).strip()
        start = max(0, m.start() - 160)
        end = min(len(beautified), m.end() + 160)
        window = beautified[start:end]
        # Only pair a sink with a source that is actually PROXIMATE (within the window) —
        # the old `or file_sources[:4]` fallback attributed unrelated file-wide sources
        # (e.g. a stray document.cookie) to every sink, which was the dominant false positive.
        nearby_sources = sorted(set(DOM_SOURCE_RE.findall(window)))
        if sink_tok not in seen_sinks and len(dom_sinks) < 25:
            seen_sinks.add(sink_tok)
            dom_sinks.append({
                "file": url,
                "sink": sink_tok[:60],
                "sources": nearby_sources,
                "snippet": window.strip()[:220],
            })

    postmessage_issues: list[dict[str, Any]] = []
    if POSTMSG_LISTENER_RE.search(beautified) and ".origin" not in beautified:
        pm_m = POSTMSG_LISTENER_RE.search(beautified)
        snip = beautified[max(0, pm_m.start() - 40): min(len(beautified), pm_m.end() + 180)].strip() if pm_m else ""
        postmessage_issues.append({
            "file": url,
            "issue": "missing_origin_validation",
            "sink": dom_sinks[0]["sink"] if dom_sinks else "message_handler",
            "snippet": snip[:220],
        })

    dom_clobbering_hints: list[dict[str, Any]] = []
    seen_clob: set[str] = set()
    for cm in DOM_CLOBBER_RE.finditer(beautified):
        pat = cm.group(0).strip()
        if pat in seen_clob or len(dom_clobbering_hints) >= 10:
            continue
        ctx_win = beautified[max(0, cm.start() - 80): min(len(beautified), cm.end() + 160)]
        if any(tok in ctx_win for tok in ("src", "href", "innerHTML", "eval", "script", "config", "url", "base")):
            seen_clob.add(pat)
            dom_clobbering_hints.append({
                "file": url,
                "pattern": pat[:60],
                "snippet": ctx_win.strip()[:200],
            })

    script_gadgets: list[dict[str, Any]] = []
    seen_gadgets: set[str] = set()
    for gm in SCRIPT_GADGET_ATTR_RE.finditer(beautified):
        g_win = beautified[max(0, gm.start() - 40): min(len(beautified), gm.end() + 180)]
        sink_m = DOM_SINK_RE.search(g_win)
        if sink_m and gm.group(0) not in seen_gadgets and len(script_gadgets) < 10:
            seen_gadgets.add(gm.group(0))
            script_gadgets.append({
                "file": url,
                "gadget": f"{gm.group(0)} -> {sink_m.group(0).strip()[:40]}",
                "snippet": g_win.strip()[:220],
            })
    ps_m = PERMISSIVE_SANITIZER_RE.search(beautified)
    if ps_m:
        script_gadgets.append({
            "file": url,
            "gadget": "permissive_dompurify_config",
            "snippet": beautified[max(0, ps_m.start() - 20): min(len(beautified), ps_m.end() + 100)].strip()[:220],
        })

    cspt_sinks: list[dict[str, Any]] = []
    seen_cspt: set[tuple[str, str]] = set()
    file_has_auth_hdr = bool(CSPT_AUTH_HDR_RE.search(beautified))

    def _record_cspt(sink_name: str, tmpl_or_prefix: str, expr_blob: str, start: int, end: int) -> None:
        if "encodeURIComponent(" in expr_blob or len(cspt_sinks) >= 25:
            return
        win = beautified[max(0, start - 200): min(len(beautified), end + 200)]
        nearby_src = sorted(set(CSPT_SOURCE_RE.findall(win)))
        m_verb = _CSPT_METHOD_HINT_RE.search(beautified[max(0, start - 4): min(len(beautified), end + 180)])
        verb = m_verb.group(1).upper() if m_verb else "GET"
        norm_tmpl = tmpl_or_prefix.strip()[:140]
        if not (norm_tmpl.startswith("/") or "http" in norm_tmpl.lower() or "api" in norm_tmpl.lower() or "/" in expr_blob):
            return
        key = (verb, norm_tmpl)
        if key in seen_cspt:
            return
        seen_cspt.add(key)
        has_suffix = bool(re.search(r"(?:\$\{[^}]+\}|[+]\s*[A-Za-z_$][\w.]*)\s*[\"']?\s*\+?\s*['\"`]?/[A-Za-z0-9_.-]+", tmpl_or_prefix + beautified[start:min(len(beautified), end + 40)]))
        decode_calls = len(re.findall(r"\b(?:decodeURIComponent|decodeURI|unescape)\s*\(", win))
        base_lvl = 1 if (nearby_src or decode_calls) else 0
        app_decoding_level = min(4, base_lvl + decode_calls)
        cspt_sinks.append({
            "file": url,
            "sink": sink_name[:40],
            "method": verb,
            "path_template": norm_tmpl,
            "sources": nearby_src,
            "cspt_kind": "cspt2csrf_candidate" if verb in ("POST", "PUT", "PATCH", "DELETE") else "cspt_info_or_cache_candidate",
            "attaches_auth_headers": bool(file_has_auth_hdr or CSPT_AUTH_HDR_RE.search(win)),
            "upload_gadget": bool(CSPT_UPLOAD_GADGET_RE.search(win)),
            "has_trailing_suffix": has_suffix,
            "app_decoding_level": app_decoding_level,
            "snippet": beautified[max(0, start - 40): min(len(beautified), end + 120)].strip()[:220],
        })

    for cm in CSPT_TEMPLATE_SINK_RE.finditer(beautified):
        _record_cspt(cm.group("sink"), cm.group("tmpl"), cm.group("tmpl"), cm.start(), cm.end())
    for cm in CSPT_CONCAT_SINK_RE.finditer(beautified):
        _record_cspt(cm.group("sink"), f"{cm.group('prefix')} + {cm.group('expr')}", cm.group("expr"), cm.start(), cm.end())

    return {
        "endpoints": sorted(endpoints),
        "method_endpoints": method_endpoints,
        "full_urls": sorted(full_urls),
        "params": sorted(params),
        "secrets": secrets,
        "cloud_assets": cloud_assets,
        "graphql_ops": graphql_ops,
        "source_maps": source_maps,
        "oauth_insights": oauth_insights,
        "frameworks": frameworks,
        "dom_sinks": dom_sinks,
        "postmessage_issues": postmessage_issues,
        "dom_clobbering_hints": dom_clobbering_hints,
        "script_gadgets": script_gadgets,
        "cspt_sinks": cspt_sinks,
        "websocket_urls": websocket_urls,
        "storage_ops": storage_ops,
    }


def parse_sourcemap_text(map_text: str, map_url: str = "") -> dict[str, Any] | None:
    """Parse SourceMap v3 JSON and analyze first-party `sourcesContent` slices."""
    try:
        data = json.loads(map_text or "")
    except Exception:
        return None
    if not isinstance(data, dict) or "sources" not in data or not isinstance(data["sources"], list):
        return None

    sources = [str(s) for s in data["sources"] if isinstance(s, str)]
    contents = data.get("sourcesContent") if isinstance(data.get("sourcesContent"), list) else []
    first_party_files: list[str] = []
    agg_endpoints: set[str] = set()
    agg_method_endpoints: list[dict[str, Any]] = []
    agg_params: set[str] = set()
    agg_secrets: list[dict[str, Any]] = []
    agg_dom_sinks: list[dict[str, Any]] = []
    agg_cspt_sinks: list[dict[str, Any]] = []
    agg_gql: list[dict[str, Any]] = []
    agg_cloud: set[str] = set()

    analyzed_count = 0
    for idx, src_name in enumerate(sources):
        if "node_modules/" in src_name or "webpack/" in src_name:
            continue
        first_party_files.append(src_name)
        if idx < len(contents) and isinstance(contents[idx], str) and analyzed_count < 35:
            analyzed_count += 1
            sub = analyze_js_text(contents[idx][:60000], url=f"{map_url}::{src_name}")
            agg_endpoints.update(sub["endpoints"])
            agg_method_endpoints.extend(sub["method_endpoints"])
            agg_params.update(sub["params"])
            agg_secrets.extend(sub["secrets"])
            agg_dom_sinks.extend(sub["dom_sinks"])
            agg_cspt_sinks.extend(sub["cspt_sinks"])
            agg_gql.extend(sub["graphql_ops"])
            agg_cloud.update(sub["cloud_assets"])

    return {
        "map_url": map_url,
        "first_party_files": first_party_files[:80],
        "endpoints": sorted(agg_endpoints),
        "method_endpoints": agg_method_endpoints,
        "params": sorted(agg_params),
        "secrets": agg_secrets,
        "dom_sinks": agg_dom_sinks[:30],
        "cspt_sinks": agg_cspt_sinks[:30],
        "graphql_ops": agg_gql[:30],
        "cloud_assets": sorted(agg_cloud),
    }


def analyze(
    ctx: RunContext,
    js_urls: list[str],
    *,
    captured_flows: list[FlowRecord] | None = None,
    passive: bool = False,
) -> dict[str, Any]:
    """Fetch/inspect JS files & SourceMaps, returning aggregated findings."""
    client = None if passive else SafeClient(ctx)
    endpoints: set[str] = set()
    method_endpoints: list[dict[str, Any]] = []
    params: set[str] = set()
    secrets: list[dict[str, Any]] = []
    cloud_assets: set[str] = set()
    graphql_ops: list[dict[str, Any]] = []
    source_maps: list[str] = []
    exposed_sourcemaps: list[dict[str, Any]] = []
    oauth_insights: list[dict[str, Any]] = []
    frameworks: set[str] = set()
    dom_sinks: list[dict[str, Any]] = []
    postmessage_issues: list[dict[str, Any]] = []
    dom_clobbering_hints: list[dict[str, Any]] = []
    script_gadgets: list[dict[str, Any]] = []
    cspt_sinks: list[dict[str, Any]] = []
    websocket_urls: set[str] = set()
    storage_ops: set[str] = set()

    def _merge_res(res: dict[str, Any]) -> None:
        endpoints.update(res.get("endpoints") or [])
        for fu in res.get("full_urls") or []:
            if ctx.scope.allowed(urlparse(fu).hostname or ""):
                endpoints.add(fu)
        method_endpoints.extend(res.get("method_endpoints") or [])
        params.update(res.get("params") or [])
        secrets.extend(res.get("secrets") or [])
        cloud_assets.update(res.get("cloud_assets") or [])
        graphql_ops.extend(res.get("graphql_ops") or [])
        source_maps.extend(res.get("source_maps") or [])
        oauth_insights.extend(res.get("oauth_insights") or [])
        frameworks.update(res.get("frameworks") or [])
        dom_sinks.extend(res.get("dom_sinks") or [])
        postmessage_issues.extend(res.get("postmessage_issues") or [])
        dom_clobbering_hints.extend(res.get("dom_clobbering_hints") or [])
        script_gadgets.extend(res.get("script_gadgets") or [])
        cspt_sinks.extend(res.get("cspt_sinks") or [])
        websocket_urls.update(res.get("websocket_urls") or [])
        storage_ops.update(res.get("storage_ops") or [])

    # Build map of captured responses by URL so passive runs & cached JS work cleanly
    cached_by_url: dict[str, tuple[str, str]] = {}
    for fr in captured_flows or []:
        if fr.status == 200 and fr.url and fr.resp_body:
            ct = ((fr.resp_headers or {}).get("content-type") or (fr.resp_headers or {}).get("Content-Type") or "").lower()
            if urlparse(fr.url).path.lower().endswith((".js", ".map")) or "javascript" in ct:
                cached_by_url[fr.url] = (fr.resp_body, ct)

    rcfg = ctx.settings.get("recon", {})
    probe_sourcemaps = bool(rcfg.get("probe_sourcemaps", True))
    candidate_maps: list[str] = []

    try:
        all_js = sorted(set(js_urls) | {u for u in cached_by_url if not u.endswith(".map")})
        for url in all_js[:40]:
            js_body = None
            if url in cached_by_url:
                js_body = cached_by_url[url][0]
            elif client is not None and ctx.scope.allowed(urlparse(url).hostname or ""):
                try:
                    r = client.get(url, reason="js_analyze")
                    if r is not None and r.status_code == 200:
                        js_body = r.text
                except Exception:
                    js_body = None
            if not js_body:
                continue

            res = analyze_js_text(js_body, url=url)
            _merge_res(res)
            for sm_url in res.get("source_maps") or []:
                candidate_maps.append(sm_url)
            if not res.get("source_maps") and probe_sourcemaps and urlparse(url).path.lower().endswith(".js"):
                candidate_maps.append(url.split("?", 1)[0] + ".map")

        # Inspect captured or live source maps (bounded to 12 in-scope .map URLs)
        seen_maps: set[str] = set()
        for sm_url in candidate_maps:
            if sm_url in seen_maps or len(seen_maps) >= 12:
                continue
            if not ctx.scope.allowed(urlparse(sm_url).hostname or ""):
                continue
            seen_maps.add(sm_url)

            map_body = cached_by_url[sm_url][0] if sm_url in cached_by_url else None
            if map_body is None and client is not None:
                try:
                    rm = client.get(sm_url, reason="recon:sourcemap")
                    if rm is not None and rm.status_code == 200 and '"sources"' in (rm.text or ""):
                        map_body = rm.text
                except Exception:
                    map_body = None
            if not map_body:
                continue
            parsed_sm = parse_sourcemap_text(map_body, map_url=sm_url)
            if parsed_sm:
                if sm_url not in source_maps:
                    source_maps.append(sm_url)
                exposed_sourcemaps.append({
                    "map_url": sm_url,
                    "first_party_files": parsed_sm["first_party_files"][:25],
                    "endpoints_recovered": len(parsed_sm["endpoints"]),
                })
                _merge_res(parsed_sm)
    finally:
        if client is not None:
            client.close()

    return {
        "endpoints": sorted(endpoints),
        "method_endpoints": method_endpoints[:200],
        "params": sorted(params),
        "secrets": secrets[:50],
        "cloud_assets": sorted(cloud_assets)[:30],
        "graphql_ops": graphql_ops[:50],
        "source_maps": sorted(set(source_maps)),
        "exposed_sourcemaps": exposed_sourcemaps[:20],
        "sourcemap_sources": sorted({
            sf for sm in exposed_sourcemaps for sf in sm.get("first_party_files", [])
        })[:100],
        "oauth_insights": oauth_insights,
        "frameworks": sorted(frameworks),
        "dom_sinks": dom_sinks[:100],
        "postmessage_issues": postmessage_issues[:50],
        "dom_clobbering_hints": dom_clobbering_hints[:50],
        "script_gadgets": script_gadgets[:50],
        "cspt_sinks": cspt_sinks[:50],
        "websocket_urls": sorted(websocket_urls)[:30],
        "storage_ops": sorted(storage_ops)[:30],
    }
