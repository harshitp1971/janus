"""Per-endpoint LLM vulnerability hypothesizer (deep first-principles reasoning).

Where the deterministic detectors and the global DeepThinker lenses decide *which*
vulnerabilities to try from fixed rules + a surface-wide sample, this module reasons
**one endpoint at a time**:

  1. For each high-value endpoint it builds a precise `shape` — every parameter and
     *where* it lands (query / JSON body / form / header / cookie), whether its value is
     reflected in the response, the auth material in play, and the baseline response
     behaviour (status, content-type, length).
  2. It asks the LLM to reason from first principles — *given this exact endpoint, which
     vulnerability classes are plausible and WHY* — and to craft one targeted, benign
     probe per plausible class.
  3. Every proposed probe is bounded through the SAME safety gate the rest of the agent
     uses (`agent.deep_thinker._sanitize_llm_probe_spec`) and is pinned to the specific
     endpoint via `path_regex`, so it is executed by the shared negative-control-gated
     `engine.yaml_probe.execute_probe` path. Nothing is ever claimed without live HTTP
     evidence — the LLM only proposes *what to test*, never *what was found*.

The output shape is intentionally identical to DeepThinker's lens tuples
(`(lens, category, hypothesis, probe_spec)`) so it slots straight into
`think_and_test`'s existing execute/trace/learn loop.
"""
from __future__ import annotations

import json
import re
from typing import Any, Optional
from urllib.parse import parse_qsl, urlparse

from core.models import FlowRecord, Finding

# Re-use the single, audited probe-sanitiser so there is exactly one safety gate.
from agent.deep_thinker import _sanitize_llm_probe_spec

LENS = "llm_endpoint_reasoner"

# Canonical vulnerability categories the probe engine + report understand. The LLM is
# constrained to this vocabulary so categories map cleanly to severity + remediation.
ALLOWED_CATEGORIES: tuple[str, ...] = (
    "injection-sqli-nosqli",
    "nosqli",
    "ssti",
    "xss",
    "path-traversal",
    "cspt",
    "open-redirect",
    "access-control",
    "mass-assignment",
    "graphql",
    "cors",
    "headers",
    "host-header-injection",
    "web-cache-poisoning",
    "crlf-injection",
    "command-surface",
    "ssrf",
    "xxe",
    "http-smuggling",
    "jwt",
    "oauth-redirect",
    "modern-api",
    "ai-security",
)

_STATIC_SKIP_RE = re.compile(r"(?i)\.(?:js|png|jpe?g|gif|webp|woff2?|ico|map|svg|mp4|pdf)$")
_STYLE_EXT_RE = re.compile(r"(?i)\.(?:css|less)$")
_CUSTOM_HDR_RE = re.compile(r"(?i)^(x-|cf-|forwarded|origin|referer|true-client|connection|range|front-end-https|fastly-client-ip)")
_AUTH_COOKIE_RE = re.compile(r"(?i)(sid|sess|session|auth|token|jwt|access|refresh|csrf|xsrf)")
_MAX_VAL_LEN = 120

SYSTEM_PROMPT = """You are an elite web-application penetration tester performing GROUNDED, \
per-endpoint hypothesis generation for an authorised engagement. For ONE HTTP endpoint at a \
time you are given its exact shape: method, path, each parameter and where it lands \
(query/body/form/header/cookie), whether each parameter value is reflected in the response, \
the authentication material present, and the baseline response (status, content-type, length).

Reason from first principles about THIS specific endpoint only. For each vulnerability class \
that is genuinely PLAUSIBLE here, explain briefly WHY it is plausible given where the input \
lands and how the response behaves (e.g. "value reflected unescaped in HTML -> XSS", "numeric \
id in path with auth cookie -> IDOR/access-control", "filename-looking param concatenated into \
path -> traversal", "search param with cookie lacking COOP/CORP -> XS-Leak headers/Sec-Fetch-Site", \
"theme/style param or text/css reflection -> CSS breakout (`--ar:1;}`) & LESS @import LFI", \
"403/401 protected route -> Hop-by-Hop Connection stripping or CDN/scheme headers"). Do NOT propose a class that the shape gives no reason to suspect. Rank by \
likelihood. Propose AT MOST the requested number of hypotheses; fewer is better than padding.

For each hypothesis craft ONE non-destructive verification probe as a JSON `probe` object using \
ONLY these keys:
  target: "flows"
  methods: subset of ["GET","HEAD","POST"]
  max_targets: 1
  inject_params: {name: benign_probe_value}   # mutate a named parameter
  inject_headers: {name: benign_probe_value}   # mutate/add a request header
  path_variants: ["/..;/{trimmed}", "/%2e%2e/{trimmed}"]  # for path tricks; {trimmed} = the path
  expect: {status_in:[...], body_regex:"...", body_not_regex:"...", negative_control:true}
Probes must be SAFE: no destructive SQL, no data exfiltration, no real credentials, no payloads \
that modify or delete data. Use a unique benign canary marker (e.g. "ar9z7canary") so the \
`expect.body_regex` can confirm reflection/evaluation precisely. Always keep negative_control:true.

Respond ONLY with strict JSON:
{"hypotheses":[{"category":"<one of the allowed categories>","vuln":"<short name>",\
"why":"<one sentence grounded in the shape>","probe":{...}}]}
Allowed categories: __ALLOWED_CATEGORIES__
If no class is plausible for this endpoint, return {"hypotheses":[]}.""".replace(
    "__ALLOWED_CATEGORIES__", ", ".join(ALLOWED_CATEGORIES)
)


def _is_reflected(value: str, body: str) -> bool:
    v = (value or "").strip()
    if len(v) < 4 or not body:
        return False
    return v in body


def endpoint_shape(fr: FlowRecord) -> dict[str, Any]:
    """Build a compact, information-rich fingerprint of one endpoint for LLM reasoning."""
    body = fr.resp_body or ""
    req_body = fr.req_body or ""
    req_hdrs = {str(k).lower(): str(v) for k, v in (fr.req_headers or {}).items()}
    content_type = ""
    for k, v in (fr.resp_headers or {}).items():
        if str(k).lower() == "content-type":
            content_type = str(v)
            break

    params: list[dict[str, Any]] = []

    # query params
    parsed = urlparse(fr.url or "")
    for name, val in parse_qsl(parsed.query, keep_blank_values=True):
        params.append({
            "name": name, "where": "query",
            "value": val[:_MAX_VAL_LEN],
            "reflected": _is_reflected(val, body),
        })

    # body params (JSON top-level keys, or form-encoded)
    ct_req = req_hdrs.get("content-type", "")
    if req_body:
        if "json" in ct_req or req_body.lstrip().startswith(("{", "[")):
            try:
                obj = json.loads(req_body)
                if isinstance(obj, dict):
                    for name, val in obj.items():
                        sval = val if isinstance(val, str) else json.dumps(val)
                        params.append({
                            "name": str(name), "where": "json-body",
                            "value": str(sval)[:_MAX_VAL_LEN],
                            "reflected": _is_reflected(str(sval), body),
                        })
            except Exception:
                pass
        elif "form-urlencoded" in ct_req or "=" in req_body:
            for name, val in parse_qsl(req_body, keep_blank_values=True):
                params.append({
                    "name": name, "where": "form-body",
                    "value": val[:_MAX_VAL_LEN],
                    "reflected": _is_reflected(val, body),
                })

    # interesting (custom / trust-boundary) request headers
    custom_headers = sorted(
        h for h in req_hdrs
        if _CUSTOM_HDR_RE.match(h) and h not in ("x-requested-with",)
    )

    # auth context
    cookie_names = []
    cookie_raw = req_hdrs.get("cookie", "")
    for pair in cookie_raw.split(";"):
        nm = pair.split("=", 1)[0].strip()
        if nm:
            cookie_names.append(nm)
    auth_context = {
        "has_bearer": "authorization" in req_hdrs,
        "session_cookies": [c for c in cookie_names if _AUTH_COOKIE_RE.search(c)][:6],
    }

    resp_hdrs = {str(k).lower(): str(v) for k, v in (fr.resp_headers or {}).items()}
    return {
        "method": (fr.method or "GET").upper(),
        "path": parsed.path or "/",
        "params": params[:14],
        "custom_headers": custom_headers[:8],
        "auth": auth_context,
        "response": {
            "status": int(fr.status or 0),
            "content_type": content_type[:60],
            "body_length": len(body),
            "is_graphql": "graphql" in (parsed.path or "").lower(),
            "has_coop": bool(resp_hdrs.get("cross-origin-opener-policy")),
            "has_corp": bool(resp_hdrs.get("cross-origin-resource-policy")),
            "has_csp": bool(resp_hdrs.get("content-security-policy")),
            "has_xfo": bool(resp_hdrs.get("x-frame-options")),
            "has_cache_headers": any(h in resp_hdrs for h in ("cache-control", "x-cache", "cf-cache-status", "age")),
        },
    }


def _endpoint_score(fr: FlowRecord, shape: dict[str, Any]) -> int:
    """Higher = more worth reasoning about. Favours parameter-rich, auth-bearing,
    reflecting, or protected endpoints; penalises static assets."""
    s = 0
    s += 3 * len(shape["params"])
    s += 2 * sum(1 for p in shape["params"] if p.get("reflected"))
    if shape["auth"]["has_bearer"] or shape["auth"]["session_cookies"]:
        s += 3
    if shape["custom_headers"]:
        s += 2
    if shape["response"]["status"] in (401, 403):
        s += 3  # protected -> bypass surface
    if shape["response"]["is_graphql"]:
        s += 3
    if (fr.method or "GET").upper() in ("POST", "PUT", "PATCH", "DELETE"):
        s += 2
    return s


def rank_endpoints(
    flows: list[FlowRecord], existing_findings: Optional[list[Finding]] = None, limit: int = 6
) -> list[tuple[FlowRecord, dict[str, Any]]]:
    """Pick the top-N highest-value distinct endpoints worth per-endpoint reasoning."""
    covered = {
        (f.category or "").lower() + "|" + ((f.endpoint or "").split("?")[0])
        for f in (existing_findings or [])
    }
    seen: set[tuple[str, str]] = set()
    scored: list[tuple[int, FlowRecord, dict[str, Any]]] = []
    for fr in flows or []:
        path = (fr.path or "/").split("?")[0]
        if _STATIC_SKIP_RE.search(path) or (_STYLE_EXT_RE.search(path) and "?" not in (fr.url or "")):
            continue
        key = ((fr.method or "GET").upper(), path)
        if key in seen:
            continue
        seen.add(key)
        shape = endpoint_shape(fr)
        if not shape["params"] and not shape["custom_headers"] and shape["response"]["status"] not in (401, 403):
            continue  # nothing to reason about
        score = _endpoint_score(fr, shape)
        # light penalty for endpoints already well covered by deterministic findings
        if any(c.endswith("|" + path) for c in covered):
            score -= 2
        scored.append((score, fr, shape))
    scored.sort(key=lambda t: t[0], reverse=True)
    return [(fr, shape) for _s, fr, shape in scored[: max(1, int(limit))]]


def _coerce_hypotheses(
    res: Any, endpoint_path: str, max_hyps: int
) -> list[tuple[str, str, str, dict[str, Any]]]:
    """Validate the LLM response and bind each accepted probe to this endpoint."""
    out: list[tuple[str, str, str, dict[str, Any]]] = []
    if not isinstance(res, dict):
        return out
    for item in (res.get("hypotheses") or [])[:max_hyps]:
        if not isinstance(item, dict):
            continue
        cat = str(item.get("category") or "").strip().lower()
        if cat not in ALLOWED_CATEGORIES:
            continue
        clean_probe = _sanitize_llm_probe_spec(item.get("probe"))
        if not clean_probe:
            continue
        # Pin the probe to THIS endpoint so it cannot spray across unrelated flows.
        clean_probe.setdefault("path_regex", re.escape(endpoint_path))
        clean_probe["max_targets"] = min(int(clean_probe.get("max_targets", 1) or 1), 2)
        vuln = str(item.get("vuln") or cat).strip()
        why = str(item.get("why") or "").strip()
        hypothesis = f"{vuln} @ {endpoint_path} — {why}".strip(" —")
        out.append((LENS, cat, hypothesis, clean_probe))
    return out


def per_endpoint_hypotheses(
    flows: list[FlowRecord],
    existing_findings: Optional[list[Finding]],
    llm,
    *,
    max_endpoints: int = 6,
    max_hyps_per_ep: int = 3,
) -> list[tuple[str, str, str, dict[str, Any]]]:
    """Reason endpoint-by-endpoint and return grounded, bounded probe hypotheses.

    Returns `(lens, category, hypothesis, probe_spec)` tuples ready for
    `engine.yaml_probe.execute_probe`. Returns [] when no LLM is available — the rest of
    the pipeline (deterministic detectors + fixed lenses) is unaffected.
    """
    if llm is None or not getattr(llm, "available", lambda: False)():
        return []

    results: list[tuple[str, str, str, dict[str, Any]]] = []
    for fr, shape in rank_endpoints(flows, existing_findings, limit=max_endpoints):
        prompt = (
            f"Reason about exactly this one endpoint and propose at most {max_hyps_per_ep} "
            f"plausible vulnerability hypotheses.\nEndpoint shape:\n"
            + json.dumps(shape, ensure_ascii=False)
        )
        try:
            res = llm.json(SYSTEM_PROMPT, prompt, max_tokens=900)
        except Exception:
            continue
        results.extend(_coerce_hypotheses(res, shape["path"], max_hyps_per_ep))
    return results
