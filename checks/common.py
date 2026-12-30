"""Shared detector utilities — common HTTP header, input extraction, cache-busting,
negative-control, and standardized Finding evidence helpers across all detectors.
"""
from __future__ import annotations

import json
import os
import re
import uuid
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urlparse, urlunparse

from checks.base import CheckInput
from core.models import Finding, FlowRecord

SKIP_FORWARD_HEADERS = frozenset({"content-length", "host", "connection", "accept-encoding"})
AUTH_HEADERS = frozenset({"authorization", "cookie"})
SKIP_PASSIVE_HEADERS = frozenset({
    "host", "connection", "accept", "accept-encoding", "accept-language",
    "content-length", "content-type", "cookie", "authorization",
    "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "sec-fetch-site",
    "sec-fetch-mode", "sec-fetch-dest", "upgrade-insecure-requests",
})
_FILENAME_RE = re.compile(r'filename="([^"]+)"', re.I)
_STATIC_EXT_RE = re.compile(r"(?i)\.(js|css|png|jpe?g|gif|webp|svg|woff2?|ico|map|pdf)$")
_DOC_SPEC_RE = re.compile(r"(?i)(/robots\.txt$|/sitemap.*\.xml$|/openapi\.json$|/swagger.*\.json$|/\.well-known/)")
_ID_PARAM_HINT_RE = re.compile(r"(?i)^(id|.*_id|uid|user_id|account_id|order_id)$")


def hdr_map(headers: dict[str, str] | None) -> dict[str, str]:
    """Lower-case all header keys safely."""
    return {k.lower(): v for k, v in (headers or {}).items()}


def clean_req_headers(
    headers: dict[str, str] | None,
    *,
    strip_auth: bool = False,
    extra_drop: set[str] | frozenset[str] = frozenset(),
) -> dict[str, str]:
    """Copy request headers dropping hop-by-hop headers (and optionally auth)."""
    drop = SKIP_FORWARD_HEADERS | set(extra_drop)
    if strip_auth:
        drop |= AUTH_HEADERS
    return {k: v for k, v in (headers or {}).items() if k.lower() not in drop}


def collect_flows(
    ci: CheckInput,
    *,
    include_b: bool = False,
    include_recon: bool = False,
    recon_tag: str | None = None,
    recon_limit: int = 8,
) -> list[FlowRecord]:
    """Gather captured flows for User A (optionally B and uncaptured recon endpoints)."""
    flows = list(ci.store.iter_flows("A"))
    if include_b and ci.identities and "B" in ci.identities:
        flows.extend(list(ci.store.iter_flows("B")))
    elif not flows:
        flows = list(ci.store.iter_flows(None))
    if include_recon and getattr(ci, "endpoints", None):
        flows.extend(synthetic_flows_from_endpoints(ci, tag=recon_tag, limit=recon_limit))
    return flows


def cache_busted_url(url: str, param: str = "ar_cb", tag: str | None = None) -> str:
    """Attach an isolated unique cache-buster query param so shared caches aren't harmed."""
    p = urlparse(url)
    qs = [(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True) if k != param]
    qs.append((param, tag or uuid.uuid4().hex[:10]))
    return urlunparse(p._replace(query=urlencode(qs)))


def flatten_json_strings(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    """Recursively collect `(dotted_key, str_value)` pairs from JSON objects/arrays."""
    items: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            items.extend(flatten_json_strings(v, key))
    elif isinstance(obj, list):
        for idx, v in enumerate(obj[:10]):
            items.extend(flatten_json_strings(v, f"{prefix}[{idx}]"))
    elif isinstance(obj, str):
        items.append((prefix or "body", obj))
    return items


def parse_cookie_pairs(cookie_hdr: str) -> list[tuple[str, str]]:
    """Parse a raw Cookie header into `(name, unquoted_value)` pairs."""
    pairs: list[tuple[str, str]] = []
    for part in (cookie_hdr or "").split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip()
        if k:
            pairs.append((k, unquote(v.strip())))
    return pairs


def extract_flow_inputs(fr: FlowRecord) -> list[tuple[str, str, str]]:
    """Extract `(surface, param_name, value)` inputs across query, path, body, cookies, headers."""
    inputs: list[tuple[str, str, str]] = []
    p = urlparse(fr.url or "")
    for k, v in parse_qsl(p.query, keep_blank_values=True):
        inputs.append(("query", k, v))
    for seg in (p.path or "").split("/"):
        val = unquote(seg)
        if val and not _STATIC_EXT_RE.search(val):
            inputs.append(("path", "path_segment", val))

    body = fr.req_body or ""
    req_ct = hdr_map(fr.req_headers).get("content-type", "").lower()
    if body:
        if "multipart/form-data" in req_ct:
            for fn in _FILENAME_RE.findall(body):
                inputs.append(("upload_filename", "filename", fn))
        elif "json" in req_ct or body.lstrip().startswith(("{", "[")):
            try:
                parsed = json.loads(body)
                for k, v in flatten_json_strings(parsed):
                    inputs.append(("post_json", k, v))
            except Exception:
                pass
        elif "form" in req_ct or ("=" in body and "<" not in body[:20]):
            for k, v in parse_qsl(body, keep_blank_values=True):
                inputs.append(("post_form", k, v))

    for hk, hv in (fr.req_headers or {}).items():
        low_hk = hk.lower()
        if low_hk == "cookie" and hv:
            for ck, cv in parse_cookie_pairs(hv):
                inputs.append(("cookie", ck, cv))
            continue
        if low_hk in SKIP_PASSIVE_HEADERS:
            continue
        if hv:
            inputs.append(("header", hk, hv))
    return inputs


def responses_near_identical(resp_a, resp_b, *, len_tol: int = 20) -> bool:
    """Return True if two responses look equivalent (useful for soft-404 negative controls)."""
    if resp_a is None or resp_b is None:
        return False
    if resp_a.status_code != resp_b.status_code:
        return False
    ta = resp_a.text or ""
    tb = resp_b.text or ""
    if ta == tb:
        return True
    if abs(len(ta) - len(tb)) <= len_tol and ta[:120] == tb[:120]:
        return True
    from engine.diff import dom_skeleton_signature, json_structural_diff
    jd = json_structural_diff(ta, tb)
    if jd["is_json"] and jd["normalized_equal"]:
        return True
    sa = dom_skeleton_signature(ta)
    sb = dom_skeleton_signature(tb)
    return bool(sa and sa == sb and abs(len(ta) - len(tb)) <= max(len_tol, int(0.2 * max(len(ta), 1))))


def build_evidence(
    *,
    classification: str,
    methodology: str,
    source: str = "",
    target: str = "",
    param: str = "",
    defense_profile: dict[str, Any] | None = None,
    false_positive_assessment: str = "",
    reproduction_steps: str = "",
    remediation: str = "",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Unified structured evidence contract usable across all vulnerability detectors."""
    ev: dict[str, Any] = {
        "classification": classification,
        "methodology": methodology,
    }
    if param:
        ev["param"] = param
    if source:
        ev["source"] = source
    if target:
        ev["target"] = target
    if defense_profile is not None:
        ev["defense_profile"] = defense_profile
    if false_positive_assessment:
        ev["false_positive_assessment"] = false_positive_assessment
    if reproduction_steps:
        ev["reproduction_steps"] = reproduction_steps
    if remediation:
        ev["remediation"] = remediation
    if extra:
        ev.update(extra)
    return ev


def make_finding(
    sig: dict[str, Any],
    *,
    fid: str,
    title: str,
    category: str,
    severity: str,
    confidence: str,
    endpoint: str = "",
    default_ref: str = "",
    evidence: dict[str, Any] | None = None,
    poc: str = "",
    notes: str = "",
) -> Finding:
    """Construct a standardized Finding anchored to the active knowledge signature."""
    return Finding(
        id=fid,
        title=title,
        category=category,
        severity=severity,
        confidence=confidence,
        endpoint=endpoint,
        rfc9700_ref=sig.get("rfc9700_ref", default_ref),
        cve_examples=sig.get("cve_examples", []),
        evidence=evidence or {},
        poc=poc,
        notes=notes,
    )


def load_attack_surface(ci: CheckInput) -> dict[str, Any]:
    """Load `attack_surface.json` produced by recon_pipeline safely if present."""
    run_dir = getattr(getattr(ci, "ctx", None), "run_dir", "") or ""
    if not run_dir:
        return {}
    path = os.path.join(run_dir, "attack_surface.json")
    if not os.path.isfile(path):
        return {}
    try:
        with open(path) as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def get_endpoints_by_tag(ci: CheckInput, *tags: str) -> list[Any]:
    """Return recon endpoints in `ci.endpoints` matching any specified tag, sorted by priority."""
    wanted = {t.lower() for t in tags if t}
    matched: list[Any] = []
    for ep in getattr(ci, "endpoints", None) or []:
        ep_tags = getattr(ep, "tags", None) if not isinstance(ep, dict) else ep.get("tags", [])
        if not wanted or ({str(t).lower() for t in (ep_tags or [])} & wanted):
            matched.append(ep)
    matched.sort(
        key=lambda e: int((e.get("priority", 0) if isinstance(e, dict) else getattr(e, "priority", 0)) or 0),
        reverse=True,
    )
    return matched


def discovered_params_for_endpoint(ci: CheckInput, path: str) -> list[str]:
    """Gather recon-discovered query, body, and JS parameter names relevant to `path`."""
    clean = (path or "").split("?", 1)[0].lower()
    params: set[str] = set()
    for ep in getattr(ci, "endpoints", None) or []:
        ep_tmpl = (ep.get("url_template", "") if isinstance(ep, dict) else getattr(ep, "url_template", "")).lower()
        if ep_tmpl and (ep_tmpl == clean or clean.startswith(ep_tmpl.split("{", 1)[0])):
            qp = ep.get("query_params", []) if isinstance(ep, dict) else getattr(ep, "query_params", [])
            bp = ep.get("body_params", []) if isinstance(ep, dict) else getattr(ep, "body_params", [])
            params.update(str(p) for p in (qp or []))
            params.update(str(p) for p in (bp or []))
    surface = load_attack_surface(ci)
    for jp in surface.get("js_params") or []:
        if isinstance(jp, str) and jp:
            params.add(jp)
    return sorted(params)


def synthetic_flows_from_endpoints(
    ci: CheckInput,
    *,
    tag: str | None = None,
    methods: tuple[str, ...] = ("GET", "POST"),
    limit: int = 12,
) -> list[FlowRecord]:
    """Build synthetic baseline FlowRecords from uncaptured recon endpoints inheriting User A auth."""
    existing_flows = collect_flows(ci)
    captured_keys = {(f.method.upper(), (f.path or urlparse(f.url or "").path).split("?", 1)[0]) for f in existing_flows}
    base_hdrs: dict[str, str] = {}
    for f in existing_flows:
        rh = hdr_map(f.req_headers)
        if rh.get("cookie") and "Cookie" not in base_hdrs:
            base_hdrs["Cookie"] = rh["cookie"]
        if rh.get("authorization") and "Authorization" not in base_hdrs:
            base_hdrs["Authorization"] = rh["authorization"]

    out: list[FlowRecord] = []
    candidates = get_endpoints_by_tag(ci, tag) if tag else get_endpoints_by_tag(ci)
    for ep in candidates:
        if len(out) >= limit:
            break
        m = (ep.get("method", "GET") if isinstance(ep, dict) else getattr(ep, "method", "GET")).upper()
        if m not in methods:
            continue
        seen_vals = ep.get("seen_values", {}) if isinstance(ep, dict) else getattr(ep, "seen_values", {})
        tmpl = ep.get("url_template", "") if isinstance(ep, dict) else getattr(ep, "url_template", "")
        example_url = (seen_vals or {}).get("example") or ""
        if not example_url or not example_url.startswith(("http://", "https://")):
            if ci.base_url and tmpl:
                example_url = ci.base_url.rstrip("/") + (tmpl if tmpl.startswith("/") else "/" + tmpl)
            else:
                continue
        if "{" in example_url:
            continue
        parsed = urlparse(example_url)
        if _DOC_SPEC_RE.search(parsed.path or ""):
            continue
        if (m, parsed.path) in captured_keys:
            continue
        captured_keys.add((m, parsed.path))
        hdrs = dict(base_hdrs)
        req_body = ""
        qp = ep.get("query_params", []) if isinstance(ep, dict) else getattr(ep, "query_params", [])
        if m == "GET" and qp and not parsed.query:
            pairs = [(str(k), "1" if _ID_PARAM_HINT_RE.match(str(k)) else "test") for k in qp[:6]]
            example_url = urlunparse(parsed._replace(query=urlencode(pairs)))
            parsed = urlparse(example_url)
        bp = ep.get("body_params", []) if isinstance(ep, dict) else getattr(ep, "body_params", [])
        if m == "POST" and bp:
            hdrs["Content-Type"] = "application/json"
            req_body = json.dumps({str(k): "test" for k in bp[:8]})
        out.append(FlowRecord(
            user="A",
            method=m,
            url=example_url,
            host=parsed.hostname or "",
            path=parsed.path + (f"?{parsed.query}" if parsed.query else ""),
            req_headers=hdrs,
            req_body=req_body,
            status=int((ep.get("status") if isinstance(ep, dict) else getattr(ep, "status", 200)) or 200),
        ))
    return out

