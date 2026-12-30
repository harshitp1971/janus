"""Scope-gated HTML/JS/Chunk/Form/Next.js manifest crawler (native SafeClient + optional Katana).

Extracts `<script src>`, `<a href>`, `<form>` actions & input/hidden parameters,
HTMX/data-endpoint attributes, Next.js `__NEXT_DATA__` `_buildManifest.js`
bundles, Webpack/Vite chunks, and internal links both passively from captured
FlowRecords and actively across bounded BFS depth via SafeClient.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections import deque
from typing import Any
from urllib.parse import urljoin, urlparse

from core.config import RunContext
from core.http import SafeClient
from core.models import FlowRecord

_SCRIPT_SRC_RE = re.compile(r"""(?is)<script[^>]+src=["']([^"']+)["']""")
_HREF_RE = re.compile(r"""(?is)<(?:a|link|area)[^>]+href=["']([^"'#]+)["']""")
_FORM_BLOCK_RE = re.compile(r"""(?is)(<form\b[^>]*>)(.*?)(?:</form>|(?=<form\b)|$)""")
_FORM_ATTR_ACTION_RE = re.compile(r"""(?is)\baction=["']([^"']+)["']""")
_FORM_ATTR_METHOD_RE = re.compile(r"""(?is)\bmethod=["']([^"']+)["']""")
_INPUT_TAG_RE = re.compile(r"""(?is)<(?:input|select|textarea)\b[^>]*>""")
_INPUT_NAME_RE = re.compile(r"""(?is)\bname=["']([^"']+)["']""")
_INPUT_TYPE_RE = re.compile(r"""(?is)\btype=["']([^"']+)["']""")
_DATA_ENDPOINT_RE = re.compile(
    r"""(?is)\b(?:hx-(get|post|put|patch|delete)|data-(?:url|endpoint|href|api))=["']([^"']+)["']"""
)
_NEXT_DATA_RE = re.compile(r"""(?is)<script[^>]+id=["']__NEXT_DATA__["'][^>]*>(.*?)</script>""")
_JS_CHUNK_RE = re.compile(
    r"""["']((?:/|_next/|/assets/|static/)?[A-Za-z0-9_./\-]*(?:chunk|bundle|manifest|app|main|vendor|routes?)[A-Za-z0-9_.\-/]*\.js(?:\?[^"']*)?)["']"""
)
_DROP_EXT_RE = re.compile(r"(?i)\.(?:png|jpe?g|gif|webp|ico|woff2?|ttf|eot|css|pdf|mp4|mp3|zip)$")


def extract_from_html_or_js(text: str, page_url: str) -> dict[str, Any]:
    """Pure offline extraction of links, JS bundles, forms, form params, hidden inputs, and Next.js manifests."""
    body = text or ""
    links: set[str] = set()
    js_urls: set[str] = set()
    forms: list[dict[str, Any]] = []
    form_params: set[str] = set()
    hidden_inputs: set[str] = set()

    for m in _SCRIPT_SRC_RE.finditer(body):
        raw = m.group(1).strip()
        if raw and not raw.startswith(("data:", "javascript:")):
            js_urls.add(urljoin(page_url, raw))

    for m in _HREF_RE.finditer(body):
        raw = m.group(1).strip()
        if not raw or raw.startswith(("data:", "javascript:", "mailto:", "tel:")):
            continue
        resolved = urljoin(page_url, raw)
        if not _DROP_EXT_RE.search(urlparse(resolved).path):
            if urlparse(resolved).path.lower().endswith(".js"):
                js_urls.add(resolved)
            else:
                links.add(resolved)

    for m in _DATA_ENDPOINT_RE.finditer(body):
        hx_verb = (m.group(1) or "").strip().upper()
        raw = m.group(2).strip()
        if raw and not raw.startswith(("data:", "javascript:", "#")):
            resolved = urljoin(page_url, raw)
            if hx_verb in ("POST", "PUT", "PATCH", "DELETE"):
                forms.append({"action": resolved, "method": hx_verb, "inputs": []})
            else:
                links.add(resolved)

    for m in _JS_CHUNK_RE.finditer(body):
        raw = m.group(1).strip()
        if raw and not raw.startswith(("data:", "http://schemas.")):
            js_urls.add(urljoin(page_url, raw))

    # Extract Next.js __NEXT_DATA__ buildId & auto-derive _buildManifest.js
    if "__NEXT_DATA__" in body:
        nd_m = _NEXT_DATA_RE.search(body)
        if nd_m:
            try:
                nd = json.loads(nd_m.group(1))
                bid = nd.get("buildId") if isinstance(nd, dict) else None
                if bid and isinstance(bid, str):
                    p = urlparse(page_url)
                    origin = f"{p.scheme}://{p.netloc}" if p.scheme and p.netloc else ""
                    if origin:
                        js_urls.add(f"{origin}/_next/static/{bid}/_buildManifest.js")
                        js_urls.add(f"{origin}/_next/static/{bid}/_ssgManifest.js")
            except Exception:
                pass

    for fm in _FORM_BLOCK_RE.finditer(body):
        tag = fm.group(1)
        inner = fm.group(2) or ""
        act_m = _FORM_ATTR_ACTION_RE.search(tag)
        met_m = _FORM_ATTR_METHOD_RE.search(tag)
        action = urljoin(page_url, act_m.group(1).strip()) if act_m else page_url
        method = (met_m.group(1).strip().upper() if met_m else "GET")
        if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            method = "GET"
        inputs: list[str] = []
        for inp in _INPUT_TAG_RE.finditer(inner):
            it = inp.group(0)
            nm = _INPUT_NAME_RE.search(it)
            if nm:
                pname = nm.group(1).strip()
                if pname:
                    inputs.append(pname)
                    form_params.add(pname)
                    tm = _INPUT_TYPE_RE.search(it)
                    if tm and tm.group(1).strip().lower() == "hidden":
                        hidden_inputs.add(pname)
        forms.append({"action": action, "method": method, "inputs": sorted(set(inputs))})

    return {
        "links": sorted(links),
        "js_urls": sorted(js_urls),
        "forms": forms,
        "form_params": sorted(form_params),
        "hidden_inputs": sorted(hidden_inputs),
    }


def _in_scope(ctx: RunContext, url: str) -> bool:
    host = urlparse(url).hostname or ""
    return bool(host and ctx.scope.allowed(host))


def crawl_from_flows(ctx: RunContext, flows: list[FlowRecord]) -> dict[str, Any]:
    """Harvest links, JS bundle URLs, HTML forms, and hidden parameters passively from FlowRecords."""
    links: set[str] = set()
    js_urls: set[str] = set()
    forms: list[dict[str, Any]] = []
    seen_forms: set[tuple[str, str]] = set()
    form_params: set[str] = set()
    hidden_inputs: set[str] = set()

    for fr in flows:
        if not fr.url or not _in_scope(ctx, fr.url):
            continue
        p = urlparse(fr.url)
        if p.path.lower().endswith(".js") or "javascript" in (
            (fr.resp_headers or {}).get("content-type") or (fr.resp_headers or {}).get("Content-Type") or ""
        ).lower():
            js_urls.add(fr.url)
        if not fr.resp_body:
            continue
        ext = extract_from_html_or_js(fr.resp_body, fr.url)
        for u in ext["links"]:
            if _in_scope(ctx, u):
                links.add(u)
        for ju in ext["js_urls"]:
            if _in_scope(ctx, ju):
                js_urls.add(ju)
        for fm in ext["forms"]:
            act = fm["action"]
            if _in_scope(ctx, act) and (fm["method"], act) not in seen_forms:
                seen_forms.add((fm["method"], act))
                forms.append(fm)
        form_params.update(ext["form_params"])
        hidden_inputs.update(ext["hidden_inputs"])

    return {
        "links": sorted(links),
        "js_urls": sorted(js_urls),
        "forms": forms,
        "form_params": sorted(form_params),
        "hidden_inputs": sorted(hidden_inputs),
    }


def _katana_urls(ctx: RunContext, base_url: str, js_depth: int) -> list[str]:
    if not shutil.which("katana"):
        return []
    try:
        out = subprocess.run(
            ["katana", "-u", base_url, "-jc", "-d", str(js_depth), "-silent"],
            capture_output=True, text=True, timeout=300,
        )
    except Exception:
        return []
    urls: list[str] = []
    for line in out.stdout.splitlines():
        u = line.strip()
        if u and _in_scope(ctx, u):
            urls.append(u)
    return sorted(set(urls))


def crawl_detailed(
    ctx: RunContext,
    base_url: str,
    js_depth: int = 2,
    seed_flows: list[FlowRecord] | None = None,
    passive: bool = False,
) -> dict[str, Any]:
    """Discover links, JS files, forms, and hidden form params via FlowStore + BFS + katana."""
    if base_url and not ctx.scope.allowed(base_url):
        ctx.audit.record("scope_drop", base_url, reason="crawler base out of scope")
        return {"urls": [], "js_urls": [], "links": [], "forms": [], "form_params": [], "hidden_inputs": []}

    flow_res = crawl_from_flows(ctx, seed_flows or [])
    links: set[str] = set(flow_res["links"])
    js_urls: set[str] = set(flow_res["js_urls"])
    forms: list[dict[str, Any]] = list(flow_res["forms"])
    seen_forms = {(f["method"], f["action"]) for f in forms}
    form_params: set[str] = set(flow_res["form_params"])
    hidden_inputs: set[str] = set(flow_res["hidden_inputs"])

    if passive or not base_url:
        all_urls = sorted(links | js_urls)
        return {
            "urls": all_urls,
            "js_urls": sorted(js_urls),
            "links": sorted(links),
            "forms": forms,
            "form_params": sorted(form_params),
            "hidden_inputs": sorted(hidden_inputs),
        }

    rcfg = ctx.settings.get("recon", {})
    max_pages = int(rcfg.get("crawl_max_pages", 20))
    depth_limit = max(1, int(rcfg.get("crawl_depth", js_depth)))

    start_url = base_url if urlparse(base_url).path else (base_url.rstrip("/") + "/")
    visited: set[str] = set()
    queue: deque[tuple[str, int]] = deque([(start_url, 0)])
    for seed_u in sorted(links)[:8]:
        queue.append((seed_u, 1))

    client = SafeClient(ctx)
    try:
        while queue and len(visited) < max_pages:
            cur_url, depth = queue.popleft()
            norm_url = cur_url.split("#", 1)[0]
            if norm_url in visited or not _in_scope(ctx, norm_url):
                continue
            if _DROP_EXT_RE.search(urlparse(norm_url).path):
                continue
            visited.add(norm_url)
            try:
                r = client.get(norm_url, reason="recon:crawl")
            except Exception:
                continue
            if r is None or r.status_code not in (200, 201):
                continue
            ct = (r.headers.get("content-type") or "").lower()
            if "javascript" in ct or urlparse(norm_url).path.lower().endswith(".js"):
                js_urls.add(norm_url)
            ext = extract_from_html_or_js(r.text or "", norm_url)
            for ju in ext["js_urls"]:
                if _in_scope(ctx, ju):
                    js_urls.add(ju)
            for fm in ext["forms"]:
                if _in_scope(ctx, fm["action"]) and (fm["method"], fm["action"]) not in seen_forms:
                    seen_forms.add((fm["method"], fm["action"]))
                    forms.append(fm)
            form_params.update(ext["form_params"])
            hidden_inputs.update(ext["hidden_inputs"])
            for nxt in ext["links"]:
                if _in_scope(ctx, nxt):
                    links.add(nxt)
                    if depth < depth_limit and nxt not in visited:
                        queue.append((nxt, depth + 1))
    finally:
        client.close()

    for ku in _katana_urls(ctx, base_url, depth_limit):
        if urlparse(ku).path.lower().endswith(".js"):
            js_urls.add(ku)
        else:
            links.add(ku)

    all_urls = sorted(links | js_urls | {f["action"] for f in forms})
    return {
        "urls": all_urls,
        "js_urls": sorted(js_urls),
        "links": sorted(links),
        "forms": forms,
        "form_params": sorted(form_params),
        "hidden_inputs": sorted(hidden_inputs),
    }


def crawl(ctx: RunContext, base_url: str, js_depth: int = 2) -> list[str]:
    """Return discovered in-scope URLs (including JS bundles)."""
    return crawl_detailed(ctx, base_url, js_depth=js_depth)["urls"]
