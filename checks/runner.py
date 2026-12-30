"""Load knowledge signatures (YAML) and dispatch each to its detector module."""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import glob
import importlib
import json
import os
import re
import time
from typing import Any, Optional

import yaml

from core.models import Endpoint, Finding, dump_json
from parser.oauth_flow import parse as parse_oauth
from parser.identity import learn
from capture.flow_store import FlowStore
from checks.base import CheckInput

KNOWLEDGE_DIR = os.path.join(os.path.dirname(__file__), "knowledge")
DETECTOR_PKG = "checks.detectors"

# Detectors that send NEW requests to the target. Skipped in passive mode so a
# bug-bounty recon pass adds zero traffic to the target.
ACTIVE_DETECTORS = {
    "redirect_uri", "idor_ato", "session_invalidation", "userinfo",
    "yaml_probe", "api_auth_bypass", "graphql_auth",
    "open_redirect", "race_conditions", "host_header",
}

_JWT_OR_JWE_RE = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*")


def _flow_has_jwt_or_jwe(flows: list) -> bool:
    for fr in flows or ():
        for val in (fr.req_headers or {}).values():
            if _JWT_OR_JWE_RE.search(str(val)):
                return True
        if (
            _JWT_OR_JWE_RE.search(fr.url or "")
            or _JWT_OR_JWE_RE.search(fr.req_body or "")
            or _JWT_OR_JWE_RE.search(fr.resp_body or "")
        ):
            return True
        for val in (fr.resp_headers or {}).values():
            if _JWT_OR_JWE_RE.search(str(val)):
                return True
    return False


def load_signatures(path: Optional[str] = None) -> list[dict]:
    sigs = []
    for fp in sorted(glob.glob(os.path.join(path or KNOWLEDGE_DIR, "*.yaml"))):
        try:
            with open(fp) as f:
                data = yaml.safe_load(f)
            if data:
                data["_file"] = fp
                sigs.append(data)
        except Exception:
            continue
    return sigs


def _applies(sig: dict, oauth, flows: Optional[list] = None) -> bool:
    cond = (sig.get("applies_when") or "").lower()
    if not cond:
        return True
    det = (sig.get("detector") or "").lower()
    if "code_challenge" in cond or "authorize request" in cond:
        return bool(oauth.authorize_url)
    if "jwt" in cond or det in ("jwt_checks", "jwt_crack"):
        return bool(oauth.id_token or getattr(oauth, "bearer_jwts", None) or _flow_has_jwt_or_jwe(flows or []))
    if "id_token" in cond:
        return bool(oauth.id_token or getattr(oauth, "bearer_jwts", None))
    if flows is not None:
        if "html" in cond and not any(
            "html" in ((fr.resp_headers.get("content-type") or fr.resp_headers.get("Content-Type") or "").lower())
            for fr in flows
        ):
            return False
        if "post" in cond and not any(fr.method.upper() in ("POST", "PUT", "PATCH") for fr in flows):
            return False
    return True


class ScopedFlowStore:
    """Wraps a FlowStore so detectors only ever see in-scope hosts. Prevents
    false positives from third-party/tracking/leftover traffic in the capture."""
    def __init__(self, store, scope):
        self._store = store
        self._scope = scope

    def iter_flows(self, user=None):
        for fr in self._store.iter_flows(user):
            try:
                if self._scope.allowed(fr.host):
                    yield fr
            except Exception:
                continue

    def __getattr__(self, name):
        return getattr(self._store, name)


def _load_master_endpoints(run_dir: str) -> list[Endpoint]:
    path = os.path.join(run_dir, "master_endpoints.json")
    if not os.path.isfile(path):
        return []
    try:
        with open(path) as f:
            rows = json.load(f) or []
        return [Endpoint.from_dict(r) for r in rows if isinstance(r, dict)]
    except Exception:
        return []


def _execute_signature(ctx, store, oauth_a, oauth_b, identities, resolved_endpoints, base_url, sig: dict) -> tuple[list[Finding], dict[str, Any]]:
    detector_name = sig.get("detector")
    sig_id = str(sig.get("id") or detector_name or "unknown")
    sig_cat = str(sig.get("category") or "")
    is_active = bool(detector_name in ACTIVE_DETECTORS or sig.get("active"))
    t0 = time.perf_counter()
    hits: list[Finding] = []
    err = ""
    try:
        mod = importlib.import_module(f"{DETECTOR_PKG}.{detector_name}")
        ci = CheckInput(
            ctx=ctx, store=store, oauth_a=oauth_a, oauth_b=oauth_b,
            identities=identities, endpoints=resolved_endpoints,
            signature=sig, base_url=base_url,
        )
        hits = list(mod.run(ci) or [])
    except Exception as e:
        err = str(e)
        ctx.audit.record("check_error", detector_name, reason=err)
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    metric: dict[str, Any] = {
        "id": sig_id,
        "detector": detector_name,
        "category": sig_cat,
        "active": is_active,
        "elapsed_ms": elapsed_ms,
        "findings": len(hits),
    }
    if err:
        metric["error"] = err[:200]
    return hits, metric


def _prepare_run(
    ctx,
    base_url: Optional[str] = None,
    endpoints: Optional[list] = None,
    passive: bool = False,
    categories: Optional[set[str] | list[str]] = None,
):
    store = ScopedFlowStore(FlowStore(ctx.run_dir), ctx.scope)
    oauth_a = parse_oauth(store, "A")
    oauth_b = parse_oauth(store, "B")
    identities = learn(store)
    flows_a = list(store.iter_flows("A"))
    resolved_endpoints = endpoints if endpoints is not None else _load_master_endpoints(ctx.run_dir)
    cat_filter = {c.lower() for c in categories} if categories else None

    eligible: list[dict] = []
    for sig in load_signatures():
        if sig.get("enabled") is False:
            continue
        if cat_filter:
            # Match the filter against the signature's category OR its detector name OR its
            # id, so `--only jwt_crack` (a detector/signature name) works as naturally as
            # `--only jwt` (a category). Previously only category matched, silently running
            # nothing when a user named the detector.
            sig_cat = (sig.get("category") or "").lower()
            sig_det = (sig.get("detector") or "").lower()
            sig_id = (sig.get("id") or "").lower()
            if (sig_cat not in cat_filter and sig_det not in cat_filter and sig_id not in cat_filter
                    and not ("headers" in cat_filter and sig.get("detector") == "cors_headers")):
                continue
        if not _applies(sig, oauth_a, flows_a):
            continue
        detector_name = sig.get("detector")
        if not detector_name:
            continue
        if passive and (detector_name in ACTIVE_DETECTORS or sig.get("active")):
            continue        # passive mode: no new requests to the target
        eligible.append(sig)
    return store, oauth_a, oauth_b, identities, flows_a, resolved_endpoints, eligible


def _finalize_run(
    ctx,
    findings: list[Finding],
    metrics: list[dict[str, Any]],
    flows_a: list,
    resolved_endpoints: list,
    base_url: Optional[str],
    postprocess: bool,
    correlate: bool,
) -> list[Finding]:
    if getattr(ctx, "run_dir", None):
        try:
            dump_json(os.path.join(ctx.run_dir, "detector_metrics.json"), metrics)
        except Exception:
            pass
    if postprocess:
        from checks.postprocess import postprocess_findings

        findings = postprocess_findings(
            findings,
            flows=flows_a,
            endpoints=resolved_endpoints,
            base_url=base_url,
            scope=ctx.scope,
            audit=ctx.audit,
            correlate=correlate,
        )
    return findings


async def run_async(
    ctx,
    base_url: Optional[str] = None,
    endpoints: Optional[list] = None,
    passive: bool = False,
    categories: Optional[set[str] | list[str]] = None,
    *,
    postprocess: bool = True,
    correlate: bool = False,
    max_workers: Optional[int] = None,
) -> list[Finding]:
    """Bounded async runner executing eligible knowledge signatures concurrently."""
    store, oauth_a, oauth_b, identities, flows_a, resolved_endpoints, eligible = _prepare_run(
        ctx, base_url, endpoints, passive, categories,
    )
    cfg_workers = (getattr(ctx, "settings", {}) or {}).get("checks", {}).get("max_workers", 4)
    workers = max(1, int(max_workers if max_workers is not None else cfg_workers))
    sem = asyncio.Semaphore(max(1, min(workers, max(1, len(eligible)))))

    async def _one(sig: dict):
        async with sem:
            return await asyncio.to_thread(
                _execute_signature,
                ctx, store, oauth_a, oauth_b, identities, resolved_endpoints, base_url, sig,
            )

    results = await asyncio.gather(*(_one(s) for s in eligible))
    findings: list[Finding] = []
    metrics: list[dict[str, Any]] = []
    for hits, m in results:
        findings.extend(hits)
        metrics.append(m)
    return _finalize_run(ctx, findings, metrics, flows_a, resolved_endpoints, base_url, postprocess, correlate)


def run(
    ctx,
    base_url: Optional[str] = None,
    endpoints: Optional[list] = None,
    passive: bool = False,
    categories: Optional[set[str] | list[str]] = None,
    *,
    postprocess: bool = True,
    correlate: bool = False,
    max_workers: Optional[int] = None,
) -> list[Finding]:
    store, oauth_a, oauth_b, identities, flows_a, resolved_endpoints, eligible = _prepare_run(
        ctx, base_url, endpoints, passive, categories,
    )
    cfg_workers = (getattr(ctx, "settings", {}) or {}).get("checks", {}).get("max_workers", 4)
    workers = max(1, int(max_workers if max_workers is not None else cfg_workers))
    findings: list[Finding] = []
    metrics: list[dict[str, Any]] = []

    if workers > 1 and len(eligible) > 1:
        with ThreadPoolExecutor(max_workers=min(workers, len(eligible))) as pool:
            results = list(pool.map(
                lambda s: _execute_signature(
                    ctx, store, oauth_a, oauth_b, identities, resolved_endpoints, base_url, s
                ),
                eligible,
            ))
        for hits, m in results:
            findings.extend(hits)
            metrics.append(m)
    else:
        for sig in eligible:
            hits, m = _execute_signature(
                ctx, store, oauth_a, oauth_b, identities, resolved_endpoints, base_url, sig
            )
            findings.extend(hits)
            metrics.append(m)

    return _finalize_run(ctx, findings, metrics, flows_a, resolved_endpoints, base_url, postprocess, correlate)
