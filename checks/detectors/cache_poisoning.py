"""Web Cache Deception, Cache Poisoning (headers, CORS, parameter cloaking, Fat GET), and safe CPDoS detector.

All active probes enforce a unique cache-buster query parameter (`ar_cb=...`)
so shared production caches are never poisoned or disrupted.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from checks.base import CheckInput
from checks.common import (
    build_evidence,
    cache_busted_url,
    clean_req_headers,
    hdr_map,
    make_finding,
    responses_near_identical,
)
from core.http import SafeClient, batch_requests
from core.models import Confidence, Finding, FlowRecord, Severity
from engine.diff import _is_error_body, response_markers

_CACHE_HDRS = (
    "x-cache", "cf-cache-status", "cache-status", "x-cache-hits",
    "age", "akamai-cache-status", "cloudflare-cdn-cache-status", "x-varnish",
)
_STATIC_ASSET_RE = re.compile(r"(?i)(\.(js|css|svg|png|jpe?g|gif|webp|woff2?|ico|map|txt)$|^/_next/static/|^/assets/)")
_UNKEYED_REFLECT_HDRS = (
    "x-forwarded-host", "x-host", "x-forwarded-scheme", "x-forwarded-proto",
    "x-forwarded-port", "x-forwarded-prefix", "x-http-host-override",
    "x-original-host", "true-client-host", "x-original-url", "forwarded",
)
_POISON_HOST = "evil.ar7k9z.example"
_CANARY = "ar7k9z"


def _f(sig: dict[str, Any], fid: str, title: str, sev: str, conf: str, ev: dict[str, Any],
       endpoint: str = "", poc: str = "", notes: str = "") -> Finding:
    return make_finding(
        sig, fid=fid, title=title, category="web-cache-poisoning",
        severity=sev, confidence=conf, endpoint=endpoint,
        default_ref=sig.get("rfc9700_ref", "OWASP WSTG-ATHN / PortSwigger WCD"),
        evidence=ev, poc=poc, notes=notes,
    )


def _analyze_cache_headers(rh: dict[str, str]) -> dict[str, Any]:
    cc = rh.get("cache-control", "").lower()
    cdn_cc = (rh.get("cdn-cache-control") or rh.get("surrogate-control") or "").lower()
    vary = rh.get("vary", "").lower()
    cache_signals = {h: rh[h] for h in _CACHE_HDRS if h in rh}
    is_hit = any("hit" in str(v).lower() for v in cache_signals.values())
    if not is_hit and cache_signals.get("age", "").isdigit() and int(cache_signals["age"]) > 0:
        is_hit = True

    def _is_shared_cacheable(val: str) -> bool:
        if not val:
            return False
        if "public" in val:
            return True
        m_smax = re.search(r"s-maxage\s*=\s*(\d+)", val)
        if m_smax and int(m_smax.group(1)) > 0:
            return True
        return False

    private_cc = "no-store" in cc or "private" in cc
    cdn_public = _is_shared_cacheable(cc) or _is_shared_cacheable(cdn_cc)
    cdn_overrides_private = private_cc and _is_shared_cacheable(cdn_cc)
    has_max_age = bool(re.search(r"max-age\s*=\s*[1-9]\d*", cc))
    return {
        "cache_control": cc or "missing",
        "cdn_cache_control": cdn_cc,
        "vary": vary,
        "cache_headers": cache_signals,
        "is_hit": is_hit,
        "private_cc": private_cc,
        "cdn_public": cdn_public,
        "cdn_overrides_private": cdn_overrides_private,
        "has_nonzero_max_age": has_max_age,
    }


def run_passive(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    for fr in ci.store.iter_flows("A"):
        ep = (fr.path or "").split("?")[0]
        reqh = hdr_map(fr.req_headers)
        rh = hdr_map(fr.resp_headers)
        cp = _analyze_cache_headers(rh)
        has_auth = bool(reqh.get("authorization") or reqh.get("cookie"))
        is_static = bool(_STATIC_ASSET_RE.search(ep))

        # 1) CDN-Cache-Control / Surrogate-Control overrides private Cache-Control
        if has_auth and fr.status == 200 and not is_static and cp["cdn_overrides_private"]:
            if ("cdn_override", ep) not in seen:
                seen.add(("cdn_override", ep))
                out.append(_f(
                    ci.signature, "cache_cdn_private_override",
                    f"CDN cache directive overrides private Cache-Control on authenticated route ({ep})",
                    Severity.HIGH.value, Confidence.HIGH.value,
                    build_evidence(
                        classification="confirmed_unsafe_behavior",
                        methodology="passive_cdn_cache_control_discrepancy",
                        source="CDN-Cache-Control/Surrogate-Control",
                        target=ep,
                        defense_profile=cp,
                        false_positive_assessment="Origin emitted private/no-store Cache-Control while CDN-Cache-Control/Surrogate-Control permits public/s-maxage caching.",
                        remediation="Align Cache-Control, CDN-Cache-Control, and Surrogate-Control to `no-store, private` on authenticated responses.",
                    ),
                    endpoint=ep,
                    notes="Shared CDN layer may cache authenticated user responses despite browser-private Cache-Control.",
                ))

        # 2) Authenticated dynamic/API response served with cacheable headers or cache HIT
        elif has_auth and fr.status == 200 and not is_static and not cp["private_cc"]:
            if cp["cdn_public"] or cp["is_hit"] or cp["has_nonzero_max_age"]:
                if ("auth_cache", ep) not in seen:
                    seen.add(("auth_cache", ep))
                    out.append(_f(
                        ci.signature, "cache_auth_response_cacheable",
                        f"Authenticated response lacks private/no-store caching protection ({ep})",
                        Severity.HIGH.value if cp["is_hit"] else Severity.MEDIUM.value,
                        Confidence.HIGH.value,
                        build_evidence(
                            classification="confirmed_unsafe_behavior" if cp["is_hit"] else "potential_vulnerability",
                            methodology="passive_auth_cache_header_audit",
                            target=ep,
                            defense_profile=cp,
                            false_positive_assessment="Authenticated 200 response lacked private/no-store and carried public/max-age/HIT cache indicators.",
                            remediation="Return `Cache-Control: no-store, private` on all authenticated responses.",
                            extra={"cache_control": cp["cache_control"], "cache_headers": cp["cache_headers"]},
                        ),
                        endpoint=ep,
                        notes="Authenticated responses should include Cache-Control: no-store, private to prevent Web Cache Deception.",
                    ))

        # 3) Missing Vary on dynamic Origin-reflecting CORS or cached auth responses
        acao = rh.get("access-control-allow-origin", "")
        req_orig = reqh.get("origin", "")
        if fr.status == 200 and (cp["is_hit"] or cp["cdn_public"]):
            if acao and acao != "*" and req_orig and acao == req_orig and "origin" not in cp["vary"]:
                if ("vary_origin", ep) not in seen:
                    seen.add(("vary_origin", ep))
                    out.append(_f(
                        ci.signature, "cache_missing_vary_origin",
                        f"Cacheable CORS response dynamically reflects Origin without Vary: Origin ({ep})",
                        Severity.HIGH.value, Confidence.HIGH.value,
                        build_evidence(
                            classification="confirmed_unsafe_behavior",
                            methodology="passive_cors_cache_vary_audit",
                            source="Origin",
                            target=ep,
                            defense_profile=cp,
                            false_positive_assessment="ACAO matched dynamic request Origin on a cacheable response lacking `Vary: Origin`.",
                            remediation="Add `Vary: Origin` whenever Access-Control-Allow-Origin is dynamically generated.",
                            extra={"acao": acao, "vary": cp["vary"] or "missing"},
                        ),
                        endpoint=ep,
                        notes="Dynamic ACAO without Vary: Origin enables CORS cache poisoning.",
                    ))
            elif has_auth and not is_static and cp["is_hit"] and "authorization" not in cp["vary"] and "cookie" not in cp["vary"]:
                if ("vary_auth", ep) not in seen:
                    seen.add(("vary_auth", ep))
                    out.append(_f(
                        ci.signature, "cache_missing_vary_auth",
                        f"Cached authenticated response lacks Vary: Authorization/Cookie ({ep})",
                        Severity.MEDIUM.value, Confidence.MEDIUM.value,
                        build_evidence(
                            classification="potential_vulnerability",
                            methodology="passive_auth_cache_vary_audit",
                            target=ep,
                            defense_profile=cp,
                            remediation="Disable caching on authenticated routes (`no-store, private`) rather than relying on Vary.",
                        ),
                        endpoint=ep,
                        notes="Cache hit on authenticated response without Vary on auth headers.",
                    ))

        # 4) Error response cached (CPDoS surface)
        if fr.status >= 400 and (cp["cdn_public"] or cp["is_hit"] or cp["cdn_overrides_private"]):
            if ("err_cache", ep) not in seen:
                seen.add(("err_cache", ep))
                out.append(_f(
                    ci.signature, "cpdos_error_cached",
                    f"HTTP {fr.status} error response appears cacheable ({ep})",
                    Severity.MEDIUM.value, Confidence.MEDIUM.value,
                    build_evidence(
                        classification="confirmed_unsafe_behavior" if cp["is_hit"] else "potential_vulnerability",
                        methodology="passive_cpdos_error_cache_audit",
                        target=ep,
                        defense_profile=cp,
                        remediation="Configure CDN/cache to never store 4xx/5xx error responses.",
                        extra={"status": fr.status, "cache_control": cp["cache_control"], "cache_headers": cp["cache_headers"]},
                    ),
                    endpoint=ep,
                    notes="Caching 4xx/5xx error responses enables CPDoS via unkeyed header/method errors.",
                ))

        # 5) Unkeyed header reflection observed alongside cache telemetry
        if fr.status == 200 and cp["cache_headers"]:
            resp_blob = (fr.resp_body or "") + " " + rh.get("location", "")
            for uh in _UNKEYED_REFLECT_HDRS:
                val = reqh.get(uh, "")
                if val and len(val) >= 4 and val in resp_blob and ("passive_uh", ep, uh) not in seen:
                    seen.add(("passive_uh", ep, uh))
                    out.append(_f(
                        ci.signature, "cache_unkeyed_header_surface",
                        f"Header '{uh}' reflected on cache-fronted endpoint ({ep})",
                        Severity.MEDIUM.value, Confidence.MEDIUM.value,
                        build_evidence(
                            classification="potential_vulnerability",
                            methodology="passive_unkeyed_header_reflection",
                            source=uh,
                            target=ep,
                            defense_profile=cp,
                            remediation=f"Ignore `{uh}` or include it in the cache key.",
                        ),
                        endpoint=ep,
                        notes="Test with an isolated cache buster to confirm cache poisoning persistence.",
                    ))
    return out


def _probe_wcd(
    ci: CheckInput,
    client: SafeClient,
    fr: FlowRecord,
    markers_a: list[str],
    auth_hdrs: dict[str, str],
    unauth_hdrs: dict[str, str],
    seen: set[tuple[str, str]],
) -> Finding | None:
    p = urlparse(fr.url)
    ep = p.path
    if ("wcd", ep) in seen or len(seen) >= 15:
        return None
    seen.add(("wcd", ep))

    ep_clean = ep.rstrip("/") or "/"
    trimmed = ep.lstrip("/")
    variants = [
        ("static_segment", f"{ep_clean}/ar7k9z_wcd.css"),
        ("semicolon_delim", f"{ep_clean};ar7k9z.css"),
        ("encoded_semicolon", f"{ep_clean}%3bar7k9z.css"),
        ("encoded_question", f"{ep_clean}%3far7k9z.css"),
        ("encoded_hash", f"{ep_clean}%23ar7k9z.css"),
        ("encoded_traversal", f"{ep_clean}%2f..%2fstatic%2far7k9z.css"),
        ("static_prefix_norm", f"/static/..%2f{trimmed}"),
    ]

    ctrl_resp = None
    for vname, vpath in variants:
        test_url = cache_busted_url(urlunparse(p._replace(path=vpath)))
        try:
            r_auth = client.get(test_url, headers=auth_hdrs, reason=f"cache_wcd:auth:{vname}")
        except Exception:
            continue
        if r_auth is None or r_auth.status_code != 200 or _is_error_body(r_auth.text or ""):
            continue
        a_hits = response_markers(r_auth.text or "", markers_a) if markers_a else []
        if markers_a and not a_hits:
            continue

        try:
            r_unauth = client.get(test_url, headers=unauth_hdrs, reason=f"cache_wcd:unauth:{vname}")
        except Exception:
            continue
        if r_unauth is None or r_unauth.status_code != 200 or _is_error_body(r_unauth.text or ""):
            continue

        u_hits = response_markers(r_unauth.text or "", markers_a) if markers_a else []
        cp_u = _analyze_cache_headers(hdr_map(dict(r_unauth.headers)))
        same_body = bool(u_hits) or responses_near_identical(r_auth, r_unauth)
        if not same_body:
            continue

        # Without User A markers or a cache HIT header, verify it's not a global catch-all SPA shell
        if not u_hits and not cp_u["is_hit"]:
            if ctrl_resp is None:
                ctrl_url = cache_busted_url(urlunparse(p._replace(path="/__ar_wcd_ctrl_9x__.css")))
                try:
                    ctrl_resp = client.get(ctrl_url, headers=unauth_hdrs, reason="cache_wcd:neg_ctrl")
                except Exception:
                    ctrl_resp = None
            if responses_near_identical(r_unauth, ctrl_resp):
                continue

        return _f(
            ci.signature, "web_cache_deception",
            f"Web Cache Deception via URL discrepancy ({vname}) at {ep}",
            Severity.CRITICAL.value, Confidence.HIGH.value,
            build_evidence(
                classification="confirmed_vulnerability",
                methodology=f"active_wcd_{vname}",
                source=vpath,
                target=ep,
                defense_profile=cp_u,
                false_positive_assessment="Authenticated response served at static-discrepancy URL was subsequently readable unauthenticated.",
                reproduction_steps=f"1) Request `{test_url}` authenticated as User A. 2) Fetch the exact URL unauthenticated.",
                remediation="Set `Cache-Control: no-store, private`, disable extension-only cache rules, and align delimiter normalization between CDN and origin.",
                extra={"variant": vname, "url": test_url, "leaked_markers": u_hits, "cache_hit": cp_u["is_hit"]},
            ),
            endpoint=ep, poc=test_url,
            notes="Authenticated response served at static-looking discrepancy URL was readable unauthenticated.",
        )
    return None


def _cap_reached(seen: set[tuple[str, str]], bucket: str, limit: int = 10) -> bool:
    """Bound active probing independently per sub-technique bucket."""
    return sum(1 for k, _ in seen if k == bucket) >= limit


def _probe_unkeyed_headers(
    ci: CheckInput,
    client: SafeClient,
    fr: FlowRecord,
    unauth_hdrs: dict[str, str],
    seen: set[tuple[str, str]],
) -> list[Finding]:
    out: list[Finding] = []
    ep = (fr.path or "").split("?")[0]
    if ("uh_ep", ep) in seen or _cap_reached(seen, "uh_ep", 10):
        return out
    seen.add(("uh_ep", ep))

    # A) Reflection headers: X-Forwarded-Host, X-Host, X-HTTP-Host-Override, X-Original-Host, X-Forwarded-Prefix, Forwarded
    reflect_probes = (
        ("X-Forwarded-Host", _POISON_HOST, _POISON_HOST, "cache_poisoning_xfh"),
        ("X-Host", _POISON_HOST, _POISON_HOST, "cache_poisoning_x_host"),
        ("X-HTTP-Host-Override", _POISON_HOST, _POISON_HOST, "cache_poisoning_host_override"),
        ("X-Original-Host", _POISON_HOST, _POISON_HOST, "cache_poisoning_original_host"),
        ("X-Forwarded-Prefix", "/__ar_prefix__", "/__ar_prefix__", "cache_poisoning_prefix"),
        ("Forwarded", f"host={_POISON_HOST}", _POISON_HOST, "cache_poisoning_rfc7239"),
    )
    pending_reflect: list[tuple[str, str, str, str, str]] = []
    inject_reqs: list[tuple[str, str, dict[str, Any]]] = []
    for hdr_name, hdr_val, needle, fid in reflect_probes:
        key = (fid, ep)
        if key in seen:
            continue
        seen.add(key)
        cb_url = cache_busted_url(fr.url)
        h_poison = dict(unauth_hdrs)
        h_poison[hdr_name] = hdr_val
        pending_reflect.append((hdr_name, hdr_val, needle, fid, cb_url))
        inject_reqs.append(("GET", cb_url, {"headers": h_poison, "reason": f"cache_poison:{hdr_name.lower()}_inject"}))

    if inject_reqs:
        inject_resps = batch_requests(ci.ctx, inject_reqs, client=client)
        verify_candidates: list[tuple[str, str, str, str, str]] = []
        verify_reqs: list[tuple[str, str, dict[str, Any]]] = []
        for (hdr_name, hdr_val, needle, fid, cb_url), r1 in zip(pending_reflect, inject_resps):
            if r1 is None:
                continue
            r1_loc = hdr_map(dict(r1.headers)).get("location", "")
            if needle in (r1.text or "") or needle in r1_loc:
                verify_candidates.append((hdr_name, hdr_val, needle, fid, cb_url))
                verify_reqs.append(("GET", cb_url, {"headers": unauth_hdrs, "reason": f"cache_poison:{hdr_name.lower()}_verify"}))
        if verify_reqs:
            verify_resps = batch_requests(ci.ctx, verify_reqs, client=client)
            for (hdr_name, hdr_val, needle, fid, cb_url), r2 in zip(verify_candidates, verify_resps):
                r2_loc = hdr_map(dict(r2.headers)).get("location", "") if r2 is not None else ""
                if r2 is not None and (needle in (r2.text or "") or needle in r2_loc):
                    out.append(_f(
                        ci.signature, fid,
                        f"Cache Poisoning via unkeyed {hdr_name} at {ep}",
                        Severity.HIGH.value, Confidence.HIGH.value,
                        build_evidence(
                            classification="confirmed_vulnerability",
                            methodology=f"active_cache_poison_{hdr_name.lower()}",
                            source=hdr_name,
                            target=ep,
                            false_positive_assessment=f"Injected `{hdr_name}: {hdr_val}` persisted in a clean follow-up request on `{cb_url}`.",
                            remediation=f"Strip `{hdr_name}` at the edge or include it in the cache key.",
                            extra={"url": cb_url, "status": r2.status_code, "injected": hdr_val},
                        ),
                        endpoint=ep,
                        poc=cb_url,
                        notes=f"Reflected {hdr_name} persisted in cached response for clean follow-up request.",
                    ))

    # B) CORS Cache Poisoning (unkeyed Origin reflected without Vary: Origin)
    if ("cors_poison", ep) not in seen:
        seen.add(("cors_poison", ep))
        cb_url = cache_busted_url(fr.url)
        evil_origin = f"https://{_POISON_HOST}"
        h_cors = dict(unauth_hdrs)
        h_cors["Origin"] = evil_origin
        try:
            r1 = client.get(cb_url, headers=h_cors, reason="cache_poison:cors_inject")
        except Exception:
            r1 = None
        r1_acao = hdr_map(dict(r1.headers)).get("access-control-allow-origin", "") if r1 is not None else ""
        if r1 is not None and evil_origin in r1_acao:
            try:
                r2 = client.get(cb_url, headers=unauth_hdrs, reason="cache_poison:cors_verify")
            except Exception:
                r2 = None
            r2_acao = hdr_map(dict(r2.headers)).get("access-control-allow-origin", "") if r2 is not None else ""
            if r2 is not None and evil_origin in r2_acao:
                out.append(_f(
                    ci.signature, "cache_poisoning_cors",
                    f"CORS Cache Poisoning via unkeyed Origin at {ep}",
                    Severity.HIGH.value, Confidence.HIGH.value,
                    build_evidence(
                        classification="confirmed_vulnerability",
                        methodology="active_cache_poison_cors_origin",
                        source="Origin",
                        target=ep,
                        false_positive_assessment="Clean follow-up without Origin header received cached ACAO reflecting evil origin.",
                        remediation="Add `Vary: Origin` and validate Origin against an explicit allowlist.",
                        extra={"url": cb_url, "acao": r2_acao},
                    ),
                    endpoint=ep,
                    poc=cb_url,
                    notes="Dynamic ACAO persisted in cache for requests without Origin.",
                ))

    # C) Unkeyed Scheme / Port / URL Override poisoning
    if ("scheme_override", ep) not in seen:
        seen.add(("scheme_override", ep))
        cb_url = cache_busted_url(fr.url)
        try:
            r_base = client.get(cb_url, headers=unauth_hdrs, reason="cache_poison:scheme_base")
        except Exception:
            r_base = None
        if r_base is not None and r_base.status_code == 200:
            base_blob = (r_base.text or "") + hdr_map(dict(r_base.headers)).get("location", "")
            for hdr_name, hdr_val, fid, title_lbl in (
                ("X-Forwarded-Scheme", "http", "cache_poisoning_proto_redirect", "Scheme downgrade / redirect loop"),
                ("X-Forwarded-Proto", "http", "cache_poisoning_proto_redirect", "Proto downgrade / redirect loop"),
                ("Front-End-Https", "off", "cache_poisoning_frontend_https", "Front-End-Https scheme downgrade"),
                ("X-Forwarded-Port", "8080", "cache_poisoning_port_override", "X-Forwarded-Port redirect manipulation"),
                ("X-Original-URL", "/__ar_poison_404__", "cache_poisoning_url_override", "X-Original-URL path override"),
            ):
                if (fid, ep) in seen:
                    continue
                cb_atk = cache_busted_url(fr.url)
                h_inj = dict(unauth_hdrs)
                h_inj[hdr_name] = hdr_val
                try:
                    r_inj = client.get(cb_atk, headers=h_inj, reason=f"cache_poison:{fid}_inject")
                    r_chk = client.get(cb_atk, headers=unauth_hdrs, reason=f"cache_poison:{fid}_verify")
                except Exception:
                    continue
                if r_inj is None or r_chk is None:
                    continue
                inj_blob = (r_inj.text or "") + hdr_map(dict(r_inj.headers)).get("location", "")
                chk_blob = (r_chk.text or "") + hdr_map(dict(r_chk.headers)).get("location", "")
                if hdr_name in ("X-Forwarded-Scheme", "X-Forwarded-Proto", "Front-End-Https"):
                    poisoned = r_inj.status_code in (301, 302, 307, 308) and r_chk.status_code == r_inj.status_code
                elif hdr_name == "X-Forwarded-Port":
                    poisoned = (
                        (r_inj.status_code in (301, 302, 307, 308) and r_chk.status_code == r_inj.status_code)
                        or (":8080" not in base_blob and ":8080" in inj_blob and ":8080" in chk_blob)
                    )
                else:
                    poisoned = r_inj.status_code != 200 and r_chk.status_code == r_inj.status_code
                if poisoned:
                    seen.add((fid, ep))
                    out.append(_f(
                        ci.signature, fid,
                        f"Cache Poisoning via {title_lbl} ({hdr_name}) at {ep}",
                        Severity.HIGH.value, Confidence.HIGH.value,
                        build_evidence(
                            classification="confirmed_vulnerability",
                            methodology=f"active_{fid}",
                            source=hdr_name,
                            target=ep,
                            extra={"url": cb_atk, "baseline_status": r_base.status_code, "cached_status": r_chk.status_code},
                        ),
                        endpoint=ep,
                        poc=cb_atk,
                        notes=f"Unkeyed `{hdr_name}` altered response and persisted in cache.",
                    ))
    return out


def _probe_param_cloaking_and_fat_get(
    ci: CheckInput,
    client: SafeClient,
    fr: FlowRecord,
    unauth_hdrs: dict[str, str],
    seen: set[tuple[str, str]],
) -> list[Finding]:
    out: list[Finding] = []
    p = urlparse(fr.url)
    ep = p.path

    # 1) Parameter Cloaking via semicolon delimiter in query string
    if ("param_cloak", ep) not in seen and not _cap_reached(seen, "param_cloak", 10):
        seen.add(("param_cloak", ep))
        cb_tag = cache_busted_url(fr.url)
        cp = urlparse(cb_tag)
        base_qs = parse_qsl(cp.query, keep_blank_values=True)
        clean_url = urlunparse(cp._replace(query=urlencode(base_qs + [("utm_content", "1")])))
        cloak_url = f"{clean_url};callback={_CANARY}"
        try:
            r1 = client.get(cloak_url, headers=unauth_hdrs, reason="cache_poison:param_cloak_inject")
        except Exception:
            r1 = None
        if r1 is not None and _CANARY in (r1.text or ""):
            try:
                r2 = client.get(clean_url, headers=unauth_hdrs, reason="cache_poison:param_cloak_verify")
            except Exception:
                r2 = None
            if r2 is not None and _CANARY in (r2.text or ""):
                out.append(_f(
                    ci.signature, "cache_poisoning_param_cloaking",
                    f"Cache Poisoning via Parameter Cloaking (';' delimiter) at {ep}",
                    Severity.HIGH.value, Confidence.HIGH.value,
                    build_evidence(
                        classification="confirmed_vulnerability",
                        methodology="active_parameter_cloaking_semicolon",
                        source="query_semicolon_parameter",
                        target=ep,
                        false_positive_assessment="Cloaked `;callback=ar7k9z` parameter persisted in cached response for clean URL without semicolon.",
                        remediation="Normalize semicolon delimiters consistently between cache and origin or strip unkeyed query params.",
                        extra={"cloak_url": cloak_url, "clean_url": clean_url},
                    ),
                    endpoint=ep,
                    poc=clean_url,
                    notes="Origin parsed semicolon-cloaked parameter under cache key of clean URL.",
                ))

    # 2) Fat GET Cache Poisoning (form body on GET request)
    orig_qs = parse_qsl(p.query, keep_blank_values=True)
    if orig_qs and ("fat_get", ep) not in seen and not _cap_reached(seen, "fat_get", 10):
        seen.add(("fat_get", ep))
        cb_url = cache_busted_url(fr.url)
        first_k = orig_qs[0][0]
        h_fat = dict(unauth_hdrs)
        h_fat["Content-Type"] = "application/x-www-form-urlencoded"
        try:
            r1 = client.get(cb_url, headers=h_fat, content=f"{first_k}={_CANARY}".encode(), reason="cache_poison:fat_get_inject")
        except Exception:
            r1 = None
        if r1 is not None and _CANARY in (r1.text or ""):
            try:
                r2 = client.get(cb_url, headers=unauth_hdrs, reason="cache_poison:fat_get_verify")
            except Exception:
                r2 = None
            if r2 is not None and _CANARY in (r2.text or ""):
                out.append(_f(
                    ci.signature, "cache_poisoning_fat_get",
                    f"Fat GET Cache Poisoning on '{first_k}' at {ep}",
                    Severity.HIGH.value, Confidence.HIGH.value,
                    build_evidence(
                        classification="confirmed_vulnerability",
                        methodology="active_fat_get_cache_poisoning",
                        param=first_k,
                        source="GET_body",
                        target=ep,
                        false_positive_assessment="Body parameter sent on GET request overrode query param and persisted in cache for clean GET.",
                        remediation="Reject GET requests containing message bodies (HTTP 400) at edge and origin.",
                        extra={"url": cb_url, "param": first_k},
                    ),
                    endpoint=ep,
                    poc=cb_url,
                    notes="Origin processed GET request body while cache keyed only on URL.",
                ))
    return out


def _probe_cpdos(
    ci: CheckInput,
    client: SafeClient,
    fr: FlowRecord,
    unauth_hdrs: dict[str, str],
    seen: set[tuple[str, str]],
) -> list[Finding]:
    out: list[Finding] = []
    ep = (fr.path or "").split("?")[0]
    if ("cpdos", ep) in seen or _cap_reached(seen, "cpdos", 10):
        return out
    seen.add(("cpdos", ep))

    cb_base = cache_busted_url(fr.url)
    try:
        r_base = client.get(cb_base, headers=unauth_hdrs, reason="cpdos:baseline")
    except Exception:
        return out
    if r_base is None or r_base.status_code != 200 or len(r_base.text or "") <= 20:
        return out

    # 1) HMO (HTTP Method Override)
    for ovr_hdr, ovr_val in (("X-HTTP-Method-Override", "HEAD"), ("X-Method-Override", "POST")):
        cb_hmo = cache_busted_url(fr.url)
        h_hmo = dict(unauth_hdrs)
        h_hmo[ovr_hdr] = ovr_val
        try:
            r_ovr = client.get(cb_hmo, headers=h_hmo, reason=f"cpdos_hmo:{ovr_hdr}")
            r_chk = client.get(cb_hmo, headers=unauth_hdrs, reason="cpdos_hmo:verify")
        except Exception:
            continue
        if (
            r_ovr is not None and r_chk is not None
            and (r_ovr.status_code >= 400 or len(r_ovr.text or "") < 10)
            and r_chk.status_code == r_ovr.status_code
            and (r_chk.status_code >= 400 or len(r_chk.text or "") < 10)
        ):
            out.append(_f(
                ci.signature, "cpdos_hmo",
                f"CPDoS via HTTP Method Override ({ovr_hdr}: {ovr_val}) at {ep}",
                Severity.HIGH.value, Confidence.HIGH.value,
                build_evidence(
                    classification="confirmed_vulnerability",
                    methodology="active_cpdos_hmo",
                    source=ovr_hdr,
                    target=ep,
                    remediation=f"Strip `{ovr_hdr}` at the CDN/proxy and never cache error/HEAD bodies under GET keys.",
                    extra={"url": cb_hmo, "baseline_status": r_base.status_code,
                           "cached_status": r_chk.status_code, "cached_len": len(r_chk.text or "")},
                ),
                endpoint=ep,
                poc=cb_hmo,
                notes="Unkeyed method override caused an error/empty body that persisted in cache.",
            ))
            break

    # 2) Hop-by-Hop Header Stripping Cache Poisoning / CPDoS (Connection header abuse)
    for conn_val, stripped_hdr in (
        ("close, X-Forwarded-Host", "X-Forwarded-Host"),
        ("close, X-Forwarded-Proto", "X-Forwarded-Proto"),
        ("close, Host", "Host"),
        ("close, Cookie", "Cookie"),
    ):
        cb_hbh = cache_busted_url(fr.url)
        h_hbh = dict(unauth_hdrs)
        h_hbh["Connection"] = conn_val
        try:
            r_hbh = client.get(cb_hbh, headers=h_hbh, reason=f"cpdos_hbh:{stripped_hdr}")
            r_chk = client.get(cb_hbh, headers=unauth_hdrs, reason="cpdos_hbh:verify")
        except Exception:
            continue
        if r_hbh is None or r_chk is None:
            continue
        diverged = r_hbh.status_code >= 400 or r_hbh.status_code in (301, 302, 307, 308) or len(r_hbh.text or "") < 10
        persisted = r_chk.status_code == r_hbh.status_code and (
            r_hbh.status_code >= 400 or r_hbh.status_code in (301, 302, 307, 308) or len(r_chk.text or "") < 10
        )
        if not (diverged and persisted):
            continue
        # Negative control: Connection listing a bogus header must NOT cause the same divergence
        cb_ctrl = cache_busted_url(fr.url)
        h_ctrl = dict(unauth_hdrs)
        h_ctrl["Connection"] = "close, X-AR-Bogus-Ctrl-9x"
        try:
            r_ctrl = client.get(cb_ctrl, headers=h_ctrl, reason="cpdos_hbh:neg_ctrl")
        except Exception:
            r_ctrl = None
        if r_ctrl is not None and (
            r_ctrl.status_code == r_hbh.status_code and (
                r_ctrl.status_code >= 400 or r_ctrl.status_code in (301, 302, 307, 308) or len(r_ctrl.text or "") < 10
            )
        ):
            continue
        out.append(_f(
            ci.signature, "cpdos_hop_by_hop",
            f"Hop-by-Hop Cache Poisoning / CPDoS via Connection stripping `{stripped_hdr}` at {ep}",
            Severity.HIGH.value, Confidence.HIGH.value,
            build_evidence(
                classification="confirmed_vulnerability",
                methodology="active_cpdos_hop_by_hop_connection",
                source=f"Connection: {conn_val}",
                target=ep,
                false_positive_assessment=f"Verified `Connection: {conn_val}` persisted altered status/empty body in cache while bogus `Connection: close, X-AR-Bogus-Ctrl-9x` stayed 200 OK.",
                remediation="Sanitize client `Connection` headers at the edge proxy and prevent user-supplied hop-by-hop lists from stripping proxy-injected headers.",
                extra={"url": cb_hbh, "stripped_header": stripped_hdr, "baseline_status": r_base.status_code,
                       "cached_status": r_chk.status_code, "cached_len": len(r_chk.text or "")},
            ),
            endpoint=ep,
            poc=cb_hbh,
            notes=f"Client-supplied `Connection` stripped `{stripped_hdr}` and poisoned cache with status {r_chk.status_code}.",
        ))
        break

    # 3) Single-byte Range cache poisoning / CPDoS (safe bounded bytes=0-0 check)
    cb_rng = cache_busted_url(fr.url)
    h_rng = dict(unauth_hdrs)
    h_rng["Range"] = "bytes=0-0"
    try:
        r_rng = client.get(cb_rng, headers=h_rng, reason="cpdos_range:inject")
        r_chk_rng = client.get(cb_rng, headers=unauth_hdrs, reason="cpdos_range:verify")
    except Exception:
        r_rng = None
        r_chk_rng = None
    if (
        r_rng is not None and r_chk_rng is not None
        and (r_rng.status_code == 206 or len(r_rng.text or "") <= 4)
        and (r_chk_rng.status_code == 206 or (r_chk_rng.status_code == r_rng.status_code and len(r_chk_rng.text or "") <= 4))
    ):
        out.append(_f(
            ci.signature, "cache_poisoning_range_cpdos",
            f"CPDoS / Partial-Response Cache Poisoning via single-byte Range at {ep}",
            Severity.HIGH.value, Confidence.HIGH.value,
            build_evidence(
                classification="confirmed_vulnerability",
                methodology="active_cpdos_range_bytes_0_0",
                source="Range: bytes=0-0",
                target=ep,
                false_positive_assessment=f"Single-byte `Range: bytes=0-0` caused clean follow-up GET on `{cb_rng}` to receive cached HTTP {r_chk_rng.status_code} ({len(r_chk_rng.text or '')} bytes).",
                remediation="Include `Range` in the cache key or disable caching of 206 Partial Content responses under normal GET keys.",
                extra={"url": cb_rng, "baseline_status": r_base.status_code,
                       "cached_status": r_chk_rng.status_code, "cached_len": len(r_chk_rng.text or "")},
            ),
            endpoint=ep,
            poc=cb_rng,
            notes="Single-byte `Range: bytes=0-0` response (206/truncated) persisted for clean follow-up GET requests.",
        ))

    return out


def run_active(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    ident_a = ci.identities.get("A")
    markers_a = [m for m in ([ident_a.email, ident_a.user_id] + list(ident_a.emails)) if m] if ident_a else []

    client = SafeClient(ci.ctx)
    try:
        for fr in ci.store.iter_flows("A"):
            if fr.method.upper() != "GET" or fr.status != 200:
                continue
            reqh = hdr_map(fr.req_headers)
            has_auth = bool(reqh.get("authorization") or reqh.get("cookie"))
            auth_hdrs = clean_req_headers(fr.req_headers)
            unauth_hdrs = clean_req_headers(fr.req_headers, strip_auth=True)

            if has_auth:
                wcd = _probe_wcd(ci, client, fr, markers_a, auth_hdrs, unauth_hdrs, seen)
                if wcd is not None:
                    out.append(wcd)

            out.extend(_probe_unkeyed_headers(ci, client, fr, unauth_hdrs, seen))
            out.extend(_probe_param_cloaking_and_fat_get(ci, client, fr, unauth_hdrs, seen))
            out.extend(_probe_cpdos(ci, client, fr, unauth_hdrs, seen))
    finally:
        client.close()
    return out


def run(ci: CheckInput) -> list[Finding]:
    if ci.signature.get("detector_fn") == "active":
        return run_active(ci)
    return run_passive(ci)
