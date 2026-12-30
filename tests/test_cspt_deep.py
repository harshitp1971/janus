"""Regression tests for HackTricks CSPT, Doyensec CSPT2CSRF & Zere Cache Deception ATO."""
from __future__ import annotations

import json
import os
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import checks.runner as checks_runner
from checks.base import CheckInput
from core.models import Finding, FlowRecord, Severity
from parser.identity import learn
from parser.oauth_flow import parse as parse_oauth
from tests.conftest import BASE, FakeStore


def _ci(ctx, store, sig=None):
    oa = parse_oauth(store, "A")
    ob = parse_oauth(store, "B")
    ids = learn(store)
    return CheckInput(ctx, store, oa, ob, ids, [], sig or {}, BASE)


def _resp(status=200, text="", headers=None):
    return SimpleNamespace(status_code=status, text=text, headers=headers or {})


def test_cspt_js_static_passive_and_bridge_detection(ctx):
    from checks.detectors import cspt
    from recon.js_analyze import analyze_js_text
    from bridge.analyzer import analyze as bridge_analyze

    js_code = """
    const params = new URLSearchParams(location.search);
    const id = params.get("id");
    fetch(`/api/v1/users/${id}/profile`, {
        headers: { "X-Auth-Token": localStorage.getItem("tok") }
    });
    const cfg = JSON.parse(fileText);
    axios.post("/api/v1/docs/" + cfg.slug, { active: true });
    const code = params.get("inviteCode");
    this.http.put(`/invite/${code}/check`, { ok: true }, { headers: { "X-Xsrf-Token": xsrf } });
    const safeId = params.get("safe");
    fetch(`/api/v1/safe/${encodeURIComponent(safeId)}`);
    """
    res = analyze_js_text(js_code, url=f"{BASE}/static/app.js")
    sinks = res["cspt_sinks"]
    assert len(sinks) == 3  # encodeURIComponent sink safely excluded!

    get_sink = next(s for s in sinks if s["method"] == "GET")
    assert get_sink["attaches_auth_headers"] is True
    assert "URLSearchParams" in get_sink["sources"]

    post_sink = next(s for s in sinks if s["method"] == "POST")
    assert post_sink["cspt_kind"] == "cspt2csrf_candidate"
    assert post_sink["upload_gadget"] is True

    put_sink = next(s for s in sinks if s["method"] == "PUT")
    assert put_sink["cspt_kind"] == "cspt2csrf_candidate"
    assert put_sink["has_trailing_suffix"] is True
    assert put_sink["attaches_auth_headers"] is True

    lvl2_res = analyze_js_text(
        'const v = new URLSearchParams(location.search).get("id"); fetch("/api/" + decodeURIComponent(v));',
        url=f"{BASE}/static/lvl2.js",
    )
    assert lvl2_res["cspt_sinks"][0]["app_decoding_level"] == 2

    os.makedirs(ctx.run_dir, exist_ok=True)
    with open(os.path.join(ctx.run_dir, "js_analysis.json"), "w") as fh:
        json.dump(res, fh)

    store = FakeStore({
        "A": [
            FlowRecord(
                "A", "GET", f"{BASE}/profile?user=alice_slug9", "127.0.0.1", "/profile", status=200
            ),
            FlowRecord(
                "A", "GET", f"{BASE}/api/v1/users/alice_slug9/settings", "127.0.0.1", "/api/v1/users/alice_slug9/settings",
                req_headers={"Referer": f"{BASE}/profile?user=alice_slug9", "X-Auth-Token": "tok_a"},
                status=200,
            ),
            FlowRecord(
                "A", "GET", f"{BASE}/api/v1/admin/export", "127.0.0.1", "/api/v1/admin/export",
                req_headers={"Referer": f"{BASE}/view?item=..%2fadmin%2fexport", "Cookie": "sid=A"},
                status=200,
            ),
        ],
        "B": [],
    })

    static_out = cspt.run(_ci(ctx, store, {"detector_fn": "dom_static"}))
    s_ids = {f.id for f in static_out}
    assert {"cspt_js_cspt2csrf_sink", "cspt_js_fetch_cache_or_info_sink"} <= s_ids

    passive_out = cspt.run(_ci(ctx, store, {"detector_fn": "passive"}))
    p_ids = {f.id for f in passive_out}
    assert {"cspt_passive_flow_taint", "cspt_passive_traversal_redirect_trace"} <= p_ids

    bridge_hits = bridge_analyze({
        "url": BASE,
        "dom_sample": "<html></html>",
        "inline_scripts": 'fetch("/api/proxy/" + userSlug);',
    })
    assert any(h.id == "dom_cspt_fetch_sink" and h.category == "cspt" for h in bridge_hits)


def test_cspt_active_unencoded_sink_and_zere_cache_deception_ato(ctx, monkeypatch):
    from checks.detectors import cspt

    cached_css: dict[str, str] = {}

    class CsptWcdClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            p = urlparse(url)
            hdrs = {k.lower(): v for k, v in (kw.get("headers") or {}).items()}
            qs = parse_qs(p.query)

            # 1) Active unencoded traversal into inline fetch sink
            if p.path == "/spa":
                val = (qs.get("id") or [""])[0]
                return _resp(200, f"<script>fetch('/api/users/{val}/info')</script>")

            # 2) Benign plain-text reflection (NOT a sink -> must suppress)
            if p.path == "/spa_safe":
                val = (qs.get("id") or [""])[0]
                return _resp(200, f"<p>Search results for {val}</p>")

            # 3) Zere-style Cache Deception via custom header + traversal .css path
            if p.path == "/api/v1/token":
                if hdrs.get("x-auth-token") == "secret_tok_a":
                    return _resp(200, '{"access_token":"jwt_victim_9988"}')
                return _resp(401, '{"error":"missing X-Auth-Token"}')

            if p.path.startswith("/api/v1/users/..%2ftoken.css") or "/api/v1/users/..%2ftoken.css" in url:
                if hdrs.get("x-auth-token") == "secret_tok_a":
                    cached_css[p.path] = '{"access_token":"jwt_victim_9988"}'
                    return _resp(200, cached_css[p.path], {"X-Cache": "MISS"})
                if p.path in cached_css:
                    return _resp(200, cached_css[p.path], {"X-Cache": "HIT"})
                return _resp(404, '{"error":"not cached"}')

            # 4) Soft-404 catch-all trap (identical static .css & neg control) -> must suppress
            if p.path == "/api/public":
                return _resp(200, '{"ok":true}')
            if p.path.startswith("/assets/..%2fapi/public") or p.path.endswith(".css"):
                return _resp(200, "<html>SPA fallback shell</html>")

            return _resp(404, "not found")

        def close(self):
            pass

    monkeypatch.setattr(cspt, "SafeClient", CsptWcdClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/spa?id=123", "127.0.0.1", "/spa", status=200),
            FlowRecord("A", "GET", f"{BASE}/spa_safe?id=123", "127.0.0.1", "/spa_safe", status=200),
            FlowRecord(
                "A", "GET", f"{BASE}/api/v1/token", "127.0.0.1", "/api/v1/token",
                req_headers={"X-Auth-Token": "secret_tok_a"},
                status=200,
                resp_body='{"access_token":"jwt_victim_9988"}',
            ),
            FlowRecord(
                "A", "GET", f"{BASE}/api/public", "127.0.0.1", "/api/public",
                req_headers={"Cookie": "sid=A"},
                status=200,
                resp_body='{"ok":true}',
            ),
        ],
        "B": [],
    })
    out = cspt.run(_ci(ctx, store, {"detector_fn": "active", "active": True}))
    by_ep = {(f.endpoint, f.id): f for f in out}

    assert ("/spa", "cspt_active_unencoded_path_sink") in by_ep
    assert ("/api/v1/token", "cspt_cache_deception_ato") in by_ep
    assert by_ep[("/api/v1/token", "cspt_cache_deception_ato")].severity == Severity.CRITICAL.value
    assert not any(f.endpoint == "/spa_safe" for f in out)
    assert not any(f.endpoint == "/api/public" for f in out)


def test_cspt_correlator_postprocess_agent_sync_and_playbook(ctx):
    from checks.postprocess import postprocess_findings
    from agent import cli_expert, strategy
    from agent.deep_thinker import _compile_lens_hypotheses, cross_pollinate_hypotheses
    from agent.endpoint_hypothesizer import ALLOWED_CATEGORIES
    from agent.planner import build_target_profile
    from learning.methodology_rag import PlaybookLibrary

    os.makedirs(ctx.run_dir, exist_ok=True)
    with open(os.path.join(ctx.run_dir, "js_analysis.json"), "w") as fh:
        json.dump({"cspt_sinks": [{"sink": "fetch", "method": "GET", "path_template": "/api/${id}"}]}, fh)
    prof = build_target_profile(ctx)
    assert prof["has_cspt_surface"] is True

    f_cspt = Finding(
        id="cspt_cache_deception_ato",
        title="Cache Deception + CSPT ATO",
        category="cspt",
        severity="critical",
        confidence="high",
        endpoint="/api/v1/token",
        evidence={"url": f"{BASE}/api/v1/users/..%2ftoken.css", "attaches_auth_headers": True, "leaked_markers": ["jwt_victim"]},
    )
    f_wcd = Finding(
        id="web_cache_deception",
        title="WCD",
        category="web-cache-poisoning",
        severity="critical",
        confidence="high",
        endpoint="/api/v1/token",
    )
    f_csrf = Finding(
        id="csrf_missing_token",
        title="CSRF",
        category="csrf",
        severity="medium",
        confidence="medium",
        endpoint="/api/v1/settings",
    )
    processed = postprocess_findings([f_cspt, f_wcd, f_csrf], correlate=True)
    pids = {f.id for f in processed}
    assert {"chain_cspt_cache_deception_ato", "chain_cspt_to_csrf_xss_redirect_takeover"} <= pids
    p_cspt = next(f for f in processed if f.id == "cspt_cache_deception_ato")
    assert p_cspt.evidence["verdict"] == "confirmed"
    assert any("Authorization" in s for s in (p_cspt.evidence.get("repro_steps_curl") or []))

    yaml_cats = {s.get("category") for s in checks_runner.load_signatures() if s.get("category")}
    assert "cspt" in yaml_cats
    assert yaml_cats <= set(strategy.METHOD_LADDER.keys())
    assert yaml_cats <= (set(cli_expert.CHAINS.keys()) | set(cli_expert._CHAIN_ALIASES.keys()))
    assert "cspt" in ALLOWED_CATEGORIES
    assert "cspt" in set(PlaybookLibrary().classes())
    assert any(c == "cspt" for c, _ in strategy.Strategy().generate_mixed_methods({"web-cache-poisoning"}))

    flows = [FlowRecord("A", "GET", f"{BASE}/spa?id=1", "127.0.0.1", "/spa", status=200)]
    lenses = _compile_lens_hypotheses(flows, already_found_cats=set())
    mixes = cross_pollinate_hypotheses(flows, existing_findings=[f_cspt])
    assert any(cat == "cspt" for _l, cat, _h, _s in lenses)
    assert any(name == "cross_mix:cspt_cache_deception_ato" for name, _c, _h, _s in mixes)
    assert any(name == "cross_mix:cspt_waf_encoding_level_bypass" for name, _c, _h, _s in mixes)
    cmds = cli_expert.build_cspt_commands(f"{BASE}/spa")
    assert {"curl_cspt_cache_unauth_replay", "curl_cspt_waf_eq_app_dot", "curl_cspt_waf_gt_app_padding"} <= set(cmds)


def test_cspt_matan_berson_encoding_levels_waf_bypasses(ctx, monkeypatch):
    from checks.detectors import cspt
    from urllib.parse import unquote

    class WafLevelClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            p = urlparse(url)
            raw_q = p.query
            raw_p = p.path

            # 1) WAF == App (L1 vs L1) on URL path route `/viewpost/<slug>`
            if raw_p.startswith("/viewpost/"):
                seg = raw_p[len("/viewpost/"):]
                l1 = unquote(seg)
                if ".." in l1:
                    return _resp(403, "WAF blocked literal dot-dot")
                return _resp(200, f"<script>fetch('/api/posts/{l1}')</script>")

            # 2) WAF < App (WAF L1 vs App L2 decodeURIComponent) on query param
            if p.path == "/waf_lt_app":
                val = raw_q.split("id=", 1)[-1] if "id=" in raw_q else ""
                l1 = unquote(val)
                if (".." in l1 and "/" in l1) or "%2e" in l1.lower():
                    return _resp(403, "WAF blocked L1 traversal")
                return _resp(200, f"<script>fetch('/api/v1/' + decodeURIComponent('{l1}'))</script>")

            # 3) WAF > App (WAF L2 depth check vs App L1) -> ONLY `a%252fa/../../` keeps depth 0 at L2!
            if p.path == "/waf_gt_app":
                val = raw_q.split("id=", 1)[-1] if "id=" in raw_q else ""
                l1 = unquote(val)
                l2 = unquote(l1)
                # Compute normalized depth of L2 path segments
                depth = 0
                for part in l2.split("/"):
                    if part == "..":
                        depth -= 1
                    elif part and part != ".":
                        depth += 1
                    if depth < 0:
                        return _resp(403, "WAF L2 negative depth blocked")
                if "%2e" in l1.lower() or ".." not in l1 or ";" in l1:
                    return _resp(403, "WAF blocked invalid/encoded dot or non-traversal")
                return _resp(200, f"<script>fetch('/api/v1/user/{l1}')</script>")

            # 4) FP trap: single-decoded `..%2far7k9z_cspt` WITHOUT `decodeURIComponent` in sink
            if p.path == "/fp_no_decode":
                val = unquote(raw_q.split("id=", 1)[-1] if "id=" in raw_q else "")
                if "../" in val or "..;" in val or "%2e" in val.lower() or "a%2f" in val.lower():
                    return _resp(403, "blocked")
                return _resp(200, f"<script>fetch('/api/static/{val}')</script>")

            return _resp(200, "ok")

        def close(self):
            pass

    monkeypatch.setattr(cspt, "SafeClient", WafLevelClient)
    store = FakeStore({
        "A": [
            FlowRecord(
                "A", "GET", f"{BASE}/viewpost/hello", "127.0.0.1", "/viewpost/hello",
                status=200, resp_body="<script>fetch('/api/posts/hello')</script>",
            ),
            FlowRecord("A", "GET", f"{BASE}/waf_lt_app?id=1", "127.0.0.1", "/waf_lt_app", status=200),
            FlowRecord("A", "GET", f"{BASE}/waf_gt_app?id=1", "127.0.0.1", "/waf_gt_app", status=200),
            FlowRecord("A", "GET", f"{BASE}/fp_no_decode?id=1", "127.0.0.1", "/fp_no_decode", status=200),
        ],
        "B": [],
    })
    out = cspt.run(_ci(ctx, store, {"detector_fn": "active", "active": True}))
    by_ep = {(f.endpoint, f.id): f for f in out}

    assert ("/viewpost/hello", "cspt_waf_encoding_level_bypass") in by_ep
    assert by_ep[("/viewpost/hello", "cspt_waf_encoding_level_bypass")].evidence["waf_bypass_mode"] == "waf_eq_app_dot_encode"
    assert ("/waf_lt_app", "cspt_waf_encoding_level_bypass") in by_ep
    assert by_ep[("/waf_lt_app", "cspt_waf_encoding_level_bypass")].evidence["waf_bypass_mode"] == "waf_lt_app_double_encode"
    assert ("/waf_gt_app", "cspt_waf_encoding_level_bypass") in by_ep
    assert by_ep[("/waf_gt_app", "cspt_waf_encoding_level_bypass")].evidence["waf_bypass_mode"] == "waf_gt_app_depth_padding"
    assert not any(f.endpoint == "/fp_no_decode" for f in out)
