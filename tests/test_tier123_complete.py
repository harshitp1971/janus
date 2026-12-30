"""End-to-end verification tests covering Tier 1 runtime fixes, Tier 2 sync &
playbooks, Tier 3 Business Logic / Deserialization / Research / TargetMemory / Interactsh,
and the Live Grandmaster 10-Engine Benchmark Lab (f1 == 1.0).
"""
from __future__ import annotations

import json
import os
import time
from types import SimpleNamespace

import pytest

from checks.base import CheckInput
from core.models import Endpoint, Finding, FlowRecord
from tests.conftest import BASE, FakeStore


def _resp(status: int, text: str = "", headers: dict | None = None):
    return SimpleNamespace(status_code=status, text=text, headers=headers or {})


def _ci(ctx, store, sig=None):
    from parser.identity import learn
    from parser.oauth_flow import parse as parse_oauth
    return CheckInput(
        ctx=ctx, store=store,
        oauth_a=parse_oauth(store, "A"), oauth_b=parse_oauth(store, "B"),
        identities=learn(store), endpoints=[], signature=sig or {}, base_url=BASE,
    )


def test_tier1_identity_replay_csrf_apikey_race_diff_scope_and_flowstore(ctx, tmp_path, monkeypatch):
    from capture.flow_store import FlowStore
    from core.http import SafeClient
    from core.ratelimit import RateLimiter
    from core.scope import Scope
    from engine import diff, replay as rmod
    from parser.identity import learn

    # 1) Custom X-API-Key & X-CSRF-Token swapped cleanly on replay(as_identity=B)
    store = FakeStore({
        "A": [FlowRecord("A", "POST", f"{BASE}/api/update", "127.0.0.1", "/api/update",
                         req_headers={"Cookie": "sid=A_ck", "X-API-Key": "key_A", "X-CSRF-Token": "csrf_A"},
                         req_body='{"x":1}', status=200, resp_body='{"email":"a@example.com"}')],
        "B": [FlowRecord("B", "POST", f"{BASE}/api/update", "127.0.0.1", "/api/update",
                         req_headers={"Cookie": "sid=B_ck", "X-API-Key": "key_B", "X-CSRF-Token": "csrf_B"},
                         req_body='{"x":1}', status=200, resp_body='{"email":"b@example.com"}')],
    })
    ids = learn(store)
    assert ids["A"].extra_auth_headers == {"X-API-Key": "key_A"}
    assert ids["B"].csrf_headers == {"X-CSRF-Token": "csrf_B"}

    sent_hdrs: list[dict] = []

    class CapClient:
        def __init__(self, _c):
            pass

        def request(self, method, url, **kw):
            sent_hdrs.append(dict(kw.get("headers") or {}))
            return _resp(200, '{"ok":true}')

        def close(self):
            pass

    monkeypatch.setattr(rmod, "SafeClient", CapClient)
    rmod.replay(ctx, list(store.iter_flows("A"))[0], as_identity=ids["B"])
    assert sent_hdrs[-1]["X-API-Key"] == "key_B"
    assert sent_hdrs[-1]["X-CSRF-Token"] == "csrf_B"

    # 2) race_burst uses concurrent barrier & bypass_pacing instead of sleeping RateLimiter 2s
    ctx.ratelimit = RateLimiter(rps=1.0, max_retries=0, backoff=0.0)
    monkeypatch.setattr(rmod, "SafeClient", lambda _c: CapClient(_c))
    t0 = time.monotonic()
    res_burst = rmod.race_burst(ctx, list(store.iter_flows("A"))[0], n=4)
    elapsed = time.monotonic() - t0
    assert len(res_burst) == 4
    assert elapsed < 1.5  # serial 1 RPS x 4 would have taken >=3s

    # 3) engine/diff handles detail objects on 200 and 201/206 leaks
    assert diff._is_error_body('{"id": 1, "detail": "alice@example.com"}') is False
    d_206 = diff.compare(_resp(200, "alice"), _resp(206, "alice@example.com"), ["alice@example.com"])
    assert d_206.verdict == "match"

    # 4) Scope.from_file strips `:port`
    sc_file = tmp_path / "scope.txt"
    sc_file.write_text("127.0.0.1:5000\n.example.org:8443\n")
    sc = Scope.from_file(str(sc_file))
    assert sc.allowed("http://127.0.0.1:5000/api") is True
    assert sc.allowed("https://sub.example.org:8443/me") is True

    # 5) SafeClient.get_follow_scope stops cleanly before out-of-scope hop
    monkeypatch.setattr(
        "core.http.httpx.Client",
        lambda **kw: SimpleNamespace(
            request=lambda m, u, **k: _resp(302, "", {"Location": f"{BASE}/hop2"})
            if "/start" in u else _resp(302, "", {"Location": "https://evil.outside/steal"})
            if "/hop2" in u else _resp(200, "final"),
            close=lambda: None,
        ),
    )
    sc_client = SafeClient(ctx)
    r_hop = sc_client.get_follow_scope(f"{BASE}/start")
    assert r_hop.headers["Location"] == "https://evil.outside/steal"

    # 6) FlowStore multi-header join preserves multiple Set-Cookie entries
    class _FakeMitmHdrs:
        def items(self, multi=False):
            return [("Set-Cookie", "sid=1; HttpOnly"), ("Set-Cookie", "csrf=2")]

    joined = FlowStore(str(tmp_path))._headers_to_dict(_FakeMitmHdrs())
    assert "sid=1" in joined["Set-Cookie"] and "csrf=2" in joined["Set-Cookie"] and "\n" in joined["Set-Cookie"]


def test_tier2_sync_playbooks_extension_and_pipeline_categories():
    from agent import cli_expert, strategy
    from bridge.analyzer import analyze as bridge_analyze
    from checks import runner as cr
    from learning.methodology_rag import PlaybookLibrary
    from recon.pipeline import _recommend_categories

    sigs = cr.load_signatures()
    yaml_cats = {s.get("category") for s in sigs if s.get("category")}
    assert yaml_cats <= set(strategy.METHOD_LADDER.keys())
    chain_cats = set(cli_expert.CHAINS.keys()) | set(cli_expert._CHAIN_ALIASES.keys())
    assert yaml_cats <= chain_cats

    # PlaybookLibrary parses all 6 newly added playbooks cleanly
    classes = set(PlaybookLibrary().classes())
    assert {"websocket", "prototype-pollution", "path-traversal", "xxe", "business-logic", "deserialization"} <= classes

    # _recommend_categories uses canonical names
    eps = [Endpoint("POST", "/redirect", "recon", tags=["oauth", "redirect", "state_change", "injection"])]
    recs = _recommend_categories(eps, {"auth_schemes": ["oauth2_oidc", "cookie_session"], "technologies": []}, {"websocket_urls": ["wss://x/ws"]})
    assert "oauth-redirect" in recs and "oauth-redirect-uri" not in recs
    assert "headers" not in recs
    assert {"websocket", "nosqli", "prototype-pollution", "path-traversal", "business-logic"}.issubset(set(recs))

    # Bridge analyzer reads bottom-of-page ssr_hydration cleanly even when dom_sample lacks it
    dom_hits = bridge_analyze({
        "url": BASE,
        "dom_sample": "<html><body>short top</body></html>",
        "ssr_hydration": ['<script id="__NEXT_DATA__" type="application/json">{"q":"<img"}</script>'],
    })
    assert any(h.id == "dom_xss_ssr_hydration" for h in dom_hits)


def test_tier3_bizlogic_deser_interactsh_research_and_target_memory(ctx, tmp_path, monkeypatch):
    from checks.detectors import business_logic as blmod
    from checks.detectors import deserialization as dsmod
    from learning.research import research_to_playbook
    from learning.target_memory import TargetMemory

    # 1) Business logic negative qty & step skip
    monkeypatch.setattr(blmod, "SafeClient", lambda _c: SimpleNamespace(
        request=lambda m, u, **kw: _resp(200, json.dumps({"ok": True, "quantity": -1, "total": -50}))
        if "/checkout" in u else _resp(200, '{"confirmed":true}'),
        close=lambda: None,
    ))
    store_bl = FakeStore({
        "A": [
            FlowRecord("A", "POST", f"{BASE}/step1", "127.0.0.1", "/step1", status=200),
            FlowRecord("A", "POST", f"{BASE}/checkout", "127.0.0.1", "/checkout",
                       req_body='{"quantity": 2}', status=200),
            FlowRecord("A", "POST", f"{BASE}/confirm", "127.0.0.1", "/confirm", status=200),
        ],
        "B": [],
    })
    bl_hits = blmod.run(_ci(ctx, store_bl, {"id": "business_logic_active", "detector_fn": "active"}))
    assert any(h.id == "business_logic_negative_quantity_bypass" for h in bl_hits)
    assert any(h.id == "business_logic_workflow_step_skip" for h in bl_hits)

    # 2) Deserialization passive & active
    store_ds = FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/state?data=rO0ABXNyAApTdGF0ZU9iag==", "127.0.0.1", "/state", status=200)],
        "B": [],
    })
    ds_passive = dsmod.run(_ci(ctx, store_ds, {"id": "deserialization_passive", "detector_fn": "passive"}))
    assert any(h.id == "deserialization_java_object_stream_surface" for h in ds_passive)

    monkeypatch.setattr(dsmod, "SafeClient", lambda _c: SimpleNamespace(
        get=lambda u, **kw: _resp(500, "java.io.InvalidClassException: stream corrupted"),
        request=lambda m, u, **kw: _resp(500, "java.io.InvalidClassException: stream corrupted"),
        close=lambda: None,
    ))
    ds_active = dsmod.run(_ci(ctx, store_ds, {"id": "deserialization_active", "detector_fn": "active"}))
    assert any(h.id == "deserialization_active_parser_confirmed" for h in ds_active)

    # 3) Interactsh polling integration in OOBManager
    ctx.oob.domain = "abc123.oast.pro"
    ctx.oob.interactsh_url = "https://oast.pro"
    cb, tok = ctx.oob.generate_url("ssrf", category="ssrf", endpoint="/hook")
    monkeypatch.setattr("httpx.get", lambda *a, **kw: SimpleNamespace(
        status_code=200,
        json=lambda: {"data": [f"GET /ar_oob_{tok} HTTP/1.1"]},
    ))
    hits_oob = ctx.oob.collect_unclaimed_findings()
    assert len(hits_oob) == 1 and hits_oob[0].evidence["oob_token"] == tok

    # 4) TargetMemory & Research CLI engine
    tm = TargetMemory(base_dir=str(tmp_path / "targets"))
    tm.update_from_run(
        BASE,
        {"tech_stack": ["express"], "waf_cdn": ["cloudflare"], "auth_schemes": ["jwt"]},
        [Finding(id="jwt_1", title="JWT weak", category="jwt", evidence={"methodology": "weak_secret_brute"})],
    )
    loaded = tm.load(BASE)
    assert loaded["runs"] == 1 and "express" in loaded["technologies"] and "weak_secret_brute" in loaded["effective_methods"]["jwt"]

    res = research_to_playbook(
        "test-research",
        "Advisory: X-Custom-Bypass header + debug=1 triggers auth bypass",
        methodology_dir=str(tmp_path / "meth"),
        candidate_dir=str(tmp_path / "cands"),
    )
    assert os.path.isfile(res["playbook"]) and os.path.isfile(res["candidate"])
    assert "X-Custom-Bypass" in res["extracted_headers"]


@pytest.mark.slow
def test_live_grandmaster_lab_end_to_end(tmp_path, monkeypatch):
    import httpx
    import core.http as ch
    from benchmark import scorer
    from checks import runner as checks_runner
    from core.config import build_context
    from core.ratelimit import RateLimiter
    from labs.grandmaster_lab.app import make_in_process_transport
    from labs.grandmaster_lab.seed_capture import seed

    transport = make_in_process_transport()
    orig_client = httpx.Client
    monkeypatch.setattr(
        ch.httpx,
        "Client",
        lambda **kw: orig_client(transport=transport, **{k: v for k, v in kw.items() if k != "verify"}),
    )

    base_url = "http://127.0.0.1:5002"
    run_dir = str(tmp_path / "gm_run")
    seed(run_dir, base_url=base_url, fast=True)
    ctx = build_context(run_dir=run_dir)
    ctx.ratelimit = RateLimiter(rps=500.0, max_retries=0, backoff=0.0)
    findings = checks_runner.run(ctx, base_url, passive=False)
    gt = scorer.load_ground_truth("labs/expected/grandmaster-01.yaml")
    s = scorer.score(findings, gt)
    assert s.solved is True, f"missed={s.missed}, fp={s.false_positives}"
    assert s.f1 == 1.0

