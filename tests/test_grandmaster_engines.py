"""Comprehensive tests for Grandmaster-tier upgrades across core runtime,
Playwright SPA crawl, new detectors (WebSocket, Prototype Pollution, Path Traversal,
XXE, HTTP Smuggling), OAuth/Session upgrades, adaptive Reflector, and OOB correlation.
"""
from __future__ import annotations

import base64
import json
import os
from types import SimpleNamespace

from checks.base import CheckInput
from core.models import Confidence, Endpoint, Finding, FlowRecord, Severity
from tests.conftest import BASE, FakeStore


def _resp(status: int, text: str = "", headers: dict | None = None):
    return SimpleNamespace(status_code=status, text=text, headers=headers or {})


def _b64(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def _ci(ctx, store, sig=None, endpoints=None):
    from parser.identity import learn
    from parser.oauth_flow import parse as parse_oauth
    return CheckInput(
        ctx=ctx,
        store=store,
        oauth_a=parse_oauth(store, "A"),
        oauth_b=parse_oauth(store, "B"),
        identities=learn(store),
        endpoints=endpoints or [],
        signature=sig or {},
        base_url=BASE,
    )


def test_http_403_not_retried_and_401_session_refresh(ctx, monkeypatch):
    from core.http import SafeClient
    from core.ratelimit import RateLimiter

    ctx.ratelimit = RateLimiter(rps=500.0, max_retries=2, backoff=0.0)
    calls: list[dict] = []

    class FakeHttpxClient:
        def __init__(self, **kw):
            pass

        def request(self, method, url, **kw):
            calls.append({"method": method, "url": url, "headers": dict(kw.get("headers") or {})})
            if "/acl" in url:
                return _resp(403, '{"error":"forbidden"}', {"Content-Type": "application/json"})
            if "/waf" in url:
                if len([c for c in calls if "/waf" in c["url"]]) == 1:
                    return _resp(403, "Attention Required! | Cloudflare", {"cf-mitigated": "challenge"})
                return _resp(200, "ok")
            if "/authed" in url:
                hdrs = {k.lower(): v for k, v in (kw.get("headers") or {}).items()}
                if hdrs.get("authorization") == "Bearer fresh_tok":
                    return _resp(200, '{"user":"alice"}')
                return _resp(401, '{"error":"expired"}')
            return _resp(200, "ok")

        def close(self):
            pass

    monkeypatch.setattr("core.http.httpx.Client", FakeHttpxClient)
    c = SafeClient(ctx)
    # 1) Plain app 403 must NOT retry or burn RateLimiter
    r_acl = c.get(f"{BASE}/acl", reason="idor_test")
    assert r_acl.status_code == 403
    assert len([x for x in calls if "/acl" in x["url"]]) == 1
    assert ctx.ratelimit.block_events == 0

    # 2) Explicit WAF challenge 403 DOES trigger block backoff & retry
    r_waf = c.get(f"{BASE}/waf", reason="waf_test")
    assert r_waf.status_code == 200
    assert ctx.ratelimit.block_events == 1

    # 3) Expired 401 triggers session_refresher once, whereas noauth reason skips refresh
    ctx.session_refresher = lambda _ctx, _r: {"Authorization": "Bearer fresh_tok"}
    r_auth = c.get(f"{BASE}/authed", headers={"Authorization": "Bearer old_tok"}, reason="baseline_replay")
    assert r_auth.status_code == 200
    r_noauth = c.get(f"{BASE}/authed", reason="unauth_probe")
    assert r_noauth.status_code == 401


def test_multi_provider_llm_and_oob_delayed_correlation(ctx, monkeypatch):
    from llm import client as llm_mod

    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-123")
    monkeypatch.setattr(
        llm_mod.httpx,
        "post",
        lambda url, **kw: SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"choices": [{"message": {"content": '{"plan":[{"step":1,"task":"test"}],"reasoning":"ok"}'}}]},
        ),
    )
    llm = llm_mod.LLM()
    assert llm.available() is True and llm.provider == "openai"
    parsed = llm.json("sys", "user")
    assert isinstance(parsed, dict) and parsed["reasoning"] == "ok"

    # Delayed OOB sweep converts unclaimed callback into confirmed Finding once
    ctx.oob.bind_in_process_base("http://127.0.0.1:5999")
    cb_url, tok = ctx.oob.generate_url("xxe", category="xxe", endpoint="/xml", detail="delayed")
    ctx.oob.record_hit(cb_url, method="GET")
    f1 = ctx.oob.collect_unclaimed_findings()
    f2 = ctx.oob.collect_unclaimed_findings()
    assert len(f1) == 1 and f1[0].category == "xxe" and f1[0].evidence["oob_token"] == tok
    assert f2 == []


def test_websocket_cswsh_passive_and_active_detector(ctx, monkeypatch):
    from checks.detectors import websocket_auth as wsmod

    store = FakeStore({
        "A": [FlowRecord("A", "GET", "ws://live.example.com/ws?token=secret123", "live.example.com", "/ws?token=secret123", status=101)],
        "B": [],
    })
    passive_hits = wsmod.run(_ci(ctx, store, {"id": "websocket_passive", "detector_fn": "passive"}))
    assert any(h.id == "websocket_cleartext_ws" for h in passive_hits)
    assert any(h.id == "websocket_token_in_url" for h in passive_hits)

    # Local WS endpoint accepting untrusted Origin: https://evil-cswsh.example
    local_store = FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/ws", "127.0.0.1", "/ws",
                         req_headers={"Upgrade": "websocket"}, status=101)],
        "B": [],
    })
    monkeypatch.setattr(wsmod, "SafeClient", lambda _c: SimpleNamespace(
        get=lambda u, **kw: _resp(101, "", {"Upgrade": "websocket", "Connection": "Upgrade"})
        if (kw.get("headers") or {}).get("Origin") == "https://evil-cswsh.example"
        else _resp(403, "denied"),
        close=lambda: None,
    ))
    active_hits = wsmod.run(_ci(ctx, local_store, {"id": "websocket_active", "detector_fn": "active"}))
    assert any(h.id == "websocket_cswsh_origin_bypass" for h in active_hits)


def test_prototype_pollution_sspp_and_negative_control(ctx, monkeypatch):
    from checks.detectors import prototype_pollution as ppmod

    state = {"spaces": 0}

    class FakePPClient:
        def __init__(self, _c):
            pass

        def request(self, method, url, **kw):
            raw = (kw.get("content") or b"").decode()
            if "__proto__" in raw and "json spaces" in raw:
                body = json.loads(raw)
                state["spaces"] = int(body["__proto__"].get("json spaces", 0))
            if state["spaces"] == 7:
                return _resp(200, '{\n       "ok": true\n}', {"Content-Type": "application/json"})
            return _resp(200, '{"ok":true}', {"Content-Type": "application/json"})

        def get(self, url, **kw):
            return _resp(200, "<html>home</html>")

        def close(self):
            pass

    monkeypatch.setattr(ppmod, "SafeClient", FakePPClient)
    store = FakeStore({
        "A": [FlowRecord("A", "POST", f"{BASE}/api/profile", "127.0.0.1", "/api/profile",
                         req_headers={"Content-Type": "application/json"},
                         req_body='{"name":"alice"}', status=200, resp_body='{"ok":true}')],
        "B": [],
    })
    hits = ppmod.run(_ci(ctx, store, {"id": "prototype_pollution_active", "detector_fn": "active"}))
    assert any(h.id == "server_side_prototype_pollution" for h in hits)
    assert state["spaces"] == 0  # Polite cleanup reset verified


def test_path_traversal_positive_and_negative_control(ctx, monkeypatch):
    from checks.detectors import path_traversal as ptmod

    class FakeTravClient:
        def __init__(self, _c):
            pass

        def get(self, url, **kw):
            if "etc%2Fpasswd" in url or "/etc/passwd" in url:
                return _resp(200, "root:x:0:0:root:/root:/bin/bash\n")
            return _resp(404, "not found")

        def close(self):
            pass

    monkeypatch.setattr(ptmod, "SafeClient", FakeTravClient)
    store = FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/download?file=invoice.pdf", "127.0.0.1", "/download?file=invoice.pdf", status=200)],
        "B": [],
    })
    hits = ptmod.run(_ci(ctx, store, {"id": "path_traversal_active", "detector_fn": "active"}))
    assert any(h.id == "path_traversal_confirmed" for h in hits)

    # Catch-all fake server returning root:x even on bogus nonexistent negative control -> suppressed
    monkeypatch.setattr(ptmod, "SafeClient", lambda _c: SimpleNamespace(
        get=lambda u, **kw: _resp(200, "root:x:0:0:dummy\n") if "ctrl" in u else _resp(200, "root:x:0:0:root\n"),
        close=lambda: None,
    ))
    assert ptmod.run(_ci(ctx, store, {"id": "path_traversal_active", "detector_fn": "active"})) == []


def test_xxe_internal_entity_and_oob_dtd(ctx, monkeypatch):
    from checks.detectors import xxe as xxemod

    ctx.oob.bind_in_process_base("http://127.0.0.1:5999")

    class FakeXXEClient:
        def __init__(self, _c):
            pass

        def request(self, method, url, **kw):
            xml = (kw.get("content") or b"").decode()
            if "<!ENTITY ar_e" in xml:
                return _resp(200, "<res>ar7k9z_xxe_ok</res>", {"Content-Type": "application/xml"})
            return _resp(200, "<ok/>")

        def close(self):
            pass

    monkeypatch.setattr(xxemod, "SafeClient", FakeXXEClient)
    store = FakeStore({
        "A": [FlowRecord("A", "POST", f"{BASE}/api/xml", "127.0.0.1", "/api/xml",
                         req_headers={"Content-Type": "application/xml"}, req_body="<ping/>", status=200)],
        "B": [],
    })
    hits = xxemod.run(_ci(ctx, store, {"id": "xxe_active", "detector_fn": "active"}))
    assert any(h.id == "xxe_dtd_entity_expansion" for h in hits)


def test_oauth_redirect_chain_active_scope_and_code_binding(ctx, monkeypatch):
    from checks.detectors import code_binding as cbmod
    from checks.detectors import redirect_uri as rumod
    from checks.detectors import scope_consent as scmod

    # 1) redirect_uri chaining recon open-redirect `/bounce`
    monkeypatch.setattr(rumod, "SafeClient", lambda _c: SimpleNamespace(
        get=lambda u, **kw: _resp(302, "", {"Location": f"{BASE}/bounce?next=https://attacker.example/cb"})
        if "%2Fbounce%3F" in u or "/bounce?" in u else _resp(400, "bad redirect_uri"),
        close=lambda: None,
    ))
    auth_u = f"{BASE}/authorize?client_id=c1&redirect_uri={BASE}/cb&response_type=code"
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", auth_u, "127.0.0.1", "/authorize", status=302),
            FlowRecord("A", "POST", f"{BASE}/token", "127.0.0.1", "/token",
                       req_body="grant_type=authorization_code&code=abc123&client_id=c1&code_verifier=orig_ver",
                       status=200, resp_body='{"access_token":"t1"}'),
        ],
        "B": [],
    })
    eps = [Endpoint("GET", "/bounce", "recon", query_params=["next"], tags=["redirect"])]
    ru_hits = rumod.run(_ci(ctx, store, {"id": "redirect_uri"}, endpoints=eps))
    assert any("same_origin_open_redirect_chain" in h.title for h in ru_hits)

    # 2) scope_consent active scope elevation + prompt=none bypass
    monkeypatch.setattr(scmod, "SafeClient", lambda _c: SimpleNamespace(
        get=lambda u, **kw: _resp(302, "", {"Location": f"{BASE}/cb?code=elevated_code"}),
        close=lambda: None,
    ))
    sc_hits = scmod.run(_ci(ctx, store, {"id": "scope_consent_active", "detector_fn": "active"}))
    assert any(h.id == "scope_escalation_active" for h in sc_hits)
    assert any(h.id == "prompt_none_active_bypass" for h in sc_hits)

    # 3) code_binding active cross-client swap + PKCE wrong verifier accepted
    monkeypatch.setattr(cbmod, "SafeClient", lambda _c: SimpleNamespace(
        post=lambda u, **kw: _resp(200, '{"access_token":"forged"}'),
        close=lambda: None,
    ))
    cb_hits = cbmod.run(_ci(ctx, store, {"id": "code_binding_active", "detector_fn": "active"}))
    assert any(h.id == "oauth_code_client_binding_bypass" for h in cb_hits)
    assert any(h.id == "oauth_pkce_verifier_ignored" for h in cb_hits)


def test_session_pwchange_refresh_browser_crawl_and_reflector_adaptation(ctx, tmp_path, monkeypatch):
    from agent import deep_thinker
    from agent.core import PentestAgent
    from agent.strategy import Strategy
    from checks import runner as checks_runner
    from checks.detectors import session_invalidation as simod
    from core.ratelimit import RateLimiter
    from learning.memory import Memory
    from recon import browser_crawl
    from recon import pipeline as recon_pipeline

    # 1) Session invalidation checks /password/change + surviving refresh_token
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/me", "127.0.0.1", "/me",
                       req_headers={"Cookie": "sid=A_1"}, status=200, resp_body='{"email":"alice@example.com"}'),
            FlowRecord("A", "POST", f"{BASE}/password/change", "127.0.0.1", "/password/change", status=200),
            FlowRecord("A", "POST", f"{BASE}/token", "127.0.0.1", "/token", req_body="grant_type=refresh_token&refresh_token=r1", status=200),
        ],
        "B": [],
    })
    monkeypatch.setattr(simod, "replay", lambda _c, fr, **kw: _resp(200, '{"email":"alice@example.com","access_token":"t2"}'))
    si_hits = simod.run(_ci(ctx, store, {"id": "session_invalidation"}))
    assert any(h.id == "refresh_token_not_invalidated_on_logout" for h in si_hits)

    # 2) New Attack Chains 14-16
    chains = deep_thinker.synthesize_verified_chains([
        Finding(id="websocket_cswsh_origin_bypass", title="WS CSWSH", category="websocket"),
        Finding(id="server_side_prototype_pollution", title="SSPP", category="prototype-pollution"),
        Finding(id="xss_1", title="XSS", category="xss"),
        Finding(id="path_traversal_confirmed", title="LFI", category="path-traversal"),
        Finding(id="dom_jwt", title="JWT", category="jwt"),
    ])
    c_ids = {c.id for c in chains}
    assert {"chain_cswsh_session_hijack", "chain_proto_pollution_escalation", "chain_fileread_signing_key_forge"}.issubset(c_ids)

    # 3) Adaptive Reflector throttling on 429 + dynamic surface injection + browser_crawl graceful mock
    ctx.ratelimit = RateLimiter(rps=10.0, max_retries=0, backoff=0.0)
    with open(os.path.join(ctx.run_dir, "flows_A.jsonl"), "w") as f:
        f.write(json.dumps(FlowRecord("A", "GET", f"{BASE}/home", "127.0.0.1", "/home", status=200).to_dict()) + "\n")

    calls: list[set[str] | None] = []

    def fake_recon(c, b, passive=False):
        return []

    def fake_checks(c, b, eps, passive=False, categories=None):
        if not passive:
            calls.append(set(categories) if categories else None)
            ctx.http_telemetry[429] = ctx.http_telemetry.get(429, 0) + 4
        return []

    monkeypatch.setattr(recon_pipeline, "run", fake_recon)
    monkeypatch.setattr(checks_runner, "run", fake_checks)

    ag = PentestAgent(ctx, base_url=BASE, interactive=False, self_improve=False, thinking_level="fast")
    ag.memory = Memory(str(tmp_path / "mem.jsonl"))
    ag.strategy = Strategy(ag.memory, None)
    # Force adaptive dynamic surface injection mid-run
    orig_build = ag._adapt_from_telemetry
    def _inject_ws_surface(r, obs, profile, covered, queue, seen):
        profile["has_websocket"] = True
        orig_build(r, obs, profile, covered, queue, seen)
    monkeypatch.setattr(ag, "_adapt_from_telemetry", _inject_ws_surface)
    ag.run("check target")
    assert ctx.ratelimit.rps < 10.0
    assert any(cs and "websocket" in cs for cs in calls)

    # 4) browser_crawl graceful check when BrowserVerify.available() mocked True
    monkeypatch.setattr("recon.browser_crawl.BrowserVerify.available", lambda self: True)
    monkeypatch.setattr("recon.browser_crawl.BrowserVerify.discover_spa_surface", lambda self, u, **kw: {
        "url": u,
        "requests": [{"method": "GET", "url": f"{BASE}/api/spa-data", "resource_type": "xhr", "post_data": ""}],
        "websockets": ["wss://127.0.0.1:5000/live"],
        "links": ["/settings"],
    })
    monkeypatch.setattr("recon.browser_crawl.BrowserVerify.close", lambda self: None)
    spa = browser_crawl.crawl_spa(ctx, BASE, passive=False)
    assert spa["available"] is True
    assert f"{BASE}/settings" in spa["links"]
    assert "wss://127.0.0.1:5000/live" in spa["websockets"]
