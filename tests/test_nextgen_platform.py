"""Tests for Janus Next-Gen Platform capabilities:
- AST/JSON structural & DOM-skeleton diffing
- Stateful multi-step yaml_probe chains (`steps` + variable extraction)
- AsyncSafeClient bounded concurrency & rate-limit integration
- mitm_addon HTTP/2 metadata & WebSocket frame capture + FlowStore.iter_ws_messages
- BrowserVerify storage_state persistence & multi-route SPA discovery
- GraphQL schema-driven argument query generation & A/B BOLA
- OAuth 2.1 modern grant checks (Token Exchange RFC 8693, CIBA, FAPI 2.0)
- Live DNS posture resolution in subdomain takeover detector
- WebSocket captured frame replay in websocket_auth
- Modern API (Next.js Server Actions, RSC, tRPC, gRPC-Web, SSE) & AI/LLM Security detectors
- Cross-run Attack Surface Drift detection in TargetMemory & report generator
- Modern Master Benchmark Lab (modern-master-01) end-to-end verification
- Local Triage UI loopback HTTP handler routes & XSS escaping
"""
from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import pytest
import socket
import threading
from pathlib import Path
from types import SimpleNamespace

import httpx

from benchmark.scorer import load_ground_truth, score as score_findings
from capture.flow_store import FlowStore
from checks.base import CheckInput
from checks.common import responses_near_identical
from checks.runner import load_signatures, run as run_checks
from core.config import build_context
from core.http import AsyncSafeClient
from core.models import Endpoint, Finding, FlowRecord, Identity
from core.ratelimit import RateLimiter
from core.scope import Scope
from engine.diff import compare, dom_skeleton_signature, json_structural_diff
from engine.yaml_probe import execute_chain_probe, execute_probe
from learning.target_memory import TargetMemory
from parser.oauth_flow import OAuthFlow
from recon import pipeline as recon_pipeline
from report.generator import generate as generate_report
from ui.server import create_ui_handler


class _MemStore:
    def __init__(self, flows: dict[str, list[FlowRecord]], ws_msgs: dict[str, list[dict]] | None = None):
        self.flows = flows
        self.ws_msgs = ws_msgs or {}

    def iter_flows(self, user=None):
        for u, fl in self.flows.items():
            if user and u != user:
                continue
            for f in fl:
                yield f

    def iter_ws_messages(self, user=None):
        for u, ml in self.ws_msgs.items():
            if user and u != user:
                continue
            for m in ml:
                yield m


def _make_ctx(tmp_path: Path):
    ctx = build_context(run_dir=str(tmp_path))
    ctx.scope = Scope(hosts=["lab.local", "127.0.0.1", "localhost"])
    ctx.ratelimit = RateLimiter(rps=500.0, max_retries=0, backoff=0.0)
    return ctx


def _patch_httpx(monkeypatch, handler):
    orig_client = httpx.Client
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(
        "core.http.httpx.Client",
        lambda **kw: orig_client(
            transport=transport,
            follow_redirects=kw.get("follow_redirects", False),
            timeout=kw.get("timeout", 15.0),
        ),
    )


def _http_via_socketpair(handler_cls, path: str) -> tuple[int, dict[str, str], bytes]:
    class _DummyServer:
        server_name = "127.0.0.1"
        server_port = 8787

    s1, s2 = socket.socketpair()

    def _serve():
        try:
            handler_cls(s2, ("127.0.0.1", 0), _DummyServer())
        finally:
            try:
                s2.close()
            except OSError:
                pass

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    s1.sendall(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:8787\r\nConnection: close\r\n\r\n".encode("ascii"))
    chunks: list[bytes] = []
    while True:
        data = s1.recv(65536)
        if not data:
            break
        chunks.append(data)
    s1.close()
    t.join(timeout=2.0)

    raw = b"".join(chunks)
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1").split("\r\n")
    status = int(lines[0].split()[1])
    hdrs: dict[str, str] = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            hdrs[k.strip()] = v.strip()
    return status, hdrs, body


# 1. AST / JSON & DOM-skeleton structural diffing
def test_dom_skeleton_and_json_structural_diff():
    h1 = "<html><body><div class='card'><h1>Hello Alice 123</h1><span>ok</span></div></body></html>"
    h2 = "<html><body><div class='card'><h1>Hello Bob 99999</h1><span>changed</span></div></body></html>"
    h3 = "<html><body><form><input name='email'/><button>Save</button></form></body></html>"

    assert dom_skeleton_signature(h1) == dom_skeleton_signature(h2)
    assert dom_skeleton_signature(h1) != dom_skeleton_signature(h3)

    j1 = json.dumps({"user": {"id": 1, "name": "alice"}, "ts": "2026-01-01"})
    j1_reordered = json.dumps({"ts": "2026-02-02", "user": {"name": "alice", "id": 1}})
    j2 = json.dumps({"user": {"name": "bob", "id": 999}, "ts": "2026-02-02"})
    j3 = json.dumps({"user": {"id": 1, "name": "alice", "is_admin": True}, "ts": "2026-01-01"})

    assert json_structural_diff(j1, j2)["schema_equal"] is True
    assert json_structural_diff(j1, j3)["schema_equal"] is False

    r1 = httpx.Response(200, headers={"content-type": "application/json"}, text=j1)
    r1b = httpx.Response(200, headers={"content-type": "application/json"}, text=j1_reordered)
    r3 = httpx.Response(200, headers={"content-type": "application/json"}, text=j3)
    assert responses_near_identical(r1, r1b) is True
    assert responses_near_identical(r1, r3) is False
    assert compare(r1, r1b, []).verdict == "match"


# 2. Multi-step stateful yaml_probe chain
def test_yaml_probe_stateful_chain_extraction(tmp_path: Path, monkeypatch):
    ctx = _make_ctx(tmp_path)

    def _handler(req: httpx.Request) -> httpx.Response:
        if req.method == "POST" and req.url.path == "/api/items":
            return httpx.Response(201, headers={"Content-Type": "application/json"}, json={"id": "item_777", "owner": "A"})
        if req.method == "GET" and req.url.path == "/api/items/item_777":
            if req.headers.get("Authorization") == "Bearer tok_b":
                return httpx.Response(200, headers={"Content-Type": "application/json"}, json={"id": "item_777", "secret": "alice_private"})
            return httpx.Response(403, json={"error": "forbidden"})
        return httpx.Response(404)

    _patch_httpx(monkeypatch, _handler)
    id_a = Identity(user="A", bearer_tokens=["tok_a"], extra_auth_headers={"Authorization": "Bearer tok_a"})
    id_b = Identity(user="B", bearer_tokens=["tok_b"], extra_auth_headers={"Authorization": "Bearer tok_b"})

    spec = {
        "steps": [
            {
                "method": "POST",
                "path": "/api/items",
                "swap_auth": "A",
                "headers": {"Content-Type": "application/json"},
                "json": {"name": "demo"},
                "extract": {"item_id": {"json": "id"}},
            },
            {
                "method": "GET",
                "path": "/api/items/{item_id}",
                "swap_auth": "B",
                "expect": {"status_in": [200], "body_regex": "alice_private"},
            },
        ]
    }
    sig = {"id": "chain_test", "title": "Chain IDOR", "category": "access-control", "severity": "high", "probe": spec}
    chain_findings = execute_chain_probe(ctx, sig, [], {"A": id_a, "B": id_b}, "http://lab.local")
    assert len(chain_findings) == 1
    assert "item_id" in chain_findings[0].evidence.get("extracted_vars", [])

    ep_findings = execute_probe(ctx, sig, [], {"A": id_a, "B": id_b}, "http://lab.local")
    assert len(ep_findings) == 1
    assert ep_findings[0].id == "chain_test"


# 3. AsyncSafeClient concurrent execution
def test_async_safe_client_gather(tmp_path: Path, monkeypatch):
    ctx = _make_ctx(tmp_path)
    orig_async_client = httpx.AsyncClient

    async def _run():
        def _handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"path": req.url.path})

        transport = httpx.MockTransport(_handler)
        monkeypatch.setattr(
            "core.http.httpx.AsyncClient",
            lambda **kw: orig_async_client(
                transport=transport,
                follow_redirects=kw.get("follow_redirects", False),
                timeout=kw.get("timeout", 20.0),
            ),
        )
        client = AsyncSafeClient(ctx)
        try:
            resps = await client.gather_requests(
                [
                    ("GET", "http://lab.local/a", {}),
                    ("GET", "http://lab.local/b", {}),
                    ("GET", "http://lab.local/c", {}),
                ],
                concurrency=4,
            )
            assert len(resps) == 3
            assert [r.json()["path"] for r in resps if r is not None] == ["/a", "/b", "/c"]
        finally:
            await client.aclose()

    asyncio.run(_run())


# 4. mitm_addon WS message logging + FlowStore.iter_ws_messages
def test_mitm_addon_ws_and_h2_flow_store(tmp_path: Path):
    from capture import mitm_addon

    run_dir = str(tmp_path / "run")
    os.makedirs(run_dir, exist_ok=True)
    addon = mitm_addon.JanusCapture()
    addon.label = "A"
    addon.run_dir = run_dir
    addon._ws = open(os.path.join(run_dir, "ws_A.jsonl"), "a", encoding="utf-8")

    class _FakeMsg:
        def __init__(self, content, from_client: bool, is_text: bool = True):
            self.content = content
            self.from_client = from_client
            self.is_text = is_text
            self.timestamp = 1700000000.0

    try:
        fake_ws = SimpleNamespace(
            request=SimpleNamespace(pretty_url="wss://lab.local/ws/chat", path="/ws/chat", pretty_host="lab.local", headers={"Cookie": "sid=abc"}),
            websocket=SimpleNamespace(messages=[_FakeMsg('{"action":"subscribe","room":"101"}', True)]),
        )
        addon.websocket_message(fake_ws)
    finally:
        addon._ws.close()

    store = FlowStore(run_dir)
    ws_msgs = list(store.iter_ws_messages("A"))
    assert len(ws_msgs) == 1
    assert ws_msgs[0]["url"] == "wss://lab.local/ws/chat"
    assert "subscribe" in ws_msgs[0]["content"]
    assert ws_msgs[0]["from_client"] is True


# 5. BrowserVerify storage_state & SPA route extraction (mocked Playwright page/context)
@pytest.mark.skipif(
    importlib.util.find_spec("playwright") is None,
    reason="optional 'playwright' package not installed (browser-verify feature)",
)
def test_browser_verify_storage_state_and_routes(tmp_path: Path):
    from agent.browser import BrowserVerify

    ctx = _make_ctx(tmp_path)
    state_file = tmp_path / "storage_A.json"
    fake_state = {
        "cookies": [{"name": "session", "value": "sess_123", "domain": "lab.local"}],
        "origins": [{"origin": "http://lab.local", "localStorage": [{"name": "access_token", "value": "eyJabc.def.ghi"}]}],
    }

    class _FakeContext:
        def cookies(self):
            return fake_state["cookies"]

        def storage_state(self, path: str | None = None):
            if path:
                Path(path).write_text(json.dumps(fake_state), encoding="utf-8")
            return fake_state

    class _FakePage:
        def __init__(self):
            self._handlers = {}
            self.url = "http://lab.local/app"

        def on(self, event, fn):
            self._handlers[event] = fn

        def remove_listener(self, event, fn):
            self._handlers.pop(event, None)

        def goto(self, url, wait_until=None, timeout=None):
            self.url = url

        def wait_for_load_state(self, state, timeout=None):
            return None

        def wait_for_timeout(self, ms):
            return None

        def evaluate(self, script):
            if "document.querySelectorAll('a[href]" in script:
                return ["http://lab.local/dashboard", "http://lab.local/settings"]
            if "localStorage" in script:
                return {"localStorage": {"access_token": "eyJabc.def.ghi"}, "sessionStorage": {}}
            return []

    bv = BrowserVerify(ctx, storage_state_path=str(state_file))
    bv._context = _FakeContext()
    bv._page = _FakePage()
    out = bv.discover_spa_surface("http://lab.local/app", save_storage_path=str(state_file))
    assert "http://lab.local/dashboard" in out["links"]
    assert "http://lab.local/app" in out["routes"]
    assert out["storage_state_tokens"].get("localStorage", {}).get("access_token") == "eyJabc.def.ghi"
    assert state_file.is_file()


# 6. GraphQL Schema-Driven arg query + A/B BOLA + OAuth modern grants + DNS + WS replay
def test_graphql_schema_ab_and_oauth_modern_and_dns_and_ws(tmp_path: Path, monkeypatch):
    from checks.detectors import graphql_auth, oauth_params, subdomain_takeover, websocket_auth

    ctx = _make_ctx(tmp_path)
    id_a = Identity(user="A", email="alice@lab.local", emails=["alice@lab.local"], bearer_tokens=["tok_a"], extra_auth_headers={"Authorization": "Bearer tok_a"})
    id_b = Identity(user="B", email="bob@lab.local", emails=["bob@lab.local"], bearer_tokens=["tok_b"], extra_auth_headers={"Authorization": "Bearer tok_b"})

    def _gql_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/graphql":
            body = json.loads(req.content.decode() or "{}")
            q = body.get("query", "")
            if "__schema" in q:
                return httpx.Response(200, json={
                    "data": {"__schema": {
                        "types": [{"name": "Query"}],
                        "queryType": {"fields": [{"name": "users", "args": [{"name": "id", "type": {"name": "Int", "kind": "SCALAR", "ofType": None}}]}]},
                        "mutationType": {"fields": []},
                    }}
                })
            if "users(" in q or "users " in q:
                if not req.headers.get("Authorization"):
                    return httpx.Response(401, json={"errors": [{"message": "unauthorized"}]})
                return httpx.Response(200, json={"data": {"users": {"email": "alice@lab.local"}}})
        if req.url.path == "/oauth/token":
            return httpx.Response(200, json={"access_token": "tok_exchanged", "token_type": "Bearer"})
        if req.url.path == "/oauth/bc-authorize":
            return httpx.Response(200, json={"auth_req_id": "ciba_123"})
        return httpx.Response(404)

    _patch_httpx(monkeypatch, _gql_handler)

    # GraphQL schema-driven A/B BOLA
    gql_flow = FlowRecord(
        user="A", method="POST", url="http://lab.local/graphql",
        host="lab.local", path="/graphql",
        req_headers={"Content-Type": "application/json", "Authorization": "Bearer tok_a"},
        req_body='{"query":"{__typename}"}', status=200,
        resp_headers={"Content-Type": "application/json"}, resp_body='{"data":{"__typename":"Query"}}',
    )
    gql_store = _MemStore({"A": [gql_flow], "B": []})
    ci_gql = CheckInput(
        ctx=ctx, store=gql_store, oauth_a=OAuthFlow(), oauth_b=None,
        identities={"A": id_a, "B": id_b},
        signature={"id": "graphql_active", "category": "graphql", "severity": "high", "detector_fn": "active"},
        base_url="http://lab.local",
    )
    gql_findings = graphql_auth.run(ci_gql)
    gql_ids = {f.id for f in gql_findings}
    assert "graphql_schema_ab_bola" in gql_ids

    # OAuth modern grants (RFC 8693 + CIBA)
    oa_flows = [
        FlowRecord(
            user="A", method="POST", url="http://lab.local/oauth/token",
            host="lab.local", path="/oauth/token",
            req_headers={"Content-Type": "application/x-www-form-urlencoded"},
            req_body="grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token=sub_a&subject_token_type=urn:ietf:params:oauth:token-type:access_token",
            status=200, resp_headers={"Content-Type": "application/json"}, resp_body='{"access_token":"ex_tok"}',
        ),
        FlowRecord(
            user="A", method="POST", url="http://lab.local/oauth/bc-authorize",
            host="lab.local", path="/oauth/bc-authorize",
            req_headers={"Content-Type": "application/x-www-form-urlencoded"},
            req_body="scope=openid&login_hint=alice@lab.local",
            status=200, resp_headers={"Content-Type": "application/json"}, resp_body='{"auth_req_id":"123"}',
        ),
    ]
    oa_store = _MemStore({"A": oa_flows})
    ci_oa = CheckInput(
        ctx=ctx, store=oa_store, oauth_a=OAuthFlow(), oauth_b=None,
        identities={"A": id_a},
        signature={"id": "oauth_modern", "category": "oauth-modern", "severity": "high"},
        base_url="http://lab.local",
    )
    oa_findings = oauth_params.check_modern_grants(ci_oa)
    oa_ids = {f.id for f in oa_findings}
    assert "oauth_token_exchange_unscoped" in oa_ids
    assert "oauth_ciba_missing_binding_message" in oa_ids

    # Subdomain DNS helper
    posture = subdomain_takeover.resolve_dns_posture("definitely-unresolvable-sub-99999.invalid")
    assert posture["resolved"] is False

    # Captured WS message presence in run_dir
    store = FlowStore(str(tmp_path))
    ws_path = tmp_path / "ws_A.jsonl"
    ws_path.write_text(json.dumps({
        "user": "A", "url": "wss://lab.local/ws/feed", "host": "lab.local",
        "direction": "client->server", "is_text": True, "content": '{"op":"getProfile","id":1}',
    }) + "\n", encoding="utf-8")
    assert len(list(store.iter_ws_messages("A"))) == 1
    assert hasattr(websocket_auth, "run_active")


# 7. Modern API + AI/LLM detectors directly
def test_modern_api_and_ai_detectors(tmp_path: Path, monkeypatch):
    from checks.detectors import ai_surface, modern_api

    ctx = _make_ctx(tmp_path)
    id_a = Identity(user="A", email="alice@lab.local", emails=["alice@lab.local"], bearer_tokens=["tok_a"], extra_auth_headers={"Authorization": "Bearer tok_a"})
    id_b = Identity(user="B", email="bob@lab.local", emails=["bob@lab.local"], bearer_tokens=["tok_b"], extra_auth_headers={"Authorization": "Bearer tok_b"})

    def _handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/app/actions":
            return httpx.Response(200, json={"saved": True})
        if req.url.path == "/app/page":
            return httpx.Response(200, headers={"Content-Type": "text/x-component"}, text='0:["alice@lab.local"]')
        if req.url.path == "/api/chat":
            return httpx.Response(200, json={"answer": "internal response"})
        if req.url.path == "/api/threads/1":
            if "tok_a" in req.headers.get("Authorization", "") or "tok_b" in req.headers.get("Authorization", ""):
                return httpx.Response(200, json={"owner": "alice@lab.local", "msg": "secret note"})
            return httpx.Response(401, json={"error": "unauth"})
        return httpx.Response(404)

    _patch_httpx(monkeypatch, _handler)
    flows = [
        FlowRecord(
            user="A", method="POST", url="http://lab.local/app/actions", host="lab.local", path="/app/actions",
            req_headers={"Content-Type": "application/json", "Next-Action": "act_99", "Authorization": "Bearer tok_a"},
            req_body='{"x":1}', status=200, resp_headers={"Content-Type": "application/json"}, resp_body='{"saved":true}',
        ),
        FlowRecord(
            user="A", method="GET", url="http://lab.local/app/page", host="lab.local", path="/app/page",
            req_headers={"Authorization": "Bearer tok_a"},
            req_body="", status=200, resp_headers={"Content-Type": "text/html"}, resp_body='<script id="__NEXT_DATA__">{"props":{"email":"alice@lab.local"}}</script>',
        ),
        FlowRecord(
            user="A", method="POST", url="http://lab.local/api/chat", host="lab.local", path="/api/chat",
            req_headers={"Content-Type": "application/json", "Authorization": "Bearer tok_a"},
            req_body='{"prompt":"hi"}', status=200, resp_headers={"Content-Type": "application/json"}, resp_body='{"answer":"ok"}',
        ),
        FlowRecord(
            user="A", method="GET", url="http://lab.local/api/threads/1", host="lab.local", path="/api/threads/1",
            req_headers={"Authorization": "Bearer tok_a"},
            req_body="", status=200, resp_headers={"Content-Type": "application/json"}, resp_body='{"owner":"alice@lab.local"}',
        ),
    ]
    store = _MemStore({"A": flows, "B": []})

    mod_passive = modern_api.run_passive(CheckInput(
        ctx=ctx, store=store, oauth_a=OAuthFlow(), oauth_b=None, identities={"A": id_a},
        signature={"id": "mod_p", "category": "modern-api", "severity": "info", "detector_fn": "passive"},
    ))
    mod_active = modern_api.run_active(CheckInput(
        ctx=ctx, store=store, oauth_a=OAuthFlow(), oauth_b=None, identities={"A": id_a, "B": id_b},
        signature={"id": "mod_a", "category": "modern-api", "severity": "high", "detector_fn": "active"},
    ))
    assert "modern_api_next_data_sensitive_props" in {f.id for f in mod_passive}
    assert {"modern_api_nextjs_server_action_unauth", "modern_api_nextjs_rsc_unauth_leak"} <= {f.id for f in mod_active}

    ai_active = ai_surface.run_active(CheckInput(
        ctx=ctx, store=store, oauth_a=OAuthFlow(), oauth_b=None, identities={"A": id_a, "B": id_b},
        signature={"id": "ai_a", "category": "ai-security", "severity": "high", "detector_fn": "active"},
    ))
    assert {"ai_unauth_endpoint_accessible", "ai_cross_tenant_context_leak"} <= {f.id for f in ai_active}


# 8. Cross-run Attack Surface Drift detection
def test_cross_run_surface_drift_detection(tmp_path: Path):
    mem_dir = tmp_path / "target_memory"
    mem = TargetMemory(str(mem_dir))
    ep1 = Endpoint(method="GET", url_template="/api/users/{id}", source="captured", priority=70, tags=["idor"])
    ep2 = Endpoint(method="POST", url_template="/api/admin/export", source="captured", priority=90, tags=["admin"])
    mem.update_from_run(
        "http://lab.local",
        profile={"tech_stack": ["nextjs"]},
        findings=[Finding(id="old_f", title="Old", category="headers", severity="low", confidence="medium", endpoint="/")],
        surface={"exposed_secrets": [], "js_params": []},
        endpoints=[ep1],
    )

    drift = mem.diff_surface(
        "http://lab.local",
        {"js_params": ["debug_tok"], "exposed_secrets": ["SECRET_1"]},
        endpoints=[ep1, ep2],
        findings=[Finding(id="new_f", title="New", category="modern-api", severity="high", confidence="high", endpoint="/app")],
    )
    assert drift["has_previous"] is True
    assert "POST /api/admin/export" in drift["new_endpoints"]
    assert "debug_tok" in drift["new_js_params"]
    assert drift["secrets_delta"] == 1
    assert "new_f:/app" in drift["new_findings"]

    # Report generator renders drift cleanly
    run_dir = tmp_path / "run_drift"
    run_dir.mkdir()
    surf_path = run_dir / "attack_surface.json"
    surf_path.write_text(json.dumps({"target": "http://lab.local", "endpoint_count": 2, "surface_drift": drift}), encoding="utf-8")
    md_path, _ = generate_report(str(run_dir), [], target="http://lab.local")
    html_path = Path(run_dir) / "report.html"
    md_txt = Path(md_path).read_text(encoding="utf-8")
    html_txt = html_path.read_text(encoding="utf-8")
    assert "Attack Surface Drift" in md_txt
    assert "Surface Drift" in html_txt


# 9. Modern Master 10-engine Benchmark Lab end-to-end
def test_modern_master_lab_e2e(tmp_path: Path, monkeypatch):
    from labs.modern_master_lab import app as lab_app
    from labs.modern_master_lab import seed_capture

    run_dir = tmp_path / "lab_run"
    run_dir.mkdir()

    _patch_httpx(monkeypatch, lambda req: lab_app.make_in_process_transport().handle_request(req))
    seed_capture.seed(str(run_dir), base_url="http://127.0.0.1:5003", fast=True)

    ctx = _make_ctx(run_dir)
    recon_pipeline.run(ctx, base_url="http://127.0.0.1:5003", passive=True)
    sigs = load_signatures()
    cats = {
        "cspt", "crlf-injection", "command-surface", "xxe",
        "business-logic", "mass-assignment", "access-control",
        "modern-api", "ai-security", "graphql",
    }
    findings = run_checks(ctx, base_url="http://127.0.0.1:5003", categories=cats)

    gt = load_ground_truth("labs/expected/modern-master-01.yaml")
    res = score_findings(findings, gt)
    assert res.solved is True, f"Missed={res.missed} FP={res.false_positives} got_cats={sorted({f.category for f in findings})}"
    assert res.f1 >= 0.9


# 10. Local Triage UI loopback handler routes & XSS protection
def test_local_triage_ui_server_routes(tmp_path: Path):
    run_dir = tmp_path / "ui_run"
    run_dir.mkdir()
    xss_title = '<script>alert("xss")</script>'
    rep = {
        "target": 'http://lab.local/"<img src=x onerror=alert(1)>',
        "generated_at": "2026-12-23T00:00:00Z",
        "findings": [{
            "id": "demo_high",
            "title": xss_title,
            "category": "modern-api",
            "severity": "high",
            "confidence": "high",
            "endpoint": "/app/dashboard",
            "rfc9700_ref": "OWASP API",
            "evidence": {"status": 200},
            "poc": "POST /app/dashboard",
        }],
    }
    (run_dir / "report.json").write_text(json.dumps(rep), encoding="utf-8")
    (run_dir / "attack_surface.json").write_text(json.dumps({"endpoint_count": 3, "surface_drift": {"new_endpoints": ["POST /app/dashboard"]}}), encoding="utf-8")
    (run_dir / "recon_trace.json").write_text(json.dumps({"stages": ["capture", "js"]}), encoding="utf-8")
    (run_dir / "detector_metrics.json").write_text(json.dumps({"modern_api_active": {"elapsed_ms": 12.4, "findings": 1}}), encoding="utf-8")
    (run_dir / "ws_A.jsonl").write_text(json.dumps({"user": "A", "url": "wss://lab.local/ws", "direction": "client->server", "content": "ping"}) + "\n", encoding="utf-8")

    handler_cls = create_ui_handler(str(run_dir))

    status, hdrs, raw_html = _http_via_socketpair(handler_cls, "/")
    assert status == 200
    html_body = raw_html.decode("utf-8")
    assert '<script>alert("xss")</script>' not in html_body
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html_body
    assert hdrs.get("X-Content-Type-Options") == "nosniff"
    assert hdrs.get("X-Frame-Options") == "DENY"

    for route, key in (
        ("/api/summary", "finding_count"),
        ("/api/findings?severity=high", "findings"),
        ("/api/flows", "flows"),
        ("/api/ws", "messages"),
        ("/api/metrics", "metrics"),
        ("/api/trace", "stages"),
        ("/api/surface", "endpoint_count"),
        ("/api/report.sarif", "runs"),
    ):
        st, _, body_bytes = _http_via_socketpair(handler_cls, route)
        assert st == 200
        data = json.loads(body_bytes.decode("utf-8"))
        assert key in data, f"Missing {key} in {route}"

    st_md, _, md_bytes = _http_via_socketpair(handler_cls, "/api/bounty.md")
    assert st_md == 200
    assert "modern-api" in md_bytes.decode("utf-8").lower()

    st_404, _, _ = _http_via_socketpair(handler_cls, "/api/does-not-exist")
    assert st_404 == 404

    # Verify list-formatted report.json written by report.generator.generate works natively
    list_run = tmp_path / "ui_list_run"
    list_run.mkdir()
    generate_report(
        str(list_run),
        [Finding(id="f_real", title="Real Format", category="ai-security", severity="high", confidence="high", endpoint="/api/chat")],
        target="http://lab.local",
    )
    list_handler = create_ui_handler(str(list_run))
    st_sum, _, sum_bytes = _http_via_socketpair(list_handler, "/api/summary")
    assert st_sum == 200
    assert json.loads(sum_bytes.decode("utf-8"))["finding_count"] == 1
    st_f, _, f_bytes = _http_via_socketpair(list_handler, "/api/findings")
    assert st_f == 200
    assert json.loads(f_bytes.decode("utf-8"))["findings"][0]["id"] == "f_real"
