"""Comprehensive regression tests for Priorities 1-5 (Tracks A, B, and C)."""
from __future__ import annotations

import asyncio
import base64
import json
import os
import socket
import threading
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from capture.flow_store import FlowStore
from checks.base import CheckInput
from core.config import build_context
from core.models import Endpoint, Finding, FlowRecord, Identity
from core.ratelimit import RateLimiter
from core.scope import Scope
from parser.oauth_flow import OAuthFlow
from tests.conftest import BASE, FakeStore


def _resp(status: int, text: str = "", headers: dict[str, str] | None = None):
    return SimpleNamespace(status_code=status, text=text, headers=headers or {})


def _http_req(handler_cls, method: str, path: str, body_obj: dict | None = None) -> tuple[int, dict[str, str], bytes]:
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
    payload = json.dumps(body_obj).encode("utf-8") if body_obj is not None else b""
    req = (
        f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:8787\r\n"
        f"Content-Type: application/json\r\nContent-Length: {len(payload)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii") + payload
    s1.sendall(req)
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


# ============================================================================
# Priority 1: Core bugs, multi-provider LLM.text, and AsyncSafeClient batching
# ============================================================================

def test_priority1_recon_endpoints_reused_and_modern_ai_keywords_dispatched(ctx, monkeypatch):
    from agent.core import PentestAgent
    from checks import runner as checks_runner
    from recon import pipeline as recon_pipeline

    # Seed captured flow + master_endpoints.json + attack_surface.json (recon_endpoints is an int!)
    with open(os.path.join(ctx.run_dir, "flows_A.jsonl"), "w") as fh:
        fh.write(json.dumps(FlowRecord("A", "GET", f"{BASE}/app/page", "127.0.0.1", "/app/page", status=200).to_dict()) + "\n")
    eps = [
        Endpoint("GET", "/api/users/{id}", "recon", tags=["idor"]),
        Endpoint("POST", "/api/chat", "recon", tags=["ai"]),
    ]
    with open(os.path.join(ctx.run_dir, "master_endpoints.json"), "w") as fh:
        json.dump([e.to_dict() for e in eps], fh)
    with open(os.path.join(ctx.run_dir, "attack_surface.json"), "w") as fh:
        json.dump({"endpoint_count": 2, "tech_profile": {"technologies": ["nextjs"]}}, fh)

    monkeypatch.setattr(recon_pipeline, "run", lambda *a, **kw: [])
    seen_calls: list[tuple[int, set[str] | None]] = []

    def fake_run(c, b, endpoints=None, passive=False, categories=None):
        seen_calls.append((len(endpoints or []), set(categories) if categories else None))
        return []

    monkeypatch.setattr(checks_runner, "run", fake_run)

    ag = PentestAgent(ctx, base_url=BASE, interactive=False, self_improve=False, thinking_level="fast")
    # Also ensure direct step keywords for modern-api / ai-security / webhook-security / oauth-native match
    assert ag._categories_for_task("run modern-api rsc and trpc") == {"modern-api"}
    assert ag._categories_for_task("audit ai-security llm rag") == {"ai-security"}
    assert ag._categories_for_task("verify webhook hmac signature") == {"webhook-security"}
    assert ag._categories_for_task("audit oauth-native loopback scheme") == {"oauth-native"}

    monkeypatch.setattr(
        "agent.core.create_plan",
        lambda goal, llm, target_profile=None: {
            "plan": [
                {"step": 1, "task": "parse recon endpoints"},
                {"step": 2, "task": "run modern-api rsc and trpc"},
                {"step": 3, "task": "audit ai-security llm rag"},
                {"step": 4, "task": "verify webhook hmac"},
                {"step": 5, "task": "audit oauth-native loopback"},
            ],
            "reasoning": "test direct keyword dispatch",
        },
    )
    ag.run("test keyword dispatch and master_endpoints reload")

    assert len(seen_calls) == 4
    assert all(ep_count == 2 for ep_count, _ in seen_calls), f"Endpoints dropped: {seen_calls}"
    all_cats = set().union(*(cats or set() for _, cats in seen_calls))
    assert {"modern-api", "ai-security", "webhook-security", "oauth-native"} <= all_cats


def test_priority1_multiprovider_llm_text_and_capability_builder(tmp_path, monkeypatch):
    import agent.capability_builder as cb
    from llm.client import LLM

    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-openai")
    monkeypatch.setenv("JANUS_LLM_PROVIDER", "openai")

    captured_payloads: list[dict] = []

    def fake_post(url, headers=None, json=None, timeout=None):
        captured_payloads.append({"url": url, "json": json})
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"choices": [{"message": {"content": "```python\ndef run(ci):\n    return []\n```"}}]},
        )

    monkeypatch.setattr("llm.client.httpx.post", fake_post)
    monkeypatch.setattr(cb, "STAGING", str(tmp_path / "staging"))

    llm = LLM()
    assert llm.provider == "openai" and llm.available()
    assert llm._client is None

    proposal = cb.build_detector("webhook-security", "verify HMAC header", llm)
    assert os.path.isfile(proposal.path)
    content = Path(proposal.path).read_text(encoding="utf-8")
    assert "def run(ci):" in content
    assert "```" not in content
    assert captured_payloads and "/chat/completions" in captured_payloads[0]["url"]

    # Gemini provider text() works without responseMimeType=application/json
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("GEMINI_API_KEY", "gem-test")
    monkeypatch.setenv("JANUS_LLM_PROVIDER", "gemini")
    monkeypatch.setattr(
        "llm.client.httpx.post",
        lambda url, json=None, timeout=None: (
            captured_payloads.append({"url": url, "json": json})
            or SimpleNamespace(
                raise_for_status=lambda: None,
                json=lambda: {"candidates": [{"content": {"parts": [{"text": "def run(ci):\n    return []"}]}}]},
            )
        ),
    )
    llm_gem = LLM()
    assert llm_gem.provider == "gemini"
    assert "def run(ci):" in (llm_gem.text("sys", "usr") or "")
    assert "responseMimeType" not in captured_payloads[-1]["json"]["generationConfig"]


def test_priority1_batch_requests_async_and_runner_async(tmp_path: Path, monkeypatch):
    from checks import runner as checks_runner
    from core.http import batch_requests

    ctx = build_context(run_dir=str(tmp_path))
    ctx.scope = Scope(hosts=["lab.local", "127.0.0.1"])
    ctx.ratelimit = RateLimiter(rps=500.0, max_retries=0, backoff=0.0)

    orig_async_client = httpx.AsyncClient
    transport = httpx.MockTransport(lambda req: httpx.Response(200, json={"path": req.url.path}))
    monkeypatch.setattr(
        "core.http.httpx.AsyncClient",
        lambda **kw: orig_async_client(
            transport=transport,
            follow_redirects=kw.get("follow_redirects", False),
            timeout=kw.get("timeout", 20.0),
        ),
    )

    resps = batch_requests(
        ctx,
        [("GET", "http://lab.local/one", {}), ("GET", "http://lab.local/two", {})],
        concurrency=4,
    )
    assert [r.json()["path"] for r in resps if r is not None] == ["/one", "/two"]

    # run_async matches sync run output
    with open(tmp_path / "flows_A.jsonl", "w") as fh:
        fh.write(json.dumps(FlowRecord("A", "GET", "http://lab.local/api/u", "lab.local", "/api/u", status=200, resp_body='{"password_hash":"abc"}').to_dict()) + "\n")
    sync_hits = checks_runner.run(ctx, "http://lab.local", passive=True, categories={"mass-assignment"}, max_workers=2)
    async_hits = asyncio.run(checks_runner.run_async(ctx, "http://lab.local", passive=True, categories={"mass-assignment"}, max_workers=2))
    assert {f.id for f in async_hits} == {f.id for f in sync_hits}


# ============================================================================
# Priority 2: HAR / Burp XML / Postman Importer & Declarative Playwright Auth Macro
# ============================================================================

def test_priority2_har_burp_postman_importers_and_scope(tmp_path: Path):
    from capture.importers import import_flows

    scope = Scope(hosts=["app.example"])

    # 1) HAR 1.2 (includes one out-of-scope host)
    har_path = tmp_path / "alice.har"
    har_doc = {
        "log": {
            "entries": [
                {
                    "startedDateTime": "2026-12-23T10:00:00Z",
                    "request": {
                        "method": "POST",
                        "url": "https://app.example/api/orders",
                        "headers": [{"name": "Authorization", "value": "Bearer tok_a"}, {"name": "Content-Type", "value": "application/json"}],
                        "postData": {"text": '{"item":1}'},
                    },
                    "response": {
                        "status": 201,
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "content": {"text": base64.b64encode(b'{"id":42}').decode(), "encoding": "base64"},
                    },
                },
                {
                    "request": {"method": "GET", "url": "https://analytics.other.com/track", "headers": []},
                    "response": {"status": 200, "headers": [], "content": {"text": "ok"}},
                },
            ]
        }
    }
    har_path.write_text(json.dumps(har_doc), encoding="utf-8")
    run_har = tmp_path / "run_har"
    res_har = import_flows(str(har_path), str(run_har), user="A", scope=scope)
    assert res_har["format"] == "har" and res_har["imported"] == 1 and res_har["skipped_out_of_scope"] == 1
    loaded_har = list(FlowStore(str(run_har)).iter_flows("A"))
    assert len(loaded_har) == 1 and loaded_har[0].resp_body == '{"id":42}'

    # 2) Burp XML (base64 request & response)
    raw_req = b"GET /api/profile?id=7 HTTP/1.1\r\nHost: app.example\r\nCookie: sid=bob_sess\r\n\r\n"
    raw_resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"email\":\"bob@app.example\"}"
    burp_xml = tmp_path / "burp.xml"
    burp_xml.write_text(
        f"<items><item><url>https://app.example/api/profile?id=7</url>"
        f"<request base64=\"true\">{base64.b64encode(raw_req).decode()}</request>"
        f"<response base64=\"true\">{base64.b64encode(raw_resp).decode()}</response>"
        f"</item></items>",
        encoding="utf-8",
    )
    run_burp = tmp_path / "run_burp"
    res_burp = import_flows(str(burp_xml), str(run_burp), user="B", scope=scope)
    assert res_burp["format"] == "burp" and res_burp["imported"] == 1
    loaded_burp = list(FlowStore(str(run_burp)).iter_flows("B"))
    assert loaded_burp[0].req_headers["Cookie"] == "sid=bob_sess"
    assert "bob@app.example" in loaded_burp[0].resp_body

    # 3) Postman v2.1 collection with {{baseUrl}} and folder nesting
    pm_path = tmp_path / "col.postman_collection.json"
    pm_doc = {
        "info": {"name": "App API", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
        "variable": [{"key": "baseUrl", "value": "https://app.example"}],
        "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "pm_tok_123"}]},
        "item": [{
            "name": "Users",
            "item": [{
                "name": "Get Me",
                "request": {
                    "method": "GET",
                    "url": {"raw": "{{baseUrl}}/api/me"},
                    "header": [],
                },
                "response": [{"code": 200, "header": [{"key": "Content-Type", "value": "application/json"}], "body": '{"user":"alice"}'}],
            }],
        }],
    }
    pm_path.write_text(json.dumps(pm_doc), encoding="utf-8")
    run_pm = tmp_path / "run_pm"
    res_pm = import_flows(str(pm_path), str(run_pm), user="A", scope=scope)
    assert res_pm["format"] == "postman" and res_pm["imported"] == 1
    loaded_pm = list(FlowStore(str(run_pm)).iter_flows("A"))
    assert loaded_pm[0].req_headers["Authorization"] == "Bearer pm_tok_123"


def test_priority2_declarative_auth_macro_and_session_refresher(tmp_path: Path, monkeypatch):
    from agent.browser import generate_totp, run_auth_macro
    from core.session_refresh import SessionRefresher

    # RFC 6238 test vector (SHA1 secret "12345678901234567890" base32 -> GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ)
    assert generate_totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", for_time=59, digits=8) == "94287082"

    ctx = build_context(run_dir=str(tmp_path))
    ctx.scope = Scope(hosts=["lab.local", "127.0.0.1"])
    monkeypatch.setenv("TEST_USER_A", "alice@lab.local")
    monkeypatch.setenv("TEST_PASS_A", "s3cret!")
    monkeypatch.setenv("TEST_TOTP_A", "JBSWY3DPEHPK3PXP")

    macro_file = tmp_path / "auth.yaml"
    macro_file.write_text(
        "\n".join([
            "login_url: http://lab.local/login",
            "username_selector: '#email'",
            "password_selector: '#password'",
            "submit_selector: '#submit'",
            "totp_selector: '#otp'",
            "post_login_url: http://lab.local/dashboard",
            "users:",
            "  A:",
            "    username_env: TEST_USER_A",
            "    password_env: TEST_PASS_A",
            "    totp_secret_env: TEST_TOTP_A",
        ]),
        encoding="utf-8",
    )

    filled: dict[str, str] = {}

    class _FakeBrowser:
        def __init__(self, c):
            self.ctx = c
            self.url = "http://lab.local/login"
            self._handlers = {}
            self._page = self
            self._context = self

        def available(self):
            return True

        def _ensure(self):
            return None

        def _goto_settled(self, u, wait_ms=0):
            self.url = u

        def _detach_listeners(self, page, listeners):
            pass

        def on(self, ev, fn):
            self._handlers[ev] = fn

        def content(self):
            return "<html><body>Dashboard</body></html>"

        def fill(self, sel, val):
            filled[sel] = val

        def click(self, sel):
            filled["clicked"] = sel

        def wait_for_selector(self, sel, timeout=0):
            pass

        def wait_for_timeout(self, ms):
            pass

        def cookies(self):
            return [{"name": "sid", "value": "fresh_sess_a"}]

        def extract_browser_auth_state(self):
            return {
                "cookies": self.cookies(),
                "localStorage": {"access_token": "eyJabc.def.ghi"},
                "sessionStorage": {},
            }

        def export_storage_state(self, path):
            Path(path).write_text('{"cookies":[{"name":"sid","value":"fresh_sess_a"}]}', encoding="utf-8")
            return {"saved": True, "path": path, "cookies": 1}

        def close(self):
            pass

    res = run_auth_macro(ctx, str(macro_file), user_label="A", browser_factory=lambda c: _FakeBrowser(c))
    assert res["ok"] is True
    assert filled["#email"] == "alice@lab.local"
    assert filled["#password"] == "s3cret!"
    assert len(filled["#otp"]) == 6 and filled["#otp"].isdigit()
    assert res["headers"]["Cookie"] == "sid=fresh_sess_a"
    assert res["headers"]["Authorization"] == "Bearer eyJabc.def.ghi"
    assert os.path.isfile(res["storage_state_path"])
    assert res["flows_written"] >= 1

    # CAPTCHA page halts cleanly without bypassing
    class _CaptchaBrowser(_FakeBrowser):
        def content(self):
            return "<html><body>Verify you are human <iframe src='https://challenges.cloudflare.com/turnstile'></iframe></body></html>"

    cap_res = run_auth_macro(ctx, str(macro_file), user_label="A", browser_factory=lambda c: _CaptchaBrowser(c))
    assert cap_res["ok"] is False and cap_res["captcha_detected"] is True

    # SessionRefresher macro recovery on 401
    monkeypatch.setattr("agent.browser.run_auth_macro", lambda c, p, user_label="A", write_flows=False: {
        "ok": True,
        "headers": {"Cookie": "sid=macro_refreshed", "Authorization": "Bearer new_tok"},
    })
    refresher = SessionRefresher(ctx, auth_macro_path=str(macro_file), cooldown_s=0.0)
    assert refresher.configured is True
    hdrs = refresher(ctx, SimpleNamespace(request=SimpleNamespace(headers={"Authorization": "Bearer stale"})))
    assert hdrs["Cookie"] == "sid=macro_refreshed"
    assert hdrs["Authorization"] == "Bearer new_tok"


# ============================================================================
# Priority 3: Workflow Miner, Multi-Tenant / Batch IDOR & Telemetry DeepThinker
# ============================================================================

def test_priority3_workflow_miner_multitenant_batch_and_second_order_idor(tmp_path: Path, monkeypatch):
    from checks.detectors import business_logic, idor_ato
    from engine.workflow_miner import mine_business_workflows, mine_second_order_idor_chains

    ctx = build_context(run_dir=str(tmp_path))
    ctx.scope = Scope(hosts=["lab.local"])
    ctx.ratelimit = RateLimiter(rps=500.0, max_retries=0, backoff=0.0)

    id_a = Identity(
        user="A", user_id="101", account_id="tenant_a", email="alice@lab.local",
        cookies={"sid": "a_ck"}, tokens={"access_token": "tok_a"},
        jwt_claims={"tenant_id": "tenant_a"},
    )
    id_b = Identity(
        user="B", user_id="202", account_id="tenant_b", email="bob@lab.local",
        cookies={"sid": "b_ck"}, tokens={"access_token": "tok_b"},
        jwt_claims={"tenant_id": "tenant_b"},
    )

    flows_a = [
        FlowRecord("A", "POST", "http://lab.local/cart", "lab.local", "/cart", req_body='{"sku":"x"}', status=200, timestamp=1.0),
        FlowRecord("A", "POST", "http://lab.local/payment", "lab.local", "/payment", req_body='{"card":"ok"}', status=200, timestamp=2.0),
        FlowRecord("A", "POST", "http://lab.local/order/place", "lab.local", "/order/place", req_body='{"note":"go"}', status=200, timestamp=3.0),
        FlowRecord("A", "POST", "http://lab.local/api/items", "lab.local", "/api/items", req_body='{"title":"secret"}', status=201, resp_body='{"id":777}', timestamp=4.0),
        FlowRecord("A", "GET", "http://lab.local/api/workspace/metrics", "lab.local", "/api/workspace/metrics",
                   req_headers={"Authorization": "Bearer tok_a"}, status=200, resp_body='{"owner":"alice@lab.local"}', timestamp=5.0),
        FlowRecord("A", "POST", "http://lab.local/api/orders/batch", "lab.local", "/api/orders/batch",
                   req_headers={"Content-Type": "application/json", "Authorization": "Bearer tok_a"}, req_body='{"ids":[101]}', status=200, resp_body='{"orders":[{"owner":"alice@lab.local"}]}', timestamp=6.0),
    ]
    flows_b = [
        FlowRecord("B", "GET", "http://lab.local/api/workspace/metrics", "lab.local", "/api/workspace/metrics",
                   req_headers={"Authorization": "Bearer tok_b"}, status=200, resp_body='{"owner":"bob@lab.local"}'),
        FlowRecord("B", "POST", "http://lab.local/api/orders/batch", "lab.local", "/api/orders/batch",
                   req_headers={"Content-Type": "application/json", "Authorization": "Bearer tok_b"}, req_body='{"ids":[202]}', status=200, resp_body='{"orders":[{"owner":"bob@lab.local"}]}'),
    ]

    mined_biz = mine_business_workflows(flows_a)
    assert any(w["target_endpoint"] == "/order/place" and w["skipped_step"] == "/payment" for w in mined_biz)
    mined_idor = mine_second_order_idor_chains(flows_a, identities={"A": id_a, "B": id_b})
    assert any(c["create_endpoint"] == "/api/items" and "{created_id}" in c["read_template"] for c in mined_idor)

    def _handler(req: httpx.Request) -> httpx.Response:
        auth = req.headers.get("Authorization", "")
        if req.url.path == "/order/place":
            return httpx.Response(200, json={"placed": True})
        if req.url.path == "/api/items" and req.method == "POST":
            return httpx.Response(201, json={"id": "created_909"})
        if req.url.path == "/api/items/created_909":
            return httpx.Response(200, json={"id": "created_909", "owner": "alice@lab.local"})
        if req.url.path == "/api/workspace/metrics":
            if req.headers.get("X-Tenant-ID") == "tenant_a" and "tok_b" in auth:
                return httpx.Response(200, json={"owner": "alice@lab.local", "tenant": "tenant_a"})
            if "tok_a" in auth:
                return httpx.Response(200, json={"owner": "alice@lab.local", "tenant": "tenant_a"})
            return httpx.Response(200, json={"owner": "bob@lab.local", "tenant": "tenant_b"})
        if req.url.path == "/api/orders/batch":
            body = json.loads(req.content.decode() or "{}")
            ids_list = body.get("ids") or []
            if "tok_b" in auth:
                # Realistic Batch IDOR: direct [101] is blocked 403, but [202, 101] bypasses check!
                if ids_list == [101]:
                    return httpx.Response(403, json={"error": "forbidden"})
                if 202 in ids_list and 101 in ids_list:
                    return httpx.Response(200, json={"orders": [{"owner": "bob@lab.local"}, {"owner": "alice@lab.local"}]})
                return httpx.Response(200, json={"orders": [{"owner": "bob@lab.local"}]})
            return httpx.Response(200, json={"orders": [{"owner": "alice@lab.local"}]})
        return httpx.Response(404, json={"error": "not found"})

    orig_client = httpx.Client
    transport = httpx.MockTransport(_handler)
    monkeypatch.setattr(
        "core.http.httpx.Client",
        lambda **kw: orig_client(transport=transport, follow_redirects=False, timeout=10.0),
    )

    store = FakeStore({"A": flows_a, "B": flows_b})
    ci_biz = CheckInput(ctx, store, OAuthFlow(), None, {"A": id_a, "B": id_b}, [], {"id": "business_logic_active", "detector_fn": "active"}, "http://lab.local")
    biz_hits = business_logic.run(ci_biz)
    assert any(h.id == "business_logic_workflow_step_skip" and h.endpoint == "/order/place" for h in biz_hits)

    ci_idor = CheckInput(ctx, store, OAuthFlow(), None, {"A": id_a, "B": id_b}, [], {"id": "idor_ato"}, "http://lab.local")
    idor_hits = idor_ato.run(ci_idor)
    idor_ids = {h.id for h in idor_hits}
    assert "idor_multi_tenant_header_switch" in idor_ids
    assert "idor_batch_array_bypass" in idor_ids
    assert "idor_second_order_chain" in idor_ids


def test_priority3_deep_thinker_telemetry_adaptation_and_waf_backoff(tmp_path: Path, monkeypatch):
    from agent import deep_thinker

    # 1) 415 triggers Pass 2 media-type follow-up
    ctx = build_context(run_dir=str(tmp_path / "r1"))
    ctx.scope = Scope(hosts=["lab.local"])
    ctx.ratelimit = RateLimiter(rps=500.0, max_retries=0, backoff=0.0)
    flow = FlowRecord("A", "POST", "http://lab.local/api/submit", "lab.local", "/api/submit", req_body="a=1", status=200)

    def _exec_415(c, sig, flows, ids, base_url=None):
        if sig.get("id", "").startswith("deep_telemetry_media_type_match"):
            return [Finding(id=sig["id"], title="Media match", category="access-control", endpoint="/api/submit", evidence={"status": 200})]
        c.http_telemetry[415] = c.http_telemetry.get(415, 0) + 1
        return []

    monkeypatch.setattr(deep_thinker, "execute_probe", _exec_415)
    hits, trace = deep_thinker.think_and_test(ctx, [flow], {}, [], base_url="http://lab.local", surface={}, max_passes=2)
    assert any(h.id == "deep_telemetry_media_type_match_access-control" for h in hits)

    # 2) 429 / block_events halts passes safely with waf_backoff (no evasion attempts)
    ctx_waf = build_context(run_dir=str(tmp_path / "r2"))
    ctx_waf.scope = Scope(hosts=["lab.local"])
    ctx_waf.ratelimit = RateLimiter(rps=4.0, max_retries=0, backoff=0.0)

    def _exec_429(c, sig, flows, ids, base_url=None):
        c.http_telemetry[429] = c.http_telemetry.get(429, 0) + 3
        c.ratelimit.block_events += 1
        return []

    monkeypatch.setattr(deep_thinker, "execute_probe", _exec_429)
    hits_w, trace_w = deep_thinker.think_and_test(ctx_waf, [flow], {}, [], base_url="http://lab.local", surface={}, max_passes=3)
    assert hits_w == []
    assert any(t.verdict == "waf_backoff" for t in trace_w)
    assert ctx_waf.ratelimit.rps < 4.0


# ============================================================================
# Priority 4: Interactive UI Triage Feedback & CI SARIF Differential PR Gate
# ============================================================================

def test_priority4_ui_triage_target_memory_feedback_and_reverify(tmp_path: Path):
    from checks.postprocess import postprocess_with_rejected
    from learning.target_memory import TargetMemory
    from ui.server import create_ui_handler

    run_dir = tmp_path / "ui_triage"
    run_dir.mkdir()
    tm_dir = tmp_path / "tm"
    (run_dir / "report.json").write_text(
        json.dumps({
            "target": "http://lab.local",
            "findings": [{
                "id": "xss_reflected_1",
                "title": "Reflected XSS",
                "category": "xss",
                "severity": "high",
                "confidence": "high",
                "endpoint": "/search",
                "evidence": {"status": 200},
            }],
        }),
        encoding="utf-8",
    )

    handler = create_ui_handler(
        str(run_dir),
        target_memory_dir=str(tm_dir),
        reverify_fn=lambda rdir, tgt, fid, cat, ep: [
            Finding(id=fid, title="Reverified", category=cat, severity="high", confidence="high", endpoint=ep, evidence={"status": 200})
        ],
    )

    st, _, body = _http_req(handler, "POST", "/api/triage", {
        "finding_id": "xss_reflected_1",
        "category": "xss",
        "endpoint": "/search",
        "status": "false_positive",
        "note": "WAF/benign echo",
    })
    assert st == 200
    resp = json.loads(body.decode("utf-8"))
    assert resp["ok"] is True and resp["target_memory_updated"] is True
    assert (run_dir / "triage.json").is_file()

    # TargetMemory now suppresses that finding in subsequent postprocessing
    tm = TargetMemory(base_dir=str(tm_dir))
    f_again = Finding(id="xss_reflected_1", title="Reflected XSS", category="xss", severity="high", confidence="high", endpoint="/search", evidence={"status": 200})
    kept, rejected = postprocess_with_rejected([f_again], base_url="http://lab.local", target_memory=tm)
    assert kept == [] and len(rejected) == 1

    # Re-verify endpoint confirms live reproduction
    st_rv, _, rv_body = _http_req(handler, "POST", "/api/reverify", {
        "finding_id": "xss_reflected_1", "category": "xss", "endpoint": "/search",
    })
    assert st_rv == 200
    assert json.loads(rv_body.decode("utf-8"))["reproduced"] is True


def test_priority4_ci_sarif_differential_pr_gate(tmp_path: Path):
    from report.ci_gate import evaluate_sarif_gate, render_github_annotations, render_markdown_summary
    from report.generator import generate_sarif

    base_dir = tmp_path / "base"
    cur_dir = tmp_path / "cur"
    base_dir.mkdir()
    cur_dir.mkdir()

    f_old = Finding(id="old_high", title="Old High", category="access-control", severity="high", confidence="high", endpoint="/api/old", evidence={"status": 200, "verdict": "confirmed"})
    f_new_heur = Finding(id="new_heur", title="New Heuristic High", category="xss", severity="high", confidence="low", endpoint="/new1", evidence={"verdict": "heuristic"})
    f_new_conf = Finding(id="new_crit", title="New Confirmed Crit", category="jwt", severity="critical", confidence="high", endpoint="/api/token", evidence={"status": 200, "verdict": "confirmed"})

    base_sarif = generate_sarif(str(base_dir), [f_old], target="http://lab.local")
    cur_same = generate_sarif(str(cur_dir), [f_old], target="http://lab.local")
    gate_pass = evaluate_sarif_gate(cur_same, baseline_sarif=base_sarif, fail_on=("critical", "high"))
    assert gate_pass["should_fail"] is False and gate_pass["new_count"] == 0

    cur_with_new = generate_sarif(str(cur_dir), [f_old, f_new_heur, f_new_conf], target="http://lab.local")
    gate_verified = evaluate_sarif_gate(cur_with_new, baseline_sarif=base_sarif, fail_on=("critical", "high"), only_verified=True)
    assert gate_verified["should_fail"] is True
    assert gate_verified["new_count"] == 2
    assert gate_verified["blocking_count"] == 1
    assert gate_verified["blocking_findings"][0]["rule_id"] == "new_crit"

    anns = render_github_annotations(gate_verified)
    assert "::error " in anns and "new_crit" in anns
    md = render_markdown_summary(gate_verified)
    assert "**FAIL**" in md and "new_crit" in md


# ============================================================================
# Priority 5: Webhook & Async Job Security + Native/Desktop OAuth Loopback/Scheme
# ============================================================================

def test_priority5_webhook_security_and_oauth_native_detectors(tmp_path: Path, monkeypatch):
    from checks.detectors import oauth_native, webhook_security

    ctx = build_context(run_dir=str(tmp_path))
    ctx.scope = Scope(hosts=["lab.local"])
    ctx.ratelimit = RateLimiter(rps=500.0, max_retries=0, backoff=0.0)

    def _handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/webhooks/stripe":
            # Vulnerable receiver: accepts tampered HMAC and stale timestamp cleanly
            return httpx.Response(200, json={"received": True})
        if req.url.path == "/api/webhooks/register":
            body = json.loads(req.content.decode() or "{}")
            if "ar7k9z-webhook.invalid" in str(body.get("webhook_url", "")):
                return httpx.Response(502, text="httpx.ConnectError: getaddrinfo ENOTFOUND ar7k9z-webhook.invalid")
            return httpx.Response(201, json={"ok": True})
        if req.url.path == "/api/jobs/job-42":
            return httpx.Response(200, json={"job_id": "job-42", "status": "done", "result": "secret"})
        if req.url.path == "/__ar_nonexistent_job_9x__":
            return httpx.Response(404, json={"error": "not found"})
        if req.url.path == "/oauth/authorize":
            redir = req.url.params.get("redirect_uri", "")
            return httpx.Response(302, headers={"Location": f"{redir}?code=auth_code_123"})
        return httpx.Response(404)

    orig_client = httpx.Client
    transport = httpx.MockTransport(_handler)
    monkeypatch.setattr(
        "core.http.httpx.Client",
        lambda **kw: orig_client(transport=transport, follow_redirects=False, timeout=10.0),
    )

    wh_flows = [
        FlowRecord(
            "A", "POST", "http://lab.local/webhooks/stripe", "lab.local", "/webhooks/stripe",
            req_headers={"Stripe-Signature": "t=1700000000,v1=deadbeef", "Content-Type": "application/json"},
            req_body='{"type":"invoice.paid"}', status=200, resp_body='{"received":true}',
        ),
        FlowRecord(
            "A", "POST", "http://lab.local/api/webhooks/register", "lab.local", "/api/webhooks/register",
            req_headers={"Content-Type": "application/json", "Authorization": "Bearer tok_a"},
            req_body='{"webhook_url":"https://callbacks.lab.local/hook"}', status=201,
            resp_body='{"webhook_secret":"whsec_abcd1234567890"}',
        ),
        FlowRecord(
            "A", "GET", "http://lab.local/api/jobs/job-42", "lab.local", "/api/jobs/job-42",
            req_headers={"Authorization": "Bearer tok_a"}, status=200, resp_body='{"job_id":"job-42"}',
        ),
    ]
    wh_store = FakeStore({"A": wh_flows, "B": []})
    wh_passive = webhook_security.run(CheckInput(ctx, wh_store, OAuthFlow(), None, {}, [], {"id": "wh_p", "detector_fn": "passive"}, "http://lab.local"))
    assert "webhook_signing_secret_exposed" in {f.id for f in wh_passive}

    wh_active = webhook_security.run(CheckInput(ctx, wh_store, OAuthFlow(), None, {}, [], {"id": "wh_a", "detector_fn": "active"}, "http://lab.local"))
    wh_ids = {f.id for f in wh_active}
    assert {"webhook_hmac_signature_bypass", "webhook_stale_timestamp_replay", "webhook_delivery_outbound_fetch_confirmed", "webhook_async_job_unauth"} <= wh_ids

    # Native OAuth loopback & custom scheme
    auth_u = "http://lab.local/oauth/authorize?client_id=desktop&response_type=code&redirect_uri=myapp://callback"
    na_store = FakeStore({"A": [FlowRecord("A", "GET", auth_u, "lab.local", "/oauth/authorize", status=302)], "B": []})
    oa = OAuthFlow(authorize_url=auth_u, redirect_uri="myapp://callback")
    na_passive = oauth_native.run(CheckInput(ctx, na_store, oa, None, {}, [], {"id": "na_p", "detector_fn": "passive"}, "http://lab.local"))
    assert {"oauth_native_missing_pkce", "oauth_native_missing_state", "oauth_native_custom_scheme_surface"} <= {f.id for f in na_passive}

    na_active = oauth_native.run(CheckInput(ctx, na_store, oa, None, {}, [], {"id": "na_a", "detector_fn": "active"}, "http://lab.local"))
    na_ids = {f.id for f in na_active}
    assert {"oauth_native_loopback_host_confusion", "oauth_native_loopback_port_hijack", "oauth_native_custom_scheme_hijack"} <= na_ids


def test_cli_import_and_ci_subcommands(tmp_path: Path):
    import subprocess
    import sys
    from report.generator import generate_sarif

    har_a = tmp_path / "a.har"
    har_a.write_text(json.dumps({
        "log": {
            "entries": [{
                "request": {"method": "GET", "url": "http://127.0.0.1:5000/api/me", "headers": [{"name": "Authorization", "value": "Bearer t1"}]},
                "response": {"status": 200, "headers": [], "content": {"text": '{"ok":true}'}},
            }]
        }
    }), encoding="utf-8")
    run_dir = tmp_path / "cli_run"

    r_imp = subprocess.run(
        [sys.executable, "main.py", "import", "--a", str(har_a), "--run-dir", str(run_dir), "--no-scope-filter"],
        capture_output=True, text=True, check=False,
    )
    assert r_imp.returncode == 0, r_imp.stderr
    assert (run_dir / "flows_A.jsonl").is_file()

    base_dir = tmp_path / "sarif_base"
    cur_dir = tmp_path / "sarif_cur"
    base_dir.mkdir()
    cur_dir.mkdir()
    base_s = generate_sarif(str(base_dir), [], target="http://127.0.0.1:5000")
    cur_s = generate_sarif(
        str(cur_dir),
        [Finding(id="crit_1", title="Crit", category="jwt", severity="critical", confidence="high", endpoint="/token", evidence={"status": 200, "verdict": "confirmed"})],
        target="http://127.0.0.1:5000",
    )

    r_ci_pass = subprocess.run(
        [sys.executable, "main.py", "ci", "--sarif", base_s, "--baseline", base_s],
        capture_output=True, text=True, check=False,
    )
    assert r_ci_pass.returncode == 0

    md_out = tmp_path / "gate.md"
    r_ci_fail = subprocess.run(
        [sys.executable, "main.py", "ci", "--sarif", cur_s, "--baseline", base_s, "--github-annotations", "--markdown-out", str(md_out)],
        capture_output=True, text=True, check=False,
    )
    assert r_ci_fail.returncode == 1
    assert "::error " in r_ci_fail.stdout
    assert md_out.is_file() and "FAIL" in md_out.read_text(encoding="utf-8")


def test_llm_dotenv_model_precedence_error_redaction_and_recon_wiring(tmp_path: Path, monkeypatch):
    from agent.core import PentestAgent
    from llm.client import LLM
    from recon import pipeline as recon_pipeline
    import recon.recon_agent as ramod

    for k in ("JANUS_LLM_PROVIDER", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OPENAI_BASE_URL", "OPENAI_MODEL", "GEMINI_API_KEY"):
        monkeypatch.delenv(k, raising=False)

    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join([
            "# comment",
            "JANUS_LLM_PROVIDER=openai",
            'export OPENAI_API_KEY="sk-dotenv-secret"',
            "OPENAI_BASE_URL='https://custom.llm.local/v1'",
            "OPENAI_MODEL=gpt-4.1-mini",
        ]),
        encoding="utf-8",
    )

    # Pass settings.yaml-like model="openai/gpt-oss-120b": OPENAI_MODEL from .env must still win
    llm = LLM(model="openai/gpt-oss-120b", env_file=str(env_file))
    assert llm.available() is True
    assert llm.provider == "openai"
    assert llm._base_url == "https://custom.llm.local/v1"
    assert llm.model == "gpt-4.1-mini"

    # agent.enabled: false cleanly disables PentestAgent.llm
    ctx = build_context(run_dir=str(tmp_path / "run"))
    ctx.scope = Scope(hosts=["lab.local"])
    ctx.settings["agent"]["enabled"] = False
    ag = PentestAgent(ctx, base_url="http://lab.local", interactive=False)
    assert ag.llm.available() is False

    # Error redacts ?key=... and populates last_error / error_count
    monkeypatch.setenv("JANUS_LLM_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", "super_secret_gem_key")
    monkeypatch.setattr(
        "llm.client.httpx.post",
        lambda url, **kw: (_ for _ in ()).throw(RuntimeError(f"failed POST {url}")),
    )
    llm_err = LLM(model="openai/gpt-oss-120b")
    assert llm_err.provider == "gemini" and llm_err.model == "gemini-2.5-flash"
    assert llm_err.text("sys", "hi") is None
    assert llm_err.error_count == 1
    assert "super_secret_gem_key" not in llm_err.last_error
    assert "key=***" in llm_err.last_error

    # recon/pipeline.py passes llm to recon_agent.run
    seen_llm: list = []
    monkeypatch.setattr(
        ramod,
        "run",
        lambda c, root, **kw: seen_llm.append(kw.get("llm")) or {
            "discovered_routes": [], "extra_js_urls": [], "shadow_routes": [],
            "hidden_methods": [], "graphql_confirmed": [], "hypotheses": [],
            "privileged_field_candidates": [], "hidden_form_params": [],
            "unauthenticated_apis": [], "response_keys": [],
        },
    )
    monkeypatch.setattr("recon.spec_discovery.discover_from_flows", lambda *a, **kw: ([], {}))
    monkeypatch.setattr("recon.spec_discovery.discover_live", lambda *a, **kw: ([], {}))
    monkeypatch.setattr("recon.wayback.gather", lambda *a, **kw: [])
    monkeypatch.setattr("recon.livecheck.probe", lambda *a, **kw: [])
    monkeypatch.setattr("recon.js_crawl.crawl_detailed", lambda *a, **kw: {"urls": [], "js_urls": [], "links": [], "forms": []})
    monkeypatch.setattr("recon.js_analyze.analyze", lambda *a, **kw: {})
    monkeypatch.setattr("recon.subdomains.discover", lambda *a, **kw: {})
    ctx.settings["agent"]["enabled"] = True
    recon_pipeline.run(ctx, base_url="http://lab.local", passive=False, llm=llm)
    assert seen_llm and seen_llm[0] is llm


def test_google_search_and_llm_planned_cli_execution_with_safety_gates(tmp_path: Path, monkeypatch):
    from agent import cli_expert as ce
    from agent import web_search as ws
    from agent.operator import Operator
    from agent.tools_access import ToolsAccess

    # 1) Google Custom Search & Serper backends
    monkeypatch.setenv("GOOGLE_SEARCH_API_KEY", "g_key")
    monkeypatch.setenv("GOOGLE_CSE_ID", "cse_123")
    monkeypatch.setattr(
        ws.httpx,
        "get",
        lambda url, params=None, timeout=None: SimpleNamespace(
            status_code=200,
            raise_for_status=lambda: None,
            json=lambda: {
                "items": [{
                    "title": "2026 Next.js Server Action Auth Bypass",
                    "link": "https://research.example/rsc",
                    "snippet": "Verify Next-Action header authorization",
                }]
            },
        ),
    )
    g_res = ws.search("nextjs server action auth bypass 2026")
    assert len(g_res) == 1 and "Next.js Server Action" in g_res[0].title

    # Serper fallback when CSE unset
    monkeypatch.delenv("GOOGLE_SEARCH_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_CSE_ID", raising=False)
    monkeypatch.setenv("SERPER_API_KEY", "serp_key")
    monkeypatch.setattr(
        ws.httpx,
        "post",
        lambda url, headers=None, json=None, timeout=None: SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"organic": [{"title": "OAuth Loopback Hijack", "link": "https://example.org/oauth", "snippet": "RFC 8252"}]},
        ),
    )
    s_res = ws.search("oauth loopback hijack")
    assert len(s_res) == 1 and s_res[0].title == "OAuth Loopback Hijack"

    # 2) Command sanitizer enforces allowlist, no shell metachars/dangerous flags, and strict scope
    scope = Scope(hosts=["lab.local"])
    assert ce.sanitize_cli_argv(["curl", "-I", "-s", "http://lab.local/health"], scope)[0] is True
    assert ce.sanitize_cli_argv(["bash", "-c", "id"], scope)[0] is False
    assert ce.sanitize_cli_argv(["curl", "-s", "http://evil.outside/"], scope)[0] is False
    assert ce.sanitize_cli_argv(["curl", "-s", "http://lab.local/;rm -rf /"], scope)[0] is False
    assert ce.sanitize_cli_argv(["sqlmap", "-u", "http://lab.local/?id=1", "--os-shell"], scope)[0] is False
    assert ce.sanitize_cli_argv(["curl", "-o", "/tmp/x", "http://lab.local/"], scope)[0] is False

    # 3) LLM-planned CLI commands + ToolsAccess.run_planned_command
    fake_llm = SimpleNamespace(
        available=lambda: True,
        json=lambda sys_p, usr_p, max_tokens=900: {
            "commands": [
                {"tool": "curl", "argv": ["curl", "-I", "-s", "http://lab.local/api/me"], "category": "headers", "reason": "check headers"},
                {"tool": "bash", "argv": ["bash", "-c", "whoami"], "category": "recon", "reason": "unsafe"},
                {"tool": "curl", "argv": ["curl", "-s", "http://evil.outside/"], "category": "recon", "reason": "out of scope"},
            ]
        },
    )
    planned = ce.llm_plan_cli_commands(fake_llm, scope, "http://lab.local")
    assert len(planned) == 1 and planned[0]["argv"][0] == "curl"

    ctx = build_context(run_dir=str(tmp_path))
    ctx.scope = scope
    monkeypatch.setattr(ce.shutil, "which", lambda n: f"/usr/bin/{n}" if n == "curl" else None)
    ran: list[list[str]] = []
    import agent.tools_access as ta_mod
    monkeypatch.setattr(
        ta_mod.subprocess,
        "run",
        lambda argv, **kw: (ran.append(argv) or SimpleNamespace(returncode=0, stdout="HTTP/1.1 200 OK\n", stderr="")),
    )

    # Without allow_gated and interactive=False, execution is declined safely
    gated = ToolsAccess(ctx, Operator(interactive=False), allow_gated=False, auto_install=True)
    res_declined = gated.run_planned_command(planned[0]["argv"], reason="headers check")
    assert res_declined.ok is False and "declined" in res_declined.note

    # With allow_gated=True (--auto-cli), safe in-scope command executes with shell=False
    auto_tools = ToolsAccess(ctx, Operator(interactive=False), allow_gated=True, auto_install=True)
    res_ok = auto_tools.run_planned_command(planned[0]["argv"], reason="headers check")
    assert res_ok.ok is True and ran == [["curl", "-I", "-s", "http://lab.local/api/me"]]



