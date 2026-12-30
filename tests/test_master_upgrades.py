"""Comprehensive regression & integration tests for Janus Master Upgrades:
  - BrowserVerify live CSPT interception, client Prototype Pollution, DOM Clobbering
  - Mid-scan OAuth/session auto-refresh (`SessionRefresher`) + CLI LocalOOBServer wiring
  - Web search HTTP/OSV fallback when ddgs is absent
  - HTTP Request Smuggling (TE.CL, TE.TE, H2.TE, H2 CRLF)
  - XXE (JSON->XML Content-Type switch, XInclude, SVG upload, Office ZIP XML, OOB)
  - Business logic (decimal rounding, integer boundary, duplicate array, currency, coupon)
  - Live WebSocket frame testing (unauth, CSWSH frame reply, cross-user IDOR, SQL error)
  - Prototype pollution (SSPP exposedHeaders, status=510 override, client browser PP)
  - Active BOPLA, Mass Assignment, PrivEsc probes
  - SARIF v2.1.0 + HackerOne/Bugcrowd bounty markdown exports & runner metrics/parallel
"""
from __future__ import annotations

import io
import json
import os
import re
import socket
import threading
import zipfile
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import pytest

from checks.base import CheckInput
from core.models import Confidence, Endpoint, Finding, FlowRecord, Identity, Severity
from core.scope import ScopeError
from parser.identity import learn
from parser.oauth_flow import parse as parse_oauth
from tests.conftest import BASE, FakeStore


def _ci(ctx, store, sig=None, endpoints=None, identities=None):
    oa = parse_oauth(store, "A")
    ob = parse_oauth(store, "B")
    ids = identities if identities is not None else learn(store)
    return CheckInput(ctx, store, oa, ob, ids, endpoints or [], sig or {}, BASE)


def _resp(status=200, text="", headers=None, url="", req_headers=None):
    req = SimpleNamespace(headers=req_headers or {})
    return SimpleNamespace(
        status_code=status,
        text=text,
        headers=headers or {},
        url=url,
        request=req,
        json=lambda: json.loads(text) if text else {},
    )


# --------------------------------------------------------------------------- #
# 1. BrowserVerify: live CSPT, Client Prototype Pollution, DOM Clobbering
# --------------------------------------------------------------------------- #

def test_browser_verify_cspt_client_pp_dom_clobbering_and_agent_pass(ctx, monkeypatch):
    from agent import browser as bmod
    from agent.core import PentestAgent
    from checks.detectors import cspt as cspt_mod
    from checks import runner as checks_runner
    from recon import pipeline as recon_pipeline

    class FakeInteractivePage:
        def __init__(self):
            self.url = BASE
            self._listeners: dict[str, list] = {}
            self.extra_headers: dict[str, str] = {}

        def set_extra_http_headers(self, hdrs):
            self.extra_headers = dict(hdrs)

        def on(self, ev, cb):
            self._listeners.setdefault(ev, []).append(cb)

        def remove_listener(self, ev, cb):
            if ev in self._listeners and cb in self._listeners[ev]:
                self._listeners[ev].remove(cb)

        def wait_for_timeout(self, _ms):
            pass

        def goto(self, url, **_kw):
            self.url = url
            if "ar7k9z_cspt" in url:
                for cb in self._listeners.get("request", []):
                    cb(SimpleNamespace(
                        method="GET",
                        url=f"{BASE}/api/v1/ar7k9z_cspt/profile",
                        resource_type="fetch",
                    ))

        def evaluate(self, js, arg=None):
            if "Object.prototype.hasOwnProperty" in js:
                prop, val = arg
                if "__proto__[ar_pp]" in self.url:
                    return {"polluted": True, "observed": val, "own_on_proto": True}
                return {"polluted": False, "observed": None, "own_on_proto": False}
            if "window[cid]" in js:
                return {"clobbered": "arClobber" in self.url, "tag": "A"}
            return {"inert_tag_parsed": False, "canary_in_dom": False, "mutated_nodes": 0, "mutated_attrs": 0, "trusted_types_active": False}

    monkeypatch.setattr(bmod, "_HAVE", True)
    bv = bmod.BrowserVerify(ctx)
    bv._page = FakeInteractivePage()

    # Live CSPT request interception (catches minified SPA fetch calls)
    cspt_res = bv.verify_cspt(f"{BASE}/profile?user=alice", param="user")
    assert cspt_res["cspt_triggered"] is True
    assert cspt_res["classification"] == "confirmed_cspt_request"
    assert cspt_res["matched_requests"][0]["path"] == "/api/v1/ar7k9z_cspt/profile"

    # Negative: clean URL without CSPT trigger
    clean_cspt = bv.verify_cspt(f"{BASE}/profile?user=alice", probe_value="alice")
    assert clean_cspt["cspt_triggered"] is False

    # Out-of-scope blocked cleanly
    with pytest.raises(ScopeError):
        bv.verify_cspt("https://evil.outside/profile?user=alice", param="user")

    # Client-side Prototype Pollution runtime check
    pp_res = bv.verify_client_prototype_pollution(f"{BASE}/app")
    assert pp_res["polluted"] is True
    assert pp_res["classification"] == "confirmed_client_prototype_pollution"

    # DOM Clobbering runtime check
    clob_res = bv.verify_dom_clobbering(f"{BASE}/app")
    assert clob_res["clobbered"] is True
    assert clob_res["classification"] == "confirmed_dom_clobbering"

    # Wire into cspt.run_active(verify_browser=True)
    orig_init = bmod.BrowserVerify.__init__

    def _patched_init(self, _ctx, proxy_port=None):
        orig_init(self, _ctx, proxy_port=proxy_port)
        self._page = FakeInteractivePage()

    monkeypatch.setattr(bmod.BrowserVerify, "__init__", _patched_init)
    monkeypatch.setattr(cspt_mod, "SafeClient", lambda _c: SimpleNamespace(
        get=lambda u, **kw: _resp(200, "<html><div id=root></div><script src='/bundle.hash.js'></script></html>"),
        close=lambda: None,
    ))
    store = FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/profile?user=alice", "127.0.0.1", "/profile", status=200, resp_headers={"Content-Type": "text/html"})],
        "B": [],
    })
    cspt_hits = cspt_mod.run(_ci(ctx, store, {"detector_fn": "active", "active": True, "verify_browser": True}))
    assert any(h.id == "cspt_browser_request_confirmed" and h.evidence.get("browser_confirmed") is True for h in cspt_hits)

    # PentestAgent._run_browser_verify_pass upgrades CSPT and Prototype Pollution findings
    monkeypatch.setattr(recon_pipeline, "run", lambda *a, **kw: [])
    monkeypatch.setattr(checks_runner, "run", lambda *a, **kw: [])
    with open(os.path.join(ctx.run_dir, "flows_A.jsonl"), "w") as fh:
        fh.write(json.dumps(FlowRecord("A", "GET", f"{BASE}/profile?user=alice", "127.0.0.1", "/profile", status=200).to_dict()) + "\n")
    ag = PentestAgent(ctx, base_url=BASE, thinking_level="deep", interactive=False, self_improve=False, browser_verify=True, auto_local_oob=False)
    ag.findings = [
        Finding(id="cspt_js_sink", title="CSPT sink", category="cspt", severity="medium", confidence="medium", endpoint="/profile", evidence={"param": "user", "status": 200}),
        Finding(id="prototype_pollution_passive_sink", title="PP sink", category="prototype-pollution", severity="medium", confidence="medium", endpoint="/app", evidence={"status": 200}),
    ]
    ag._run_browser_verify_pass()
    assert all(f.evidence.get("browser_confirmed") is True and f.confidence == "high" for f in ag.findings)


# --------------------------------------------------------------------------- #
# 2. Session Auto-Refresh & CLI LocalOOBServer + Web Search Fallback
# --------------------------------------------------------------------------- #

def test_session_auto_refresh_oauth_and_cookie_and_cli_local_oob(ctx, monkeypatch):
    from core.http import SafeClient
    from core.ratelimit import RateLimiter
    from core.session_refresh import attach_session_refresher
    import core.session_refresh as srmod
    import main
    from checks import runner as cr

    ctx.ratelimit = RateLimiter(rps=500.0, max_retries=1, backoff=0.0)
    with open(os.path.join(ctx.run_dir, "flows_A.jsonl"), "w") as fh:
        fh.write(json.dumps(FlowRecord(
            "A", "POST", f"{BASE}/oauth/token", "127.0.0.1", "/oauth/token",
            req_body="grant_type=authorization_code&code=c1&client_id=cid_1",
            status=200,
            resp_body=json.dumps({"access_token": "expired_tok", "refresh_token": "rt_1"}),
        ).to_dict()) + "\n")
        fh.write(json.dumps(FlowRecord(
            "A", "GET", f"{BASE}/api/me", "127.0.0.1", "/api/me",
            req_headers={"Authorization": "Bearer expired_tok"},
            status=200,
        ).to_dict()) + "\n")

    ref = attach_session_refresher(ctx)
    assert ref is not None and ctx.session_refresher is ref

    class FakeRefreshHttpx:
        def __init__(self, **kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, url, data=None, headers=None):
            assert "/oauth/token" in url
            assert "grant_type=refresh_token" in str(data)
            assert "refresh_token=rt_1" in str(data)
            return _resp(200, json.dumps({"access_token": "fresh_tok_2", "refresh_token": "rt_2"}))

        def request(self, method, url, **kw):
            hdrs = {k.lower(): v for k, v in (kw.get("headers") or {}).items()}
            # Verify lowercase authorization was cleanly replaced (no duplicate Authorization headers)
            assert list(k.lower() for k in (kw.get("headers") or {})).count("authorization") <= 1
            if hdrs.get("authorization") == "Bearer fresh_tok_2":
                return _resp(200, '{"user":"alice"}')
            return _resp(401, '{"error":"token_expired"}', req_headers=kw.get("headers") or {})

        def close(self):
            pass

    monkeypatch.setattr(srmod.httpx, "Client", FakeRefreshHttpx)
    monkeypatch.setattr("core.http.httpx.Client", FakeRefreshHttpx)

    client = SafeClient(ctx)
    r_ok = client.get(f"{BASE}/api/me", headers={"authorization": "Bearer expired_tok"}, reason="idor_baseline")
    assert r_ok.status_code == 200
    assert ref.refresh_token == "rt_2"

    # Negative controls MUST NOT refresh
    r_unauth = client.get(f"{BASE}/api/me", reason="unauth_probe")
    assert r_unauth.status_code == 401
    r_swap = client.get(f"{BASE}/api/me", headers={"Authorization": "Bearer expired_tok"}, reason="user_b_swap")
    assert r_swap.status_code == 401
    client.close()

    # CLI cmd_checks starts LocalOOBServer, collects unclaimed hits, and tears down cleanly
    monkeypatch.setattr(main, "_ctx", lambda run_dir=None: ctx)

    def _fake_checks(c, target, **kw):
        assert c.oob.active is True
        cb_u, tok = c.oob.generate_url("ssrf", category="ssrf", endpoint="/hook")
        c.oob.record_hit(cb_u, method="GET")
        return []

    monkeypatch.setattr(cr, "run", _fake_checks)
    args = SimpleNamespace(run_dir=ctx.run_dir, target=BASE, only=None, local_oob=True, browser_verify=False, workers=None)
    main.cmd_checks(args)
    assert ctx.oob._srv is None  # shut down cleanly in finally
    rep = json.load(open(os.path.join(ctx.run_dir, "report.json")))
    assert any(r["category"] == "ssrf" and "oob_delayed" in r["id"] for r in rep)


def test_web_search_httpx_and_osv_fallbacks(monkeypatch):
    from agent import web_search as ws

    monkeypatch.setattr(ws, "_HAS_DDG", False)
    monkeypatch.setattr(ws, "_HAS_HTTPX", True)
    assert ws.available() is True

    ddg_html = (
        '<div class="result">'
        '<a class="result__a" href="https://duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fbypass">CSPT Bypass Writeup</a>'
        '<a class="result__snippet">Encode discrepancy tricks for client path traversal.</a>'
        '</div>'
    )
    monkeypatch.setattr(ws.httpx, "post", lambda url, **kw: (
        _resp(200, ddg_html) if "duckduckgo" in url
        else _resp(200, json.dumps({"vulns": [{"id": "GHSA-123", "aliases": ["CVE-2025-9999"], "summary": "Express path issue"}]}))
    ))
    res = ws.search("cspt bypass")
    assert len(res) == 1
    assert res[0].url == "https://example.com/bypass"
    assert "Encode discrepancy" in res[0].snippet

    # Force DDG empty to verify OSV CVE fallback
    monkeypatch.setattr(ws, "search", lambda *a, **kw: [])
    cves = ws.search_cves("express")
    assert len(cves) == 1 and "CVE-2025-9999" in cves[0].title


# --------------------------------------------------------------------------- #
# 3. Smuggling (TE.CL, TE.TE, H2.TE, H2 CRLF) & XXE Upgrades
# --------------------------------------------------------------------------- #

def test_request_smuggling_te_cl_te_te_and_h2_downgrade(ctx, monkeypatch):
    from checks.detectors import request_smuggling as rsmod

    ctx.scope = SimpleNamespace(allowed=lambda _u: True)
    monkeypatch.setattr(rsmod.socket, "create_connection", lambda *_a, **_k: SimpleNamespace(close=lambda: None))
    monkeypatch.setattr(rsmod, "inspect_http2_settings_posture", lambda *_a, **_k: None)
    monkeypatch.setattr(rsmod, "probe_cl_te_differential", lambda *_a, **_k: None)

    def _fake_raw_http1(_host, _port, _tls, raw_req, timeout=2.5):
        txt = raw_req.decode("latin-1", "replace")
        if txt.endswith("0\r\n\r\n"):
            return 2200.0, b""  # TE.CL timeout differential
        if "Transfer-Encoding: xchunked" in txt:
            return 2150.0, b""  # TE.TE timeout differential
        return 12.0, b"HTTP/1.1 200 OK\r\n\r\n"

    monkeypatch.setattr(rsmod, "_send_raw_http1", _fake_raw_http1)

    def _fake_h2_exchange(_host, _port, _tls, headers, body=b"", timeout=2.5):
        hmap = {k.lower(): v for k, v in headers}
        if hmap.get("transfer-encoding") == "chunked":
            return {"status": 200, "headers": {}, "body": "ok", "elapsed_ms": 1800.0, "reset": None, "timed_out": True}
        if "\r\n" in hmap.get("x-ar-h2-probe", ""):
            return {"status": 400, "headers": {}, "body": "invalid chunked encoding", "elapsed_ms": 40.0, "reset": None, "timed_out": False}
        return {"status": 200, "headers": {}, "body": "ok", "elapsed_ms": 15.0, "reset": None, "timed_out": False}

    monkeypatch.setattr(rsmod, "_h2_exchange_single", _fake_h2_exchange)

    ci = CheckInput(
        ctx=ctx, store=FakeStore({"A": [], "B": []}),
        oauth_a=parse_oauth(FakeStore({"A": [], "B": []}), "A"),
        oauth_b=parse_oauth(FakeStore({"A": [], "B": []}), "B"),
        identities={}, endpoints=[], signature={"detector_fn": "active"},
        base_url="https://edge.example.test/api",
    )
    hits = rsmod.run(ci)
    fids = {f.id for f in hits}
    assert {
        "request_smuggling_te_cl_confirmed",
        "request_smuggling_te_te_confirmed",
        "request_smuggling_h2_te_accepted",
        "request_smuggling_h2_header_crlf",
    } <= fids


def test_xxe_json_to_xml_xinclude_svg_and_office_zip(ctx, monkeypatch):
    from checks.detectors import xxe as xxemod

    class RichXXEClient:
        def __init__(self, _ctx):
            pass

        def request(self, method, url, headers=None, content=b"", **kw):
            raw = content.decode("utf-8", "replace") if isinstance(content, (bytes, bytearray)) else str(content or "")
            if "/api/json_ep" in url and "<!ENTITY ar_e" in raw:
                return _resp(200, "<out>ar7k9z_xxe_ok</out>")
            if "/api/xi_ep" in url and "<xi:fallback>" in raw:
                return _resp(200, "<out>ar7k9z_xinclude_ok</out>")
            if "/api/upload_svg" in url and b"ar7k9z_xxe.svg" in content:
                return _resp(200, "<svg><text>ar7k9z_svg_xxe_ok</text></svg>")
            if "/api/upload_doc" in url and b"ar7k9z_probe.docx" in content:
                # Verify valid ZIP containing word/document.xml with entity declaration
                m = re.search(rb"\r\n\r\n(PK\x03\x04.+?)\r\n------JanusXXEProbe9x", content, re.S)
                assert m is not None
                with zipfile.ZipFile(io.BytesIO(m.group(1))) as zf:
                    assert "word/document.xml" in zf.namelist()
                return _resp(200, "Imported: ar7k9z_office_xxe_ok")
            return _resp(200, "ok")

        def close(self):
            pass

    monkeypatch.setattr(xxemod, "SafeClient", RichXXEClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "POST", f"{BASE}/api/xi_ep", "127.0.0.1", "/api/xi_ep",
                       req_headers={"Content-Type": "application/xml"}, req_body="<ping/>", status=200),
            FlowRecord("A", "POST", f"{BASE}/api/json_ep", "127.0.0.1", "/api/json_ep",
                       req_headers={"Content-Type": "application/json"}, req_body='{"name":"alice"}', status=200),
            FlowRecord("A", "POST", f"{BASE}/api/upload_svg", "127.0.0.1", "/api/upload_svg",
                       req_headers={"Content-Type": "multipart/form-data; boundary=x"}, req_body='name="file"', status=200),
            FlowRecord("A", "POST", f"{BASE}/api/upload_doc", "127.0.0.1", "/api/upload_doc",
                       req_headers={"Content-Type": "multipart/form-data; boundary=x"}, req_body='name="file"', status=200),
        ],
        "B": [],
    })
    hits = xxemod.run(_ci(ctx, store, {"detector_fn": "active", "active": True}))
    fids = {f.id for f in hits}
    assert {
        "xxe_xinclude_confirmed",
        "xxe_json_to_xml_content_type_switch",
        "xxe_svg_upload_entity_expansion",
        "xxe_office_zip_entity_expansion",
    } <= fids


# --------------------------------------------------------------------------- #
# 4. Business Logic, Live WebSocket Frames, Prototype Pollution, BOPLA/MA/PrivEsc
# --------------------------------------------------------------------------- #

def test_business_logic_extended_probes(ctx, monkeypatch):
    from checks.detectors import business_logic as blmod

    class BizClient:
        def __init__(self, _ctx):
            pass

        def request(self, method, url, content=b"", **kw):
            body = json.loads((content or b"{}").decode())
            if "/cart/decimal" in url and body.get("amount") == 0.001:
                return _resp(200, json.dumps({"amount": 0.001, "total": 0}))
            if "/cart/overflow" in url and body.get("quantity") == 2147483648:
                return _resp(200, json.dumps({"quantity": 2147483648, "total": -10}))
            if "/cart/dups" in url and len(body.get("items") or []) == 2:
                return _resp(200, json.dumps({"items": body["items"], "total": 100}))
            if "/cart/currency" in url and body.get("currency") == "JPY":
                return _resp(200, json.dumps({"currency": "JPY", "amount": 50}))
            if "/redeem" in url:
                return _resp(200, json.dumps({"applied": True, "discount": 20}))
            return _resp(400, '{"error":"rejected"}')

        def close(self):
            pass

    monkeypatch.setattr(blmod, "SafeClient", BizClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "POST", f"{BASE}/cart/decimal", "127.0.0.1", "/cart/decimal", req_body='{"amount": 10}', status=200),
            FlowRecord("A", "POST", f"{BASE}/cart/overflow", "127.0.0.1", "/cart/overflow", req_body='{"quantity": 2}', status=200),
            FlowRecord("A", "POST", f"{BASE}/cart/dups", "127.0.0.1", "/cart/dups", req_body='{"items": ["sku1"]}', resp_body='{"total": 100}', status=200),
            FlowRecord("A", "POST", f"{BASE}/cart/currency", "127.0.0.1", "/cart/currency", req_body='{"amount": 50, "currency": "USD"}', status=200),
            FlowRecord("A", "POST", f"{BASE}/redeem", "127.0.0.1", "/redeem", req_body='{"coupon": "SAVE20"}', status=200),
        ],
        "B": [],
    })
    hits = blmod.run(_ci(ctx, store, {"detector_fn": "active", "active": True}))
    fids = {f.id for f in hits}
    assert {
        "business_logic_decimal_rounding_abuse",
        "business_logic_integer_boundary_accepted",
        "business_logic_duplicate_array_items",
        "business_logic_currency_confusion",
        "business_logic_coupon_double_apply",
    } <= fids


def test_websocket_live_frame_exchange_idor_and_injection(ctx, monkeypatch):
    import wsproto
    from wsproto.connection import ConnectionType
    from wsproto.events import AcceptConnection, CloseConnection, Message, Request, TextMessage
    from checks.detectors import websocket_auth as wsmod

    # Real in-process RFC 6455 wsproto server via socketpair (sandbox-safe, zero mocking of wsproto!)
    threads: list[threading.Thread] = []

    def _serve_conn(conn_sock: socket.socket):
        try:
            ws = wsproto.WSConnection(ConnectionType.SERVER)
            conn_sock.settimeout(1.5)
            accepted = False
            while True:
                data = conn_sock.recv(4096)
                if not data:
                    break
                ws.receive_data(data)
                for ev in ws.events():
                    if isinstance(ev, Request):
                        conn_sock.sendall(ws.send(AcceptConnection()))
                        accepted = True
                    elif isinstance(ev, TextMessage) and accepted:
                        msg = ev.data
                        if '"user_id": "101"' in msg or '"user_id":"101"' in msg:
                            conn_sock.sendall(ws.send(Message(data='{"owner":"alice@example.com","secret":"alice_ws"}')))
                        elif "1'" in msg:
                            conn_sock.sendall(ws.send(Message(data="SQL syntax error near 1'")))
                        else:
                            conn_sock.sendall(ws.send(Message(data=f'{{"echo":{json.dumps(msg)}}}')))
                    elif isinstance(ev, CloseConnection):
                        conn_sock.sendall(ws.send(CloseConnection(code=1000)))
                        conn_sock.close()
                        return
        except Exception:
            try:
                conn_sock.close()
            except Exception:
                pass

    def _fake_create_conn(_addr, timeout=1.0):
        client_s, server_s = socket.socketpair()
        t = threading.Thread(target=_serve_conn, args=(server_s,), daemon=True)
        t.start()
        threads.append(t)
        return client_s

    port = 8765
    ws_http = f"http://127.0.0.1:{port}/ws"
    monkeypatch.setattr(wsmod.socket, "create_connection", _fake_create_conn)
    monkeypatch.setattr(wsmod, "SafeClient", lambda _c: SimpleNamespace(
        get=lambda u, **kw: _resp(101, "", {"Upgrade": "websocket", "Connection": "Upgrade"}),
        close=lambda: None,
    ))
    store = FakeStore({
        "A": [FlowRecord("A", "GET", ws_http, "127.0.0.1", "/ws", req_headers={"Cookie": "sid=A", "Upgrade": "websocket"}, status=101)],
        "B": [FlowRecord("B", "GET", f"http://127.0.0.1:{port}/me", "127.0.0.1", "/me", req_headers={"Cookie": "sid=B"}, status=200)],
    })
    ids_map = {
        "A": Identity(user="A", user_id="101", email="alice@example.com", cookies={"sid": "A"}),
        "B": Identity(user="B", user_id="202", email="bob@example.com", cookies={"sid": "B"}),
    }
    ci = _ci(ctx, store, {"detector_fn": "active", "active": True}, identities=ids_map)
    ci.base_url = f"http://127.0.0.1:{port}"
    hits = wsmod.run(ci)
    for t in threads:
        t.join(timeout=1.0)
    fids = {f.id for f in hits}
    assert {
        "websocket_cswsh_origin_bypass",
        "websocket_unauth_frame_accepted",
        "websocket_cross_user_frame_idor",
        "websocket_frame_injection_error",
    } <= fids
    cswsh = next(f for f in hits if f.id == "websocket_cswsh_origin_bypass")
    assert cswsh.evidence.get("frame_exchange_confirmed") is True


def test_prototype_pollution_exposed_headers_status_override_and_browser(ctx, monkeypatch):
    from checks.detectors import prototype_pollution as ppmod
    from agent import browser as bmod

    state = {"exposed": [], "status": None}

    class SSPPClient:
        def __init__(self, _c):
            pass

        def request(self, method, url, content=b"", **kw):
            if method == "OPTIONS":
                hdrs = {"Access-Control-Expose-Headers": ", ".join(state["exposed"])} if state["exposed"] else {}
                return _resp(204, "", hdrs)
            raw = (content or b"").decode("utf-8", "replace")
            if raw == "{":
                return _resp(state["status"] or 400, '{"error":"bad json"}')
            if raw.startswith("{"):
                obj = json.loads(raw)
                p = obj.get("__proto__") or (obj.get("constructor") or {}).get("prototype") or {}
                if "exposedHeaders" in p:
                    state["exposed"] = list(p["exposedHeaders"])
                if "status" in p:
                    state["status"] = p["status"]
            return _resp(200, '{"ok":true}', {"Content-Type": "application/json"})

        def get(self, url, **kw):
            return _resp(200, "<html>home</html>", {"Content-Type": "text/html"})

        def close(self):
            pass

    monkeypatch.setattr(ppmod, "SafeClient", SSPPClient)
    store1 = FakeStore({
        "A": [FlowRecord("A", "POST", f"{BASE}/api/ep1", "127.0.0.1", "/api/ep1",
                         req_headers={"Content-Type": "application/json"}, req_body='{"x":1}', status=200, resp_body='{"ok":true}')],
        "B": [],
    })
    hits_exp = ppmod.run(_ci(ctx, store1, {"detector_fn": "active"}))
    assert any(h.id == "server_side_prototype_pollution_exposed_headers" for h in hits_exp)
    assert state["exposed"] == []  # Cleanup verified

    # Test status=510 override when exposedHeaders doesn't reflect
    class StatusOnlyPPClient(SSPPClient):
        def request(self, method, url, content=b"", **kw):
            if method == "OPTIONS":
                return _resp(204, "", {})
            return super().request(method, url, content=content, **kw)

    monkeypatch.setattr(ppmod, "SafeClient", StatusOnlyPPClient)
    hits_st = ppmod.run(_ci(ctx, store1, {"detector_fn": "active"}))
    assert any(h.id == "server_side_prototype_pollution_status_override" for h in hits_st)
    assert state["status"] is None  # Cleanup verified

    # Browser client PP verification
    monkeypatch.setattr(bmod, "_HAVE", True)
    monkeypatch.setattr(bmod.BrowserVerify, "available", lambda self: True)
    monkeypatch.setattr(bmod.BrowserVerify, "verify_client_prototype_pollution", lambda self, u, **kw: {
        "url": u, "probe_url": f"{u}?__proto__[ar_pp]=ar7k9z_pp", "vector": "query_proto",
        "polluted": True, "classification": "confirmed_client_prototype_pollution",
    })
    monkeypatch.setattr(bmod.BrowserVerify, "close", lambda self: None)
    store_html = FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/spa", "127.0.0.1", "/spa", status=200, resp_headers={"Content-Type": "text/html"})],
        "B": [],
    })
    hits_br = ppmod.run(_ci(ctx, store_html, {"detector_fn": "active", "verify_browser": True}))
    assert any(h.id == "client_prototype_pollution_confirmed" and h.evidence.get("browser_confirmed") is True for h in hits_br)


def test_bopla_mass_assignment_and_priv_esc_active_probes(ctx, monkeypatch):
    from checks.detectors import bopla, mass_assignment, priv_esc

    # 1) BOPLA active projection differential
    monkeypatch.setattr(bopla, "SafeClient", lambda _c: SimpleNamespace(
        get=lambda u, **kw: (
            _resp(200, '{"name":"alice","password_hash":"$2b$leaked"}') if "password_hash" in u
            else _resp(200, '{"name":"alice"}')
        ),
        close=lambda: None,
    ))
    store_bop = FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/api/user", "127.0.0.1", "/api/user", status=200, resp_body='{"name":"alice"}')],
        "B": [],
    })
    bop_hits = bopla.run(_ci(ctx, store_bop, {"detector_fn": "active", "active": True}))
    assert any(h.id == "bopla_active_field_projection_leak" and "password_hash" in h.evidence["newly_exposed_sensitive"] for h in bop_hits)

    # 2) Mass Assignment active canary & type-error binding leak
    class MassClient:
        def __init__(self, _c):
            pass

        def request(self, method, url, content=b"", **kw):
            obj = json.loads((content or b"{}").decode())
            if "/api/profile_echo" in url and obj.get("ar_mass_canary") == "ar7k9z_ma":
                return _resp(200, json.dumps({"name": "alice", "ar_mass_canary": "ar7k9z_ma"}))
            if "/api/profile_strict" in url and isinstance(obj.get("is_admin"), list):
                return _resp(422, '{"error":"ValidationError: is_admin expected boolean"}')
            return _resp(200, '{"name":"alice"}')

        def close(self):
            pass

    monkeypatch.setattr(mass_assignment, "SafeClient", MassClient)
    store_ma = FakeStore({
        "A": [
            FlowRecord("A", "PATCH", f"{BASE}/api/profile_echo", "127.0.0.1", "/api/profile_echo", req_body='{"name":"alice"}', status=200),
            FlowRecord("A", "PATCH", f"{BASE}/api/profile_strict", "127.0.0.1", "/api/profile_strict", req_body='{"name":"alice"}', status=200),
        ],
        "B": [],
    })
    ma_hits = mass_assignment.run(_ci(ctx, store_ma, {"detector_fn": "active", "active": True}))
    ma_ids = {h.id for h in ma_hits}
    assert {"mass_assignment_unfiltered_canary_bound", "mass_assignment_priv_field_binding_leak"} <= ma_ids

    # 3) PrivEsc active BFLA User B replay + recon exposed admin route
    monkeypatch.setattr(priv_esc, "SafeClient", lambda _c: SimpleNamespace(
        get=lambda u, **kw: (
            _resp(404, '{"error":"not found"}') if "__ar_priv_neg_ctrl" in u
            else _resp(200, '{"metrics":"jvm"}') if "/actuator/metrics" in u
            else _resp(403, '{"error":"forbidden"}')
        ),
        close=lambda: None,
    ))
    monkeypatch.setattr(priv_esc, "replay", lambda _c, fr, as_identity=None, **kw: _resp(200, '{"users":["a","b"]}'))
    store_pe = FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/admin/users", "127.0.0.1", "/admin/users", status=200, resp_body='{"users":["a","b"]}')],
        "B": [FlowRecord("B", "GET", f"{BASE}/me", "127.0.0.1", "/me", req_headers={"Cookie": "sid=B"}, status=200)],
    })
    ids_pe = {
        "A": Identity(user="A", cookies={"sid": "A"}),
        "B": Identity(user="B", cookies={"sid": "B"}),
    }
    ep_admin = Endpoint("GET", "/actuator/metrics", "robots", tags=["admin"])
    pe_hits = priv_esc.run(_ci(ctx, store_pe, {"detector_fn": "active", "active": True}, endpoints=[ep_admin], identities=ids_pe))
    pe_ids = {h.id for h in pe_hits}
    assert {"priv_esc_active_bfla_confirmed", "priv_esc_active_exposed_admin_route"} <= pe_ids


# --------------------------------------------------------------------------- #
# 5. SARIF v2.1.0 + HackerOne/Bugcrowd Exports & Runner Metrics / Parallel
# --------------------------------------------------------------------------- #

def test_sarif_bounty_exports_and_runner_metrics_parallel(ctx, monkeypatch):
    from checks import runner as cr
    from report import generator as rg

    findings = [
        Finding(
            id="xxe_json_to_xml_content_type_switch",
            title="JSON-to-XML Content-Type switching enabled XXE at /api/submit",
            category="xxe",
            severity=Severity.HIGH.value,
            confidence=Confidence.HIGH.value,
            endpoint="/api/submit",
            evidence={"verdict": "confirmed", "ctrl_status": 200, "status": 200},
            poc="Step 1: ...\nStep 2: ...",
        ),
        Finding(
            id="chain_xss_jwt_ato",
            title="Attack Chain: XSS + JWT -> ATO",
            category="attack-chain",
            severity=Severity.CRITICAL.value,
            confidence=Confidence.HIGH.value,
            endpoint="/search",
            evidence={"verdict": "confirmed"},
            poc="Step 1: Trigger XSS",
        ),
    ]
    rg.generate(ctx.run_dir, findings, BASE)
    sarif_path = os.path.join(ctx.run_dir, "report.sarif")
    bounty_path = os.path.join(ctx.run_dir, "bounty_submissions.md")
    assert os.path.isfile(sarif_path)
    assert os.path.isfile(bounty_path)

    sarif = json.load(open(sarif_path))
    assert sarif["version"] == "2.1.0"
    run0 = sarif["runs"][0]
    assert run0["tool"]["driver"]["name"] == "Janus"
    assert len(run0["results"]) == 2
    assert run0["results"][0]["properties"]["cwe"] in ("CWE-284", "CWE-611")
    assert run0["results"][0]["properties"]["cvss_score"] >= 8.0

    bounty_md = open(bounty_path).read()
    assert "Submission 1:" in bounty_md
    assert "CWE-284" in bounty_md and "CWE-611" in bounty_md
    assert "CVSS v3.1" in bounty_md
    assert "### Steps to Reproduce (PoC)" in bounty_md
    assert "### Remediation" in bounty_md

    # Runner detector metrics & parallel execution
    with open(os.path.join(ctx.run_dir, "flows_A.jsonl"), "w") as fh:
        fh.write(json.dumps(FlowRecord("A", "GET", f"{BASE}/api/user", "127.0.0.1", "/api/user", status=200, resp_body='{"password_hash":"h123"}').to_dict()) + "\n")
    res_seq = cr.run(ctx, BASE, passive=True, categories={"mass-assignment"}, max_workers=1)
    metrics_path = os.path.join(ctx.run_dir, "detector_metrics.json")
    assert os.path.isfile(metrics_path)
    metrics = json.load(open(metrics_path))
    assert any(m["detector"] == "bopla" and m["elapsed_ms"] >= 0 for m in metrics)

    res_par = cr.run(ctx, BASE, passive=True, categories={"mass-assignment"}, max_workers=4)
    assert {f.id for f in res_par} == {f.id for f in res_seq}
