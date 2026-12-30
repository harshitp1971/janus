"""Tests for modern OAuth/Auth/API parsers, semantic 3-way diff, YAML probe engine,
new/upgraded detectors, browser bridge checks, smart agent loop, and learn/promote.
"""
from __future__ import annotations

import base64
import json
from types import SimpleNamespace

from tests.conftest import BASE, FakeStore
from core.models import FlowRecord
from checks.base import CheckInput


def _b64(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


def _jwt(hdr: dict, claims: dict) -> str:
    return f"{_b64(hdr)}.{_b64(claims)}.sig"


def _ci(ctx, store, sig=None):
    from parser.oauth_flow import parse as parse_oauth
    from parser.identity import learn
    return CheckInput(
        ctx=ctx, store=store,
        oauth_a=parse_oauth(store, "A"),
        oauth_b=parse_oauth(store, "B"),
        identities=learn(store),
        endpoints=[],
        signature=sig or {},
        base_url=BASE,
    )


def _fake_resp(status: int, text: str, headers: dict | None = None):
    return SimpleNamespace(status_code=status, text=text, headers=headers or {})


# ----- Parsers ---------------------------------------------------------------

def test_oauth_parser_modern_extensions_and_bearer():
    from parser.oauth_flow import parse
    dpop_jwt = _jwt({"alg": "ES256", "typ": "dpop+jwt"}, {"htm": "POST", "htu": f"{BASE}/token"})
    bearer_jwt = _jwt({"alg": "RS256"}, {"sub": "u1"})
    store = FakeStore({
        "A": [
            FlowRecord("A", "POST", f"{BASE}/par", "127.0.0.1", "/par",
                       resp_body=json.dumps({"request_uri": "urn:par:123"})),
            FlowRecord("A", "GET",
                       f"{BASE}/authorize?client_id=c1&request_uri=urn:par:123&response_mode=form_post",
                       "127.0.0.1", "/authorize"),
            FlowRecord("A", "POST", f"{BASE}/device_authorization", "127.0.0.1", "/device_authorization"),
            FlowRecord("A", "POST", f"{BASE}/token", "127.0.0.1", "/token",
                       req_headers={"DPoP": dpop_jwt},
                       resp_body=json.dumps({"access_token": "at", "refresh_token": "rt-1"})),
            FlowRecord("A", "GET", f"{BASE}/api/profile", "127.0.0.1", "/api/profile",
                       req_headers={"Authorization": f"Bearer {bearer_jwt}"}, status=200),
        ],
        "B": [],
    })
    oa = parse(store, "A")
    assert oa.par_url and oa.request_uri == "urn:par:123"
    assert oa.response_mode == "form_post"
    assert oa.device_auth_url
    assert oa.refresh_token == "rt-1"
    assert len(oa.dpop_proofs) == 1
    assert any(j["header"]["alg"] == "RS256" for j in oa.bearer_jwts)


def test_identity_extracts_distinctive_resource_ids():
    from parser.identity import learn
    store = FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/api/orders/9001", "127.0.0.1", "/api/orders/9001",
                         req_headers={"Cookie": "sid=A"}, resp_body='{"order_id":"9001","total":10}')],
        "B": [FlowRecord("B", "GET", f"{BASE}/api/orders/9002", "127.0.0.1", "/api/orders/9002",
                         req_headers={"Cookie": "sid=B"}, resp_body='{"order_id":"9002","total":20}')],
    })
    ids = learn(store)
    assert "9001" in ids["A"].resource_ids
    assert "9002" in ids["B"].resource_ids


# ----- Semantic & 3-way diff -------------------------------------------------

def test_diff_ignores_volatile_json_and_blocks_error():
    from engine.diff import compare, compare_three_way
    a = _fake_resp(200, '{"user":"alice","timestamp":111,"data":{"x":1}}')
    b_same = _fake_resp(200, '{"user":"alice","timestamp":222,"data":{"x":1}}')
    assert compare(a, b_same, ["alice"]).verdict == "match"

    err = _fake_resp(200, '{"error":"unauthorized"}')
    assert compare(a, err, ["alice"]).verdict == "blocked"

    # 3-way: if B-as-A returns B's own data, must be blocked (not IDOR)
    b_own = _fake_resp(200, '{"user":"bob","timestamp":333,"data":{"x":2}}')
    b_as_a_ignored = _fake_resp(200, '{"user":"bob","timestamp":444,"data":{"x":2}}')
    assert compare_three_way(a, b_own, b_as_a_ignored, ["alice"], ["bob"]).verdict == "blocked"


# ----- YAML Probe Engine -----------------------------------------------------

def test_yaml_probe_executes_header_override(ctx, monkeypatch):
    from engine.yaml_probe import execute_probe
    import engine.yaml_probe as yp

    class FakeClient:
        def __init__(self, _ctx):
            pass
        def request(self, method, url, **kw):
            if kw.get("headers", {}).get("X-Original-URL") == "/admin":
                return _fake_resp(200, '{"admin":true}')
            return _fake_resp(403, '{"error":"forbidden"}')
        def close(self):
            pass

    monkeypatch.setattr(yp, "SafeClient", FakeClient)
    sig = {
        "id": "x_orig_url", "title": "X-Original-URL bypass", "category": "access-control",
        "severity": "high",
        "probe": {
            "target": "flows", "methods": ["GET"],
            "inject_headers": [{"X-Original-URL": "{path}"}],
            "expect": {"status_in": [200], "body_regex": "admin"},
        },
    }
    flows = [FlowRecord("A", "GET", f"{BASE}/admin", "127.0.0.1", "/admin", status=403)]
    hits = execute_probe(ctx, sig, flows, {})
    assert len(hits) == 1 and hits[0].id == "x_orig_url"


# ----- Upgraded & New Detectors ----------------------------------------------

def test_jwt_active_alg_none_on_bearer(ctx, monkeypatch):
    from checks.detectors import jwt_checks
    import checks.detectors.jwt_checks as jc

    class FakeClient:
        def __init__(self, _ctx):
            pass
        def request(self, method, url, **kw):
            # Realistic: reject the detector's negative-control garbage token so the
            # control<->bypass differential is genuine (an auth-gated endpoint).
            if "invalid.invalid.invalid" in str(kw):
                return _fake_resp(401, "unauthorized")
            return _fake_resp(200, '{"profile":"ok"}')
        def close(self):
            pass

    monkeypatch.setattr(jc, "SafeClient", FakeClient)
    tok = _jwt({"alg": "RS256"}, {"sub": "u1"})
    store = FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/api/me", "127.0.0.1", "/api/me",
                         req_headers={"Authorization": f"Bearer {tok}"}, status=200)],
        "B": [],
    })
    ci = _ci(ctx, store, {"id": "jwt_active", "category": "jwt", "detector_fn": "active"})
    out = jwt_checks.run(ci)
    assert any("alg:none accepted on live API" in f.title for f in out)


def test_bopla_excessive_data_exposure(ctx):
    from checks.detectors import bopla
    store = FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/api/user", "127.0.0.1", "/api/user",
                         status=200, resp_body='{"id":1,"password_hash":"$2b$abc","totp_secret":"JBSWY3DPEHPK3PXP"}')],
        "B": [],
    })
    out = bopla.run(_ci(ctx, store))
    assert out and "password_hash" in out[0].evidence["exposed_fields"]


def test_api_auth_bypass_path_norm_and_header(ctx, monkeypatch):
    from checks.detectors import api_auth_bypass
    import checks.detectors.api_auth_bypass as ab

    class FakeClient:
        def __init__(self, _ctx):
            pass
        def request(self, method, url, **kw):
            if "/public/../admin" in url:
                return _fake_resp(200, '{"secret_panel":true}')
            return _fake_resp(403, '{"error":"denied"}')
        def get(self, url, **kw):
            if kw.get("headers", {}).get("X-Original-URL") == "/admin":
                return _fake_resp(200, '{"secret_panel":true}')
            return _fake_resp(403, '{"error":"denied"}')
        def close(self):
            pass

    monkeypatch.setattr(ab, "SafeClient", FakeClient)
    store = FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/admin", "127.0.0.1", "/admin", status=403)],
        "B": [],
    })
    out = api_auth_bypass.run(_ci(ctx, store))
    ids = {f.id for f in out}
    assert "api_path_normalization_bypass" in ids
    assert "api_header_url_override" in ids


def test_oauth_modern_passive_and_active(ctx, monkeypatch):
    from checks.detectors import oauth_modern
    import checks.detectors.oauth_modern as om

    dpop = _jwt({"alg": "none"}, {"sub": "1"})
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/authorize?client_id=c1&request_uri=urn:par:1&response_mode=form_post&state=st1",
                       "127.0.0.1", "/authorize", status=200,
                       resp_body='<form><input value="st1"/></form><script>window.opener.postMessage(token,"*")</script>'),
            FlowRecord("A", "POST", f"{BASE}/token", "127.0.0.1", "/token",
                       req_headers={"DPoP": dpop},
                       resp_body='{"access_token":"at","refresh_token":"rt1"}'),
        ],
        "B": [],
    })
    p_out = oauth_modern.run(_ci(ctx, store, {"detector_fn": "passive"}))
    assert any(f.id == "oauth_dpop_alg_none" for f in p_out)
    assert any("postMessage" in f.title for f in p_out)

    class FakeClient:
        def __init__(self, _ctx):
            pass
        def get(self, url, **kw):
            return _fake_resp(302, "", {"location": "https://evil.example/cb?code=1"})
        def post(self, url, **kw):
            return _fake_resp(200, '{"access_token":"new-at"}')
        def close(self):
            pass

    monkeypatch.setattr(om, "SafeClient", FakeClient)
    a_out = oauth_modern.run(_ci(ctx, store, {"detector_fn": "active"}))
    assert any("PAR/JAR" in f.title for f in a_out)
    assert any("Refresh token reuse" in f.title for f in a_out)


def test_graphql_saml_webauthn_cors_xss_and_bridge(ctx, monkeypatch):
    from checks.detectors import graphql_auth, saml_checks, webauthn_checks, cors_headers, xss
    import checks.detectors.graphql_auth as ga
    import checks.detectors.cors_headers as ch
    import checks.detectors.xss as xmod
    from bridge.analyzer import analyze as bridge_analyze

    # GraphQL
    class GQLClient:
        def __init__(self, _ctx):
            pass
        def post(self, url, **kw):
            body = (kw.get("content") or b"").decode()
            if body.startswith("["):
                return _fake_resp(200, '[{"data":{"__typename":"Query"}}]')
            return _fake_resp(200, '{"data":{"__schema":{"types":[]}}}')
        def close(self):
            pass

    monkeypatch.setattr(ga, "SafeClient", GQLClient)
    gql_store = FakeStore({"A": [FlowRecord("A", "POST", f"{BASE}/graphql", "127.0.0.1", "/graphql", status=200)], "B": []})
    g_out = graphql_auth.run(_ci(ctx, gql_store))
    assert {f.id for f in g_out} >= {"graphql_introspection", "graphql_unauth", "graphql_batching"}

    # SAML & WebAuthn
    saml_xml = base64.b64encode(b"<samlp:Response><saml:Assertion><saml:NameID>a@b.com</saml:NameID></saml:Assertion></samlp:Response>").decode()
    sw_store = FakeStore({
        "A": [
            FlowRecord("A", "POST", f"{BASE}/saml/acs", "127.0.0.1", "/saml/acs", req_body=f"SAMLResponse={saml_xml}"),
            FlowRecord("A", "POST", f"{BASE}/webauthn/options", "127.0.0.1", "/webauthn/options", resp_body='{"userVerification":"discouraged"}'),
            FlowRecord("A", "POST", f"{BASE}/auth/otp", "127.0.0.1", "/auth/otp"),
        ],
        "B": [],
    })
    assert any(f.id == "saml_unsigned" for f in saml_checks.run(_ci(ctx, sw_store)))
    assert any(f.id == "webauthn_uv_discouraged" for f in webauthn_checks.run(_ci(ctx, sw_store)))

    # CORS & Headers + XSS + Bridge
    class WebClient:
        def __init__(self, _ctx):
            pass
        def get(self, url, **kw):
            if kw.get("headers", {}).get("Origin") == "https://evil.example":
                return _fake_resp(200, "{}", {"access-control-allow-origin": "https://evil.example",
                                              "access-control-allow-credentials": "true"})
            if "ar7k9z" in url:
                return _fake_resp(200, "<html>Hello ar7k9z'\"<></html>", {"content-type": "text/html"})
            return _fake_resp(200, "ok", {})
        def close(self):
            pass

    monkeypatch.setattr(ch, "SafeClient", WebClient)
    monkeypatch.setattr(xmod, "SafeClient", WebClient)
    web_store = FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/authorize?q=hello", "127.0.0.1", "/authorize",
                         status=200, resp_headers={"content-type": "text/html"}, resp_body="<html>hi</html>")],
        "B": [],
    })
    assert any(f.id == "clickjacking_auth_page" for f in cors_headers.run(_ci(ctx, web_store, {"detector_fn": "passive"})))
    assert any(f.id == "cors_arbitrary_origin" for f in cors_headers.run(_ci(ctx, web_store, {"detector_fn": "active"})))
    assert any(f.id == "xss_reflected" for f in xss.run(_ci(ctx, web_store, {"detector_fn": "active"})))

    dom_findings = bridge_analyze({
        "url": f"{BASE}/cb",
        "inline_scripts": "window.addEventListener('message', e => { el.innerHTML = e.data; }); window.opener.postMessage(tok, '*');",
    })
    assert any("postMessage" in f.title for f in dom_findings)


# ----- Smart Agent, Learn & Promote ------------------------------------------

def test_planner_target_profile(ctx):
    import os
    from agent.planner import build_target_profile, create_plan
    with open(os.path.join(ctx.run_dir, "flows_A.jsonl"), "w") as f:
        f.write(json.dumps(FlowRecord("A", "GET", f"{BASE}/graphql", "127.0.0.1", "/graphql", status=200).to_dict()) + "\n")
    with open(os.path.join(ctx.run_dir, "flows_B.jsonl"), "w") as f:
        f.write(json.dumps(FlowRecord("B", "GET", f"{BASE}/graphql", "127.0.0.1", "/graphql", status=200).to_dict()) + "\n")
    prof = build_target_profile(ctx)
    assert prof["has_graphql"] is True and prof["has_ab_users"] is True
    plan = create_plan("test api", target_profile=prof)
    assert any("graphql" in s["task"].lower() for s in plan["plan"])


def test_learn_ingest_and_promote(tmp_path):
    from learning.methodology import ingest_methodology
    from learning.promote import approve_candidate
    import os

    notes = "Test X-Original-URL: /admin header to bypass gateway ACL."
    res = ingest_methodology(notes, "test-custom-acl", methodology_dir=str(tmp_path / "meth"))
    try:
        assert os.path.isfile(res["playbook"])
        assert os.path.isfile(res["candidate"])
        promoted = approve_candidate(res["candidate"], knowledge_dir=str(tmp_path / "know"))
        assert os.path.isfile(promoted)
        assert not os.path.exists(res["candidate"])
    finally:
        for p in (res["playbook"], res["candidate"]):
            if os.path.exists(p):
                os.remove(p)


def test_methodology_rag_parses_all_playbooks():
    from learning import methodology_rag as mr
    classes = set(mr.PlaybookLibrary().classes())
    assert {"oauth-par-jar-dpop", "saml-sso", "webauthn-passkey", "api-auth-bypass"} <= classes


def test_agent_self_improve_executes_probe_and_learns(ctx, tmp_path, monkeypatch):
    import os
    from agent.core import PentestAgent
    from learning.memory import Memory
    from agent.strategy import Strategy
    import engine.yaml_probe as yp
    import learning.methodology as lm
    import learning.promote as pr

    with open(os.path.join(ctx.run_dir, "flows_A.jsonl"), "w") as f:
        f.write(json.dumps(FlowRecord("A", "GET", f"{BASE}/admin", "127.0.0.1", "/admin", status=403).to_dict()) + "\n")

    class FakeClient:
        def __init__(self, _ctx):
            pass
        def request(self, method, url, **kw):
            if kw.get("headers", {}).get("X-Original-URL") == "/admin":
                return _fake_resp(200, '{"panel":"secret"}')
            return _fake_resp(403, '{"error":"denied"}')
        def close(self):
            pass

    monkeypatch.setattr(yp, "SafeClient", FakeClient)
    monkeypatch.setattr(pr, "CAND_DIR", str(tmp_path / "cands"))
    monkeypatch.setattr(lm, "LOG", str(tmp_path / "discovered_methods.md"))

    agent = PentestAgent(ctx, base_url=BASE, interactive=False, self_improve=True)
    agent.memory = Memory(str(tmp_path / "mem.jsonl"))
    agent.strategy = Strategy(agent.memory, None)
    agent._self_improve()
    assert any(f.category == "access-control" for f in agent.findings)
    assert os.listdir(str(tmp_path / "cands"))  # learned candidate YAML created



# ----- HackTricks JWT + CLI Expert Extensions --------------------------------

def test_jwt_hacktricks_active_checks(ctx, monkeypatch):
    from checks.detectors import jwt_checks
    import checks.detectors.jwt_checks as jc

    class FakeClient:
        def __init__(self, _ctx):
            pass
        def request(self, method, url, **kw):
            if "invalid.invalid.invalid" in str(kw):   # reject negative control -> auth-gated
                return _fake_resp(401, "unauthorized")
            return _fake_resp(200, '{"ok":true}')
        def get(self, url, **kw):
            if "jwks.json" in url:
                return _fake_resp(200, '{"keys":[{"kty":"RSA"}]}')
            return _fake_resp(404, "not found")
        def close(self):
            pass

    monkeypatch.setattr(jc, "SafeClient", FakeClient)
    es_tok = _jwt({"alg": "ES256", "kid": "k1"}, {"sub": "u1"})
    rs_tok = _jwt({"alg": "RS256"}, {"sub": "u1"})
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/api/es", "127.0.0.1", "/api/es",
                       req_headers={"Authorization": f"Bearer {es_tok}"}, status=200),
            FlowRecord("A", "GET", f"{BASE}/api/rs", "127.0.0.1", "/api/rs",
                       req_headers={"Authorization": f"Bearer {rs_tok}"}, status=200),
        ],
        "B": [],
    })
    out = jwt_checks.run(_ci(ctx, store, {"id": "jwt_active", "category": "jwt", "detector_fn": "active"}))
    titles = "\n".join(f.title for f in out)
    assert "stripped/blank signature" in titles
    assert "signature not verified" in titles
    assert "Psychic Signature" in titles
    assert "kid path traversal" in titles
    assert "JWKS public key exposed" in titles


def test_jwt_crack_hs512_bearer_token(ctx):
    import hashlib, hmac
    from checks.detectors import jwt_crack
    si = f"{_b64({'alg': 'HS512', 'typ': 'JWT'})}.{_b64({'sub': 'alice'})}"
    sig = base64.urlsafe_b64encode(hmac.new(b"supersecret", si.encode(), hashlib.sha512).digest()).rstrip(b"=").decode()
    tok = f"{si}.{sig}"
    store = FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/api/me", "127.0.0.1", "/api/me",
                         req_headers={"Authorization": f"Bearer {tok}"}, status=200)],
        "B": [],
    })
    out = jwt_crack.run(_ci(ctx, store, {"id": "jwt_crack", "category": "jwt"}))
    assert out and out[0].evidence["secret"] == "supersecret"
    assert out[0].evidence["alg"] == "HS512"


def test_cli_expert_jwt_chain_and_commands(monkeypatch):
    from agent import cli_expert as ce
    monkeypatch.setattr(ce.shutil, "which", lambda n: f"/usr/bin/{n}")
    assert "hashcat" in ce.catalog()
    plan = ce.plan_for("jwt")
    assert plan.chain == ["jwt_tool"] and plan.available is True
    cmds = ce.build_jwt_commands("a.b.c", "https://api.example/me")
    assert cmds["jwt_tool_all"] == ["jwt_tool", "a.b.c", "-M", "at", "-t", "https://api.example/me"]
    assert cmds["hashcat"][0:4] == ["hashcat", "-a", "0", "-m"]


# ----- HackTricks NoSQL Injection + CLI Extensions ---------------------------

def test_nosqli_passive_error_and_surface(ctx):
    from checks.detectors import nosqli
    store = FakeStore({
        "A": [
            FlowRecord("A", "POST", f"{BASE}/api/login", "127.0.0.1", "/api/login",
                       req_body='{"username":"alice","password":"pw"}',
                       status=500, resp_body="MongoServerError: CastError at ObjectId"),
        ],
        "B": [],
    })
    out = nosqli.run(_ci(ctx, store, {"id": "nosqli_passive", "category": "nosqli", "detector_fn": "passive"}))
    ids = {f.id for f in out}
    assert "nosqli_error_leak" in ids
    assert "nosqli_json_auth_surface" in ids


def test_nosqli_active_json_auth_bypass_bracket_and_where(ctx, monkeypatch):
    from checks.detectors import nosqli
    import checks.detectors.nosqli as nmod

    class FakeClient:
        def __init__(self, _ctx):
            pass
        def post(self, url, **kw):
            body = (kw.get("content") or b"").decode()
            if '"$ne"' in body:
                return _fake_resp(200, '{"access_token":"jwt-admin"}', {"set-cookie": "sid=1"})
            return _fake_resp(401, '{"error":"invalid credentials"}')
        def get(self, url, **kw):
            if "%5B%24ne%5D" in url or "[$ne]" in url:
                return _fake_resp(200, '{"items":["secret-a","secret-b","secret-c","secret-d","secret-e"]}')
            if "%5B%24eq%5D" in url or "[$eq]" in url:
                return _fake_resp(200, '{"items":[]}')
            if "1%27%3D%3D%271" in url or "%271%27%3D%3D%271" in url or "%7C%7C" in url:
                return _fake_resp(200, '{"rows":["alice","bob","charlie","dave","eve","frank"]}')
            return _fake_resp(200, '{"rows":[]}')
        def close(self):
            pass

    monkeypatch.setattr(nmod, "SafeClient", FakeClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "POST", f"{BASE}/api/login", "127.0.0.1", "/api/login",
                       req_body='{"username":"alice","password":"pw"}', status=200),
            FlowRecord("A", "GET", f"{BASE}/api/search?q=alice", "127.0.0.1", "/api/search?q=alice", status=200),
            FlowRecord("A", "GET", f"{BASE}/api/lookup?user=alice", "127.0.0.1", "/api/lookup?user=alice", status=200),
        ],
        "B": [],
    })
    out = nosqli.run(_ci(ctx, store, {"id": "nosqli_active", "category": "nosqli", "detector_fn": "active"}))
    ids = {f.id for f in out}
    assert "nosqli_auth_bypass" in ids
    assert "nosqli_bracket_operator" in ids


def test_nosqli_active_where_js_tautology(ctx, monkeypatch):
    from checks.detectors import nosqli
    import checks.detectors.nosqli as nmod

    class FakeClient:
        def __init__(self, _ctx):
            pass
        def get(self, url, **kw):
            # Make [$eq] and [$ne] identical so it proceeds to $where test
            if "%5B%24" in url or "[$" in url:
                return _fake_resp(200, '{"items":[]}')
            if "%7C%7C" in url:
                return _fake_resp(200, '{"users":["admin","alice","bob","charlie","dave","extra_data_here"]}')
            return _fake_resp(200, '{"users":[]}')
        def close(self):
            pass

    monkeypatch.setattr(nmod, "SafeClient", FakeClient)
    store = FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/api/where?name=alice", "127.0.0.1", "/api/where?name=alice", status=200)],
        "B": [],
    })
    out = nosqli.run(_ci(ctx, store, {"id": "nosqli_active", "category": "nosqli", "detector_fn": "active"}))
    assert any(f.id == "nosqli_where_js_injection" for f in out)


def test_cli_expert_nosqli_chain_and_commands(monkeypatch):
    from agent import cli_expert as ce
    monkeypatch.setattr(ce.shutil, "which", lambda n: f"/usr/bin/{n}")
    assert "nosqlmap" in ce.catalog()
    plan = ce.plan_for("nosqli")
    assert plan.chain == ["nosqlmap"] and plan.available is True
    cmds = ce.build_nosql_commands("http://127.0.0.1:5000/api/login")
    assert cmds["nosqlmap"] == ["nosqlmap", "-u", "http://127.0.0.1:5000/api/login"]
    assert "$ne" in " ".join(cmds["curl_json_ne"])


# ----- Anti-Hallucination, Negative Control & Deep Lateral Thinking ----------

def test_yaml_probe_rejects_soft_404_catch_all(ctx, monkeypatch):
    import engine.yaml_probe as yp

    class CatchAllClient:
        def __init__(self, _ctx):
            pass
        def request(self, method, url, **kw):
            # Returns identical 200 SPA shell for EVERY path (soft-404 catch-all!)
            return _fake_resp(200, "<html><body>SPA App</body></html>")
        def close(self):
            pass

    monkeypatch.setattr(yp, "SafeClient", CatchAllClient)
    sig = {
        "id": "path_bypass", "title": "Path bypass", "category": "access-control",
        "probe": {
            "target": "flows", "methods": ["GET"],
            "path_variants": ["/public/../{trimmed}"],
            "expect": {"status_in": [200], "negative_control": True},
        },
    }
    flows = [FlowRecord("A", "GET", f"{BASE}/admin", "127.0.0.1", "/admin", status=403)]
    assert yp.execute_probe(ctx, sig, flows, {}) == []


def test_grounding_filters_ungrounded_and_keeps_valid(ctx):
    from agent.grounding import filter_grounded
    from core.models import Finding

    flows = [FlowRecord("A", "GET", f"{BASE}/api/me", "127.0.0.1", "/api/me", status=200)]
    valid = Finding(id="jwt_1", title="Valid finding", category="jwt", severity="high",
                    confidence="high", endpoint="/api/me", evidence={"status": 200})
    hallucinated_no_ev = Finding(id="fake_1", title="Hallucinated", category="jwt",
                                 severity="critical", confidence="high", endpoint="/api/me", evidence={})
    hallucinated_ep = Finding(id="fake_2", title="Invented endpoint", category="access-control",
                              severity="high", confidence="high", endpoint="/never/existed",
                              evidence={"status": 200})
    hallucinated_403 = Finding(id="fake_3", title="Blocked 403 claimed high", category="access-control",
                               severity="high", confidence="high", endpoint="/api/me",
                               evidence={"status": 403})

    kept, rejected = filter_grounded(
        [valid, hallucinated_no_ev, hallucinated_ep, hallucinated_403],
        flows, [], BASE, ctx.scope, ctx.audit,
    )
    assert [f.id for f in kept] == ["jwt_1"]
    assert len(rejected) == 3


def test_deep_thinker_lateral_lenses_trace_and_chains(ctx, tmp_path, monkeypatch):
    import os
    from agent import deep_thinker
    from core.models import Finding
    import engine.yaml_probe as yp

    class SmartFakeClient:
        def __init__(self, _ctx):
            pass
        def request(self, method, url, **kw):
            # Vulnerable specifically to HEAD method tampering on /admin
            if method == "HEAD" and "/admin" in url:
                return _fake_resp(200, "ADMIN_OK")
            return _fake_resp(403, '{"error":"denied"}')
        def close(self):
            pass

    monkeypatch.setattr(yp, "SafeClient", SmartFakeClient)
    flows = [FlowRecord("A", "GET", f"{BASE}/admin", "127.0.0.1", "/admin", status=403)]
    hits, trace = deep_thinker.think_and_test(ctx, flows, {}, [], base_url=BASE)
    assert any("method_tampering" in f.id for f in hits)
    assert any(t.verdict == "confirmed" and t.lens == "method_tampering" for t in trace)
    assert os.path.isfile(os.path.join(ctx.run_dir, "thinking_trace.json"))

    # Verified chaining only connects real findings
    xss_f = Finding(id="xss_reflected", title="Reflected XSS", category="xss", severity="high", evidence={"param": "q"})
    jwt_ls = Finding(id="dom_jwt", title="JWT stored in localStorage", category="jwt", severity="medium", evidence={"store": "localStorage"})
    chains = deep_thinker.synthesize_verified_chains([xss_f, jwt_ls])
    assert any(c.id == "chain_xss_jwt_ato" for c in chains)


def test_reflector_anti_hallucination_guard():
    from agent.reflector import reflect
    r = reflect({"step": 1, "task": "run checks"}, {"error": "connection failed"}, thinking_level="fast")
    assert r["success"] is False
    assert r["strategy_change_needed"] is True
    assert r["hallucination_checked"] is True


# ----- File Upload Security Audit + CLI Extensions ---------------------------

def test_file_upload_passive_surface_and_headers(ctx):
    from checks.detectors import file_upload
    store = FakeStore({
        "A": [
            FlowRecord("A", "POST", f"{BASE}/api/upload", "127.0.0.1", "/api/upload",
                       req_headers={"Content-Type": "multipart/form-data; boundary=abc"},
                       req_body='Content-Disposition: form-data; name="avatar"; filename="badge.svg"',
                       status=201, resp_body='{"url":"/uploads/badge.svg"}'),
            FlowRecord("A", "GET", f"{BASE}/uploads/badge.svg", "127.0.0.1", "/uploads/badge.svg",
                       status=200, resp_headers={"Content-Type": "image/svg+xml"},
                       resp_body="<svg/>"),
        ],
        "B": [],
    })
    out = file_upload.run(_ci(ctx, store, {"id": "file_upload_passive", "category": "file-upload", "detector_fn": "passive"}))
    ids = {f.id for f in out}
    assert "file_upload_surface" in ids
    assert "file_upload_filename_preserved" in ids
    assert "file_upload_inline_svg_html" in ids


def test_file_upload_active_ct_mismatch_and_idor(ctx, monkeypatch):
    from checks.detectors import file_upload
    import checks.detectors.file_upload as fumod
    import engine.replay as rep

    class FakeClient:
        def __init__(self, _ctx):
            pass
        def post(self, url, **kw):
            return _fake_resp(201, '{"url":"/uploads/ar7k9z_check.txt"}')
        def close(self):
            pass

    monkeypatch.setattr(fumod, "SafeClient", FakeClient)
    monkeypatch.setattr(rep, "SafeClient", lambda _c: SimpleNamespace(
        request=lambda *a, **k: _fake_resp(200, "private-doc-of-A"), close=lambda: None))
    store = FakeStore({
        "A": [
            FlowRecord("A", "POST", f"{BASE}/api/upload", "127.0.0.1", "/api/upload",
                       req_headers={"Content-Type": "multipart/form-data; boundary=abc", "Cookie": "sid=A"},
                       req_body='name="doc"; filename="doc.png"', status=201),
            FlowRecord("A", "GET", f"{BASE}/uploads/private.pdf", "127.0.0.1", "/uploads/private.pdf",
                       req_headers={"Cookie": "sid=A"}, status=200, resp_body="private-doc-of-A"),
        ],
        "B": [
            FlowRecord("B", "GET", f"{BASE}/api/me", "127.0.0.1", "/api/me",
                       req_headers={"Cookie": "sid=B"}, status=200, resp_body='{"email":"bob@example.com"}'),
        ],
    })
    out = file_upload.run(_ci(ctx, store, {"id": "file_upload_active", "category": "file-upload", "detector_fn": "active"}))
    ids = {f.id for f in out}
    assert "file_upload_ct_mismatch_accepted" in ids
    assert "file_upload_idor" in ids


def test_cli_expert_file_upload_chain_and_commands(monkeypatch):
    from agent import cli_expert as ce
    monkeypatch.setattr(ce.shutil, "which", lambda n: f"/usr/bin/{n}")
    plan = ce.plan_for("file-upload")
    assert plan.chain == ["httpx"] and plan.available is True
    cmds = ce.build_file_upload_commands("http://127.0.0.1:5000/api/upload", "http://127.0.0.1:5000/uploads/a.png")
    assert "curl_ct_check" in cmds and "curl_serve_headers" in cmds


# ----- Web Cache Deception, Poisoning & CPDoS Tests -------------------------

def test_cache_passive_auth_and_error(ctx):
    from checks.detectors import cache_poisoning
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/api/me", "127.0.0.1", "/api/me",
                       req_headers={"Authorization": "Bearer tokA"},
                       status=200, resp_headers={"Cache-Control": "public, max-age=60", "X-Cache": "HIT"}),
            FlowRecord("A", "GET", f"{BASE}/static/err", "127.0.0.1", "/static/err",
                       status=400, resp_headers={"X-Cache": "HIT"}),
        ],
        "B": [],
    })
    out = cache_poisoning.run(_ci(ctx, store, {"id": "cache_passive", "category": "web-cache-poisoning", "detector_fn": "passive"}))
    ids = {f.id for f in out}
    assert "cache_auth_response_cacheable" in ids
    assert "cpdos_error_cached" in ids


def test_cache_active_wcd_xfh_and_cpdos_hmo(ctx, monkeypatch):
    from checks.detectors import cache_poisoning
    import checks.detectors.cache_poisoning as cpmod

    class FakeCacheClient:
        def __init__(self, _ctx):
            self.cached_wcd: dict[str, str] = {}
            self.cached_xfh: dict[str, str] = {}
            self.cached_hmo: dict[str, tuple[int, str]] = {}

        def get(self, url, **kw):
            hdrs = {k.lower(): v for k, v in (kw.get("headers") or {}).items()}
            # 1) WCD: authenticated request to ;ar7k9z.css caches Alice's email
            if ";ar7k9z.css" in url:
                if "authorization" in hdrs:
                    body = '{"email":"alice@example.com","plan":"pro"}'
                    self.cached_wcd[url] = body
                    return _fake_resp(200, body, {"X-Cache": "MISS"})
                if url in self.cached_wcd:
                    return _fake_resp(200, self.cached_wcd[url], {"X-Cache": "HIT"})
                return _fake_resp(401, '{"error":"unauth"}')
            # 2) X-Forwarded-Host poisoning
            if hdrs.get("x-forwarded-host") == "evil.ar7k9z.example":
                body = '<script src="https://evil.ar7k9z.example/app.js"></script>'
                self.cached_xfh[url] = body
                return _fake_resp(200, body)
            if url in self.cached_xfh:
                return _fake_resp(200, self.cached_xfh[url], {"X-Cache": "HIT"})
            # 3) CPDoS HMO
            if hdrs.get("x-http-method-override") == "HEAD":
                self.cached_hmo[url] = (405, '{"error":"method not allowed"}')
                return _fake_resp(405, '{"error":"method not allowed"}')
            if url in self.cached_hmo:
                st, b = self.cached_hmo[url]
                return _fake_resp(st, b, {"X-Cache": "HIT"})
            return _fake_resp(200, '{"email":"alice@example.com","ok":true}')

        def close(self):
            pass

    monkeypatch.setattr(cpmod, "SafeClient", FakeCacheClient)
    store = FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/api/profile", "127.0.0.1", "/api/profile",
                         req_headers={"Authorization": "Bearer tokA"}, status=200,
                         resp_body='{"email":"alice@example.com"}')],
        "B": [],
    })
    out = cache_poisoning.run(_ci(ctx, store, {"id": "cache_active", "category": "web-cache-poisoning", "detector_fn": "active"}))
    ids = {f.id for f in out}
    assert "web_cache_deception" in ids
    assert "cache_poisoning_xfh" in ids
    assert "cpdos_hmo" in ids


def test_cli_expert_cache_commands(monkeypatch):
    from agent import cli_expert as ce
    monkeypatch.setattr(ce.shutil, "which", lambda n: f"/usr/bin/{n}")
    plan = ce.plan_for("web-cache-poisoning")
    assert plan.chain == ["httpx"] and plan.available is True
    cmds = ce.build_cache_commands("https://target.example/api/profile")
    assert all("ar_cb=1337" in " ".join(v) for v in cmds.values())


# ----- HackTricks 401 / 403 Authorization Consistency Tests -----------------

def test_api_auth_bypass_ip_header_verb_and_soft404(ctx, monkeypatch):
    from checks.detectors import api_auth_bypass
    import checks.detectors.api_auth_bypass as ab

    class Fake403Client:
        def __init__(self, _ctx):
            pass
        def request(self, method, url, **kw):
            hdrs = {k.lower(): v for k, v in (kw.get("headers") or {}).items()}
            # Simulate soft-404 catch-all for /soft404admin
            if "/soft404admin" in url or "/__ar_nonexistent_401_ctrl__" in url:
                return _fake_resp(200, "<html>SPA Fallback</html>")
            if hdrs.get("x-forwarded-for") == "127.0.0.1":
                return _fake_resp(200, '{"internal_panel":true}')
            if method == "HEAD" and "/headonly" in url:
                return _fake_resp(200, "")
            if "/%252e/doubleenc" in url:
                return _fake_resp(200, '{"admin_secret":"yes"}')
            return _fake_resp(403, '{"error":"forbidden"}')
        def get(self, url, **kw):
            return _fake_resp(403, '{"error":"forbidden"}')
        def close(self):
            pass

    monkeypatch.setattr(ab, "SafeClient", Fake403Client)
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/ipadmin", "127.0.0.1", "/ipadmin", status=403),
            FlowRecord("A", "GET", f"{BASE}/headonly", "127.0.0.1", "/headonly", status=403),
            FlowRecord("A", "GET", f"{BASE}/doubleenc", "127.0.0.1", "/doubleenc", status=403),
            FlowRecord("A", "GET", f"{BASE}/soft404admin", "127.0.0.1", "/soft404admin", status=403),
        ],
        "B": [],
    })
    out = api_auth_bypass.run(_ci(ctx, store))
    ids = {f.id for f in out}
    assert "api_ip_header_bypass" in ids
    assert "api_verb_tampering_bypass" in ids
    assert "api_path_normalization_bypass" in ids
    assert not any(f.endpoint == "/soft404admin" for f in out)


def test_403_401_methodology_rag_and_cli(monkeypatch):
    from learning import methodology_rag as mr
    from agent import cli_expert as ce

    assert "403-and-401-bypasses" in set(mr.PlaybookLibrary().classes())
    monkeypatch.setattr(ce.shutil, "which", lambda n: f"/usr/bin/{n}")
    assert "nomore403" in ce.catalog()
    plan = ce.plan_for("403-and-401-bypasses")
    assert plan.chain == ["nomore403"] and plan.available is True
    cmds = ce.build_403_commands("https://target.example/admin")
    assert "curl_x_orig_url" in cmds and "curl_http11" in cmds


# ----- OTP/MFA Active, CSRF, Open Redirect, Race, Host, SSRF & Live Lab ------

def test_mailbox_otp_security_and_active_mfa_checks(ctx, monkeypatch):
    from mailbox.otp_extract import analyze_otp_security
    from checks.detectors import otp_mfa
    import checks.detectors.otp_mfa as om

    assert "short_4_digit_otp (10,000 combinations)" in analyze_otp_security("1234")
    assert "low_entropy_repeated_digits" in analyze_otp_security("111111")

    class FakeMFAClient:
        def __init__(self, _ctx):
            self.calls = 0
        def get(self, url, **kw):
            if "/dashboard" in url:
                return _fake_resp(200, '{"user":"alice"}')
            return _fake_resp(404, "no")
        def post(self, url, **kw):
            body = (kw.get("content") or b"").decode()
            hdrs = {k.lower(): v for k, v in (kw.get("headers") or {}).items()}
            if '"otp": ""' in body or '"otp":""' in body:
                return _fake_resp(200, '{"verified":true}')
            if hdrs.get("x-forwarded-for") == "127.0.0.99":
                return _fake_resp(401, '{"error":"bad otp"}')
            self.calls += 1
            return _fake_resp(429, '{"error":"rate limited"}')
        def close(self):
            pass

    monkeypatch.setattr(om, "SafeClient", FakeMFAClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "POST", f"{BASE}/api/otp/verify", "127.0.0.1", "/api/otp/verify",
                       req_headers={"Cookie": "pre_mfa=1"}, req_body='{"otp":"123456"}', status=401),
            FlowRecord("A", "GET", f"{BASE}/dashboard", "127.0.0.1", "/dashboard",
                       req_headers={"Cookie": "full=1"}, status=200),
        ],
        "B": [],
    })
    out = otp_mfa.run(_ci(ctx, store, {"id": "otp_mfa_active", "category": "mfa", "detector_fn": "active"}))
    ids = {f.id for f in out}
    assert "mfa_step_skip_confirmed" in ids
    assert "otp_validation_bypass" in ids
    assert "otp_ratelimit_xff_bypass" in ids


def test_csrf_open_redirect_race_host_and_ssrf_detectors(ctx, monkeypatch):
    from checks.detectors import csrf_check, open_redirect, race_conditions, host_header, ssrf_surface
    import checks.detectors.open_redirect as ored
    import checks.detectors.race_conditions as rmod
    import checks.detectors.host_header as hhmod

    monkeypatch.setattr(ored, "SafeClient", lambda _c: SimpleNamespace(
        get=lambda u, **kw: _fake_resp(302, "", {"location": "https://evil.example/ar"}),
        close=lambda: None,
    ))
    monkeypatch.setattr(rmod, "race_burst", lambda _c, _f, **kw: [_fake_resp(200, '{"access_token":"x"}')] * 4)
    monkeypatch.setattr(hhmod, "SafeClient", lambda _c: SimpleNamespace(
        get=lambda u, **kw: _fake_resp(200, "link https://evil.ar7k9z.example/reset", {}),
        close=lambda: None,
    ))

    store = FakeStore({
        "A": [
            FlowRecord("A", "POST", f"{BASE}/api/settings", "127.0.0.1", "/api/settings",
                       req_headers={"Cookie": "sid=A"}, req_body='{"email":"a@b.com"}',
                       status=200, resp_headers={"Set-Cookie": "sid=A; Path=/"}),
            FlowRecord("A", "GET", f"{BASE}/redir?next=/home", "127.0.0.1", "/redir?next=/home", status=200),
            FlowRecord("A", "POST", f"{BASE}/api/otp/redeem", "127.0.0.1", "/api/otp/redeem",
                       req_body="otp=123456", status=200),
            FlowRecord("A", "GET", f"{BASE}/fetch?webhook=https://hooks.example/cb",
                       "127.0.0.1", "/fetch?webhook=https://hooks.example/cb", status=200),
        ],
        "B": [],
    })
    assert any(f.id == "csrf_missing_token" for f in csrf_check.run(_ci(ctx, store)))
    assert any(f.id == "open_redirect" for f in open_redirect.run(_ci(ctx, store)))
    assert any(f.id == "race_condition_single_use" for f in race_conditions.run(_ci(ctx, store)))
    assert any(f.id == "host_header_reflection" for f in host_header.run(_ci(ctx, store)))
    assert any(f.id == "ssrf_surface" for f in ssrf_surface.run(_ci(ctx, store)))


def test_report_includes_thinking_telemetry(ctx):
    import os
    from report import generator as rg
    from core.models import Finding
    with open(os.path.join(ctx.run_dir, "thinking_trace.json"), "w") as f:
        json.dump([{"lens": "method_tampering", "hypothesis": "HEAD check",
                    "target_path": "/admin", "verdict": "confirmed"}], f)
    md, _ = rg.generate(ctx.run_dir, [Finding(id="f1", title="T", category="jwt")], BASE)
    content = open(md).read()
    assert "Agent Thinking & Grounding Telemetry" in content
    assert "method_tampering" in content


def test_live_advanced_lab_end_to_end(tmp_path, monkeypatch):
    import httpx
    import core.http as ch
    from core.config import build_context
    from core.ratelimit import RateLimiter
    from checks import runner as checks_runner
    from benchmark import scorer
    from labs.advanced_auth.app import make_in_process_transport
    from labs.advanced_auth.seed_capture import seed

    transport = make_in_process_transport()
    orig_client = httpx.Client
    monkeypatch.setattr(ch.httpx, "Client", lambda **kw: orig_client(transport=transport, **{k: v for k, v in kw.items() if k != "verify"}))

    base_url = "http://127.0.0.1:5001"
    run_dir = str(tmp_path / "adv_run")
    seed(run_dir, base_url=base_url, fast=True)
    ctx = build_context(run_dir=run_dir)
    ctx.ratelimit = RateLimiter(rps=500.0, max_retries=0, backoff=0.0)
    findings = checks_runner.run(ctx, base_url, passive=False)
    gt = scorer.load_ground_truth("labs/expected/advanced-auth-01.yaml")
    s = scorer.score(findings, gt)
    assert s.solved is True, f"missed={s.missed}, fp={s.false_positives}"
    assert s.f1 == 1.0


# ----- SQLi, SSTI, Subdomain Takeover, OOB & HTML Report Tests ---------------

def test_sqli_passive_and_active_quote_checks(ctx, monkeypatch):
    from checks.detectors import sqli
    import checks.detectors.sqli as smod

    class FakeSQLClient:
        def __init__(self, _ctx):
            pass
        def get(self, url, **kw):
            if "%27%27" in url:
                return _fake_resp(200, '{"items":[{"id":1}]}')
            if "%27" in url:
                return _fake_resp(500, "You have an error in your SQL syntax near ''")
            return _fake_resp(200, '{"items":[{"id":1}]}')
        def close(self):
            pass

    monkeypatch.setattr(smod, "SafeClient", FakeSQLClient)
    store = FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/items?cat=books", "127.0.0.1", "/items?cat=books", status=200)],
        "B": [],
    })
    out = sqli.run(_ci(ctx, store, {"id": "sqli_active", "category": "injection-sqli-nosqli", "detector_fn": "active"}))
    assert any(f.id == "sqli_error_based" for f in out)


def test_ssti_passive_and_active_benign_math(ctx, monkeypatch):
    from checks.detectors import ssti
    import checks.detectors.ssti as tmod

    class FakeSsticClient:
        def __init__(self, _ctx):
            pass
        def get(self, url, **kw):
            if "1337" in url and "%7B%7B" in url:
                return _fake_resp(200, "Hello ar74011z!")
            return _fake_resp(200, "Hello world")
        def close(self):
            pass

    monkeypatch.setattr(tmod, "SafeClient", FakeSsticClient)
    store = FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/greet?name=alice", "127.0.0.1", "/greet?name=alice", status=200)],
        "B": [],
    })
    out = ssti.run(_ci(ctx, store, {"id": "ssti_active", "category": "ssti", "detector_fn": "active"}))
    assert any(f.id == "ssti_confirmed" and f.evidence["engine_hint"] == "jinja_twig" for f in out)


def test_subdomain_takeover_fingerprint_and_dnsx(ctx, monkeypatch):
    import os
    from checks.detectors import subdomain_takeover
    import checks.detectors.subdomain_takeover as stmod

    with open(os.path.join(ctx.run_dir, "dnsx.jsonl"), "w") as f:
        f.write(json.dumps({"host": "blog.127.0.0.1", "cname": ["target.github.io"]}) + "\n")

    store = FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/", "127.0.0.1", "/", status=404,
                         resp_body="<html>There isn't a GitHub Pages site here.</html>")],
        "B": [],
    })
    p_out = subdomain_takeover.run(_ci(ctx, store, {"detector_fn": "passive"}))
    ids = {f.id for f in p_out}
    assert "subdomain_takeover_fingerprint" in ids
    assert "subdomain_dangling_cname_candidate" in ids

    monkeypatch.setattr(stmod, "SafeClient", lambda _c: SimpleNamespace(
        get=lambda u, **kw: _fake_resp(404, "NoSuchBucket: The specified bucket does not exist"),
        close=lambda: None,
    ))
    a_out = subdomain_takeover.run(_ci(ctx, store, {"detector_fn": "active"}))
    assert any(f.id == "subdomain_takeover_confirmed" and f.evidence["provider"] == "AWS S3" for f in a_out)


def test_oob_manager_correlation_with_ssrf_and_jwt_jku(ctx, monkeypatch):
    from core.oob import OOBManager
    from checks.detectors import ssrf_surface, jwt_checks
    import checks.detectors.ssrf_surface as ssmod
    import checks.detectors.jwt_checks as jcmod

    oob = OOBManager()
    oob.bind_in_process_base("http://127.0.0.1:5999")
    ctx.oob = oob

    class FakeOOBClient:
        def __init__(self, _ctx):
            pass
        def get(self, url, **kw):
            # Simulate target server fetching the OOB callback URL found in ?webhook=
            if "ar_oob_" in url:
                from urllib.parse import parse_qs, urlparse
                cb = parse_qs(urlparse(url).query).get("webhook", [""])[0]
                if cb:
                    oob.record_hit(cb, method="GET")
            return _fake_resp(200, '{"ok":true}')
        def request(self, method, url, **kw):
            auth = (kw.get("headers") or {}).get("Authorization", "")
            if "Bearer " in auth:
                tok = auth.split(" ", 1)[1]
                hdr = json.loads(base64.urlsafe_b64decode(tok.split(".")[0] + "=="))
                if hdr.get("jku"):
                    oob.record_hit(hdr["jku"], method="GET")
            return _fake_resp(401, '{"error":"bad key"}')
        def close(self):
            pass

    monkeypatch.setattr(ssmod, "SafeClient", FakeOOBClient)
    monkeypatch.setattr(jcmod, "SafeClient", FakeOOBClient)

    jku_tok = _jwt({"alg": "RS256", "jku": "https://auth.example/jwks.json"}, {"sub": "u1"})
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/hook?webhook=https://hooks.example/cb",
                       "127.0.0.1", "/hook?webhook=https://hooks.example/cb", status=200),
            FlowRecord("A", "GET", f"{BASE}/api/me", "127.0.0.1", "/api/me",
                       req_headers={"Authorization": f"Bearer {jku_tok}"}, status=200),
        ],
        "B": [],
    })
    ssrf_out = ssrf_surface.run(_ci(ctx, store, {"id": "ssrf_oob_active", "category": "ssrf", "detector_fn": "active"}))
    jwt_out = jwt_checks.run(_ci(ctx, store, {"id": "jwt_active", "category": "jwt", "detector_fn": "active"}))
    assert any(f.id == "ssrf_oob_confirmed" for f in ssrf_out)
    assert any("Out-of-Band HTTP fetch" in f.title for f in jwt_out)


def test_html_report_generation_and_xss_escaping(ctx):
    import os
    from report import generator as rg
    from core.models import Finding

    f = Finding(
        id="xss_reflected",
        title='Reflected XSS <script>alert(1)</script>',
        category="xss",
        severity="high",
        confidence="high",
        endpoint='/search?q="><script>alert(1)</script>',
        evidence={"payload": "<img src=x onerror=alert(1)>"},
        poc='<script>alert("pwn")</script>',
    )
    md, js = rg.generate(ctx.run_dir, [f], "http://127.0.0.1:5000")
    html_path = os.path.join(ctx.run_dir, "report.html")
    assert os.path.isfile(md) and os.path.isfile(js) and os.path.isfile(html_path)
    raw_html = open(html_path, encoding="utf-8").read()
    assert "<script>alert(1)</script>" not in raw_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in raw_html
    assert "&lt;img src=x onerror=alert(1)&gt;" in raw_html


# ----- Passive Log Watcher & A/B Diff Lead Automation Tests ------------------

def test_watcher_passive_ab_leak_object_ids_and_watch_loop(tmp_path):
    import os
    from capture.watcher import analyze_once, passive_ab_and_object_leads, watch_run

    run_dir = str(tmp_path / "watch_run")
    os.makedirs(run_dir, exist_ok=True)
    fa = [
        FlowRecord("A", "GET", f"{BASE}/api/me", "127.0.0.1", "/api/me",
                   status=200, resp_body='{"email":"alice@example.com"}'),
        FlowRecord("A", "POST", f"{BASE}/api/hacktivity/get-all-program-assets", "127.0.0.1",
                   "/api/hacktivity/get-all-program-assets",
                   req_body='{"pid":"645b4b701f6458414c1bf80f"}', status=200,
                   resp_body='{"email":"alice@example.com","assets":[]}'),
    ]
    fb = [
        FlowRecord("B", "GET", f"{BASE}/api/leak", "127.0.0.1", "/api/leak",
                   status=200, resp_body='{"email":"bob@example.com","ref":"alice@example.com"}'),
    ]
    with open(os.path.join(run_dir, "flows_A.jsonl"), "w") as f:
        for r in fa:
            f.write(json.dumps(r.to_dict()) + "\n")
    with open(os.path.join(run_dir, "flows_B.jsonl"), "w") as f:
        for r in fb:
            f.write(json.dumps(r.to_dict()) + "\n")

    leads = passive_ab_and_object_leads(run_dir)
    ids = {f.id for f in leads}
    assert "passive_ab_marker_in_b" in ids
    assert "captured_object_id_surface" in ids

    found = watch_run(run_dir, target=BASE, passive=True, interval=0.01, max_cycles=1)
    assert any(f.id == "passive_ab_marker_in_b" for f in found)
    assert os.path.isfile(os.path.join(run_dir, "report.html"))
    assert os.path.isfile(os.path.join(run_dir, "report.md"))
