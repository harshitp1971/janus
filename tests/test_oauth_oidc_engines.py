"""Regression tests for upgraded Batch 4 OAuth/OIDC engines."""
from __future__ import annotations

import base64
import json
from types import SimpleNamespace
from urllib.parse import parse_qsl, urlparse

from checks.base import CheckInput
from core.models import FlowRecord, Identity
from parser.identity import learn
from parser.oauth_flow import parse as parse_oauth
from tests.conftest import BASE, FakeStore


def _ci(ctx, store, sig=None, identities=None):
    oa = parse_oauth(store, "A")
    ob = parse_oauth(store, "B")
    ids = identities if identities is not None else learn(store)
    return CheckInput(ctx, store, oa, ob, ids, [], sig or {}, BASE)


def _resp(status=200, text="", headers=None):
    return SimpleNamespace(status_code=status, text=text, headers=headers or {})


def _jwt(hdr: dict, claims: dict) -> str:
    def b64(o):
        return base64.urlsafe_b64encode(json.dumps(o, separators=(",", ":")).encode()).rstrip(b"=").decode()
    return f"{b64(hdr)}.{b64(claims)}.sig"


def test_redirect_uri_error_param_not_fp_and_hpp_detected(ctx, monkeypatch):
    from checks.detectors import redirect_uri
    import checks.detectors.redirect_uri as rmod

    store = FakeStore({
        "A": [
            FlowRecord(
                "A", "GET",
                f"{BASE}/authorize?client_id=c1&redirect_uri={BASE}/cb&response_type=code",
                "127.0.0.1", "/authorize", status=302,
            ),
        ],
        "B": [],
    })

    # Case 1: auth server redirects to local /error?requested=https://attacker.example -> NOT vulnerable!
    class SafeErrorClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            qs = parse_qsl(urlparse(url).query)
            redir_vals = [v for k, v in qs if k == "redirect_uri"]
            # Vulnerable ONLY on HPP duplicate parameter
            if len(redir_vals) > 1:
                return _resp(302, "", {"Location": f"{redir_vals[-1]}?code=leak123"})
            return _resp(302, "", {"Location": f"{BASE}/error?invalid={redir_vals[0]}"})

        def close(self):
            pass

    monkeypatch.setattr(rmod, "SafeClient", SafeErrorClient)
    out = redirect_uri.run(_ci(ctx, store, {"id": "oauth_redirect_uri", "category": "oauth-redirect"}))
    assert len(out) == 1
    assert out[0].evidence["technique"] == "duplicate_param_hpp"


def test_oauth_params_state_fixation_plain_pkce_callback_iss_and_active_strip(ctx, monkeypatch):
    from checks.detectors import oauth_params
    import checks.detectors.oauth_params as opmod

    id_tok = _jwt({"alg": "RS256"}, {"sub": "1", "iss": "https://idp.example"})
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET",
                       f"{BASE}/authorize?client_id=c1&redirect_uri={BASE}/cb&response_type=code&state=fixedState99&code_challenge=plainchal&code_challenge_method=plain",
                       "127.0.0.1", "/authorize", status=302),
            FlowRecord("A", "GET", f"{BASE}/cb?code=ac1&state=fixedState99", "127.0.0.1", "/cb", status=200),
            FlowRecord("A", "POST", f"{BASE}/token", "127.0.0.1", "/token", status=200,
                       resp_body=json.dumps({"access_token": "ta", "id_token": id_tok})),
        ],
        "B": [
            FlowRecord("B", "GET",
                       f"{BASE}/authorize?client_id=c1&redirect_uri={BASE}/cb&response_type=code&state=fixedState99",
                       "127.0.0.1", "/authorize", status=302),
        ],
    })

    st_out = oauth_params.run(_ci(ctx, store, {"category": "oauth-csrf", "detector_fn": "state"}))
    assert any("identical across User A and User B" in f.title for f in st_out)

    pk_out = oauth_params.run(_ci(ctx, store, {"category": "oauth-pkce", "detector_fn": "pkce"}))
    assert any("plain" in f.title for f in pk_out)

    mx_out = oauth_params.run(_ci(ctx, store, {"category": "oauth-mixup", "detector_fn": "mixup"}))
    assert any("RFC 9207" in f.title for f in mx_out)

    class StripClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            return _resp(302, "", {"Location": f"{BASE}/cb?code=downgraded123"})

        def close(self):
            pass

    monkeypatch.setattr(opmod, "SafeClient", StripClient)
    act = oauth_params.run(_ci(ctx, store, {"detector_fn": "active"}))
    fids = {f.id for f in act}
    assert {"oauth_pkce_downgrade_confirmed", "oauth_state_optional_confirmed"} <= fids


def test_oauth_modern_symmetric_dpop_jti_replay_and_substring_origin(ctx):
    from checks.detectors import oauth_modern

    hs_dpop = _jwt({"alg": "HS256", "jwk": {"kty": "oct"}}, {"jti": "same-jti-1", "htm": "POST", "htu": f"{BASE}/token", "iat": 1700000000})
    store = FakeStore({
        "A": [
            FlowRecord("A", "POST", f"{BASE}/token", "127.0.0.1", "/token", req_headers={"DPoP": hs_dpop}, status=200),
            FlowRecord("A", "GET", f"{BASE}/api/me", "127.0.0.1", "/api/me",
                       req_headers={"DPoP": hs_dpop, "Authorization": "DPoP tok"}, status=200),
            FlowRecord("A", "GET", f"{BASE}/spa-cb", "127.0.0.1", "/spa-cb", status=200,
                       resp_body='<script>window.addEventListener("message", (event) => { if (event.origin.indexOf("app.example") !== -1) {} });</script>'),
        ],
        "B": [],
    })
    out = oauth_modern.run(_ci(ctx, store, {"detector_fn": "passive"}))
    fids = {f.id for f in out}
    assert "oauth_dpop_symmetric_alg" in fids
    assert "oauth_postmessage_weak_origin" in fids


def test_code_binding_scope_consent_userinfo_and_lifecycle(ctx, monkeypatch):
    from checks.detectors import code_binding, scope_consent, userinfo, lifecycle
    import checks.detectors.userinfo as uimod
    import checks.detectors.lifecycle as lmod

    id_tok = _jwt({"alg": "RS256"}, {"sub": "a1", "aud": ["c1", "c2"], "azp": "other-client"})
    acc_jwt = _jwt({"alg": "RS256"}, {"sub": "a1", "scope": "openid email admin"})

    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/authorize?client_id=c1&scope=openid+email&redirect_uri={BASE}/cb&response_type=code",
                       "127.0.0.1", "/authorize", status=302, resp_headers={"Location": f"{BASE}/cb?code=authcode99"}),
            FlowRecord("A", "POST", f"{BASE}/token", "127.0.0.1", "/token",
                       req_body="grant_type=authorization_code&code=authcode99&client_id=c1",
                       status=200,
                       resp_body=json.dumps({"access_token": acc_jwt, "id_token": id_tok, "scope": "openid email admin"})),
            FlowRecord("A", "GET", f"{BASE}/userinfo", "127.0.0.1", "/userinfo",
                       req_headers={"Authorization": f"Bearer {acc_jwt}"}, status=200,
                       resp_body='{"sub":"a1","email":"alice@example.com"}'),
        ],
        "B": [
            FlowRecord("B", "POST", f"{BASE}/token", "127.0.0.1", "/token", status=200,
                       resp_body=json.dumps({"access_token": "tok-bob"})),
            FlowRecord("B", "GET", f"{BASE}/userinfo", "127.0.0.1", "/userinfo",
                       req_headers={"Authorization": "Bearer tok-bob"}, status=200,
                       resp_body='{"sub":"b2","email":"bob@example.com"}'),
        ],
    })
    oa = parse_oauth(store, "A")
    oa.userinfo_url = f"{BASE}/userinfo"
    oa.token_url = f"{BASE}/token"
    oa.code = "authcode99"
    oa.client_id = "c1"
    ob = parse_oauth(store, "B")
    ob.access_token = "tok-bob"
    ids = {"A": Identity("A", email="alice@example.com", tokens={"access_token": acc_jwt}),
           "B": Identity("B", email="bob@example.com", tokens={"access_token": "tok-bob"})}

    def mk(sig):
        return CheckInput(ctx, store, oa, ob, ids, [], sig, BASE)

    cb_inj = code_binding.run(mk({"detector_fn": "code_injection"}))
    assert cb_inj and not cb_inj[0].evidence["has_client_secret_or_assertion"]
    cb_conf = code_binding.run(mk({"detector_fn": "client_confusion"}))
    assert cb_conf and "azp" in cb_conf[0].title

    sc_out = scope_consent.run(mk({"detector_fn": "scope_escalation"}))
    assert sc_out and sc_out[0].severity == "critical" and "admin" in sc_out[0].evidence["privileged_extra"]

    lc_pas = lifecycle.run(mk({"detector_fn": "code_replay"}))
    assert any(f.id == "oauth_token_no_expiry" for f in lc_pas)

    class FakeUiClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, headers=None, **kw):
            h = {k.lower(): v for k, v in (headers or {}).items()}
            auth = h.get("authorization", "")
            if not auth and "access_token=" not in url:
                return _resp(401, '{"error":"unauthorized"}')
            if auth == "Bearer tok-bob":
                return _resp(200, '{"sub":"a1","email":"alice@example.com"}')
            if auth == f"Bearer {id_tok}":
                return _resp(200, '{"sub":"a1","email":"alice@example.com"}')
            if "access_token=" in url:
                return _resp(200, '{"sub":"a1","email":"alice@example.com"}')
            if h.get("origin") == "https://evil.example":
                return _resp(200, '{"sub":"a1"}', {
                    "Access-Control-Allow-Origin": "https://evil.example",
                    "Access-Control-Allow-Credentials": "true",
                })
            return _resp(404, "no")

        def close(self):
            pass

    monkeypatch.setattr(uimod, "SafeClient", FakeUiClient)
    ui_out = userinfo.run(mk({"id": "userinfo_unauth", "category": "oauth-userinfo"}))
    ui_ids = {f.id for f in ui_out}
    assert {
        "userinfo_cross_user_token",
        "userinfo_idtoken_accepted_as_bearer",
        "userinfo_query_token_accepted",
        "userinfo_cors_leak",
    } <= ui_ids

    class FakeLifeClient:
        def __init__(self, _ctx):
            pass

        def post(self, url, content=b"", **kw):
            if b"invalid-ar-code-ctrl" in content:
                return _resp(400, '{"error":"invalid_grant"}')
            return _resp(200, '{"access_token":"replayed-at"}')

        def close(self):
            pass

    monkeypatch.setattr(lmod, "SafeClient", FakeLifeClient)
    lc_act = lifecycle.run(mk({"id": "oauth_code_replay_active", "detector_fn": "active"}))
    assert any(f.id == "oauth_code_replay_confirmed" for f in lc_act)

