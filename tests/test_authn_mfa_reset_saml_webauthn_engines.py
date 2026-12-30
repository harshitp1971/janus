"""Regression tests for upgraded Batch 3 engines: AuthN, OTP/MFA, Password Reset, SAML & WebAuthn."""
from __future__ import annotations

import base64
import json
import zlib
from types import SimpleNamespace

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


def _b64u(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).rstrip(b"=").decode()


def test_authn_bypass_form_nested_json_and_active_identity_swap(ctx, monkeypatch):
    from checks.detectors import authn_bypass
    import checks.detectors.authn_bypass as abmod

    id_tok = f"{_b64u({'alg': 'RS256'})}.{_b64u({'sub': 'u-a', 'email': 'alice@example.com', 'email_verified': False})}.sig"
    store = FakeStore({
        "A": [
            FlowRecord(
                "A", "POST", f"{BASE}/authenticate", "127.0.0.1", "/authenticate",
                req_headers={"Content-Type": "application/json"},
                req_body=json.dumps({"user": {"email": "alice@example.com"}, "token": id_tok}),
                status=200,
                resp_body='{"session":"ok","email":"alice@example.com"}',
            ),
        ],
        "B": [
            FlowRecord(
                "B", "GET", f"{BASE}/me", "127.0.0.1", "/me",
                status=200,
                resp_body='{"id":"2","email":"bob@example.com"}',
            ),
        ],
    })

    passive_out = authn_bypass.run(_ci(ctx, store, {"id": "oauth_authn_bypass", "category": "account-linking"}))
    assert passive_out and passive_out[0].severity == "critical"
    assert passive_out[0].evidence["jwt_email_verified"] is False

    class FakeAuthClient:
        def __init__(self, _ctx):
            pass

        def request(self, method, url, content=b"", **kw):
            payload = json.loads(content.decode())
            if payload.get("token") == "ar-invalid-token-control-000":
                return _resp(401, '{"error":"invalid token"}')
            em = (payload.get("user") or {}).get("email")
            if em == "bob@example.com":
                return _resp(200, '{"logged_in_as":"bob@example.com"}', {"Set-Cookie": "sid=b-sess"})
            return _resp(401, '{"error":"nope"}')

        def close(self):
            pass

    monkeypatch.setattr(abmod, "SafeClient", FakeAuthClient)
    ids = {
        "A": Identity("A", email="alice@example.com"),
        "B": Identity("B", email="bob@example.com"),
    }
    act_out = authn_bypass.run(_ci(ctx, store, {"id": "oauth_authn_bypass_active", "detector_fn": "active"}, identities=ids))
    assert any(f.id == "oauth_authn_bypass_confirmed" and f.evidence["victim_reflected_in_session"] for f in act_out)


def test_otp_mfa_header_leak_omitted_param_and_cross_user_split(ctx, monkeypatch):
    from checks.detectors import otp_mfa
    import checks.detectors.otp_mfa as om

    # Passive header OTP leak & Location OTP leak
    store_passive = FakeStore({
        "A": [
            FlowRecord("A", "POST", f"{BASE}/api/otp/send", "127.0.0.1", "/api/otp/send",
                       status=200, resp_headers={"X-OTP": "482910"}),
            FlowRecord("A", "GET", f"{BASE}/mfa/callback", "127.0.0.1", "/mfa/callback",
                       status=302, resp_headers={"Location": "https://app.example/next?otp=654321"}),
        ],
        "B": [],
    })
    assert any(f.id == "otp_leak" for f in otp_mfa.run(_ci(ctx, store_passive, {"detector_fn": "otp_leak"})))
    assert any(f.id == "otp_in_url" for f in otp_mfa.run(_ci(ctx, store_passive, {"detector_fn": "otp_in_url"})))

    # Active: omitted otp param bypass & cross-user parameter split with wrong-code control
    class FakeOtpClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            return _resp(401, '{"error":"unauth"}')

        def post(self, url, content=b"", **kw):
            obj = json.loads(content.decode())
            if "otp" not in obj:
                return _resp(200, '{"verified":true}')
            if obj.get("email") == "bob@example.com":
                return _resp(200, '{"verified":true,"user":"bob@example.com"}')
            return _resp(429, '{"error":"too many attempts"}')

        def close(self):
            pass

    monkeypatch.setattr(om, "SafeClient", FakeOtpClient)
    store_act = FakeStore({
        "A": [
            FlowRecord("A", "POST", f"{BASE}/api/mfa/verify", "127.0.0.1", "/api/mfa/verify",
                       req_headers={"Content-Type": "application/json"},
                       req_body='{"email":"alice@example.com","otp":"111222"}', status=200),
        ],
        "B": [],
    })
    ids = {"A": Identity("A", email="alice@example.com"), "B": Identity("B", email="bob@example.com")}
    out = otp_mfa.run(_ci(ctx, store_act, {"id": "otp_mfa_active", "detector_fn": "active"}, identities=ids))
    out_ids = {f.id for f in out}
    assert "otp_validation_bypass" in out_ids
    assert "otp_param_split_confirmed" in out_ids


def test_password_reset_entropy_enum_leak_and_isolated_host_poison(ctx, monkeypatch):
    from checks.detectors import password_reset
    import checks.detectors.password_reset as pr

    store = FakeStore({
        "A": [
            FlowRecord("A", "POST", f"{BASE}/forgot-password", "127.0.0.1", "/forgot-password",
                       req_body="email=alice@example.com", status=200,
                       resp_body='{"status":"sent","reset_token":"tok12345678"}'),
            FlowRecord("A", "POST", f"{BASE}/forgot-password", "127.0.0.1", "/forgot-password",
                       req_body="email=nobody@example.com", status=404,
                       resp_body='{"error":"account not found and no email delivered anywhere here"}'),
            FlowRecord("A", "GET", f"{BASE}/reset?token=123456", "127.0.0.1", "/reset", status=200),
        ],
        "B": [],
    })
    leaks = password_reset.run(_ci(ctx, store, {"id": "pwreset_token_leak", "detector_fn": "token_leak"}))
    assert any(f.id == "pwreset_token_leak" for f in leaks)
    assert any(f.id == "pwreset_account_enumeration" for f in leaks)

    urls = password_reset.run(_ci(ctx, store, {"id": "pwreset_token_url", "detector_fn": "token_in_url"}))
    assert any(f.id == "pwreset_token_url" and f.evidence["weak_referrer_policy"] for f in urls)
    assert any(f.id == "pwreset_token_weak" for f in urls)

    class FakeResetClient:
        def __init__(self, _ctx):
            pass

        def request(self, method, url, headers=None, **kw):
            h = {k.lower(): v for k, v in (headers or {}).items()}
            if h.get("x-forwarded-host", "").startswith("poison-xfh-"):
                return _resp(200, f'Reset sent via https://{h["x-forwarded-host"]}/reset')
            return _resp(200, '{"status":"ok"}')

        def close(self):
            pass

    monkeypatch.setattr(pr, "SafeClient", FakeResetClient)
    poison = password_reset.run(_ci(ctx, store, {"id": "pwreset_host_poison", "detector_fn": "host_poison"}))
    assert poison and poison[0].evidence["header"] == "X-Forwarded-Host"
    assert poison[0].evidence["reflected_in"] == "body"


def test_saml_checks_xml_parser_differentials_deflate_and_active_sig_strip(ctx, monkeypatch):
    from checks.detectors import saml_checks
    import checks.detectors.saml_checks as smod

    # Signed outer Response ONLY + NameID XML comment + SHA-1 sig + DOCTYPE XXE check
    xsw_xml = (
        '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
        'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" '
        'xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
        '<ds:Signature><ds:SignedInfo>'
        '<ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/>'
        '</ds:SignedInfo><ds:SignatureValue>VALIDBASE64SIG==</ds:SignatureValue></ds:Signature>'
        '<saml:Assertion><saml:NameID>victim@corp.com&lt;!--@atk--&gt;</saml:NameID>'
        '</saml:Assertion></samlp:Response>'
    ).replace("&lt;!--", "<!--").replace("--&gt;", "-->")

    b64_post = base64.b64encode(xsw_xml.encode()).decode()
    # Deflated SAMLRequest with DOCTYPE for HTTP-Redirect test
    dtd_xml = '<!DOCTYPE foo [<!ENTITY xxe "1">]><samlp:AuthnRequest/>'
    co = zlib.compressobj(wbits=-15)
    deflated_req = base64.b64encode(co.compress(dtd_xml.encode()) + co.flush()).decode()

    store = FakeStore({
        "A": [
            FlowRecord("A", "POST", f"{BASE}/saml/acs", "127.0.0.1", "/saml/acs",
                       req_body=f"SAMLResponse={b64_post}&RelayState=https://evil.example/next"),
            FlowRecord("A", "GET", f"{BASE}/sso/login?SAMLRequest={deflated_req}", "127.0.0.1", "/sso/login"),
        ],
        "B": [],
    })
    p_out = saml_checks.run(_ci(ctx, store, {"id": "saml_checks"}))
    pids = {f.id for f in p_out}
    assert {"saml_comment_injection", "saml_weak_signature_alg", "saml_sso_surface", "saml_relaystate_url_risk", "saml_doctype_xxe_surface"} <= pids

    class FakeAcsClient:
        def __init__(self, _ctx):
            pass

        def post(self, url, content=b"", **kw):
            # Decode posted SAMLResponse
            from urllib.parse import parse_qsl
            pairs = dict(parse_qsl(content.decode()))
            raw = base64.b64decode(pairs["SAMLResponse"]).decode("utf-8", "replace")
            if raw == "<samlp:Response>invalid</samlp:Response>":
                return _resp(400, "invalid xml")
            if "<ds:Signature" not in raw:
                return _resp(302, "", {"Location": "/dashboard"})
            return _resp(403, "bad sig")

        def close(self):
            pass

    monkeypatch.setattr(smod, "SafeClient", FakeAcsClient)
    act_out = saml_checks.run(_ci(ctx, store, {"id": "saml_active", "detector_fn": "active"}))
    assert any(f.id == "saml_signature_strip_accepted" for f in act_out)


def test_webauthn_checks_nested_uv_challenge_entropy_reuse_rpid_and_clientdata(ctx):
    from checks.detectors import webauthn_checks

    short_chal = base64.urlsafe_b64encode(b"12345678").rstrip(b"=").decode()
    cd_json = base64.urlsafe_b64encode(json.dumps({"type": "webauthn.get", "origin": "https://app.corp.example", "crossOrigin": True}).encode()).rstrip(b"=").decode()
    # authenticatorData = 32B rpIdHash + flags(0x01 => UP=1, UV=0) + 4B signCount
    auth_data = base64.urlsafe_b64encode(b"\x00" * 32 + b"\x01" + b"\x00\x00\x00\x01").rstrip(b"=").decode()

    store = FakeStore({
        "A": [
            FlowRecord(
                "A", "GET", "https://a.b.corp.example/webauthn/register/options", "a.b.corp.example", "/webauthn/register/options",
                status=200,
                resp_body=json.dumps({
                    "publicKey": {
                        "rp": {"id": "corp.example"},
                        "challenge": short_chal,
                        "pubKeyCredParams": [{"type": "public-key", "alg": -65535}],
                        "authenticatorSelection": {"userVerification": "discouraged"},
                    }
                }),
            ),
            FlowRecord(
                "A", "GET", "https://a.b.corp.example/webauthn/login/options", "a.b.corp.example", "/webauthn/login/options",
                status=200,
                resp_body=json.dumps({"publicKey": {"challenge": short_chal, "userVerification": "preferred"}}),
            ),
            FlowRecord(
                "A", "POST", "https://a.b.corp.example/webauthn/assertion", "a.b.corp.example", "/webauthn/assertion",
                status=200,
                req_body=json.dumps({"response": {"clientDataJSON": cd_json, "authenticatorData": auth_data}}),
            ),
        ],
        "B": [],
    })
    out = webauthn_checks.run(_ci(ctx, store, {"id": "webauthn_checks"}))
    fids = {f.id for f in out}
    assert {
        "webauthn_uv_discouraged",
        "webauthn_uv_preferred",
        "webauthn_weak_challenge",
        "webauthn_challenge_reuse",
        "webauthn_broad_rpid",
        "webauthn_weak_cose_alg",
        "webauthn_cross_origin_assertion",
        "webauthn_uv_bit_false",
    } <= fids



def test_api_auth_bypass_nextjs_middleware_bearer_null_and_unicode_path(ctx, monkeypatch):
    from checks.detectors import api_auth_bypass
    import checks.detectors.api_auth_bypass as ab
    from agent import deep_thinker, cli_expert as ce

    class Modern401Client:
        def __init__(self, _ctx):
            pass

        def request(self, method, url, headers=None, **kw):
            h = {k.lower(): v for k, v in (headers or {}).items()}
            if "/__ar_nonexistent_401_ctrl__" in url:
                return _resp(404, '{"error":"not found"}')
            if h.get("x-ar-bogus-ctrl"):
                return _resp(401, '{"error":"denied"}')
            if "/mw_admin" in url and "middleware:middleware:" in h.get("x-middleware-subrequest", ""):
                return _resp(200, '{"admin_secret":"next_bypassed"}')
            if "/null_tok" in url and h.get("authorization") == "Bearer null":
                return _resp(200, '{"user":"alice","session":"truthy"}')
            if "/%ef%bc%8ffullwidth" in url.lower():
                return _resp(200, '{"panel":"unicode_slash_bypass"}')
            return _resp(401, '{"error":"unauthorized"}')

        def get(self, url, **kw):
            return self.request("GET", url, **kw)

        def close(self):
            pass

    monkeypatch.setattr(ab, "SafeClient", Modern401Client)
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/mw_admin", "127.0.0.1", "/mw_admin", status=403),
            FlowRecord("A", "GET", f"{BASE}/null_tok", "127.0.0.1", "/null_tok",
                       req_headers={"Authorization": "Bearer expired"}, status=401),
            FlowRecord("A", "GET", f"{BASE}/fullwidth", "127.0.0.1", "/fullwidth", status=403),
        ],
        "B": [],
    })
    out = api_auth_bypass.run(_ci(ctx, store, {"id": "api_auth_bypass", "active": True}))
    by_ep = {(f.endpoint, f.id) for f in out}

    assert ("/mw_admin", "api_middleware_or_gateway_bypass") in by_ep
    assert ("/null_tok", "api_empty_token_truthiness_bypass") in by_ep
    assert ("/fullwidth", "api_path_normalization_bypass") in by_ep

    hyps = deep_thinker._compile_lens_hypotheses(list(store.iter_flows("A")), set())
    hyp_txt = "\n".join(h[2] for h in hyps)
    assert "X-Middleware-Subrequest" in hyp_txt or "Bearer null" in hyp_txt
    cmds = ce.build_403_commands(f"{BASE}/mw_admin")
    assert "curl_nextjs_middleware" in cmds and "curl_bearer_null" in cmds


def test_authn_bypass_unicode_collision_token_omit_json_pw_confusion_header_and_429(ctx, monkeypatch):
    from checks.detectors import authn_bypass
    import checks.detectors.authn_bypass as abmod

    id_tok = f"{_b64u({'alg': 'RS256'})}.{_b64u({'sub': 'u1', 'email': 'alice@example.com'})}.sig"

    class DeepAuthNClient:
        def __init__(self, _ctx):
            pass

        def request(self, method, url, headers=None, content=b"", **kw):
            h = {k.lower(): v for k, v in (headers or {}).items()}
            if "/api/login_tc" in url:
                data = json.loads((content or b"").decode() or "{}")
                if data.get("password") is True:
                    return _resp(200, '{"access_token":"tc_jwt"}', {"Set-Cookie": "sid=tc"})
                return _resp(401, '{"error":"wrong password"}')

            if "/api/proxy_login" in url:
                if h.get("x-authenticated-user") == "victim@example.com":
                    return _resp(200, '{"user":"victim@example.com"}', {"Set-Cookie": "sid=hdr"})
                return _resp(401, '{"error":"unauthorized"}')

            if "/api/sso_unicode" in url:
                data = json.loads((content or b"").decode() or "{}")
                if data.get("token") == "ar-invalid-token-control-000":
                    return _resp(401, '{"error":"bad token"}')
                if "token" not in data:
                    return _resp(200, '{"session":"omit_tok"}', {"Set-Cookie": "sid=omit"})
                em = str(data.get("email") or "")
                # Exact lowercase victim email rejected, Turkish dotless/capital I collides!
                if "\u0130" in em:
                    return _resp(200, '{"user":"victim@example.com"}', {"Set-Cookie": "sid=uni"})
                return _resp(401, '{"error":"denied"}')

            if "/api/login_429" in url:
                if h.get("x-forwarded-for") == "127.0.0.77":
                    return _resp(401, '{"error":"bad creds reset limit"}')
                return _resp(429, '{"error":"locked"}')

            return _resp(401, '{"error":"denied"}')

        def close(self):
            pass

    monkeypatch.setattr(abmod, "SafeClient", DeepAuthNClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "POST", f"{BASE}/api/login_tc", "127.0.0.1", "/api/login_tc",
                       req_body='{"email":"alice@example.com","password":"pw1"}', status=401,
                       resp_body='{"error":"incorrect password for user"}'),
            FlowRecord("A", "POST", f"{BASE}/api/login_tc", "127.0.0.1", "/api/login_tc",
                       req_body='{"email":"missing@example.com","password":"pw1"}', status=404,
                       resp_body='{"error":"account not registered in database"}'),
            FlowRecord("A", "POST", f"{BASE}/api/proxy_login", "127.0.0.1", "/api/proxy_login",
                       req_body='{"email":"alice@example.com","password":"pw"}', status=200),
            FlowRecord("A", "POST", f"{BASE}/api/sso_unicode", "127.0.0.1", "/api/sso_unicode",
                       req_body=json.dumps({"email": "alice@example.com", "token": id_tok}), status=200),
            FlowRecord("A", "POST", f"{BASE}/api/login_429", "127.0.0.1", "/api/login_429",
                       req_body='{"email":"alice@example.com","password":"bad"}', status=429),
        ],
        "B": [],
    })
    ids = {
        "A": Identity("A", email="alice@example.com"),
        "B": Identity("B", email="victim@example.com"),
    }

    p_out = authn_bypass.run(_ci(ctx, store, {"detector_fn": "passive"}, identities=ids))
    p_ids = {f.id for f in p_out}
    assert "authn_login_user_enumeration" in p_ids

    a_out = authn_bypass.run(_ci(ctx, store, {"detector_fn": "active"}, identities=ids))
    a_ids = {f.id for f in a_out}
    assert "authn_json_password_type_confusion" in a_ids
    assert "authn_trusted_proxy_identity_header" in a_ids
    assert "oauth_authn_unicode_or_case_bypass" in a_ids
    assert "oauth_authn_token_omission_bypass" in a_ids
    assert "authn_login_ratelimit_xff_bypass" in a_ids


def test_mfa_and_password_reset_extended_bypasses(ctx, monkeypatch):
    from checks.detectors import otp_mfa, password_reset
    import checks.detectors.otp_mfa as om
    import checks.detectors.password_reset as pr

    uuid_v1_tok = "550e8400-e29b-11d4-a716-446655440000"
    store = FakeStore({
        "A": [
            FlowRecord("A", "POST", f"{BASE}/api/mfa/disable", "127.0.0.1", "/api/mfa/disable",
                       req_body='{"confirm":true}', status=200, resp_body='{"mfa":false}'),
            FlowRecord("A", "POST", f"{BASE}/api/otp/verify", "127.0.0.1", "/api/otp/verify",
                       req_headers={"Cookie": "pre=1"}, req_body='{"otp":"123456"}', status=200,
                       resp_headers={"Set-Cookie": "sid=half"}, resp_body='{"verified":false,"access_token":"pre"}'),
            FlowRecord("A", "GET", f"{BASE}/dashboard", "127.0.0.1", "/dashboard",
                       req_headers={"Cookie": "full=1"}, status=200),
            FlowRecord("A", "GET", f"{BASE}/reset?token={uuid_v1_tok}", "127.0.0.1", "/reset", status=200),
            FlowRecord("A", "POST", f"{BASE}/reset-password/confirm", "127.0.0.1", "/reset-password/confirm",
                       req_body='{"token":"tok_abc12345","email":"alice@example.com","password":"New1!"}', status=200),
            FlowRecord("A", "POST", f"{BASE}/forgot-password", "127.0.0.1", "/forgot-password",
                       req_headers={"Content-Type": "application/json"},
                       req_body='{"email":"alice@example.com"}', status=200),
        ],
        "B": [],
    })

    mfa_p = otp_mfa.run(_ci(ctx, store, {"detector_fn": "mfa_present"}))
    assert {f.id for f in mfa_p} >= {"otp_unprotected_mfa_management", "otp_client_verdict_exposure"}

    class DeepMfaClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, headers=None, **kw):
            h = {k.lower(): v for k, v in (headers or {}).items()}
            if "/dashboard" in url and h.get("x-mfa-verified") == "true":
                return _resp(200, '{"dashboard":"secret"}')
            return _resp(403, '{"error":"mfa_required"}')

        def post(self, url, content=b"", **kw):
            obj = json.loads((content or b"").decode() or "{}")
            if obj.get("otp") == 0 and obj.get("otp") is not False:
                return _resp(200, '{"verified":true}')
            return _resp(401, '{"error":"bad otp"}')

        def close(self):
            pass

    monkeypatch.setattr(om, "SafeClient", DeepMfaClient)
    mfa_a = otp_mfa.run(_ci(ctx, store, {"detector_fn": "active"}))
    assert {f.id for f in mfa_a} >= {"mfa_header_bypass_confirmed", "otp_validation_bypass"}

    pr_leaks = password_reset.run(_ci(ctx, store, {"detector_fn": "token_leak"}))
    assert any(f.id == "pwreset_unbound_identity_param" for f in pr_leaks)
    pr_urls = password_reset.run(_ci(ctx, store, {"detector_fn": "token_in_url"}))
    assert any(f.id == "pwreset_token_weak" and "uuid_v1_predictable" in f.evidence["weaknesses"] for f in pr_urls)

    class DeepResetClient:
        def __init__(self, _ctx):
            pass

        def request(self, method, url, headers=None, content=b"", **kw):
            h = {k.lower(): v for k, v in (headers or {}).items()}
            if ":@poison-userinfo-" in h.get("host", ""):
                u_dom = h["host"].split(":@", 1)[1]
                return _resp(200, f'Sent reset https://{u_dom}/reset')
            if content:
                obj = json.loads(content.decode())
                em = obj.get("email")
                if isinstance(em, int):
                    return _resp(400, '{"error":"invalid email type"}')
                if isinstance(em, list):
                    return _resp(200, '{"status":"sent"}')
            return _resp(200, '{"status":"sent"}')

        def close(self):
            pass

    monkeypatch.setattr(pr, "SafeClient", DeepResetClient)
    pr_act = password_reset.run(_ci(ctx, store, {"detector_fn": "host_poison"}))
    pr_ids = {f.id for f in pr_act}
    assert "pwreset_host_poison" in pr_ids
    assert "pwreset_multi_recipient_cc_poison" in pr_ids
