"""Comprehensive regression tests for P1 & P2 bounty detection upgrades."""
from __future__ import annotations

import base64
import json
import os
import re
from types import SimpleNamespace
from urllib.parse import parse_qs, parse_qsl, unquote, urlparse

from checks.base import CheckInput
from core.models import Finding, FlowRecord, Identity
from core.oob import OOBManager
from core.scope import Scope
from parser.identity import learn
from parser.oauth_flow import parse as parse_oauth
from tests.conftest import BASE, FakeStore


def _ci(ctx, store, sig=None, identities=None):
    oa = parse_oauth(store, "A")
    ob = parse_oauth(store, "B")
    ids = identities if identities is not None else learn(store)
    return CheckInput(ctx, store, oa, ob, ids, [], sig or {}, BASE)


def _resp(status=200, text="", headers=None, url=""):
    return SimpleNamespace(status_code=status, text=text, headers=headers or {}, url=url)


def test_secrets_exposure_passive_masking_soft404_and_bucket_listing(ctx, monkeypatch):
    from checks.detectors import secrets_and_cloud_exposure as scmod

    ctx.scope = Scope(hosts=["127.0.0.1", "assets.127.0.0.1"], suffixes=[], regexes=[])
    with open(os.path.join(ctx.run_dir, "attack_surface.json"), "w") as fh:
        json.dump({
            "exposed_secrets": [
                {"type": "stripe_key", "value": "sk_live_51ABCDEF1234567890", "url": f"{BASE}/app.js"}
            ],
            "exposed_sourcemaps": [
                {"map_url": f"{BASE}/app.js.map", "first_party_files": ["src/auth.ts"], "endpoints_recovered": 4}
            ],
            "tech_profile": {"cloud_assets": [f"{BASE}/bucket"]},
        }, fh)

    store = FakeStore({"A": [FlowRecord("A", "GET", f"{BASE}/", "127.0.0.1", "/", status=200)], "B": []})
    p_out = scmod.run(_ci(ctx, store, {"detector_fn": "passive"}))
    pids = {f.id for f in p_out}
    assert {"secrets_js_credential_exposed", "secrets_exposed_sourcemap", "cloud_asset_discovered_surface"} <= pids
    sec_f = next(f for f in p_out if f.id == "secrets_js_credential_exposed")
    assert "1234567890" not in json.dumps(sec_f.evidence)  # secret value masked cleanly

    class SecretsClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            if "/__ar_nonexistent_secret_ctrl__" in url:
                return _resp(200, "<!doctype html><html><body>SPA</body></html>")
            if "/.git/HEAD" in url:
                return _resp(200, "ref: refs/heads/main\n")
            if "/.env" in url:
                return _resp(200, "JWT_SECRET=supersecret99\nDB_HOST=127.0.0.1\n")
            if "/actuator/env" in url:
                return _resp(200, "<!doctype html><html><body>SPA fallback</body></html>")
            if "list-type=2" in url:
                return _resp(200, "<ListBucketResult><Name>prod-assets</Name></ListBucketResult>")
            return _resp(404, "not found")

        def close(self):
            pass

    monkeypatch.setattr(scmod, "SafeClient", SecretsClient)
    a_out = scmod.run(_ci(ctx, store, {"detector_fn": "active", "active": True}))
    aids = {f.id for f in a_out}
    assert {"secrets_git_head_exposed", "secrets_dotenv_exposed", "cloud_bucket_public_listing"} <= aids
    assert "secrets_actuator_env_exposed" not in aids  # soft-404 SPA fallback suppressed


def test_crlf_query_path_unicode_and_control_suppression(ctx, monkeypatch):
    from checks.detectors import crlf

    class CrlfClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            raw_u = url.lower()
            if "/static_hdr" in raw_u:
                return _resp(200, "ok", {"X-Janus-CRLF": "ar7k9z_crlf"})
            if "/redir" in raw_u and ("%0d%0ax-janus-crlf" in raw_u or "%e5%98%8a%e5%98%8dx-janus-crlf" in raw_u):
                return _resp(302, "", {"Location": "/home", "X-Janus-CRLF": "ar7k9z_crlf"})
            if "/path_ref" in raw_u and "%0d%0ax-janus-crlf" in raw_u:
                return _resp(200, "ok", {"X-Janus-CRLF": "ar7k9z_crlf"})
            return _resp(200, "ok")

        def close(self):
            pass

    monkeypatch.setattr(crlf, "SafeClient", CrlfClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/redir?next=/home", "127.0.0.1", "/redir", status=302),
            FlowRecord("A", "GET", f"{BASE}/path_ref", "127.0.0.1", "/path_ref", status=200),
            FlowRecord("A", "GET", f"{BASE}/static_hdr?x=1", "127.0.0.1", "/static_hdr", status=200),
        ],
        "B": [],
    })
    out = crlf.run(_ci(ctx, store, {"detector_fn": "active", "active": True}))
    fids = {(f.endpoint, f.id) for f in out}
    assert ("/redir", "crlf_header_injection_confirmed") in fids
    assert ("/path_ref", "crlf_path_header_injection") in fids
    assert not any(f.endpoint == "/static_hdr" for f in out)


def test_ssrf_header_html_render_parser_bypass_and_oidc_dcr(ctx, monkeypatch):
    from checks.detectors import ssrf_surface as ssmod
    from engine import oidc_ssrf

    oob = OOBManager()
    oob.bind_in_process_base("http://127.0.0.1:5999")
    ctx.oob = oob

    class RichSsrfClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, headers=None, **kw):
            h = {k.lower(): v for k, v in (headers or {}).items()}
            if "x-webhook-url" in h and "127.0.0.1:5999" in h["x-webhook-url"]:
                oob.record_hit(h["x-webhook-url"], method="GET")
                return _resp(200, "ok")
            if "/.well-known/openid-configuration" in url:
                return SimpleNamespace(status_code=200, json=lambda: {"registration_endpoint": f"{BASE}/oauth/register"}, text="{}")
            if "/client/dyn-client-1/logo" in url:
                oob.record_hit(f"http://127.0.0.1:5999/cb/{self.reg_tok}", method="GET")
                return _resp(200, f"logo:{self.reg_tok}")
            qs = parse_qs(urlparse(url).query)
            if "/api/frag_fetch" in url:
                u = (qs.get("url") or [""])[0]
                if "#" in u and "allowed.example" in u:
                    oob.record_hit(u, method="GET")
                    return _resp(200, "ok")
                return _resp(403, "blocked")
            return _resp(200, "ok")

        def post(self, url, content=b"", headers=None, **kw):
            body = (content or b"").decode()
            if "/api/pdf" in url:
                data = json.loads(body)
                html = data.get("html", "")
                if "<img" in html and "127.0.0.1:5999" in html:
                    src = re.search(r'src="([^"]+)"', html).group(1)
                    oob.record_hit(src, method="GET")
                    return _resp(200, "%PDF-1.4")
            if "/oauth/register" in url:
                logo_uri = json.loads(body).get("logo_uri", "")
                self.reg_tok = logo_uri.rstrip("/").split("/")[-1]
                return SimpleNamespace(status_code=201, json=lambda: {"client_id": "dyn-client-1"}, text="{}")
            return _resp(200, "ok")

        def close(self):
            pass

    RichSsrfClient.reg_tok = ""
    monkeypatch.setattr(ssmod, "SafeClient", RichSsrfClient)
    monkeypatch.setattr(oidc_ssrf, "SafeClient", RichSsrfClient)

    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/api/ping", "127.0.0.1", "/api/ping",
                       req_headers={"X-Webhook-URL": "https://hooks.example/ping"}, status=200),
            FlowRecord("A", "POST", f"{BASE}/api/pdf", "127.0.0.1", "/api/pdf",
                       req_headers={"Content-Type": "application/json"}, req_body='{"html":"<p>hi</p>"}', status=200),
            FlowRecord("A", "GET", f"{BASE}/api/frag_fetch?url=https://allowed.example/data", "127.0.0.1", "/api/frag_fetch", status=200),
        ],
        "B": [],
    })
    out = ssmod.run(_ci(ctx, store, {"detector_fn": "active", "active": True}))
    fids = {f.id for f in out}
    assert "ssrf_header_oob_confirmed" in fids
    assert "ssrf_html_renderer_oob" in fids
    assert "ssrf_allowlist_parser_bypass_oob" in fids
    assert "ssrf_oidc_dynamic_registration" in fids


def test_second_order_sqli_and_ssti_cross_endpoint_with_cleanup(ctx, monkeypatch):
    from checks.detectors import sqli as sqmod
    from checks.detectors import ssti as stmod

    saved = {"name": "alice"}

    class SecondOrderClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            if "/dashboard" in url:
                v = saved["name"]
                if "'" in v and "''" not in v:
                    return _resp(500, "SQLite OperationalError: unrecognized token")
                rendered = v.replace("{{1337*3}}", "4011")
                return _resp(200, f"<h1>Hello {rendered}</h1>")
            return _resp(200, "ok")

        def post(self, url, content=b"", **kw):
            if "/api/profile" in url:
                saved["name"] = json.loads(content.decode()).get("name", "")
                return _resp(200, '{"saved":true}')
            return _resp(200, "ok")

        def close(self):
            pass

    monkeypatch.setattr(sqmod, "SafeClient", SecondOrderClient)
    monkeypatch.setattr(stmod, "SafeClient", SecondOrderClient)

    store = FakeStore({
        "A": [
            FlowRecord("A", "POST", f"{BASE}/api/profile", "127.0.0.1", "/api/profile",
                       req_headers={"Content-Type": "application/json"}, req_body='{"name":"alice"}', status=200),
            FlowRecord("A", "GET", f"{BASE}/dashboard", "127.0.0.1", "/dashboard", status=200, resp_body="<h1>Hello alice</h1>"),
        ],
        "B": [],
    })
    sql_out = sqmod.run(_ci(ctx, store, {"detector_fn": "active", "active": True}))
    assert any(f.id == "sqli_second_order_confirmed" and f.evidence.get("write_endpoint") == "/api/profile" for f in sql_out)
    assert saved["name"] == "alice"

    ssti_out = stmod.run(_ci(ctx, store, {"detector_fn": "active", "active": True}))
    assert any(f.id == "ssti_second_order_confirmed" and f.evidence.get("read_endpoint") == "/dashboard" for f in ssti_out)
    assert saved["name"] == "alice"


def test_race_conditions_financial_put_multi_endpoint_and_stateless_fp_guard(ctx, monkeypatch):
    from checks.detectors import race_conditions as rcmod

    monkeypatch.setattr(
        rcmod, "race_burst",
        lambda _c, fr, **kw: (
            [_resp(201, f'{{"tx_id":"tx-{i}"}}') for i in range(3)]
            if "/wallet/transfer" in fr.url
            else [_resp(200, '{"status":"ok","total":100}')] * 5  # stateless constant response -> must NOT FP
        ),
    )
    monkeypatch.setattr(
        rcmod, "race_burst_multi",
        lambda _c, flows, **kw: [_resp(200, '{"applied":true}'), _resp(200, '{"checked_out":true}')],
    )
    store = FakeStore({
        "A": [
            FlowRecord("A", "PUT", f"{BASE}/api/wallet/transfer", "127.0.0.1", "/api/wallet/transfer",
                       req_body='{"amount":50,"recipient":"bob"}', status=200),
            FlowRecord("A", "POST", f"{BASE}/api/checkout", "127.0.0.1", "/api/checkout",
                       req_body='{"quantity":2}', status=200),
        ],
        "B": [],
    })
    out = rcmod.run(_ci(ctx, store, {"active": True}))
    fids = {(f.endpoint, f.id) for f in out}
    assert ("/api/wallet/transfer", "race_condition_duplicate_creation") in fids
    assert not any(f.endpoint == "/api/checkout" and f.id == "race_condition_single_use" for f in out)


def test_file_upload_zip_slip_svg_entity_and_csv_formula(ctx, monkeypatch):
    from checks.detectors import file_upload as fumod

    class UploadProClient:
        def __init__(self, _ctx):
            pass

        def post(self, url, content=b"", **kw):
            raw = content or b""
            m = re.search(rb'filename="([^"]+)"', raw)
            fn = m.group(1).decode(errors="replace") if m else ""
            if fn.endswith(".zip"):
                return _resp(201, '{"extracted":["ar7k9z_zip_sub/../ar7k9z_zip_norm.txt"]}', url=url)
            if fn == "ar7k9z_entity.svg":
                return _resp(201, '<svg><text>ar7k9z_svg_xxe_ok</text></svg>', url=url)
            if fn == "ar7k9z_inert.svg":
                return _resp(201, '{"url":"/uploads/ar7k9z_inert.svg"}', url=url)
            return _resp(415, '{"error":"unsupported"}', url=url)

        def get(self, url, **kw):
            if "/export.csv" in url:
                return _resp(200, "name,note\nalice,=ar7k9z_calc\n", {"Content-Type": "text/csv"})
            return _resp(404, "not found")

        def close(self):
            pass

    monkeypatch.setattr(fumod, "SafeClient", UploadProClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "POST", f"{BASE}/api/import", "127.0.0.1", "/api/import",
                       req_headers={"Content-Type": "multipart/form-data; boundary=x"}, req_body='name="file"', status=200),
            FlowRecord("A", "GET", f"{BASE}/export.csv?q=alice", "127.0.0.1", "/export.csv",
                       status=200, resp_headers={"Content-Type": "text/csv"}, resp_body="name,formula\nalice,=SUM(A1:A2)\n"),
        ],
        "B": [],
    })
    p_out = fumod.run(_ci(ctx, store, {"detector_fn": "passive"}))
    assert any(f.id == "csv_formula_injection_surface" for f in p_out)

    a_out = fumod.run(_ci(ctx, store, {"detector_fn": "active", "active": True}))
    aids = {f.id for f in a_out}
    assert {"file_upload_svg_xxe_entity_expansion", "file_upload_zip_slip_surface", "csv_formula_injection_confirmed"} <= aids


def test_saml_active_xsw_comment_injection_and_relaystate_redirect(ctx, monkeypatch):
    from checks.detectors import saml_checks as smod

    valid_xml = (
        '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
        'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" '
        'xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
        '<saml:Assertion><ds:Signature><ds:SignedInfo/>'
        '<ds:SignatureValue>ORIGSIG==</ds:SignatureValue></ds:Signature>'
        '<saml:NameID>alice@corp.example</saml:NameID></saml:Assertion></samlp:Response>'
    )
    b64 = base64.b64encode(valid_xml.encode()).decode()

    class XswAcsClient:
        def __init__(self, _ctx):
            pass

        def post(self, url, content=b"", **kw):
            pairs = dict(parse_qsl(content.decode()))
            raw = base64.b64decode(pairs["SAMLResponse"]).decode("utf-8", "replace")
            if raw == "<samlp:Response>invalid</samlp:Response>":
                return _resp(400, "bad xml")
            if "<ds:Signature" not in raw or "B" in raw[:raw.find("</ds:SignatureValue>") + 1] and "BORIGSIG" in raw:
                return _resp(403, "invalid sig")
            if "ar7k9z-xsw@invalid.example" in raw:
                return _resp(302, "", {"Location": "/app"})
            if "<!--ar7-->" in raw:
                return _resp(200, '{"user":"alice@corp.example"}')
            if pairs.get("RelayState", "").startswith("https://evil.ar7k9z.example"):
                return _resp(302, "", {"Location": pairs["RelayState"]})
            return _resp(403, "rejected")

        def close(self):
            pass

    monkeypatch.setattr(smod, "SafeClient", XswAcsClient)
    store = FakeStore({
        "A": [FlowRecord("A", "POST", f"{BASE}/saml/acs", "127.0.0.1", "/saml/acs",
                         req_body=f"SAMLResponse={b64}&RelayState=/home", status=302)],
        "B": [],
    })
    out = smod.run(_ci(ctx, store, {"detector_fn": "active", "active": True}))
    fids = {f.id for f in out}
    assert {"saml_xsw_accepted", "saml_comment_injection_accepted", "saml_relaystate_open_redirect"} <= fids


def test_graphql_sensitive_mutations_unauth_ops_and_mutation_bola(ctx, monkeypatch):
    from checks.detectors import graphql_auth as ga
    import engine.replay as rep

    class SchemaGqlClient:
        def __init__(self, _ctx):
            pass

        def post(self, url, headers=None, content=b"", **kw):
            body = (content or b"").decode()
            h = {k.lower(): v for k, v in (headers or {}).items()}
            if "queryType" in body:
                return _resp(200, json.dumps({
                    "data": {"__schema": {
                        "queryType": {"fields": [{"name": "users"}]},
                        "mutationType": {"fields": [{"name": "updateRole"}]},
                    }}
                }))
            if "__schema" in body and "cookie" in h:
                return _resp(200, '{"data":{"__schema":{"types":[{"name":"User"}]}}}')
            if "{ users" in body and "cookie" not in h:
                return _resp(200, '{"data":{"users":[{"__typename":"User"}]}}')
            if "setProfile" in body and "cookie" not in h:
                return _resp(200, '{"data":{"setProfile":{"ok":true}}}')
            return _resp(403, '{"errors":[{"message":"forbidden"}]}')

        def get(self, url, **kw):
            return _resp(403, '{"error":"denied"}')

        def close(self):
            pass

    monkeypatch.setattr(ga, "SafeClient", SchemaGqlClient)
    monkeypatch.setattr(rep, "SafeClient", lambda _c: SimpleNamespace(
        request=lambda *a, **k: _resp(200, '{"data":{"setProfile":{"owner":"alice@example.com","ok":true}}}'),
        close=lambda: None,
    ))
    store = FakeStore({
        "A": [FlowRecord("A", "POST", f"{BASE}/graphql", "127.0.0.1", "/graphql",
                         req_headers={"Cookie": "sid=sessA"},
                         req_body='{"query":"mutation { setProfile(name:\\"alice\\") { ok } }"}',
                         status=200, resp_body='{"data":{"setProfile":{"ok":true}}}')],
        "B": [FlowRecord("B", "GET", f"{BASE}/me", "127.0.0.1", "/me",
                         req_headers={"Cookie": "sid=sessB"}, status=200, resp_body='{"email":"bob@example.com"}')],
    })
    ids_map = {
        "A": Identity("A", email="alice@example.com", cookies={"sid": "sessA"}),
        "B": Identity("B", email="bob@example.com", cookies={"sid": "sessB"}),
    }
    out = ga.run(_ci(ctx, store, {"active": True}, identities=ids_map))
    fids = {f.id for f in out}
    assert {
        "graphql_sensitive_mutations_exposed",
        "graphql_unauth_sensitive_query",
        "graphql_unauth_operation_access",
        "graphql_mutation_bola_idor",
    } <= fids


def test_webauthn_active_and_pwreset_form_hpp_and_command_correlator(ctx, monkeypatch):
    from checks.detectors import command_surface as csmod
    from checks.detectors import password_reset as prmod
    from checks.detectors import webauthn_checks as wamod
    from agent import deep_thinker

    # 1) WebAuthn active
    auth_uv1 = base64.urlsafe_b64encode(b"\x00" * 32 + b"\x05" + b"\x00\x00\x00\x01").rstrip(b"=").decode()

    class WebAuthnClient:
        def __init__(self, _ctx):
            pass

        def post(self, url, content=b"", **kw):
            obj = json.loads(content.decode())
            if obj["response"]["signature"] == "AAAA":
                return _resp(401, '{"error":"bad sig"}')
            if obj.get("email") == "bob@example.com":
                return _resp(200, '{"session":"bob_takeover"}')
            return _resp(200, '{"session":"replayed_or_uv0"}')

        def close(self):
            pass

    monkeypatch.setattr(wamod, "SafeClient", WebAuthnClient)
    wa_store = FakeStore({
        "A": [FlowRecord("A", "POST", f"{BASE}/webauthn/assertion", "127.0.0.1", "/webauthn/assertion",
                         req_headers={"Content-Type": "application/json"},
                         req_body=json.dumps({"email": "alice@example.com", "response": {"signature": "VALID", "authenticatorData": auth_uv1}}),
                         status=200)],
        "B": [],
    })
    ids_map = {"A": Identity("A", email="alice@example.com"), "B": Identity("B", email="bob@example.com")}
    wa_out = wamod.run(_ci(ctx, wa_store, {"detector_fn": "active", "active": True}, identities=ids_map))
    wa_ids = {f.id for f in wa_out}
    assert {"webauthn_assertion_replay_accepted", "webauthn_signature_or_uv_bypass", "webauthn_cross_user_binding_bypass"} <= wa_ids

    # 2) Password reset form HPP
    class FormResetClient:
        def __init__(self, _ctx):
            pass

        def request(self, method, url, content=b"", **kw):
            body = (content or b"").decode()
            if "email=12345" in body:
                return _resp(422, '{"error":"invalid email"}')
            if "ar-cc-" in unquote(body):
                return _resp(200, '{"sent":true}')
            return _resp(200, '{"sent":true}')

        def close(self):
            pass

    monkeypatch.setattr(prmod, "SafeClient", FormResetClient)
    pr_store = FakeStore({
        "A": [FlowRecord("A", "POST", f"{BASE}/forgot-password", "127.0.0.1", "/forgot-password",
                         req_body="email=alice@example.com", status=200)],
        "B": [],
    })
    pr_out = prmod.run(_ci(ctx, pr_store, {"detector_fn": "host_poison"}))
    assert any(f.id == "pwreset_multi_recipient_cc_poison" for f in pr_out)

    # 3) Passive command surface + compound correlator
    cmd_store = FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/ping?host=1.1.1.1&cmd=status", "127.0.0.1", "/ping",
                         status=500, resp_body="sh: 1: ping6: not found")],
        "B": [],
    })
    cmd_out = csmod.run(_ci(ctx, cmd_store, {"detector_fn": "passive"}))
    assert any(f.id == "command_subprocess_error_leak" for f in cmd_out)
    assert any(f.id == "command_execution_input_surface" and f.evidence.get("param") == "cmd" for f in cmd_out)

    chains = deep_thinker.synthesize_verified_chains([
        Finding(id="secrets_dotenv_exposed", title=".env leaked", category="secrets-exposure", severity="critical"),
        Finding(id="secrets_exposed_sourcemap", title=".map leaked", category="secrets-exposure", severity="medium"),
        Finding(id="crlf_header_injection_confirmed", title="CRLF", category="crlf-injection", severity="high"),
        Finding(id="session_cookie_flags", title="Broad domain", category="session", severity="medium"),
        Finding(id="subdomain_takeover_confirmed", title="Takeover", category="subdomain-takeover", severity="high",
                evidence={"shared_parent_cookie_domains": ["app.example"]}),
        Finding(id="ssrf_oob_confirmed", title="SSRF", category="ssrf", severity="high"),
        Finding(id="sqli_second_order_confirmed", title="2nd SQLi", category="injection-sqli-nosqli", severity="critical"),
        Finding(id="idor", title="IDOR", category="access-control", severity="high"),
        Finding(id="jwt_alg_none", title="JWT", category="jwt", severity="critical"),
    ])
    cids = {c.id for c in chains}
    assert {
        "chain_leaked_secret_token_forgery",
        "chain_crlf_session_cache_escalation",
        "chain_takeover_cookie_session_hijack",
        "chain_sourcemap_hidden_api_escalation",
        "chain_ssrf_cloud_asset_pivot",
        "chain_stored_exec_or_upload_takeover",
    } <= cids

