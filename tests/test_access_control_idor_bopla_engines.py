"""Regression tests for upgraded IDOR, API Auth Bypass, BOPLA, Mass Assignment, and PrivEsc engines."""
from __future__ import annotations

import json
from types import SimpleNamespace

from checks.base import CheckInput
from core.models import Endpoint, FlowRecord, Identity
from parser.identity import learn
from parser.oauth_flow import parse as parse_oauth
from tests.conftest import BASE, FakeStore


def _ci(ctx, store, sig=None, endpoints=None, identities=None):
    oa = parse_oauth(store, "A")
    ob = parse_oauth(store, "B")
    ids = identities if identities is not None else learn(store)
    return CheckInput(ctx, store, oa, ob, ids, endpoints or [], sig or {}, BASE)


def _resp(status=200, text="", headers=None):
    return SimpleNamespace(status_code=status, text=text, headers=headers or {})


def test_idor_structural_id_bypasses_and_public_catalog_fp_suppression(ctx, monkeypatch):
    from checks.detectors import idor_ato
    import engine.replay as rep
    import checks.detectors.idor_ato as idmod

    def fake_replay(_ctx, fr, as_identity=None, **kw):
        tok = (as_identity.cookies or {}).get("sid", "") if as_identity else ""
        if "/api/v2/orders/98765" in fr.url:
            return _resp(200, '{"order_id":98765,"owner":"alice@example.com","total":120}')
        if "/api/v2/orders/22222" in fr.url and tok == "B":
            return _resp(200, '{"order_id":22222,"owner":"bob@example.com","total":40}')
        if "/api/catalog/100" in fr.url:
            return _resp(200, '{"item":"public-book","price":15}')
        if "/api/doc" in fr.url or "/api/v2/invoices" in fr.url:
            if tok == "A":
                return _resp(200, '{"owner":"alice@example.com","doc":"secret"}')
            return _resp(403, '{"error":"forbidden"}')
        return _resp(404, "not found")

    class BypassClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            if "/api/doc?id=202&id=101" in url:
                return _resp(200, '{"doc":"alice_secret","owner":"alice@example.com"}')
            if "/api/v1/invoices/50" in url:
                return _resp(200, '{"invoice":50,"owner":"alice@example.com"}')
            return _resp(403, '{"error":"forbidden"}')

        def close(self):
            pass

    monkeypatch.setattr(idor_ato, "replay", fake_replay)
    monkeypatch.setattr(rep, "replay", fake_replay)
    monkeypatch.setattr(idmod, "SafeClient", BypassClient)

    store = FakeStore({
        "A": [
            FlowRecord(
                "A", "GET", f"{BASE}/api/v2/orders/98765", "127.0.0.1", "/api/v2/orders/98765",
                status=200, resp_body='{"order_id":98765,"owner":"alice@example.com"}',
            ),
            FlowRecord(
                "A", "GET", f"{BASE}/api/catalog/100", "127.0.0.1", "/api/catalog/100",
                status=200, resp_body='{"item":"public-book","owner":"alice@example.com"}',
            ),
            FlowRecord(
                "A", "GET", f"{BASE}/api/doc?id=101", "127.0.0.1", "/api/doc?id=101",
                status=200, resp_body='{"doc":"alice_secret","owner":"alice@example.com"}',
            ),
            FlowRecord(
                "A", "GET", f"{BASE}/api/v2/invoices/50", "127.0.0.1", "/api/v2/invoices/50",
                status=200, resp_body='{"invoice":50,"owner":"alice@example.com"}',
            ),
        ],
        "B": [
            FlowRecord(
                "B", "GET", f"{BASE}/api/v2/orders/22222", "127.0.0.1", "/api/v2/orders/22222",
                status=200, resp_body='{"order_id":22222,"owner":"bob@example.com"}',
            ),
            FlowRecord(
                "B", "GET", f"{BASE}/api/catalog/100", "127.0.0.1", "/api/catalog/100",
                status=200, resp_body='{"item":"public-book","price":15}',
            ),
        ],
    })
    ids_map = {
        "A": Identity(user="A", email="alice@example.com", cookies={"sid": "A"}),
        "B": Identity(user="B", email="bob@example.com", cookies={"sid": "B"}, user_id="202"),
    }
    out = idor_ato.run(_ci(ctx, store, {"id": "idor_ato"}, identities=ids_map))
    by_ep = {(f.endpoint.split("?")[0], f.id) for f in out}

    assert ("/api/v2/orders/98765", "idor_ato") in by_ep
    assert ("/api/doc", "idor_hpp_bypass") in by_ep
    assert ("/api/v2/invoices/50", "idor_version_or_suffix_bypass") in by_ep
    # Catalog returns identical A-own and B-own without markers -> zero false positive!
    assert not any(f.endpoint.startswith("/api/catalog") for f in out)


def test_api_auth_bypass_recon_forced_browsing_trailing_space_and_forwarded(ctx, monkeypatch):
    from checks.detectors import api_auth_bypass
    import checks.detectors.api_auth_bypass as ab

    class ReconBypassClient:
        def __init__(self, _ctx):
            pass

        def request(self, method, url, headers=None, **kw):
            h = {k.lower(): v for k, v in (headers or {}).items()}
            if "/internal/audit" in url:
                return _resp(200, '{"audit_events":["login"]}')
            if url.endswith("/secret%20"):
                return _resp(200, '{"secret":true}')
            if "/fwd_gate" in url and h.get("forwarded") == "for=127.0.0.1":
                return _resp(200, '{"gate":"open"}')
            return _resp(403, '{"error":"forbidden"}')

        def get(self, url, **kw):
            return _resp(403, '{"error":"forbidden"}')

        def close(self):
            pass

    monkeypatch.setattr(ab, "SafeClient", ReconBypassClient)
    recon_ep = Endpoint(
        method="GET", url_template="/internal/audit", source="robots",
        tags=["admin"], priority=60, seen_values={"example": f"{BASE}/internal/audit"},
    )
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/secret", "127.0.0.1", "/secret", status=403),
            FlowRecord("A", "GET", f"{BASE}/fwd_gate", "127.0.0.1", "/fwd_gate", status=403),
        ],
        "B": [],
    })
    out = api_auth_bypass.run(_ci(ctx, store, {"active": True}, endpoints=[recon_ep]))
    by_ep = {(f.endpoint, f.id) for f in out}

    assert ("/internal/audit", "api_unauth_admin") in by_ep
    assert ("/secret", "api_path_normalization_bypass") in by_ep
    assert ("/fwd_gate", "api_ip_header_bypass") in by_ep


def test_bopla_mass_assignment_and_priv_esc_upgrades(ctx):
    from checks.detectors import bopla, mass_assignment, priv_esc

    recon_ep_update = Endpoint(
        method="PATCH", url_template="/api/v2/profile", source="openapi",
        body_params=["display_name", "role"], tags=["state_change"], priority=50,
    )
    recon_ep_admin = Endpoint(
        method="GET", url_template="/actuator/env", source="robots",
        tags=["admin"], status=200, priority=70,
    )

    store = FakeStore({
        "A": [
            # Login response returning refresh_token should NOT false-positive as BOPLA
            FlowRecord("A", "POST", f"{BASE}/api/login", "127.0.0.1", "/api/login",
                       status=200, resp_body='{"access_token":"a","refresh_token":"r1"}'),
            # Masked api_key should NOT trigger, while collection multi-user PII/roles SHOULD trigger
            FlowRecord("A", "GET", f"{BASE}/api/users", "127.0.0.1", "/api/users",
                       status=200,
                       resp_body='{"api_key":"****abcd","items":[{"email":"a@e.com","role":"admin"},{"email":"b@e.com","role":"user"}]}'),
            # Profile GET + POST model schema correlation
            FlowRecord("A", "GET", f"{BASE}/api/profile", "127.0.0.1", "/api/profile",
                       status=200, resp_body='{"name":"alice","role":"user","plan":"free"}'),
            FlowRecord("A", "POST", f"{BASE}/api/profile", "127.0.0.1", "/api/profile",
                       req_body='{"name":"alice"}', status=200),
            # Account PATCH directly accepting privileged field
            FlowRecord("A", "PATCH", f"{BASE}/api/account", "127.0.0.1", "/api/account",
                       req_body='{"is_admin":true}', status=200),
            # Admin route + client-side role parameter
            FlowRecord("A", "GET", f"{BASE}/admin/users?is_admin=false", "127.0.0.1", "/admin/users?is_admin=false", status=200),
        ],
        "B": [
            # User B capture ALSO succeeded on /admin/users!
            FlowRecord("B", "GET", f"{BASE}/admin/users", "127.0.0.1", "/admin/users",
                       status=200, resp_body='{"users":["alice","bob"]}'),
        ],
    })
    ci = _ci(ctx, store, {}, endpoints=[recon_ep_update, recon_ep_admin])

    bopla_out = bopla.run(ci)
    assert not any(f.endpoint == "/api/login" for f in bopla_out)
    assert not any(f.id == "bopla_excessive_data_exposure" for f in bopla_out)
    assert any(f.id == "bopla_collection_pii_exposure" and f.endpoint == "/api/users" for f in bopla_out)

    mass_out = mass_assignment.run(ci)
    assert any(f.endpoint == "/api/profile" and "role" in f.evidence.get("observed_model_fields", []) for f in mass_out)
    assert any(f.id == "mass_assignment_privileged_field_accepted" and f.severity == "high" for f in mass_out)
    assert any(f.endpoint == "/api/v2/profile" and "role" in f.evidence.get("privileged_in_spec", []) for f in mass_out)

    priv_out = priv_esc.run(ci)
    priv_ids = {(f.endpoint.split("?")[0], f.id) for f in priv_out}
    assert ("/admin/users", "priv_esc_role_param_surface") in priv_ids
    assert ("/admin/users", "priv_esc_ab_admin_accessible") in priv_ids
    assert ("/actuator/env", "priv_esc_recon_admin_surface") in priv_ids



def test_idor_relay_global_id_forging_json_wrap_graphql_batch_and_content_type(ctx, monkeypatch):
    import base64
    from checks.detectors import idor_ato
    import checks.detectors.idor_ato as idmod
    import engine.replay as rep

    b_relay = base64.b64encode(b"Profile:202").decode()
    a_relay = base64.b64encode(b"Profile:101").decode()

    def fake_replay(_ctx, fr, as_identity=None, **kw):
        tok = (as_identity.cookies or {}).get("sid", "") if as_identity else ""
        if "/api/profiles/by-node" in fr.url and tok == "B":
            return _resp(200, '{"profile":"bob@example.com"}')
        if "/api/orders/lookup" in fr.url:
            return _resp(200, '{"order_id":98765,"owner":"alice@example.com"}') if tok == "A" else _resp(403, '{"error":"forbidden"}')
        if "/graphql" in fr.url:
            return _resp(200, '{"data":{"doc":{"owner":"alice@example.com"}}}') if tok == "A" else _resp(403, '{"error":"blocked"}')
        if "/api/login" in fr.url:
            raise AssertionError("unsafe auth POST must not be replayed")
        return _resp(404, "not found")

    class AdvClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            if f"/api/profiles/by-node/{a_relay}" in url:
                return _resp(200, '{"profile":"alice@example.com","id":101}')
            return _resp(403, '{"error":"forbidden"}')

        def request(self, method, url, headers=None, data=None, json=None, **kw):
            if "/api/orders/lookup" in url and isinstance(json, dict) and json.get("order_id") == ["202", 98765]:
                return _resp(200, '{"order_id":98765,"owner":"alice@example.com"}')
            if "/graphql" in url and isinstance(json, list) and len(json) == 1 and "query" in json[0]:
                return _resp(200, '{"data":{"doc":{"owner":"alice@example.com"}}}')
            if "/api/export/lookup" in url and (headers or {}).get("Content-Type") == "text/plain":
                return _resp(200, '{"export":"secret","owner":"alice@example.com"}')
            return _resp(403, '{"error":"forbidden"}')

        def close(self):
            pass

    monkeypatch.setattr(idor_ato, "replay", fake_replay)
    monkeypatch.setattr(rep, "replay", fake_replay)
    monkeypatch.setattr(idmod, "SafeClient", AdvClient)

    store = FakeStore({
        "A": [
            FlowRecord(
                "A", "POST", f"{BASE}/api/orders/lookup", "127.0.0.1", "/api/orders/lookup",
                req_body='{"order_id":98765}', status=200,
                resp_body='{"order_id":98765,"owner":"alice@example.com"}',
            ),
            FlowRecord(
                "A", "POST", f"{BASE}/graphql", "127.0.0.1", "/graphql",
                req_body='{"query":"query($id:ID!){doc(id:$id){owner}}","variables":{"id":"101"}}',
                status=200, resp_body='{"data":{"doc":{"owner":"alice@example.com"}}}',
            ),
            # Destructive/auth POST with ID-looking field must NEVER be replayed
            FlowRecord(
                "A", "POST", f"{BASE}/api/login", "127.0.0.1", "/api/login",
                req_body='{"account_id":"101"}', status=200,
                resp_body='{"email":"alice@example.com","account_id":"101"}',
            ),
        ],
        "B": [
            FlowRecord(
                "B", "GET", f"{BASE}/api/profiles/by-node/{b_relay}", "127.0.0.1", f"/api/profiles/by-node/{b_relay}",
                status=200, resp_body='{"profile":"bob@example.com"}',
            ),
        ],
    })
    ids_map = {
        "A": Identity(user="A", email="alice@example.com", user_id="101", cookies={"sid": "A"}),
        "B": Identity(user="B", email="bob@example.com", user_id="202", cookies={"sid": "B"}),
    }
    out = idor_ato.run(_ci(ctx, store, {"id": "idor_ato"}, identities=ids_map))
    by_ep = {(f.endpoint.split("?")[0], f.id) for f in out}

    assert ("/api/orders/lookup", "idor_json_wrap_or_type_bypass") in by_ep
    assert ("/graphql", "idor_graphql_batch_bypass") in by_ep
    assert (f"/api/profiles/by-node/{b_relay}", "idor_relay_global_id_bypass") in by_ep
    assert not any(f.endpoint == "/api/login" for f in out)


def test_idor_existence_oracle_uuidv1_objectid_predictability_and_recon_template(ctx, monkeypatch):
    from checks.detectors import idor_ato
    import checks.detectors.idor_ato as idmod
    import engine.replay as rep

    uuid_v1 = "550e8400-e29b-11d4-a716-446655440000"
    obj_id = "65f1a2b3c4d5e6f708192a3b"  # 2024-03-13 ObjectId

    def fake_replay(_ctx, fr, as_identity=None, **kw):
        tok = (as_identity.cookies or {}).get("sid", "") if as_identity else ""
        if uuid_v1 in fr.url:
            return _resp(200, '{"owner":"alice@example.com"}') if tok == "A" else _resp(403, '{"error":"forbidden"}')
        if obj_id in fr.url:
            return _resp(200, '{"owner":"alice@example.com"}') if tok == "A" else _resp(403, '{"error":"forbidden"}')
        if "/api/reports/users/101" in fr.url:
            return _resp(200, '{"report":"tax-2025","owner":"alice@example.com"}')
        if "/api/reports/users/202" in fr.url:
            return _resp(200, '{"report":"tax-2025","owner":"bob@example.com"}')
        return _resp(404, "not found")

    class OracleClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, headers=None, **kw):
            h = {k.lower(): v for k, v in (headers or {}).items()}
            if uuid_v1 in url and h.get("x-tenant-id") == "101":
                return _resp(200, '{"owner":"alice@example.com"}')
            if "00000000-0000-4000-8000-000000000000" in url:
                return _resp(404, '{"error":"not found"}')
            if "000000000000000000000000" in url:
                return _resp(404, '{"error":"not found"}')
            return _resp(403, '{"error":"forbidden"}')

        def close(self):
            pass

    monkeypatch.setattr(idor_ato, "replay", fake_replay)
    monkeypatch.setattr(rep, "replay", fake_replay)
    monkeypatch.setattr(idmod, "SafeClient", OracleClient)

    recon_ep = Endpoint(
        method="GET",
        url_template="/api/reports/users/{user_id}",
        source="openapi",
        tags=["idor"],
    )
    store = FakeStore({
        "A": [
            FlowRecord(
                "A", "GET", f"{BASE}/api/vault/{obj_id}", "127.0.0.1", f"/api/vault/{obj_id}",
                status=200, resp_body='{"owner":"alice@example.com","secret":1}',
            ),
            FlowRecord(
                "A", "GET", f"{BASE}/api/keys/{uuid_v1}", "127.0.0.1", f"/api/keys/{uuid_v1}",
                status=200, resp_body='{"owner":"alice@example.com"}',
            ),
        ],
        "B": [
            FlowRecord(
                "B", "GET", f"{BASE}/api/reports/users/202", "127.0.0.1", "/api/reports/users/202",
                status=200, resp_body='{"owner":"bob@example.com"}',
            ),
        ],
    })
    ids_map = {
        "A": Identity(user="A", email="alice@example.com", user_id="101", cookies={"sid": "A"}),
        "B": Identity(user="B", email="bob@example.com", user_id="202", cookies={"sid": "B"}),
    }
    out = idor_ato.run(_ci(ctx, store, {"id": "idor_ato"}, endpoints=[recon_ep], identities=ids_map))
    by_ep = {(f.endpoint.split("?")[0], f.id) for f in out}

    assert (f"/api/keys/{uuid_v1}", "idor_identity_header_bypass") in by_ep
    assert (f"/api/vault/{obj_id}", "idor_existence_oracle") in by_ep
    assert ("/api/reports/users/101", "idor_ato") in by_ep

    # Also verify predictability audit fires when oracle check did not supersede (401 direct block)
    class Strict401Client(OracleClient):
        def get(self, url, headers=None, **kw):
            return _resp(401, '{"error":"unauthorized"}')

    monkeypatch.setattr(idmod, "SafeClient", Strict401Client)
    store2 = FakeStore({
        "A": [
            FlowRecord(
                "A", "GET", f"{BASE}/api/vault/{obj_id}", "127.0.0.1", f"/api/vault/{obj_id}",
                status=200, resp_body='{"owner":"alice@example.com"}',
            ),
        ],
        "B": [],
    })
    monkeypatch.setattr(idor_ato, "replay", lambda _c, fr, as_identity=None, **kw: _resp(401, "unauth") if as_identity and as_identity.user == "B" else _resp(200, '{"owner":"alice@example.com"}'))
    monkeypatch.setattr(rep, "replay", idor_ato.replay)
    out2 = idor_ato.run(_ci(ctx, store2, {"id": "idor_ato"}, identities=ids_map))
    assert any(f.id == "idor_predictable_object_id" and f.evidence["predictable_ids"][0]["id_type"] == "mongodb_objectid" for f in out2)
