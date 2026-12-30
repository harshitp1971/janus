"""Regression tests for upgraded SSRF, Race Conditions, Subdomain Takeover, and GraphQL engines."""
from __future__ import annotations

import json
import os
from types import SimpleNamespace
from urllib.parse import parse_qs, unquote, urlparse

from checks.base import CheckInput
from core.models import Endpoint, FlowRecord, Identity
from core.oob import OOBManager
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


def test_ssrf_passive_nested_json_recon_and_active_post_userinfo_rfc2606(ctx, monkeypatch):
    from checks.detectors import ssrf_surface
    import checks.detectors.ssrf_surface as ssmod

    recon_ep = Endpoint(
        method="GET",
        url_template="/api/recon_unfurl",
        source="openapi",
        query_params=["target_url"],
        tags=["ssrf"],
        priority=60,
        seen_values={"example": f"{BASE}/api/recon_unfurl"},
    )
    store = FakeStore({
        "A": [
            FlowRecord(
                "A", "POST", f"{BASE}/api/webhooks", "127.0.0.1", "/api/webhooks",
                req_headers={"Content-Type": "application/json"},
                req_body='{"config":{"callback_url":"https://trusted.hooks.example/ev"}}',
                status=200,
            ),
            FlowRecord(
                "A", "GET", f"{BASE}/api/diag_fetch?feed=https://feeds.example/rss",
                "127.0.0.1", "/api/diag_fetch?feed=https://feeds.example/rss", status=200,
            ),
        ],
        "B": [],
    })
    p_out = ssrf_surface.run(_ci(ctx, store, {"detector_fn": "passive"}, endpoints=[recon_ep]))
    assert any(f.endpoint == "/api/webhooks" and f.evidence.get("surface") == "json" for f in p_out)
    assert any(f.endpoint == "/api/recon_unfurl" and f.evidence.get("param") == "target_url" for f in p_out)

    oob = OOBManager()
    oob.bind_in_process_base("http://127.0.0.1:5999")
    ctx.oob = oob

    class SsrfLabClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            qs = parse_qs(urlparse(url).query)
            if "/api/diag_fetch" in url:
                feed = (qs.get("feed") or [""])[0]
                if "ar7k9z-nonexistent.invalid" in feed:
                    return _resp(502, "Error: getaddrinfo ENOTFOUND ar7k9z-nonexistent.invalid")
                # Pretend direct OOB blocked so it reaches .invalid check cleanly
                return _resp(403, '{"error":"host not allowlisted"}')
            return _resp(200, "ok")

        def post(self, url, content=b"", **kw):
            body = (content or b"").decode()
            if "/api/webhooks" in url:
                data = json.loads(body)
                cb = (data.get("config") or {}).get("callback_url", "")
                # Only triggers OOB when userinfo allowlist bypass keeps `trusted.hooks.example`
                if "trusted.hooks.example@" in cb:
                    oob.record_hit(cb, method="POST")
                    return _resp(200, '{"sent":true}')
                return _resp(400, '{"error":"invalid callback host"}')
            return _resp(200, "ok")

        def close(self):
            pass

    monkeypatch.setattr(ssmod, "SafeClient", SsrfLabClient)
    a_out = ssrf_surface.run(_ci(ctx, store, {"detector_fn": "active", "active": True}))
    fids = {(f.endpoint, f.id) for f in a_out}
    assert ("/api/webhooks", "ssrf_allowlist_parser_bypass_oob") in fids
    assert ("/api/diag_fetch", "ssrf_outbound_fetch_confirmed") in fids


def test_race_conditions_duplicate_ids_and_already_used_fp_suppression(ctx, monkeypatch):
    from checks.detectors import race_conditions
    import checks.detectors.race_conditions as rmod

    def fake_burst(_ctx, fr, **kw):
        if "/api/apply" in fr.url:
            return [_resp(201, f'{{"order_id":"ord-{i}"}}') for i in range(4)] + [_resp(409, '{"error":"limit"}')]
        if "/api/redeem" in fr.url:
            # First succeeds, remaining 4 return idempotent "already redeemed" -> NOT a race bug!
            return [_resp(200, '{"discount":10}')] + [_resp(200, '{"status":"already redeemed"}')] * 4
        return [_resp(200, "ok")] * 5

    monkeypatch.setattr(rmod, "race_burst", fake_burst)
    store = FakeStore({
        "A": [
            FlowRecord("A", "POST", f"{BASE}/api/apply", "127.0.0.1", "/api/apply",
                       req_body='{"promo":"SAVE20"}', status=200),
            FlowRecord("A", "POST", f"{BASE}/api/redeem", "127.0.0.1", "/api/redeem",
                       req_body='{"coupon":"ONCE1"}', status=200),
        ],
        "B": [],
    })
    p_out = race_conditions.run(_ci(ctx, store, {"detector_fn": "passive"}))
    assert any(f.id == "race_missing_idempotency_surface" and f.endpoint == "/api/apply" for f in p_out)

    a_out = race_conditions.run(_ci(ctx, store, {"active": True}))
    assert any(f.id == "race_condition_duplicate_creation" and f.endpoint == "/api/apply" for f in a_out)
    assert not any(f.endpoint == "/api/redeem" for f in a_out)


def test_subdomain_takeover_flyio_nxdomain_and_parent_cookie_escalation(ctx, monkeypatch):
    from checks.detectors import subdomain_takeover
    import checks.detectors.subdomain_takeover as stmod
    from core.scope import Scope

    ctx.scope = Scope(hosts=["127.0.0.1"], suffixes=[".example"], regexes=[])
    with open(os.path.join(ctx.run_dir, "dnsx.jsonl"), "w") as f:
        f.write(json.dumps({"host": "legacy.app.example", "cname": ["old.fly.dev"], "status_code": "NXDOMAIN"}) + "\n")

    store = FakeStore({
        "A": [
            FlowRecord(
                "A", "GET", "http://app.example/home", "app.example", "/home",
                status=200, resp_headers={"Set-Cookie": "sid=A; Domain=.app.example; Path=/"},
            ),
        ],
        "B": [],
    })
    p_out = subdomain_takeover.run(_ci(ctx, store, {"detector_fn": "passive"}))
    cand = next(f for f in p_out if f.id == "subdomain_dangling_cname_candidate")
    assert cand.severity == "high"
    assert cand.evidence["nxdomain_or_no_a"] is True

    monkeypatch.setattr(stmod, "SafeClient", lambda _c: SimpleNamespace(
        get=lambda u, **kw: (
            _resp(404, "Could not find app: no active machine", {"Fly-Request-Id": "req-1"})
            if "legacy.app.example" in u else _resp(200, "ok")
        ),
        close=lambda: None,
    ))
    a_out = subdomain_takeover.run(_ci(ctx, store, {"detector_fn": "active", "active": True}))
    hit = next(f for f in a_out if f.id == "subdomain_takeover_confirmed")
    assert hit.evidence["provider"] == "Fly.io"
    assert "app.example" in hit.evidence["shared_parent_cookie_domains"]


def test_graphql_introspection_bypass_suggestions_aliases_csrf_recon_and_bola(ctx, monkeypatch):
    from checks.detectors import graphql_auth
    import checks.detectors.graphql_auth as ga
    import engine.replay as rep

    # Seed attack_surface.json with recon-discovered graphql_ops
    with open(os.path.join(ctx.run_dir, "attack_surface.json"), "w") as fh:
        json.dump({"graphql_ops": [{"op_type": "query", "name": "GetOrder"}]}, fh)

    class HardenedGqlBypassClient:
        def __init__(self, _ctx):
            pass

        def post(self, url, headers=None, content=b"", **kw):
            h = {k.lower(): v for k, v in (headers or {}).items()}
            body = (content or b"").decode()
            if body.startswith("["):
                return _resp(400, '{"error":"array batching disabled"}')
            if "application/graphql" in h.get("content-type", "") and "__schema" in body and "/v2/" not in url:
                return _resp(200, '{"data":{"__schema":{"types":[{"name":"User"}]}}}')
            if "__typenam" in body and "__typename" not in body:
                return _resp(400, '{"errors":[{"message":"Cannot query field __typenam. Did you mean __typename?"}]}')
            if "a1:__typename" in body:
                return _resp(200, '{"data":{"a1":"Query","a2":"Query","a3":"Query"}}')
            return _resp(403, '{"error":"introspection disabled via JSON"}')

        def get(self, url, **kw):
            q = unquote(url)
            if "__typename" in q:
                return _resp(200, '{"data":{"__typename":"Query"}}')
            return _resp(403, '{"error":"denied"}')

        def close(self):
            pass

    monkeypatch.setattr(ga, "SafeClient", HardenedGqlBypassClient)
    monkeypatch.setattr(rep, "SafeClient", lambda _c: SimpleNamespace(
        request=lambda *a, **k: _resp(200, '{"data":{"order":{"owner":"alice@example.com"}}}'),
        close=lambda: None,
    ))

    store = FakeStore({
        "A": [
            FlowRecord(
                "A", "POST", f"{BASE}/graphql", "127.0.0.1", "/graphql",
                req_headers={"Cookie": "sid=sessA"},
                req_body='{"query":"{ order(id:1) { owner } }"}',
                status=200,
                resp_body='{"data":{"order":{"owner":"alice@example.com"}}}',
            ),
            FlowRecord(
                "A", "POST", f"{BASE}/v2/graphql", "127.0.0.1", "/v2/graphql",
                req_headers={"Cookie": "sid=sessA"},
                req_body='{"query":"{ __typename }"}',
                status=200,
            ),
        ],
        "B": [
            FlowRecord(
                "B", "GET", f"{BASE}/api/me", "127.0.0.1", "/api/me",
                req_headers={"Cookie": "sid=sessB"},
                status=200,
                resp_body='{"email":"bob@example.com"}',
            ),
        ],
    })
    ids_map = {
        "A": Identity(user="A", email="alice@example.com", cookies={"sid": "sessA"}),
        "B": Identity(user="B", email="bob@example.com", cookies={"sid": "sessB"}),
    }
    out = graphql_auth.run(_ci(ctx, store, {"active": True}, identities=ids_map))
    fids = {f.id for f in out}

    assert "graphql_introspection_bypass" in fids
    assert "graphql_field_suggestions" in fids
    assert "graphql_alias_batching" in fids
    assert "graphql_get_csrf_surface" in fids
    assert "graphql_bola_idor" in fids
