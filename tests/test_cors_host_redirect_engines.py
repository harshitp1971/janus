"""Regression tests for upgraded CORS/Headers, Host Header Injection, and Open Redirect engines."""
from __future__ import annotations

from types import SimpleNamespace

from checks.base import CheckInput
from core.models import FlowRecord
from parser.identity import learn
from parser.oauth_flow import parse as parse_oauth
from tests.conftest import BASE, FakeStore


def _ci(ctx, store, sig=None):
    oa = parse_oauth(store, "A")
    ob = parse_oauth(store, "B")
    ids = learn(store)
    return CheckInput(ctx, store, oa, ob, ids, [], sig or {}, BASE)


def _resp(status=200, text="", headers=None):
    return SimpleNamespace(status_code=status, text=text, headers=headers or {})


def test_cors_and_headers_passive_null_pna_vary_http_hsts_referrer(ctx):
    from checks.detectors import cors_headers

    store = FakeStore({
        "A": [
            FlowRecord(
                "A", "GET", "https://app.example/api/profile", "app.example", "/api/profile",
                req_headers={"Origin": "null", "Cookie": "sid=A"},
                status=200,
                resp_headers={
                    "Access-Control-Allow-Origin": "null",
                    "Access-Control-Allow-Credentials": "true",
                    "Access-Control-Allow-Private-Network": "true",
                },
            ),
            FlowRecord(
                "A", "GET", "https://app.example/api/legacy", "app.example", "/api/legacy",
                req_headers={"Origin": "http://legacy.example"},
                status=200,
                resp_headers={
                    "Access-Control-Allow-Origin": "http://legacy.example",
                    "Access-Control-Allow-Credentials": "true",
                    "Vary": "Origin",
                },
            ),
            FlowRecord(
                "A", "GET", "https://app.example/oauth/authorize?code=xyz123",
                "app.example", "/oauth/authorize?code=xyz123",
                status=200,
                resp_headers={
                    "Content-Type": "text/html",
                    "Referrer-Policy": "unsafe-url",
                    "Content-Security-Policy": "script-src 'self' 'unsafe-inline'",
                },
                resp_body="<html>Consent</html>",
            ),
            # Same-origin reflection should NOT fire cors_origin_reflected
            FlowRecord(
                "A", "GET", "https://app.example/api/self", "app.example", "/api/self",
                req_headers={"Origin": "https://app.example"},
                status=200,
                resp_headers={
                    "Access-Control-Allow-Origin": "https://app.example",
                    "Access-Control-Allow-Credentials": "true",
                    "Vary": "Origin",
                },
            ),
        ],
        "B": [],
    })
    out = cors_headers.run(_ci(ctx, store, {"detector_fn": "passive"}))
    fids = {f.id for f in out}
    assert "cors_null_origin_trusted" in fids
    assert "cors_private_network_exposed" in fids
    assert "cors_missing_vary_origin" in fids
    assert "cors_insecure_http_origin" in fids
    assert "weak_referrer_policy_sensitive_url" in fids
    assert "missing_hsts" in fids
    assert "clickjacking_auth_page" in fids
    assert "weak_csp" in fids
    assert not any(f.endpoint == "/api/self" and f.id == "cors_origin_reflected" for f in out)


def test_cors_active_regex_subdomain_http_downgrade_and_pna_preflight(ctx, monkeypatch):
    from checks.detectors import cors_headers
    import checks.detectors.cors_headers as chmod

    class CorsBypassClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, headers=None, **kw):
            orig = (headers or {}).get("Origin", "")
            if "/api/suffix" in url and orig.startswith("https://app.example."):
                return _resp(200, "{}", {"access-control-allow-origin": orig, "access-control-allow-credentials": "true"})
            if "/api/sub" in url and orig == "https://ar7k9z-sub.app.example":
                return _resp(200, "{}", {"access-control-allow-origin": orig, "access-control-allow-credentials": "true"})
            if "/api/downgrade" in url and orig == "http://app.example":
                return _resp(200, "{}", {"access-control-allow-origin": orig, "access-control-allow-credentials": "true"})
            return _resp(200, "{}", {})

        def options(self, url, headers=None, **kw):
            h = {k.lower(): v for k, v in (headers or {}).items()}
            if "/api/pna" in url and h.get("access-control-request-private-network") == "true":
                return _resp(204, "", {
                    "access-control-allow-origin": "*",
                    "access-control-allow-private-network": "true",
                })
            return _resp(204, "", {})

        def close(self):
            pass

    monkeypatch.setattr(chmod, "SafeClient", CorsBypassClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", "https://app.example/api/pna", "app.example", "/api/pna", status=200),
            FlowRecord("A", "GET", "https://app.example/api/suffix", "app.example", "/api/suffix", status=200),
            FlowRecord("A", "GET", "https://app.example/api/sub", "app.example", "/api/sub", status=200),
            FlowRecord("A", "GET", "https://app.example/api/downgrade", "app.example", "/api/downgrade", status=200),
        ],
        "B": [],
    })
    out = cors_headers.run(_ci(ctx, store, {"detector_fn": "active", "active": True}))
    fids = {f.id for f in out}
    assert "cors_origin_regex_bypass" in fids
    assert "cors_subdomain_wildcard_creds" in fids
    assert "cors_http_downgrade_trusted" in fids
    assert "cors_private_network_preflight_open" in fids


def test_host_header_forwarded_post_reset_parser_bypass_and_oob(ctx, monkeypatch):
    from checks.detectors import host_header
    import checks.detectors.host_header as hhmod

    class HostBypassClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, headers=None, **kw):
            h = headers or {}
            host_hdr = h.get("Host", "")
            if "/account" in url and ":@evil.ar7k9z.example" in host_hdr:
                return _resp(
                    200,
                    '<link rel="canonical" href="https://evil.ar7k9z.example/account">',
                    {"Cache-Control": "public, max-age=300"},
                )
            return _resp(200, "ok", {})

        def request(self, method, url, headers=None, **kw):
            h = headers or {}
            if "/forgot-password" in url and "evil.ar7k9z.example" in h.get("Forwarded", ""):
                return _resp(200, '<a href="https://evil.ar7k9z.example/reset?t=abc">Reset</a>', {})
            return _resp(200, "ok", {})

        def close(self):
            pass

    monkeypatch.setattr(hhmod, "SafeClient", HostBypassClient)
    ctx.oob = SimpleNamespace(
        active=True,
        generate_url=lambda tag: ("http://oob-1.interact.test/h", "tok1"),
        poll_token=lambda tok: [{"remote": "10.0.0.1"}] if tok == "tok1" else [],
    )
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", "https://app.example/account", "app.example", "/account", status=200),
            FlowRecord(
                "A", "POST", "https://app.example/forgot-password", "app.example", "/forgot-password",
                req_body="email=alice@app.example", status=200,
            ),
        ],
        "B": [],
    })
    out = host_header.run(_ci(ctx, store, {"active": True}))
    by_ep = {(f.endpoint, f.id): f for f in out}
    assert ("/account", "host_header_parser_bypass") in by_ep
    assert by_ep[("/account", "host_header_parser_bypass")].evidence["defense_profile"]["cache_poisoning_risk"] is True
    assert ("/forgot-password", "host_header_reflection") in by_ep
    assert by_ep[("/forgot-password", "host_header_reflection")].severity == "high"
    assert ("/account", "host_header_oob") in by_ep


def test_open_redirect_bypasses_client_side_post_and_fp_suppression(ctx, monkeypatch):
    from checks.detectors import open_redirect
    import checks.detectors.open_redirect as ored
    from urllib.parse import parse_qs, urlparse

    class RedirectClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            qs = parse_qs(urlparse(url).query)
            if "/redir_backslash" in url:
                dest = (qs.get("custom_dest") or [""])[0]
                if dest.startswith("/\\"):
                    return _resp(302, "", {"Location": dest})
                return _resp(200, "blocked")

            if "/safe_login_redirect" in url:
                nxt = (qs.get("next") or [""])[0]
                # Mirrors next inside same-origin query string -> NOT open redirect
                return _resp(302, "", {"Location": f"/login?next={nxt}"})

            if "/spa_bounce" in url:
                to = (qs.get("to") or [""])[0]
                return _resp(200, f'<script>window.location.href = "{to}";</script>')

            return _resp(200, "ok")

        def post(self, url, content=b"", **kw):
            body = (content or b"").decode()
            if "/login" in url and "next=https%3A%2F%2Fevil.example%2Far" in body:
                return _resp(302, "", {"Location": "https://evil.example/ar"})
            return _resp(200, "ok")

        def close(self):
            pass

    monkeypatch.setattr(ored, "SafeClient", RedirectClient)
    store = FakeStore({
        "A": [
            FlowRecord(
                "A", "GET", f"{BASE}/redir_backslash?custom_dest=/home", "127.0.0.1", "/redir_backslash?custom_dest=/home",
                status=302, resp_headers={"Location": "/home"},
            ),
            FlowRecord(
                "A", "GET", f"{BASE}/safe_login_redirect?next=/dash", "127.0.0.1", "/safe_login_redirect?next=/dash",
                status=302, resp_headers={"Location": "/login?next=/dash"},
            ),
            FlowRecord(
                "A", "GET", f"{BASE}/spa_bounce?to=/home", "127.0.0.1", "/spa_bounce?to=/home",
                status=200,
            ),
            FlowRecord(
                "A", "POST", f"{BASE}/login", "127.0.0.1", "/login",
                req_headers={"Content-Type": "application/x-www-form-urlencoded"},
                req_body="user=alice&next=/home", status=200,
            ),
        ],
        "B": [],
    })
    out = open_redirect.run(_ci(ctx, store, {"active": True}))
    by_ep = {(f.endpoint, f.id): f for f in out}
    assert ("/redir_backslash", "open_redirect") in by_ep
    assert ("/spa_bounce", "open_redirect_client_side") in by_ep
    assert ("/login", "open_redirect") in by_ep
    assert not any(f.endpoint == "/safe_login_redirect" for f in out)

