"""Regression tests for shared checks/common.py and upgraded web-cache-poisoning engine."""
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


def test_passive_cdn_override_vary_cors_and_unkeyed_header_reflection(ctx):
    from checks.detectors import cache_poisoning

    store = FakeStore({
        "A": [
            FlowRecord(
                "A", "GET", f"{BASE}/api/account", "127.0.0.1", "/api/account",
                req_headers={"Authorization": "Bearer tokA", "Origin": "https://app.test"},
                status=200,
                resp_headers={
                    "Cache-Control": "private, no-store",
                    "CDN-Cache-Control": "public, s-maxage=300",
                    "Access-Control-Allow-Origin": "https://app.test",
                },
                resp_body='{"user":"alice"}',
            ),
            FlowRecord(
                "A", "GET", f"{BASE}/home", "127.0.0.1", "/home",
                req_headers={"X-Host": "custom.cdn.test"},
                status=200,
                resp_headers={"X-Cache": "MISS"},
                resp_body='<script src="https://custom.cdn.test/a.js"></script>',
            ),
        ],
        "B": [],
    })
    out = cache_poisoning.run(_ci(ctx, store, {"detector_fn": "passive"}))
    ids = {f.id for f in out}
    assert "cache_cdn_private_override" in ids
    assert "cache_missing_vary_origin" in ids
    assert "cache_unkeyed_header_surface" in ids


def test_active_wcd_delimiter_matrix_cors_cloaking_fat_get_and_fp_suppression(ctx, monkeypatch):
    from checks.detectors import cache_poisoning
    import checks.detectors.cache_poisoning as cpmod

    class AdvCacheClient:
        def __init__(self, _ctx):
            self.cache: dict[str, tuple[int, str, dict[str, str]]] = {}

        def get(self, url, **kw):
            hdrs = {k.lower(): v for k, v in (kw.get("headers") or {}).items()}
            body_bytes = kw.get("content") or b""

            # 1) WCD via static prefix normalization (/static/..%2fapi/secret)
            if "/static/..%2fapi/secret" in url:
                if "authorization" in hdrs:
                    b = '{"secret":"alice_private_key"}'
                    self.cache[url] = (200, b, {"X-Cache": "MISS"})
                    return _resp(200, b, {"X-Cache": "MISS"})
                if url in self.cache:
                    st, b, _ = self.cache[url]
                    return _resp(st, b, {"X-Cache": "HIT"})
                return _resp(401, '{"error":"unauth"}')

            # 2) Global catch-all SPA shell on /spa (NO User A markers, NO cache hit) -> must NOT trigger WCD FP!
            if "spa" in url or "__ar_wcd_ctrl_9x__" in url:
                return _resp(200, "<html><body>Generic Public SPA Shell Index Page</body></html>")

            # 3) CORS Cache Poisoning
            if hdrs.get("origin") == "https://evil.ar7k9z.example":
                h = {"Access-Control-Allow-Origin": "https://evil.ar7k9z.example"}
                self.cache[url] = (200, '{"ok":true}', h)
                return _resp(200, '{"ok":true}', h)
            if url in self.cache:
                st, b, h = self.cache[url]
                return _resp(st, b, h)

            # 4) Scheme downgrade / URL override
            if hdrs.get("x-forwarded-scheme") == "http":
                self.cache[url] = (302, "", {"Location": "https://127.0.0.1/home"})
                return _resp(302, "", {"Location": "https://127.0.0.1/home"})
            if hdrs.get("x-original-url") == "/__ar_poison_404__":
                self.cache[url] = (404, "not found", {})
                return _resp(404, "not found", {})

            # 5) Parameter cloaking (;callback=ar7k9z cached under clean URL without ;)
            if ";callback=ar7k9z" in url:
                clean_key = url.split(";callback=ar7k9z")[0]
                self.cache[clean_key] = (200, "ar7k9z({ok:1})", {})
                return _resp(200, "ar7k9z({ok:1})", {})

            # 6) Fat GET body override
            if b"q=ar7k9z" in body_bytes:
                self.cache[url] = (200, "Results: ar7k9z", {})
                return _resp(200, "Results: ar7k9z", {})

            return _resp(200, "<html><body>Normal baseline response body here</body></html>")

        def close(self):
            pass

    monkeypatch.setattr(cpmod, "SafeClient", AdvCacheClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/api/secret", "127.0.0.1", "/api/secret",
                       req_headers={"Authorization": "Bearer tokA"}, status=200),
            FlowRecord("A", "GET", f"{BASE}/spa", "127.0.0.1", "/spa",
                       req_headers={"Cookie": "s=1"}, status=200),
            FlowRecord("A", "GET", f"{BASE}/items?q=1", "127.0.0.1", "/items", status=200),
        ],
        "B": [],
    })
    out = cache_poisoning.run(_ci(ctx, store, {"detector_fn": "active"}))
    fids = {f.id for f in out}
    assert "web_cache_deception" in fids
    assert not any(f.id == "web_cache_deception" and f.endpoint == "/spa" for f in out)
    assert "cache_poisoning_cors" in fids
    assert "cache_poisoning_proto_redirect" in fids
    assert "cache_poisoning_url_override" in fids
    assert "cache_poisoning_param_cloaking" in fids
    assert "cache_poisoning_fat_get" in fids
