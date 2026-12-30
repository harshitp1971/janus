"""Regression tests for HackTricks Special HTTP Headers upgrades across detectors, yaml_probe, and agent."""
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


def test_api_auth_bypass_hop_by_hop_scheme_cdn_and_fp_control(ctx, monkeypatch):
    from checks.detectors import api_auth_bypass
    import checks.detectors.api_auth_bypass as mod

    class MockClient:
        def __init__(self, _ctx):
            pass

        def request(self, method, url, **kw):
            hdrs = {k.lower(): v for k, v in (kw.get("headers") or {}).items()}
            conn = hdrs.get("connection", "").lower()

            if url.endswith("/hbh-protected"):
                if "x-forwarded-for" in conn:
                    return _resp(200, '{"admin_secret":"hop_by_hop_pwned"}')
                return _resp(403, '{"error":"forbidden"}')

            if url.endswith("/hbh-close-quirk"):
                # Origin blindly returns 200 for any Connection: close -> must be suppressed by bogus control!
                if "close" in conn:
                    return _resp(200, '{"public":"ignored_header_list"}')
                return _resp(403, '{"error":"forbidden"}')

            if url.endswith("/tls-only"):
                if hdrs.get("front-end-https", "").lower() == "on":
                    return _resp(200, '{"tls_admin":"unlocked"}')
                return _resp(403, '{"error":"https_required"}')

            if url.endswith("/cdn-ip"):
                if hdrs.get("cf-connecting-ip") == "127.0.0.1":
                    return _resp(200, '{"internal_dashboard":"ok"}')
                return _resp(403, '{"error":"ip_denied"}')

            return _resp(403, '{"error":"denied"}')

        def get(self, url, **kw):
            return self.request("GET", url, **kw)

        def close(self):
            pass

    monkeypatch.setattr(mod, "SafeClient", MockClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/hbh-protected", "127.0.0.1", "/hbh-protected",
                       req_headers={"Authorization": "Bearer tokA"}, status=403, resp_body='{"error":"forbidden"}'),
            FlowRecord("A", "GET", f"{BASE}/hbh-close-quirk", "127.0.0.1", "/hbh-close-quirk",
                       req_headers={"Authorization": "Bearer tokA"}, status=403, resp_body='{"error":"forbidden"}'),
            FlowRecord("A", "GET", f"{BASE}/tls-only", "127.0.0.1", "/tls-only",
                       req_headers={"Authorization": "Bearer tokA"}, status=403, resp_body='{"error":"https_required"}'),
            FlowRecord("A", "GET", f"{BASE}/cdn-ip", "127.0.0.1", "/cdn-ip",
                       req_headers={"Authorization": "Bearer tokA"}, status=403, resp_body='{"error":"ip_denied"}'),
        ],
        "B": [],
    })
    out = api_auth_bypass.run(_ci(ctx, store))

    hbh_eps = [f.endpoint for f in out if f.id == "api_hop_by_hop_bypass"]
    assert "/hbh-protected" in hbh_eps
    assert "/hbh-close-quirk" not in hbh_eps

    assert any(f.id == "api_scheme_header_bypass" and f.endpoint == "/tls-only" for f in out)
    assert any(
        f.id == "api_ip_header_bypass" and f.endpoint == "/cdn-ip"
        and f.evidence.get("header") == "CF-Connecting-IP"
        for f in out
    )


def test_cache_poisoning_special_headers_hbh_and_range_cpdos(ctx, monkeypatch):
    from checks.detectors import cache_poisoning
    import checks.detectors.cache_poisoning as mod

    class StatefulCacheClient:
        def __init__(self, _ctx):
            self.cache: dict[str, tuple[int, str, dict[str, str]]] = {}

        def get(self, url, **kw):
            hdrs = {k.lower(): v for k, v in (kw.get("headers") or {}).items()}
            if url in self.cache:
                st, body, rh = self.cache[url]
                return _resp(st, body, rh)

            if "/hbh-cache" in url:
                conn = hdrs.get("connection", "").lower()
                if "x-forwarded-host" in conn:
                    res = (400, "Missing Host Context", {"X-Cache": "MISS"})
                    self.cache[url] = res
                    return _resp(*res)
                return _resp(200, "<html>Welcome to healthy page content</html>", {"X-Cache": "MISS"})

            if "/hbh-quirk" in url:
                conn = hdrs.get("connection", "").lower()
                if "close" in conn:
                    res = (400, "Bad Close", {"X-Cache": "MISS"})
                    self.cache[url] = res
                    return _resp(*res)
                return _resp(200, "<html>Welcome to healthy page content</html>", {"X-Cache": "MISS"})

            if "/range-cache" in url:
                if hdrs.get("range", "").lower() == "bytes=0-0":
                    res = (206, "h", {"Content-Range": "bytes 0-0/100", "X-Cache": "MISS"})
                    self.cache[url] = res
                    return _resp(*res)
                return _resp(200, "<html>Full cacheable HTML page body</html>", {"X-Cache": "MISS"})

            if "/prefix-cache" in url:
                pfx = hdrs.get("x-forwarded-prefix", "")
                if pfx:
                    res = (200, f'<script src="{pfx}/app.js"></script>', {"X-Cache": "MISS"})
                    self.cache[url] = res
                    return _resp(*res)
                return _resp(200, '<script src="/app.js"></script>', {"X-Cache": "MISS"})

            if "/port-cache" in url:
                port = hdrs.get("x-forwarded-port", "")
                if port == "8080":
                    res = (200, '<link rel="canonical" href="https://app.test:8080/home">', {"X-Cache": "MISS"})
                    self.cache[url] = res
                    return _resp(*res)
                return _resp(200, '<link rel="canonical" href="https://app.test/home">', {"X-Cache": "MISS"})

            if "/feh-cache" in url:
                if hdrs.get("front-end-https", "").lower() == "off":
                    res = (302, "Redirect", {"Location": "https://app.test/feh-cache", "X-Cache": "MISS"})
                    self.cache[url] = res
                    return _resp(*res)
                return _resp(200, "<html>Front-End-Https active healthy page body</html>", {"X-Cache": "MISS"})

            return _resp(200, "ok")

        def post(self, url, **kw):
            return _resp(405, "Method Not Allowed")

        def close(self):
            pass

    monkeypatch.setattr(mod, "SafeClient", StatefulCacheClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/hbh-cache", "127.0.0.1", "/hbh-cache", status=200, resp_body="ok"),
            FlowRecord("A", "GET", f"{BASE}/hbh-quirk", "127.0.0.1", "/hbh-quirk", status=200, resp_body="ok"),
            FlowRecord("A", "GET", f"{BASE}/range-cache", "127.0.0.1", "/range-cache", status=200, resp_body="ok"),
            FlowRecord("A", "GET", f"{BASE}/prefix-cache", "127.0.0.1", "/prefix-cache", status=200, resp_body="ok"),
            FlowRecord("A", "GET", f"{BASE}/port-cache", "127.0.0.1", "/port-cache", status=200, resp_body="ok"),
            FlowRecord("A", "GET", f"{BASE}/feh-cache", "127.0.0.1", "/feh-cache", status=200, resp_body="ok"),
        ],
        "B": [],
    })
    out = cache_poisoning.run(_ci(ctx, store, {"detector_fn": "active"}))

    hbh_eps = [f.endpoint for f in out if f.id == "cpdos_hop_by_hop"]
    assert "/hbh-cache" in hbh_eps
    assert "/hbh-quirk" not in hbh_eps

    assert any(f.id == "cache_poisoning_range_cpdos" and f.endpoint == "/range-cache" for f in out)
    assert any(f.id == "cache_poisoning_prefix" and f.endpoint == "/prefix-cache" for f in out)
    assert any(f.id == "cache_poisoning_port_override" and f.endpoint == "/port-cache" for f in out)
    assert any(f.id == "cache_poisoning_frontend_https" and f.endpoint == "/feh-cache" for f in out)


def test_ssrf_x_wap_profile_oob_and_host_port_and_429_cdn_headers(ctx, monkeypatch):
    from checks.detectors import host_header, otp_mfa, ssrf_surface
    import checks.detectors.host_header as hhmod
    import checks.detectors.otp_mfa as otpmod
    import checks.detectors.ssrf_surface as ssrfmod

    # 1) X-WAP-Profile active OOB SSRF
    oob_hits: dict[str, list[dict]] = {}

    class FakeOOB:
        active = True

        def generate_url(self, tag=""):
            tok = f"tok_{tag}_1"
            return f"https://oob.test/{tok}", tok

        def poll_token(self, tok):
            return oob_hits.get(tok, [])

    class SsrfClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            hdrs = {k.lower(): v for k, v in (kw.get("headers") or {}).items()}
            wap = hdrs.get("x-wap-profile", "")
            if "oob.test/" in wap:
                tok = wap.rsplit("/", 1)[-1]
                oob_hits[tok] = [{"remote": "10.0.0.1"}]
            return _resp(200, "<html>home</html>")

        def post(self, url, **kw):
            return self.get(url, **kw)

        def close(self):
            pass

    monkeypatch.setattr(ssrfmod, "SafeClient", SsrfClient)
    ctx.oob = FakeOOB()
    store_ssrf = FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/device", "127.0.0.1", "/device", status=200, resp_body="ok")],
        "B": [],
    })
    ssrf_out = ssrf_surface.run(_ci(ctx, store_ssrf, {"detector_fn": "active"}))
    assert any(
        f.id == "ssrf_header_oob_confirmed"
        and f.evidence.get("param") == "X-WAP-Profile"
        for f in ssrf_out
    )

    # 2) X-Forwarded-Port injection inside host_header.py
    class HostPortClient:
        def __init__(self, _ctx):
            pass

        def request(self, method, url, **kw):
            hdrs = {k.lower(): v for k, v in (kw.get("headers") or {}).items()}
            xfp = hdrs.get("x-forwarded-port", "")
            if xfp:
                return _resp(200, f'<a href="https://app.test:{xfp}/home">link</a>')
            return _resp(200, '<a href="https://app.test/home">link</a>')

        def get(self, url, **kw):
            return self.request("GET", url, **kw)

        def close(self):
            pass

    monkeypatch.setattr(hhmod, "SafeClient", HostPortClient)
    monkeypatch.setattr(hhmod, "probe_ambiguous_raw_host", lambda *a, **k: [])
    hh_out = host_header.run(_ci(ctx, FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/home", "127.0.0.1", "/home", status=200, resp_body="home")],
        "B": [],
    }), {"detector_fn": "active"}))
    assert any(
        f.id == "host_header_parser_bypass"
        and f.evidence.get("header") == "X-Forwarded-Port"
        for f in hh_out
    )

    # 3) OTP 429 rate-limit bypass via Fastly-Client-IP
    class OtpClient:
        def __init__(self, _ctx):
            pass

        def post(self, url, **kw):
            hdrs = {k.lower(): v for k, v in (kw.get("headers") or {}).items()}
            if hdrs.get("fastly-client-ip") == "127.0.0.99":
                return _resp(200, '{"verified":false,"error":"invalid_code"}')
            return _resp(429, '{"error":"too_many_requests"}')

        def close(self):
            pass

    monkeypatch.setattr(otpmod, "SafeClient", OtpClient)
    store_otp = FakeStore({
        "A": [FlowRecord(
            "A", "POST", f"{BASE}/api/otp/verify", "127.0.0.1", "/api/otp/verify",
            req_headers={"Content-Type": "application/json"}, req_body='{"code":"000000"}',
            status=429, resp_body='{"error":"too_many_requests"}',
        )],
        "B": [],
    })
    otp_out = otp_mfa.run(_ci(ctx, store_otp, {"detector_fn": "active"}))
    assert any(
        f.id == "otp_ratelimit_xff_bypass"
        and f.evidence.get("bypass_header") == "Fastly-Client-IP"
        for f in otp_out
    )


def test_agent_cli_expert_deep_thinker_and_yaml_probe_connection_ctrl(ctx, monkeypatch):
    from agent import cli_expert, deep_thinker, strategy
    from engine import yaml_probe as ypmod

    c403 = cli_expert.build_403_commands("https://target.example/admin")
    assert "curl_hop_by_hop_xff" in c403
    assert "curl_cf_connecting_ip" in c403
    assert "curl_frontend_https" in c403

    ccache = cli_expert.build_cache_commands("https://target.example/profile")
    assert "curl_cpdos_hop_by_hop" in ccache
    assert "curl_cpdos_range_byte" in ccache
    assert "curl_xf_prefix" in ccache

    chost = cli_expert.build_host_header_commands("https://target.example/reset")
    assert "curl_x_forwarded_port" in chost
    assert "curl_x_forwarded_proto" in chost

    assert "hop_by_hop_connection_bypass" in strategy.METHOD_PROBE_MAP
    assert "scheme_ssl_port_header_bypass" in strategy.METHOD_PROBE_MAP
    assert "cdn_client_ip_headers_bypass" in strategy.METHOD_PROBE_MAP

    flows = [FlowRecord("A", "GET", f"{BASE}/admin", "127.0.0.1", "/admin", status=403)]
    specs = deep_thinker._compile_lens_hypotheses(flows, set())
    hyps = " | ".join(h for _l, _c, h, _s in specs)
    assert "Connection" in hyps and "CF-Connecting-IP" in hyps
    assert "X-Forwarded-Prefix" in hyps

    # yaml_probe _is_soft_404_control passes Connection: close, X-AR-Bogus-Ctrl-9x on Connection probes
    ctrl_seen: list[dict[str, str]] = []
    client = SimpleNamespace(
        request=lambda m, u, **kw: ctrl_seen.append(dict(kw.get("headers") or {})) or _resp(200, "same")
    )
    suppress = ypmod._is_soft_404_control(
        client, "header:['Connection']", "GET", flows[0], "keep", {}, _resp(200, "same"), {"negative_control": True}
    )
    assert suppress is True
    assert ctrl_seen[-1]["Connection"] == "close, X-AR-Bogus-Ctrl-9x"
