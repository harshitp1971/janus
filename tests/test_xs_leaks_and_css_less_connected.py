"""Connected end-to-end tests for XS-Leaks/XS-Search, CSS Injection, LESS Code Injection, Correlator, and Agent integration."""
from __future__ import annotations

from types import SimpleNamespace
from urllib.parse import parse_qs, unquote, urlparse

from checks.base import CheckInput
from core.models import Finding, FlowRecord
from parser.identity import learn
from parser.oauth_flow import parse as parse_oauth
from tests.conftest import BASE, FakeStore


def _ci(ctx, store, sig=None):
    return CheckInput(
        ctx=ctx,
        store=store,
        oauth_a=parse_oauth(store, "A"),
        oauth_b=parse_oauth(store, "B"),
        identities=learn(store),
        endpoints=[],
        signature=sig or {},
        base_url=BASE,
    )


def _resp(status=200, text="", headers=None):
    return SimpleNamespace(status_code=status, text=text, headers=headers or {})


def test_xs_leaks_passive_isolation_active_oracle_and_fp_suppression(ctx, monkeypatch):
    from checks.detectors import cors_headers
    import checks.detectors.cors_headers as mod

    store_p = FakeStore({
        "A": [
            FlowRecord(
                "A", "GET", f"{BASE}/search?q=alice", "127.0.0.1", "/search?q=alice",
                req_headers={"Cookie": "sid=A"},
                status=200,
                resp_headers={"Content-Type": "text/html"},
                resp_body="<div>alice</div>",
            ),
            FlowRecord(
                "A", "GET", f"{BASE}/isolated?q=alice", "127.0.0.1", "/isolated?q=alice",
                req_headers={"Cookie": "sid=A"},
                status=200,
                resp_headers={
                    "Content-Type": "text/html",
                    "Cross-Origin-Resource-Policy": "same-origin",
                    "Cross-Origin-Opener-Policy": "same-origin",
                    "X-Frame-Options": "DENY",
                },
                resp_body="<div>alice</div>",
            ),
        ],
        "B": [],
    })
    p_out = cors_headers.run(_ci(ctx, store_p, {"detector_fn": "passive"}))
    assert any(f.id == "xs_leak_missing_isolation_headers" and f.endpoint == "/search" for f in p_out)
    assert not any(f.id == "xs_leak_missing_isolation_headers" and f.endpoint == "/isolated" for f in p_out)

    class XsClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            p = urlparse(url)
            q = (parse_qs(p.query).get("q") or [""])[0]
            if p.path == "/search":
                if q == "__ar_xsleak_nomatch_9x__":
                    return _resp(404, "not found", {"Content-Type": "application/json"})
                return _resp(200, '{"hit":"alice"}', {"Content-Type": "application/json"})
            if p.path == "/isolated":
                h = {
                    "Content-Type": "application/json",
                    "Cross-Origin-Resource-Policy": "same-origin",
                    "Cross-Origin-Opener-Policy": "same-origin",
                    "X-Frame-Options": "DENY",
                }
                if q == "__ar_xsleak_nomatch_9x__":
                    return _resp(404, "not found", h)
                return _resp(200, '{"hit":"alice"}', h)
            return _resp(200, "ok")

        def options(self, url, **kw):
            return _resp(204, "")

        def close(self):
            pass

    monkeypatch.setattr(mod, "SafeClient", XsClient)
    a_out = cors_headers.run(_ci(ctx, store_p, {"detector_fn": "active"}))
    assert any(f.id == "xs_leak_search_oracle" and f.endpoint == "/search" for f in a_out)
    assert not any(f.id == "xs_leak_search_oracle" and f.endpoint == "/isolated" for f in a_out)


def test_css_injection_stylesheet_and_html_style_context(ctx, monkeypatch):
    from checks.detectors import xss
    import checks.detectors.xss as mod

    class CssClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            p = urlparse(url)
            qs = parse_qs(p.query)
            if p.path == "/theme.css":
                val = (qs.get("color") or [""])[0]
                return _resp(200, f"body {{ color: {val}; }}", {"Content-Type": "text/css"})
            if p.path == "/safe-style":
                val = (qs.get("bg") or [""])[0].replace(";", "").replace("}", "").replace("<", "")
                return _resp(200, f'<div style="background:{val}">hi</div>', {"Content-Type": "text/html"})
            return _resp(200, "ok")

        def close(self):
            pass

    monkeypatch.setattr(mod, "SafeClient", CssClient)
    store = FakeStore({
        "A": [
            FlowRecord(
                "A", "GET", f"{BASE}/theme.css?color=blue", "127.0.0.1", "/theme.css?color=blue",
                status=200, resp_headers={"Content-Type": "text/css"}, resp_body="body { color: blue; }",
            ),
            FlowRecord(
                "A", "GET", f"{BASE}/safe-style?bg=red", "127.0.0.1", "/safe-style?bg=red",
                status=200, resp_headers={"Content-Type": "text/html"}, resp_body='<div style="background:red">hi</div>',
            ),
        ],
        "B": [],
    })
    out = xss.run(_ci(ctx, store, {"detector_fn": "active"}))
    assert any(
        f.id == "css_injection_reflected"
        and f.endpoint == "/theme.css"
        and f.evidence.get("css_selector_breakout_survived") is True
        and f.evidence.get("classification") == "potential_injection"
        for f in out
    )
    assert not any(f.id == "css_injection_reflected" and f.endpoint == "/safe-style" for f in out)


def test_less_code_injection_passive_error_lfi_and_oob_ssrf(ctx, monkeypatch):
    from checks.detectors import path_traversal, ssrf_surface
    import checks.detectors.path_traversal as ptmod
    import checks.detectors.ssrf_surface as ssrfmod

    # 1) Passive LESS error leak
    store_p = FakeStore({
        "A": [FlowRecord(
            "A", "GET", f"{BASE}/style?theme=bad", "127.0.0.1", "/style?theme=bad",
            status=500, resp_body="Less_Exception_Parser: Unrecognised input in style.less",
        )],
        "B": [],
    })
    pt_p = path_traversal.run(_ci(ctx, store_p, {"detector_fn": "passive"}))
    assert any(f.id == "less_code_injection_error" for f in pt_p)

    # 2) Active LESS @import (inline) LFI
    class LessTravClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            theme = unquote((parse_qs(urlparse(url).query).get("theme") or [""])[0])
            if "@import (inline)" in theme and "/etc/passwd" in theme:
                return _resp(200, "/* compiled */\nroot:x:0:0:root:/root:/bin/bash\n")
            return _resp(200, "body { color: #000; }")

        def close(self):
            pass

    monkeypatch.setattr(ptmod, "SafeClient", LessTravClient)
    store_pt = FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/style?theme=dark", "127.0.0.1", "/style?theme=dark", status=200, resp_body="body { color: #000; }")],
        "B": [],
    })
    pt_a = path_traversal.run(_ci(ctx, store_pt, {"detector_fn": "active"}))
    assert any(f.id == "path_traversal_less_import_lfi" and f.endpoint == "/style" for f in pt_a)

    # 3) Active LESS @import (inline) OOB SSRF
    oob_hits: dict[str, list[dict]] = {}

    class FakeOOB:
        active = True

        def generate_url(self, tag=""):
            tok = f"tok_{tag}"
            return f"https://oob.test/{tok}", tok

        def poll_token(self, tok):
            return oob_hits.get(tok, [])

    class LessSsrfClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            css_val = unquote((parse_qs(urlparse(url).query).get("css") or [""])[0])
            if "oob.test/" in css_val and "@import" in css_val:
                tok = css_val.split("oob.test/", 1)[1].split('"', 1)[0]
                oob_hits[tok] = [{"remote": "10.0.0.1"}]
            return _resp(200, "ok")

        def post(self, url, **kw):
            return self.get(url, **kw)

        def close(self):
            pass

    ctx.oob = FakeOOB()
    monkeypatch.setattr(ssrfmod, "SafeClient", LessSsrfClient)
    store_ssrf = FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/theme?css=light", "127.0.0.1", "/theme?css=light", status=200, resp_body="ok")],
        "B": [],
    })
    ssrf_a = ssrf_surface.run(_ci(ctx, store_ssrf, {"detector_fn": "active"}))
    assert any(f.id == "ssrf_less_import_oob" and f.endpoint == "/theme" for f in ssrf_a)

    # 4) POST JSON LESS @import (inline) LFI & OOB SSRF + restore
    restored_vals: list[str] = []

    class PostLessClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            return _resp(200, "ok")

        def post(self, url, **kw):
            import json as _json
            body = _json.loads((kw.get("content") or b"{}").decode())
            theme = body.get("theme", "")
            restored_vals.append(theme)
            if "@import (inline)" in theme and "/etc/passwd" in theme:
                return _resp(200, "/* compiled */\nroot:x:0:0:root:/root:/bin/bash\n")
            if "oob.test/" in theme and "@import" in theme:
                tok = theme.split("oob.test/", 1)[1].split('"', 1)[0]
                oob_hits[tok] = [{"remote": "10.0.0.1"}]
            return _resp(200, "body { color: #111; }")

        def close(self):
            pass

    monkeypatch.setattr(ptmod, "SafeClient", PostLessClient)
    monkeypatch.setattr(ssrfmod, "SafeClient", PostLessClient)
    store_post_less = FakeStore({
        "A": [FlowRecord(
            "A", "POST", f"{BASE}/css/preview", "127.0.0.1", "/css/preview",
            req_headers={"Content-Type": "application/json"},
            req_body='{"theme":"dark"}',
            status=200,
            resp_body="body { color: #111; }",
        )],
        "B": [],
    })
    pt_post = path_traversal.run(_ci(ctx, store_post_less, {"detector_fn": "active"}))
    assert any(f.id == "path_traversal_less_import_lfi" and f.endpoint == "/css/preview" for f in pt_post)
    assert restored_vals[-1] == "dark"
    ssrf_post = ssrf_surface.run(_ci(ctx, store_post_less, {"detector_fn": "active"}))
    assert any(f.id == "ssrf_less_import_oob" and f.endpoint == "/css/preview" for f in ssrf_post)


def test_correlator_deep_thinker_strategy_and_cli_expert_connected(ctx):
    from agent import cli_expert, deep_thinker, strategy
    from checks.correlator import correlate_findings

    # 1) Correlator builds all 3 newly connected attack chains cleanly
    findings = [
        Finding(id="xs_leak_search_oracle", title="XS-Search oracle", category="headers", severity="high", endpoint="/search"),
        Finding(id="css_injection_reflected", title="CSS injection", category="xss", severity="high", endpoint="/style"),
        Finding(id="csrf_missing", title="Missing CSRF", category="csrf", severity="medium", endpoint="/profile"),
        Finding(id="path_traversal_less_import_lfi", title="LESS LFI", category="path-traversal", severity="critical", endpoint="/style"),
    ]
    chains = correlate_findings(findings)
    chain_ids = {c.id for c in chains}
    assert "chain_xs_leak_cross_origin_oracle" in chain_ids
    assert "chain_css_injection_data_exfil" in chain_ids
    assert "chain_less_injection_lfi_ssrf" in chain_ids

    # 2) DeepThinker cross_pollinate_hypotheses connects XS-Leak + CSS/LESS probes
    flows = [
        FlowRecord("A", "GET", f"{BASE}/search?q=alice", "127.0.0.1", "/search?q=alice", status=200, resp_headers={"Content-Type": "text/html"}),
        FlowRecord("A", "GET", f"{BASE}/theme?style=dark", "127.0.0.1", "/theme?style=dark", status=200, resp_headers={"Content-Type": "text/css"}),
    ]
    pass1_leads = [
        Finding(id="xs_leak_missing_isolation_headers", title="Missing COOP/CORP", category="headers", severity="low", endpoint="/search"),
        Finding(id="css_injection_reflected", title="CSS injection", category="xss", severity="high", endpoint="/style"),
    ]
    specs = deep_thinker.cross_pollinate_hypotheses(flows, pass1_leads)
    lenses = {lens for lens, _c, _h, _s in specs}
    assert "cross_mix:xs_leak_fetch_metadata_oracle" in lenses
    assert "cross_mix:css_to_less_lfi" in lenses

    # 3) CLI Expert + Strategy sync
    assert "curl_cross_site_metadata" in cli_expert.build_xs_leak_commands("https://target.example/search")
    assert "curl_css_breakout" in cli_expert.build_css_less_commands("https://target.example/style")
    assert "css_stylesheet_and_style_breakout" in strategy.METHOD_PROBE_MAP
    assert "xs_leak_isolation_coop_corp_nosniff" in strategy.METHOD_LADDER["headers"]


def test_postprocess_grounding_and_runner_headers_and_429_xs_leak_fp(ctx, monkeypatch):
    import json
    import os
    from checks import runner
    from checks.detectors import cors_headers
    import checks.detectors.cors_headers as chmod
    from checks.postprocess import postprocess_with_rejected

    # 1) runner.run(categories={"headers"}) dispatches cors_headers cleanly
    os.makedirs(ctx.run_dir, exist_ok=True)
    fr_hdr = FlowRecord(
        "A", "GET", f"{BASE}/search?q=alice", "127.0.0.1", "/search?q=alice",
        req_headers={"Cookie": "sid=A"},
        status=200,
        resp_headers={"Content-Type": "text/html"},
        resp_body="<html>alice</html>",
    )
    with open(os.path.join(ctx.run_dir, "flows_A.jsonl"), "w") as fh:
        fh.write(json.dumps(fr_hdr.to_dict()) + "\n")

    res_hdr = runner.run(ctx, BASE, passive=True, categories={"headers"}, postprocess=False)
    assert any(f.id == "xs_leak_missing_isolation_headers" for f in res_hdr)

    # 2) XS-Leak active probe suppresses transient 429 rate-limit responses as non-oracles
    class RateLimitMissClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            q = (parse_qs(urlparse(url).query).get("q") or [""])[0]
            if q == "__ar_xsleak_nomatch_9x__":
                return _resp(429, "rate limited", {"Content-Type": "text/html"})
            return _resp(200, "<html>alice</html>", {"Content-Type": "text/html"})

        def options(self, url, **kw):
            return _resp(204, "")

        def close(self):
            pass

    monkeypatch.setattr(chmod, "SafeClient", RateLimitMissClient)
    rl_out = cors_headers.run(_ci(ctx, FakeStore({"A": [fr_hdr], "B": []}), {"detector_fn": "active"}))
    assert not any(f.id == "xs_leak_search_oracle" for f in rl_out)

    # 3) Postprocess + Grounding keeps confirmed new finding IDs with submission-grade curl PoCs
    flows = [
        FlowRecord("A", "GET", f"{BASE}/admin", "127.0.0.1", "/admin", status=403),
        FlowRecord("A", "GET", f"{BASE}/page", "127.0.0.1", "/page", status=200),
        fr_hdr,
    ]
    new_findings = [
        Finding(
            id="api_hop_by_hop_bypass", title="Hop-by-Hop 403 bypass", category="access-control",
            severity="high", confidence="medium", endpoint="/admin",
            evidence={"connection_header": "close, X-Forwarded-For", "status": 200},
        ),
        Finding(
            id="cpdos_hop_by_hop", title="Hop-by-Hop CPDoS", category="web-cache-poisoning",
            severity="high", confidence="medium", endpoint="/page",
            evidence={"stripped_header": "X-Forwarded-Host", "cached_status": 400, "url": f"{BASE}/page?ar_cb=1"},
        ),
        Finding(
            id="cache_poisoning_range_cpdos", title="Range CPDoS", category="web-cache-poisoning",
            severity="high", confidence="medium", endpoint="/page",
            evidence={"cached_status": 206, "url": f"{BASE}/page?ar_cb=2"},
        ),
        Finding(
            id="xs_leak_search_oracle", title="XS-Search oracle", category="headers",
            severity="high", confidence="medium", endpoint="/search",
            evidence={"oracle_kind": "status_error_or_redirect_oracle", "param": "q", "probe_url": f"{BASE}/search?q=__ar_xsleak_nomatch_9x__"},
        ),
    ]
    kept, rejected = postprocess_with_rejected(new_findings, flows=flows, endpoints=[], base_url=BASE, scope=ctx.scope, audit=ctx.audit, correlate=False)
    assert not rejected
    by_id = {f.id: f for f in kept}
    assert by_id["api_hop_by_hop_bypass"].evidence["verdict"] == "confirmed"
    assert "Connection: close, X-Forwarded-For" in by_id["api_hop_by_hop_bypass"].poc
    assert "Connection: close, X-Forwarded-Host" in by_id["cpdos_hop_by_hop"].poc
    assert "Range: bytes=0-0" in by_id["cache_poisoning_range_cpdos"].poc
    assert "Sec-Fetch-Site: cross-site" in by_id["xs_leak_search_oracle"].poc
