"""Comprehensive tests for pro-level Recon engine and cross-module system integration."""
from __future__ import annotations

import json
import os
from types import SimpleNamespace
from urllib.parse import urlparse

from core.models import FlowRecord
from tests.conftest import BASE


def _resp(status=200, text="", headers=None):
    return SimpleNamespace(status_code=status, text=text, headers=headers or {})


def test_fingerprint_tech_waf_auth_cookies_and_cloud():
    from recon.fingerprint import fingerprint_flows

    flows = [
        FlowRecord(
            "A", "GET", "https://app.example/dashboard", "app.example", "/dashboard",
            req_headers={"Authorization": "Bearer jwt.tok.123", "Cookie": "connect.sid=abc"},
            status=200,
            resp_headers={
                "Server": "cloudflare",
                "CF-Ray": "8a1b2c3d4e-EWR",
                "X-Powered-By": "Express",
                "Set-Cookie": "connect.sid=abc; HttpOnly; SameSite=Lax",
                "Content-Type": "text/html",
            },
            resp_body='<html><script id="__NEXT_DATA__">{}</script><img src="https://bucket-1.s3.amazonaws.com/a.png"></html>',
        ),
        FlowRecord("A", "POST", "https://app.example/graphql", "app.example", "/graphql", status=200),
    ]
    prof = fingerprint_flows(flows)
    assert "cloudflare" in prof["waf_cdn"]
    assert "express" in prof["technologies"]
    assert "nextjs" in prof["technologies"]
    assert "graphql" in prof["technologies"]
    assert "bearer_jwt" in prof["auth_schemes"]
    assert "cookie_session" in prof["auth_schemes"]
    assert "connect.sid" in prof["session_cookies"]
    assert any("s3.amazonaws.com" in a for a in prof["cloud_assets"])


def test_spec_discovery_live_with_soft404_filtering(ctx, monkeypatch):
    from recon import spec_discovery
    import recon.spec_discovery as sdmod

    openapi_doc = {
        "openapi": "3.0.1",
        "paths": {
            "/api/v2/orders/{order_id}": {
                "get": {
                    "parameters": [{"name": "include", "in": "query"}],
                    "security": [{"bearerAuth": []}],
                }
            },
            "/api/v2/preview": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {"type": "object", "properties": {"template": {"type": "string"}}}
                            }
                        }
                    }
                }
            },
        },
    }

    class SpecClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            path = urlparse(url).path
            if path == "/robots.txt":
                return _resp(200, f"User-agent: *\nDisallow: /internal-admin\nSitemap: {BASE}/sitemap.xml\n")
            if path == "/sitemap.xml":
                return _resp(200, f"<urlset><url><loc>{BASE}/public-docs</loc></url></urlset>")
            if path == "/openapi.json":
                return _resp(200, json.dumps(openapi_doc), {"content-type": "application/json"})
            # All other nonexistent paths return SPA soft-404 HTML
            return _resp(200, "<html><title>My SPA</title><body>App Shell</body></html>", {"content-type": "text/html"})

        def close(self):
            pass

    monkeypatch.setattr(sdmod, "SafeClient", SpecClient)
    routes, specs = spec_discovery.discover_live(ctx, BASE)
    urls_methods = {(r["method"], urlparse(r["url"]).path) for r in routes}

    assert "openapi" in specs and "robots_txt" in specs and "sitemap_xml" in specs
    assert ("GET", "/internal-admin") in urls_methods
    assert ("GET", "/public-docs") in urls_methods
    assert ("GET", "/api/v2/orders/{order_id}") in urls_methods
    assert ("POST", "/api/v2/preview") in urls_methods
    preview_rt = next(r for r in routes if "/api/v2/preview" in r["url"])
    assert "template" in preview_rt["body_params"]


def test_livecheck_soft404_suppression_and_wayback_private_skip(ctx, monkeypatch):
    from recon import livecheck, wayback
    import recon.livecheck as lcmod

    assert wayback.gather(ctx, ["127.0.0.1", "localhost", "10.0.0.5"]) == []

    class LiveClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            if "ar7k9z_soft404" in url or "/ghost" in url:
                return _resp(200, "<html><title>SPA</title><div id='root'></div></html>", {"content-type": "text/html"})
            return _resp(200, '{"users":[]}', {"content-type": "application/json"})

        def close(self):
            pass

    monkeypatch.setattr(lcmod, "shutil", SimpleNamespace(which=lambda _: None))
    monkeypatch.setattr(lcmod, "SafeClient", LiveClient)
    rows = livecheck.probe(ctx, [f"{BASE}/ghost", f"{BASE}/api/users"])
    by_path = {urlparse(r["url"]).path: r for r in rows}
    assert by_path["/ghost"]["alive"] is False and by_path["/ghost"]["soft_404"] is True
    assert by_path["/api/users"]["alive"] is True and by_path["/api/users"]["category"] == "api"


def test_crawler_js_analyze_secrets_graphql_and_sourcemap(ctx, monkeypatch):
    from recon import js_analyze, js_crawl
    import recon.js_crawl as jcm
    import recon.js_analyze as jam

    sourcemap_json = json.dumps({
        "version": 3,
        "sources": ["node_modules/react/index.js", "webpack:///src/admin/Roles.ts"],
        "sourcesContent": [
            "// vendor node_modules code should be ignored",
            (
                'axios.delete("/api/internal/reset");\n'
                'const AWS_ACCESS = "AKIA1234567890ABCDEF";\n'
                'const FAKE_KEY = "your_api_key_here";\n'
                'const q = `mutation UpdateRole($uid: ID!) { updateRole(id: $uid) }`;\n'
            ),
        ],
    })
    bundle_js = (
        'fetch("/api/v1/profile", { method: "POST" });\n'
        'const g = new URLSearchParams(location.search).get("redirect_next");\n'
        '//# sourceMappingURL=app.js.map\n'
    )

    class CrawlAnalyzeClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            path = urlparse(url).path
            if path in ("", "/"):
                return _resp(
                    200,
                    '<html><a href="/about">About</a><form method="POST" action="/api/feedback"></form>'
                    '<script src="/static/app.js"></script></html>',
                    {"content-type": "text/html"},
                )
            if path == "/about":
                return _resp(200, "<html>About Us</html>", {"content-type": "text/html"})
            if path == "/static/app.js":
                return _resp(200, bundle_js, {"content-type": "application/javascript"})
            if path == "/static/app.js.map":
                return _resp(200, sourcemap_json, {"content-type": "application/json"})
            return _resp(404, "not found")

        def close(self):
            pass

    monkeypatch.setattr(jcm, "shutil", SimpleNamespace(which=lambda _: None))
    monkeypatch.setattr(jcm, "SafeClient", CrawlAnalyzeClient)
    monkeypatch.setattr(jam, "SafeClient", CrawlAnalyzeClient)

    crawled = js_crawl.crawl_detailed(ctx, BASE)
    assert f"{BASE}/static/app.js" in crawled["js_urls"]
    assert any(f["action"] == f"{BASE}/api/feedback" and f["method"] == "POST" for f in crawled["forms"])

    analysis = js_analyze.analyze(ctx, crawled["js_urls"])
    assert "/api/internal/reset" in analysis["endpoints"]
    assert any(m["method"] == "DELETE" and m["path"] == "/api/internal/reset" for m in analysis["method_endpoints"])
    assert any(m["method"] == "POST" and m["path"] == "/api/v1/profile" for m in analysis["method_endpoints"])
    assert "redirect_next" in analysis["params"]
    assert any(op["name"] == "UpdateRole" and op["op_type"] == "mutation" for op in analysis["graphql_ops"])
    assert any(s["kind"] == "aws_access_key" and "1234" not in s["value_preview"][-4:] for s in analysis["secrets"])
    assert not any("your_api_key_here" in str(s) for s in analysis["secrets"])
    assert analysis["exposed_sourcemaps"] and "webpack:///src/admin/Roles.ts" in analysis["sourcemap_sources"]


def test_full_connected_pipeline_runner_planner_report_and_passive_zero_traffic(ctx, monkeypatch):
    from recon import pipeline
    from agent.planner import build_target_profile
    from checks import runner as checks_runner
    from checks.detectors import open_redirect
    import recon.spec_discovery as sdmod
    import recon.js_crawl as jcm
    import recon.js_analyze as jam
    import recon.recon_agent as ramod
    import checks.detectors.open_redirect as ored
    from report import generator as rg

    # Write one captured flow + test passive mode sends 0 HTTP requests
    with open(os.path.join(ctx.run_dir, "flows_A.jsonl"), "w") as f:
        f.write(json.dumps(FlowRecord(
            "A", "GET", f"{BASE}/api/users/usr_ab12cd34/profile", "127.0.0.1", "/api/users/usr_ab12cd34/profile",
            req_headers={"Cookie": "sid=sessA"}, status=200,
            resp_headers={"X-Powered-By": "Express"},
        ).to_dict()) + "\n")

    class BoomClient:
        def __init__(self, _ctx):
            raise AssertionError("Passive recon must not instantiate HTTP client!")

    monkeypatch.setattr(sdmod, "SafeClient", BoomClient)
    monkeypatch.setattr(jcm, "SafeClient", BoomClient)
    monkeypatch.setattr(jam, "SafeClient", BoomClient)
    monkeypatch.setattr(ramod, "SafeClient", BoomClient)
    passive_eps = pipeline.run(ctx, BASE, passive=True)
    assert any(e.url_template == "/api/users/{prefixed_id}/profile" and "idor" in e.tags for e in passive_eps)

    # Now wire mocked active recon discovering an uncaptured redirect route via JS/OpenAPI
    class ActiveReconClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            path = urlparse(url).path
            if path == "/":
                return _resp(200, '<html><script src="/app.js"></script></html>', {"content-type": "text/html"})
            if path == "/app.js":
                return _resp(200, 'fetch("/bounce?next=/home");', {"content-type": "application/javascript"})
            return _resp(404, "not found")

        def request(self, method, url, **kw):
            return self.get(url, **kw)

        def post(self, url, **kw):
            return self.get(url, **kw)

        def close(self):
            pass

    monkeypatch.setattr(sdmod, "SafeClient", ActiveReconClient)
    monkeypatch.setattr(jcm, "SafeClient", ActiveReconClient)
    monkeypatch.setattr(jcm, "shutil", SimpleNamespace(which=lambda _: None))
    monkeypatch.setattr(jam, "SafeClient", ActiveReconClient)
    monkeypatch.setattr(ramod, "SafeClient", ActiveReconClient)

    active_eps = pipeline.run(ctx, BASE, passive=False)
    assert any(e.url_template == "/bounce" and "next" in e.query_params and "redirect" in e.tags for e in active_eps)
    assert os.path.isfile(os.path.join(ctx.run_dir, "attack_surface.json"))
    assert os.path.isfile(os.path.join(ctx.run_dir, "recon_trace.json"))

    # Planner reads attack_surface.json automatically
    prof = build_target_profile(ctx)
    assert "express" in prof["tech_stack"]
    assert prof["recon_endpoints"] >= len(active_eps)
    assert "open-redirect" in prof["recommended_categories"]

    # Checks runner auto-hydrates endpoints even when passed endpoints=None, and open_redirect hits /bounce
    monkeypatch.setattr(ored, "SafeClient", lambda _c: SimpleNamespace(
        get=lambda u, **kw: _resp(302, "", {"Location": "https://evil.example/ar"}) if "/bounce" in u else _resp(200, "ok"),
        close=lambda: None,
    ))
    hydrated = checks_runner._load_master_endpoints(ctx.run_dir)
    assert any(e.url_template == "/bounce" for e in hydrated)
    redir_findings = checks_runner.run(ctx, BASE, categories={"open-redirect"})
    assert any(f.endpoint == "/bounce" and f.id == "open_redirect" for f in redir_findings)

    # Report renders Recon & Attack Surface Intelligence card
    md_path, _ = rg.generate(ctx.run_dir, redir_findings, BASE)
    assert "Recon & Attack Surface Intelligence" in open(md_path).read()
    html_path = os.path.join(ctx.run_dir, "report.html")
    assert "Recon &amp; Attack Surface Intelligence" in open(html_path).read()


def test_fingerprint_idp_csp_external_origins_and_nextjs_build(ctx):
    from recon.fingerprint import fingerprint_flows

    next_payload = json.dumps({"buildId": "bld999", "page": "/admin/settings", "query": {"tab": "keys"}})
    flows = [
        FlowRecord(
            "A", "GET", "https://app.corp.example/admin/settings?tab=keys", "app.corp.example", "/admin/settings",
            status=200,
            resp_headers={
                "Server": "cloudflare",
                "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.corp.example https://login.auth0.com",
                "Access-Control-Allow-Origin": "https://portal.corp.example",
                "Location": "https://dev-123.us.auth0.com/authorize",
            },
            resp_body=f'<html><script id="__NEXT_DATA__" type="application/json">{next_payload}</script></html>',
        ),
    ]
    prof = fingerprint_flows(flows)
    assert "auth0" in prof["idp_providers"]
    assert "nextjs" in prof["technologies"]
    assert prof["nextjs_build"]["buildId"] == "bld999"
    assert prof["csp_summary"]["unsafe_inline"] is True
    assert prof["csp_summary"]["missing_frame_ancestors"] is True
    assert {"cdn.corp.example", "portal.corp.example"}.issubset(set(prof["external_origins"]))


def test_subdomains_mining_and_scope_classification(ctx):
    from recon import subdomains

    ctx.scope.hosts.add("api.corp.example")
    flows = [
        FlowRecord(
            "A", "GET", "https://api.corp.example/me", "api.corp.example", "/me",
            status=200,
            resp_headers={"Access-Control-Allow-Origin": "https://staging-admin.corp.example"},
        ),
    ]
    tech_prof = {"external_origins": ["cdn.thirdparty.example", "dev.corp.example"]}
    js_an = {"endpoints": ["https://auth.corp.example/oauth/token", "https://metrics.vendor.example/v1"]}
    sub_res = subdomains.discover(ctx, flows, tech_profile=tech_prof, js_analysis=js_an, base_url="https://api.corp.example", passive=True)
    assert "api.corp.example" in sub_res["in_scope_subdomains"]
    assert "staging-admin.corp.example" in sub_res["out_of_scope_related"]
    assert "dev.corp.example" in sub_res["interesting_subdomains"]
    assert "vendor.example" not in sub_res["in_scope_subdomains"]
    assert "cdn.thirdparty.example" in sub_res["third_party_origins"]


def test_adaptive_recon_agent_nextjs_shadow_options_stack_and_wave3_js(ctx, monkeypatch):
    from recon import pipeline
    from agent.planner import build_target_profile
    import recon.spec_discovery as sdmod
    import recon.js_crawl as jcm
    import recon.js_analyze as jam
    import recon.recon_agent as ramod

    nd_json = json.dumps({"buildId": "nx42", "page": "/home"})
    flows_path = os.path.join(ctx.run_dir, "flows_A.jsonl")
    with open(flows_path, "w") as f:
        f.write(json.dumps(FlowRecord(
            "A", "GET", f"{BASE}/api/v2/orders", "127.0.0.1", "/api/v2/orders",
            req_headers={"Authorization": "Bearer jwt.tok.1"},
            status=200,
            resp_headers={"Server": "Spring"},
            resp_body=json.dumps({"id": 10, "role": "member", "is_admin": False, "plan": "free"}),
        ).to_dict()) + "\n")
        f.write(json.dumps(FlowRecord(
            "A", "GET", f"{BASE}/home", "127.0.0.1", "/home",
            status=200,
            resp_headers={"Content-Type": "text/html"},
            resp_body=(
                f'<html><script id="__NEXT_DATA__">{nd_json}</script>'
                f'<form method="POST" action="/profile"><input type="hidden" name="org_tier" value="1"></form>'
                f'<a hx-post="/hx/sync" href="/about">Sync</a></html>'
            ),
        ).to_dict()) + "\n")

    class SmartReconClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            path = urlparse(url).path
            if path == "/.well-known/jwks.json":
                return _resp(200, '{"keys":[{"kty":"RSA","alg":"RS256"}]}', {"content-type": "application/json"})
            if path == "/.well-known/apple-app-site-association":
                return _resp(200, json.dumps({"applinks": {"details": [{"paths": ["/oauth/native-cb"]}]}}), {"content-type": "application/json"})
            if path == "/_next/static/nx42/_buildManifest.js":
                return _resp(
                    200,
                    'self.__BUILD_MANIFEST = {sortedPages:["/admin/users","/billing"],"/admin/users":["static/chunks/admin.js"]};',
                    {"content-type": "application/javascript"},
                )
            if path == "/actuator/health":
                return _resp(200, '{"status":"UP"}', {"content-type": "application/json"})
            if path == "/api/v1/orders":
                return _resp(200, '{"legacy_orders":[]}', {"content-type": "application/json"})
            if path == "/.git/HEAD":
                return _resp(200, "<html>SPA shell fallback</html>", {"content-type": "text/html"})  # Must NOT match git_head!
            return _resp(404, "not found")

        def post(self, url, **kw):
            path = urlparse(url).path
            if path == "/graphql":
                return _resp(200, '{"data":{"__typename":"Query"}}', {"content-type": "application/json"})
            return _resp(404, "not found")

        def request(self, method, url, **kw):
            if method == "OPTIONS" and urlparse(url).path == "/api/v2/orders":
                return _resp(204, "", {"Allow": "GET, POST, PUT, DELETE"})
            return self.get(url, **kw)

        def close(self):
            pass

    monkeypatch.setattr(sdmod, "SafeClient", SmartReconClient)
    monkeypatch.setattr(jcm, "SafeClient", SmartReconClient)
    monkeypatch.setattr(jcm, "shutil", SimpleNamespace(which=lambda _: None))
    monkeypatch.setattr(jam, "SafeClient", SmartReconClient)
    monkeypatch.setattr(ramod, "SafeClient", SmartReconClient)

    eps = pipeline.run(ctx, BASE, passive=False)
    ep_pairs = {(e.method, e.url_template) for e in eps}

    # Verify Next.js manifest routes, API shadow drift, stack actuator, OPTIONS hidden verbs & deep-links!
    assert ("GET", "/admin/users") in ep_pairs
    assert ("GET", "/api/v1/orders") in ep_pairs
    assert ("GET", "/actuator/health") in ep_pairs
    assert ("PUT", "/api/v2/orders") in ep_pairs
    assert ("DELETE", "/api/v2/orders") in ep_pairs
    assert ("GET", "/oauth/native-cb") in ep_pairs
    assert ("POST", "/hx/sync") in ep_pairs

    with open(os.path.join(ctx.run_dir, "attack_surface.json")) as f:
        surf = json.load(f)
    assert {"role", "is_admin", "plan"}.issubset(set(surf["privileged_field_candidates"]))
    assert "org_tier" in surf["hidden_form_params"]
    assert "/api/v1/orders" in surf["shadow_routes"]
    assert any("PUT" in h["methods"] for h in surf["hidden_methods"])
    vectors = {h["vector"]: h for h in surf["recon_hypotheses"]}
    assert vectors["nextjs_manifest"]["verdict"] == "confirmed"
    assert vectors["api_version_shadow"]["verdict"] == "confirmed"
    assert vectors["options_verb_mining"]["verdict"] == "confirmed"
    assert "/.git/HEAD" not in vectors["tech_stack_probe"]["details"]["hits"]  # HTML fallback rejected!
    assert ("GET", "/.git/HEAD") not in ep_pairs

    prof = build_target_profile(ctx)
    assert "/api/v1/orders" in prof["shadow_routes"]
    assert "jwks" in surf["discovered_specs"]


