"""Integration tests verifying upgraded techniques connect cleanly into Agent thinking layers."""
from __future__ import annotations

import json
import os
from types import SimpleNamespace

from agent import deep_thinker, endpoint_hypothesizer, planner, strategy
from agent.core import PentestAgent
from core.models import FlowRecord
from tests.conftest import BASE


def test_agent_profile_sig_telemetry_and_task_routing(ctx):
    os.makedirs(ctx.run_dir, exist_ok=True)
    flows = [
        FlowRecord(
            "A", "GET", f"{BASE}/search?q=alice", "127.0.0.1", "/search?q=alice",
            req_headers={"Cookie": "sid=A"},
            status=200,
            resp_headers={"Content-Type": "text/html", "Alt-Svc": 'h2=":443"'},
            resp_body="<html>alice</html>",
        ),
        FlowRecord(
            "A", "GET", f"{BASE}/theme.css?color=blue", "127.0.0.1", "/theme.css?color=blue",
            status=200,
            resp_headers={"Content-Type": "text/css"},
            resp_body="body { color: blue; }",
        ),
        FlowRecord(
            "A", "GET", f"{BASE}/admin", "127.0.0.1", "/admin",
            req_headers={"Authorization": "Bearer tok"},
            status=403,
            resp_body="forbidden",
        ),
    ]
    with open(os.path.join(ctx.run_dir, "flows_A.jsonl"), "w") as fh:
        for fr in flows:
            fh.write(json.dumps(fr.to_dict()) + "\n")

    prof = planner.build_target_profile(ctx)
    assert prof["has_style_less_surface"] is True
    assert prof["has_xs_leak_surface"] is True
    assert prof["has_http2_surface"] is True

    agent = PentestAgent(ctx, base_url=BASE, thinking_level="grandmaster", interactive=False, self_improve=False)
    sig = agent._target_sig()
    toks = set(sig.split(","))
    assert {"style", "xsleak", "h2", "html", "admin"} <= toks

    plan = planner.create_plan("audit target", llm=None, target_profile=prof)
    plan_text = " ".join(s["task"] for s in plan["plan"])
    assert "CSS/LESS" in plan_text and "XS-Leak" in plan_text and "HTTP/2" in plan_text

    cats_client = agent._categories_for_task(
        "run multi-context XSS, CSS/LESS injection, XS-Leak headers checks"
    )
    assert cats_client is not None
    assert {"xss", "headers", "cors", "path-traversal", "ssrf"} <= cats_client

    cats_h2 = agent._categories_for_task("run HTTP/2 SETTINGS posture and smuggling checks")
    assert cats_h2 is not None and "http-smuggling" in cats_h2

    # Telemetry dynamic step injection when surfaces weren't in covered_categories
    queue: list[dict] = []
    seen_tasks: set[str] = set()
    agent._adapt_from_telemetry({}, {"findings": 0}, prof, set(), queue, seen_tasks)
    queued_tasks = " | ".join(item["task"] for item in queue)
    assert "CSS injection and LESS" in queued_tasks
    assert "XS-Leak isolation" in queued_tasks
    assert "HTTP/2 SETTINGS posture" in queued_tasks


def test_endpoint_hypothesizer_strategy_mixes_and_deep_thinker_wiring(ctx):
    flows = [
        FlowRecord(
            "A", "GET", f"{BASE}/search?q=alice", "127.0.0.1", "/search?q=alice",
            req_headers={"Cookie": "sid=alice_123", "Connection": "keep-alive"},
            status=200,
            resp_headers={"Content-Type": "text/html"},
            resp_body="<html>alice</html>",
        ),
        FlowRecord(
            "A", "GET", f"{BASE}/theme.css?color=blue", "127.0.0.1", "/theme.css?color=blue",
            status=200,
            resp_headers={"Content-Type": "text/css"},
            resp_body="body { color: blue; }",
        ),
        FlowRecord(
            "A", "GET", f"{BASE}/app.js?v=123", "127.0.0.1", "/app.js?v=123",
            status=200,
            resp_headers={"Content-Type": "application/javascript"},
            resp_body="console.log(1);",
        ),
        FlowRecord("A", "GET", f"{BASE}/admin", "127.0.0.1", "/admin", status=403, resp_body="denied"),
    ]

    ranked = endpoint_hypothesizer.rank_endpoints(flows, limit=6)
    ranked_paths = [shape["path"] for _fr, shape in ranked]
    assert "/theme.css" in ranked_paths
    assert "/app.js" not in ranked_paths

    search_shape = next(shape for _fr, shape in ranked if shape["path"] == "/search")
    assert search_shape["response"]["has_coop"] is False
    assert search_shape["response"]["has_corp"] is False

    coerced = endpoint_hypothesizer._coerce_hypotheses(
        {
            "hypotheses": [{
                "category": "headers",
                "vuln": "XS-Leak Fetch Metadata",
                "why": "Search lacks CORP/COOP",
                "probe": {
                    "target": "flows",
                    "methods": ["GET"],
                    "inject_headers": [{"Sec-Fetch-Site": "cross-site"}],
                    "expect": {"status_in": [200], "negative_control": False},
                },
            }]
        },
        "/search",
        3,
    )
    assert len(coerced) == 1 and coerced[0][1] == "headers"

    # Strategy prioritizes & generates executable METHOD_PROBE_MAP cross-mixes
    st = strategy.Strategy()
    boosted_admin = strategy.prioritize_methods_for_sig("403-and-401-bypasses", strategy.METHOD_LADDER["403-and-401-bypasses"], "admin")
    assert boosted_admin[0] in ("hop_by_hop_connection_bypass", "cdn_client_ip_headers_bypass", "scheme_ssl_port_header_bypass", "nextjs_middleware_subrequest_cve_2025_29927", "url_override_headers")
    boosted_403 = strategy.prioritize_methods_for_sig("403-and-401-bypasses", strategy.METHOD_LADDER["403-and-401-bypasses"], "admin,waf:cloudflare")
    assert "hop_by_hop_connection_bypass" in boosted_403[:8] and "cdn_client_ip_headers_bypass" in boosted_403[:8]

    mixes = st.generate_mixed_methods({"access-control"}, "html,style,xsleak,admin,waf:cloudflare")
    executable_mix_methods = {m for _c, m in mixes if m in strategy.METHOD_PROBE_MAP}
    assert {
        "hop_by_hop_connection_bypass",
        "cdn_client_ip_headers_bypass",
        "xs_leak_fetch_metadata_sec_fetch_site",
        "css_stylesheet_and_style_breakout",
        "less_import_inline_file_read",
        "multi_context_shotgun_polyglot",
    } <= executable_mix_methods

    # DeepThinker cross_pollinate_hypotheses honors surface flags + Mix 11 Hop-by-Hop
    specs = deep_thinker.cross_pollinate_hypotheses(
        flows, [], surface={"has_style_less_surface": True, "has_xs_leak_surface": True, "waf_cdn": ["Cloudflare"]}
    )
    lenses = {lens for lens, _c, _h, _s in specs}
    assert "cross_mix:xs_leak_fetch_metadata_oracle" in lenses
    assert "cross_mix:css_to_less_lfi" in lenses
    assert "cross_mix:hop_by_hop_acl_bypass" in lenses
