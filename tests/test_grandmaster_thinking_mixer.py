"""Tests for Grandmaster multi-pass DeepThinker cross-pollination mixer,
LLM probe sanitizer, Strategy profile prioritization & WHY-FAILED reasoning,
Reflector pivot scheduling, and PentestAgent CLI result ingestion.
"""
from __future__ import annotations

import json
import os
from types import SimpleNamespace

from core.models import Endpoint, Finding, FlowRecord, Severity
from tests.conftest import BASE


def _resp(status: int, text: str = "", headers: dict | None = None):
    return SimpleNamespace(status_code=status, text=text, headers=headers or {})


def test_deep_thinker_cross_pollination_mixes_and_multi_pass(ctx, tmp_path, monkeypatch):
    from agent import deep_thinker
    import engine.yaml_probe as yp

    class CrossMixFakeClient:
        def __init__(self, _c):
            pass

        def request(self, method, url, **kw):
            hdrs = {k.lower(): v for k, v in (kw.get("headers") or {}).items()}
            # 1) Mix: 403 bypass header carries SQLi payload
            if hdrs.get("x-original-url", "").endswith("id=1'"):
                return _resp(500, "You have an error in your SQL syntax near ''")
            # 2) Mix: Host/XFH + HTML attribute breakout
            if 'ar-mix="1' in hdrs.get("x-forwarded-host", ""):
                return _resp(200, '<a href="https://evil.ar7k9z.example" ar-mix="1">go</a>')
            # 3) Mix: GraphQL GET method downgrade CSRF + introspection
            if method == "GET" and "/graphql" in url and "__typename" in url:
                return _resp(200, '{"data":{"__typename":"Query"}}')
            # 4) Near-miss XSS SVG breakout
            if "svg/onload=ar7k9z" in url or "%3Csvg%2Fonload%3Dar7k9z%3E" in url:
                return _resp(200, "<p><svg/onload=ar7k9z></p>")
            return _resp(403, '{"error":"denied"}')

        def close(self):
            pass

    monkeypatch.setattr(yp, "SafeClient", CrossMixFakeClient)
    flows = [
        FlowRecord("A", "GET", f"{BASE}/admin", "127.0.0.1", "/admin", status=403),
        FlowRecord("A", "GET", f"{BASE}/search?q=hi", "127.0.0.1", "/search?q=hi",
                   resp_headers={"Content-Type": "text/html", "Cache-Control": "public"}, status=200),
        FlowRecord("A", "POST", f"{BASE}/graphql", "127.0.0.1", "/graphql",
                   req_headers={"Content-Type": "application/json"}, req_body='{"query":"{me}"}', status=200),
    ]
    weak_existing = [Finding(id="xss_reflected_low", title="Weak xss hint", category="xss", severity="low")]
    hits, trace = deep_thinker.think_and_test(
        ctx, flows, {}, weak_existing, base_url=BASE, max_passes=2,
    )
    lenses = {f.id for f in hits}
    assert "deep_cross_mix_bypass_to_sqli_admin_access-control" in lenses
    assert "deep_cross_mix_host_cache_xss_host-header-injection" in lenses
    assert "deep_cross_mix_graphql_get_csrf_graphql" in lenses
    assert "deep_near_miss_xss_svg_breakout_xss" in lenses

    # Dynamic Composite Attack Chain fires when Entry + Core + Exfil co-exist
    comp = deep_thinker.synthesize_verified_chains([
        Finding(id="smug_1", title="Smuggle", category="http-smuggling"),
        Finding(id="biz_1", title="BizLogic", category="business-logic"),
        Finding(id="pp_1", title="ProtoPoll", category="prototype-pollution"),
    ])
    assert any(c.id.startswith("chain_composite_") for c in comp)


def test_deep_thinker_llm_lateral_mixer_and_sanitizer(ctx, monkeypatch):
    from agent import deep_thinker
    import engine.yaml_probe as yp

    class FakeLLM:
        def available(self):
            return True

        def json(self, system, user, max_tokens=1200):
            return {
                "hypotheses": [
                    {
                        "category": "cors",
                        "hypothesis": "Safe custom header CORS mix",
                        "probe": {
                            "target": "flows",
                            "methods": ["GET"],
                            "inject_headers": [{"Origin": "https://evil.example"}],
                            "expect": {"status_in": [200], "body_regex": "CORS_MIX_OK"},
                        },
                    },
                    {
                        "category": "danger",
                        "hypothesis": "Rejected DELETE method",
                        "probe": {
                            "target": "flows",
                            "methods": ["DELETE"],
                            "expect": {"status_in": [200]},
                        },
                    },
                ]
            }

    monkeypatch.setattr(yp, "SafeClient", lambda _c: SimpleNamespace(
        request=lambda m, u, **kw: _resp(200, "CORS_MIX_OK") if (kw.get("headers") or {}).get("Origin") == "https://evil.example" else _resp(200, "plain"),
        close=lambda: None,
    ))
    flows = [FlowRecord("A", "GET", f"{BASE}/api/info", "127.0.0.1", "/api/info", status=200)]
    hits, _trace = deep_thinker.think_and_test(ctx, flows, {}, [], base_url=BASE, llm=FakeLLM(), max_passes=1)
    assert any("llm_cross_mixer" in h.id for h in hits)
    assert not any("danger" in h.id for h in hits)


def test_strategy_prioritization_llm_why_failed_and_mixes(tmp_path):
    from agent.strategy import Strategy
    from learning.memory import Memory

    class FakeLLM:
        def available(self):
            return True

        def json(self, system, user, max_tokens=500):
            return {
                "why_failed": ["WAF blocks single-quote raw parameter"],
                "new_methods": ["waf_unicode_homoglyph_sqli"],
                "new_thinking": "Switch from raw quotes to Unicode/JSON operator smuggling",
            }

    mem = Memory(str(tmp_path / "mem.jsonl"))
    st = Strategy(mem, FakeLLM())
    st.record_result("injection-sqli-nosqli", "sql_quote_balance_diff", "waf:cloudflare,express", "not_found")
    dec = st.next_methods("injection-sqli-nosqli", "waf:cloudflare,express", attempt_round=1)
    assert "waf_unicode_homoglyph_sqli" == dec.methods[0]
    assert "WAF blocks single-quote" in dec.hypotheses[0]
    assert "double_url" in ",".join(dec.methods[:8])

    mixes = st.generate_mixed_methods({"access-control", "cors", "graphql"}, "graphql,admin")
    assert ("injection-sqli-nosqli", "403_bypass_header_to_sqli") in mixes
    assert ("web-cache-poisoning", "cache_keyed_cors_origin_poison") in mixes
    assert ("nosqli", "graphql_vars_operator_injection") in mixes


def test_reflector_pivots_and_agent_cli_ingestion_grandmaster_mode(ctx, tmp_path, monkeypatch):
    from agent.core import PentestAgent
    from agent.reflector import reflect
    from agent.strategy import Strategy
    from checks import runner as checks_runner
    from learning.memory import Memory
    from learning.target_memory import TargetMemory
    from recon import pipeline as recon_pipeline

    # 1) Consecutive empty observations prompt pivot actions
    hist = [{"obs": {"findings": 0}}, {"obs": {"findings": 0}}]
    ref = reflect({"step": 3, "task": "check active"}, {"findings": 0, "categories": ["xss"]}, thinking_level="deep", history=hist)
    assert ref["strategy_change_needed"] is True
    assert {"cross_pollinate", "run_cli_gap_tools"}.issubset(set(ref["pivot_actions"]))

    # 2) Agent grandmaster CLI ingestion + target_memory persistence
    with open(os.path.join(ctx.run_dir, "flows_A.jsonl"), "w") as f:
        f.write(json.dumps(FlowRecord("A", "GET", f"{BASE}/app", "127.0.0.1", "/app", status=200).to_dict()) + "\n")

    monkeypatch.setattr(recon_pipeline, "run", lambda c, b, passive=False: [])
    monkeypatch.setattr(checks_runner, "run", lambda c, b, eps, passive=False, categories=None: [])

    ag = PentestAgent(ctx, base_url=BASE, thinking_level="grandmaster", interactive=False, self_improve=False)
    ag.memory = Memory(str(tmp_path / "m.jsonl"))
    ag.target_memory = TargetMemory(str(tmp_path / "targets"))
    ag.strategy = Strategy(ag.memory, None)

    eps: list[Endpoint] = []
    added = ag._ingest_cli_tool_results("xss", {
        "output_lines": [f"{BASE}/discovered-by-katana"],
        "stages": [{"tool": "nuclei"}],
        "findings": 1,
    }, eps)
    assert added == 1
    assert any(e.url_template == "/discovered-by-katana" for e in eps)
    assert any("nuclei" in f.id for f in ag.findings)

    res = ag.run("grandmaster assessment")
    assert os.path.isfile(os.path.join(ctx.run_dir, "report.md"))
    assert ag.target_memory.load(BASE)["runs"] == 1
    assert isinstance(res, list)

