"""End-to-end integration tests for the connected PentestAgent orchestration:
recon -> planner -> runner applicability & wave scoping -> watcher DOM/AB leads ->
METHOD_PROBE_MAP probes -> DeepThinker lateral probes & chains -> Grounding -> Report.
"""
from __future__ import annotations

import base64
import json
import os
from types import SimpleNamespace

import pytest

from core.models import Confidence, Finding, FlowRecord, Severity
from tests.conftest import BASE


def _b64(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def _jwt(alg: str = "HS256", sub: str = "101") -> str:
    return f"{_b64({'alg': alg, 'typ': 'JWT'})}.{_b64({'sub': sub, 'role': 'user'})}.sig123"


def test_runner_applies_jwt_checks_for_cookie_query_body_and_jwe(ctx):
    from checks import runner as checks_runner
    from parser.oauth_flow import OAuthFlow

    oauth_empty = OAuthFlow()
    sigs = checks_runner.load_signatures()
    jwt_sig = next(s for s in sigs if s.get("detector") == "jwt_checks" and not s.get("active"))
    jwt_crack_sig = next(s for s in sigs if s.get("detector") == "jwt_crack")
    scope_sig = next(s for s in sigs if s.get("detector") == "scope_consent")

    # Plain flow without tokens -> JWT checks skipped
    plain = [FlowRecord("A", "GET", f"{BASE}/home", "127.0.0.1", "/home", status=200)]
    assert checks_runner._applies(jwt_sig, oauth_empty, plain) is False
    assert checks_runner._applies(jwt_crack_sig, oauth_empty, plain) is False

    # Cookie JWT -> both JWT checks apply even when Authorization Bearer & id_token are absent!
    cookie_flow = [FlowRecord(
        "A", "GET", f"{BASE}/me", "127.0.0.1", "/me",
        req_headers={"Cookie": f"session={_jwt('none')}"},
        status=200,
    )]
    assert checks_runner._applies(jwt_sig, oauth_empty, cookie_flow) is True
    assert checks_runner._applies(jwt_crack_sig, oauth_empty, cookie_flow) is True
    # Pure OAuth id_token signature still requires OAuth id_token/Bearer
    assert checks_runner._applies(scope_sig, oauth_empty, cookie_flow) is False

    # Query-string JWE (5 parts starting with eyJ) -> triggers JWT checks
    jwe_token = f"{_b64({'alg': 'dir', 'enc': 'A256GCM'})}..iv.cipher.tag"
    query_flow = [FlowRecord("A", "GET", f"{BASE}/cb?token={jwe_token}", "127.0.0.1", "/cb", status=200)]
    assert checks_runner._applies(jwt_sig, oauth_empty, query_flow) is True


def test_planner_profile_target_sig_and_wave_scoping(ctx, monkeypatch):
    from agent.core import PentestAgent
    from agent.planner import build_target_profile, create_plan
    from checks import runner as checks_runner
    from recon import pipeline as recon_pipeline

    tok = _jwt("HS256")
    with open(os.path.join(ctx.run_dir, "flows_A.jsonl"), "w") as f:
        for fr in (
            FlowRecord("A", "GET", f"{BASE}/api/orders/123?user_id=10", "127.0.0.1", "/api/orders/123",
                       req_headers={"Cookie": f"jwt={tok}"}, status=200,
                       resp_headers={"Content-Type": "application/json", "Cache-Control": "public"},
                       resp_body='{"order":123}'),
            FlowRecord("A", "POST", f"{BASE}/forgot-password", "127.0.0.1", "/forgot-password", status=200),
            FlowRecord("A", "POST", f"{BASE}/upload", "127.0.0.1", "/upload", status=200),
            FlowRecord("A", "POST", f"{BASE}/graphql", "127.0.0.1", "/graphql", status=200),
            FlowRecord("A", "GET", f"{BASE}/search?q=hi", "127.0.0.1", "/search",
                       resp_headers={"Content-Type": "text/html"}, status=200, resp_body="<html>hi</html>"),
        ):
            f.write(json.dumps(fr.to_dict()) + "\n")

    prof = build_target_profile(ctx)
    assert prof["has_jwt"] is True
    assert prof["has_cookie_auth"] is True
    assert prof["has_idor_surface"] is True
    assert prof["has_auth_bypass_surface"] is True
    assert prof["has_cache_surface"] is True
    assert prof["has_password_reset"] is True
    assert prof["has_upload"] is True
    assert prof["has_graphql"] is True
    assert prof["has_html"] is True

    plan = create_plan("full assessment", target_profile=prof)
    tasks = [s["task"].lower() for s in plan["plan"]]
    assert any("deep-think" in t for t in tasks)
    assert any("bola/idor" in t for t in tasks)

    ag = PentestAgent(ctx, base_url=BASE, interactive=False, self_improve=False, thinking_level="fast")
    sig = ag._target_sig()
    for expected_bit in ("jwt", "cookie", "idor", "graphql", "reset", "upload", "html", "cache"):
        assert expected_bit in sig

    calls: list[dict] = []
    monkeypatch.setattr(recon_pipeline, "run", lambda c, b, passive=False: [])

    def fake_checks_run(c, b, eps, passive=False, categories=None):
        calls.append({"passive": passive, "categories": set(categories) if categories else None})
        return []

    monkeypatch.setattr(checks_runner, "run", fake_checks_run)
    ag.run("full assessment")

    active_calls = [c for c in calls if not c["passive"]]
    assert len(active_calls) >= 4
    # Active steps MUST pass partitioned categories rather than repeating None (all detectors) every wave
    assert all(c["categories"] is not None for c in active_calls)
    merged_cats = set().union(*(c["categories"] for c in active_calls))
    assert {"access-control", "graphql", "password-reset", "xss", "injection-sqli-nosqli", "nosqli"}.issubset(merged_cats)


def test_agent_full_orchestration_chains_grounding_and_method_probes(ctx, tmp_path, monkeypatch):
    from agent import cli_expert as ce
    from agent import deep_thinker
    from agent.core import PentestAgent
    from agent.strategy import Strategy
    from checks import runner as checks_runner
    import engine.yaml_probe as yp
    from learning.memory import Memory
    import learning.methodology as lm
    import learning.promote as pr
    from recon import pipeline as recon_pipeline

    def _resp(status: int, body: str = "", headers: dict | None = None):
        return SimpleNamespace(status_code=status, text=body, headers=headers or {"Content-Type": "application/json"})

    with open(os.path.join(ctx.run_dir, "flows_A.jsonl"), "w") as f:
        f.write(json.dumps(FlowRecord("A", "GET", f"{BASE}/admin", "127.0.0.1", "/admin", status=403).to_dict()) + "\n")
        f.write(json.dumps(FlowRecord("A", "POST", f"{BASE}/login", "127.0.0.1", "/login", status=200).to_dict()) + "\n")
        f.write(json.dumps(FlowRecord("A", "GET", f"{BASE}/api/items/5", "127.0.0.1", "/api/items/5", status=200).to_dict()) + "\n")

    # Pre-seed a browser extension DOM finding for JWT in localStorage
    with open(os.path.join(ctx.run_dir, "dom_findings.jsonl"), "w") as f:
        f.write(json.dumps(Finding(
            id="dom_jwt",
            title="JWT stored in localStorage",
            category="jwt",
            severity=Severity.MEDIUM.value,
            confidence=Confidence.HIGH.value,
            endpoint="/app",
            evidence={"store": "localStorage", "status": 200},
        ).to_dict()) + "\n")

    monkeypatch.setattr(recon_pipeline, "run", lambda c, b, passive=False: [])

    def fake_checks_run(c, b, eps, passive=False, categories=None):
        if passive:
            return []
        cats = set(categories or [])
        out: list[Finding] = []
        if "account-linking" in cats:
            out.append(Finding(
                id="authn_pw_type_confusion",
                title="JSON login type confusion bypasses password verification",
                category="account-linking",
                severity=Severity.CRITICAL.value,
                confidence=Confidence.HIGH.value,
                endpoint="/login",
                evidence={"status": 200, "probe_url": f"{BASE}/login"},
            ))
        if "xss" in cats:
            out.append(Finding(
                id="xss_reflected_1",
                title="Reflected XSS on /api/items/5",
                category="xss",
                severity=Severity.HIGH.value,
                confidence=Confidence.HIGH.value,
                endpoint="/api/items/5",
                evidence={"status": 200},
            ))
            # Also emit an ungrounded fabricated finding to verify Grounding rejects it!
            out.append(Finding(
                id="bogus_ungrounded",
                title="Fabricated XSS",
                category="xss",
                severity=Severity.HIGH.value,
                confidence=Confidence.HIGH.value,
                endpoint="/totally/invented/route",
                evidence={"status": 200},
            ))
        return out

    monkeypatch.setattr(checks_runner, "run", fake_checks_run)

    class ProbeClient:
        def __init__(self, _c):
            pass

        def request(self, method, url, **kw):
            hdrs = {k.lower(): v for k, v in (kw.get("headers") or {}).items()}
            if hdrs.get("x-original-url") == "/admin" or hdrs.get("x-middleware-subrequest"):
                return _resp(200, '{"admin_panel":"unlocked"}')
            return _resp(403, '{"error":"denied"}')

        def close(self):
            pass

    monkeypatch.setattr(yp, "SafeClient", ProbeClient)
    monkeypatch.setattr(deep_thinker, "execute_probe", lambda *a, **kw: [])
    monkeypatch.setattr(pr, "CAND_DIR", str(tmp_path / "cands"))
    monkeypatch.setattr(lm, "LOG", str(tmp_path / "discovered_methods.md"))
    import agent.capability_builder as cb_mod
    monkeypatch.setattr(cb_mod, "STAGING", str(tmp_path / "staging"))

    agent = PentestAgent(ctx, base_url=BASE, interactive=False, self_improve=True, thinking_level="deep")
    agent.memory = Memory(str(tmp_path / "mem.jsonl"))
    agent.strategy = Strategy(agent.memory, None)

    findings = agent.run("Full connected auth & api assessment")
    f_ids = {f.id for f in findings}

    # Passive DOM lead + active checks + METHOD_PROBE_MAP self-improve probe + multi-step chains all landed
    assert "dom_jwt" in f_ids
    assert "authn_pw_type_confusion" in f_ids
    assert any(f.category == "access-control" for f in findings)
    assert "chain_xss_jwt_ato" in f_ids
    assert "chain_auth_bypass_idor_ato" in f_ids
    # Ungrounded finding was stripped before report
    assert "bogus_ungrounded" not in f_ids
    assert os.path.isfile(os.path.join(ctx.run_dir, "report.md"))
    assert os.path.isfile(os.path.join(ctx.run_dir, "report.html"))

    # CLI Expert aliases & auth command builder are cleanly wired
    for alias in ("oauth-redirect", "password-reset", "mfa", "account-linking", "sqli"):
        plan = ce.plan_for(alias)
        assert plan.chain
    cmds = ce.build_auth_commands(f"{BASE}/login")
    assert "curl_pw_type_confusion" in cmds and "curl_reset_xfh_poison" in cmds
