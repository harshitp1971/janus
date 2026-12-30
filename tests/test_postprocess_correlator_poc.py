"""Regression tests for unified checks/postprocess.py, consolidated checks/correlator.py,
CLI correlate integration, and submission-grade multi-step curl PoC reporting."""
from __future__ import annotations

import json
import os
from types import SimpleNamespace

from checks.postprocess import (
    assign_verification_verdict,
    calibrate_confidence,
    deduplicate_findings,
    postprocess_with_rejected,
)
from checks.correlator import correlate_findings
from core.models import Confidence, Finding, FlowRecord, Severity
from report import generator as report_gen
from tests.conftest import BASE


def test_postprocess_dedup_calibration_grounding_and_info_suppression(ctx):
    flows = [
        FlowRecord("A", "GET", f"{BASE}/search?q=1", "127.0.0.1", "/search?q=1", status=200),
        FlowRecord("A", "GET", f"{BASE}/fetch?url=https://a.example", "127.0.0.1", "/fetch", status=200),
        FlowRecord("A", "POST", f"{BASE}/sso", "127.0.0.1", "/sso", status=200),
    ]
    raw = [
        # Duplicate passive + active XSS across two query variants on /search
        Finding(
            id="xss_passive", title="Reflected XSS lead", category="xss",
            severity=Severity.MEDIUM.value, confidence=Confidence.LOW.value,
            endpoint=f"{BASE}/search?q=1", evidence={"param": "q", "context": "html_body"},
        ),
        Finding(
            id="xss_context_breakout", title="Reflected XSS breakout confirmed", category="xss",
            severity=Severity.HIGH.value, confidence=Confidence.MEDIUM.value,
            endpoint=f"{BASE}/search?q=2",
            evidence={"param": "q", "context": "html_body", "status": 200, "false_positive_assessment": "verified"},
        ),
        # SSRF INFO lead on /fetch (should be collapsed/suppressed alongside confirmed SSRF)
        Finding(
            id="ssrf_surface", title="SSRF surface url at /fetch", category="ssrf",
            severity=Severity.INFO.value, confidence=Confidence.HIGH.value,
            endpoint="/fetch", evidence={"param": "url"},
        ),
        Finding(
            id="ssrf_oob_confirmed", title="SSRF OOB confirmed at /fetch", category="ssrf",
            severity=Severity.HIGH.value, confidence=Confidence.MEDIUM.value,
            endpoint="/fetch", evidence={"param": "url", "oob_url": "http://oob.test/t1", "hits": 1},
        ),
        # Standalone INFO surface on /sso (should stay and calibrate confidence -> medium)
        Finding(
            id="saml_sso_surface", title="SAML SSO surface", category="saml",
            severity=Severity.INFO.value, confidence=Confidence.HIGH.value,
            endpoint="/sso", evidence={"endpoint": "/sso"},
        ),
        # Subdomain takeover with legitimate 404 signature MUST survive grounding
        Finding(
            id="subdomain_takeover_confirmed", title="Subdomain takeover on sub.127.0.0.1", category="subdomain-takeover",
            severity=Severity.HIGH.value, confidence=Confidence.HIGH.value,
            endpoint="sub.127.0.0.1", evidence={"provider": "Fly.io", "status": 404},
        ),
        # Fabricated high-confidence finding with blocked 403 -> rejected by grounding
        Finding(
            id="fake_bypass", title="Claimed bypass on /fetch", category="access-control",
            severity=Severity.HIGH.value, confidence=Confidence.HIGH.value,
            endpoint="/fetch", evidence={"status": 403},
        ),
    ]

    kept, rejected = postprocess_with_rejected(
        raw, flows=flows, endpoints=[], base_url=BASE, scope=ctx.scope, audit=ctx.audit, correlate=False
    )
    ids = {f.id for f in kept}

    assert "xss_context_breakout" in ids and "xss_passive" not in ids
    xss_win = next(f for f in kept if f.id == "xss_context_breakout")
    assert xss_win.confidence == Confidence.HIGH.value
    assert xss_win.evidence["deduplicated_count"] == 2
    assert "repro_steps_curl" in xss_win.evidence
    assert "Step 1" in xss_win.poc and "curl " in xss_win.poc

    assert "ssrf_oob_confirmed" in ids and "ssrf_surface" not in ids
    ssrf_win = next(f for f in kept if f.id == "ssrf_oob_confirmed")
    assert ssrf_win.confidence == Confidence.HIGH.value

    saml_info = next(f for f in kept if f.id == "saml_sso_surface")
    assert saml_info.confidence == Confidence.MEDIUM.value

    assert "subdomain_takeover_confirmed" in ids
    assert any(r[0].id == "fake_bypass" for r in rejected)


def test_unified_correlator_all_chains_and_no_info_chains():
    # Pure INFO findings must NOT trigger exploit chains
    info_only = [
        Finding(id="ssrf_surface", title="SSRF surface", category="ssrf", severity="info", endpoint="/a"),
        Finding(id="jwt_surface", title="JWT seen", category="jwt", severity="info", endpoint="/a"),
    ]
    assert correlate_findings(info_only) == []

    confirmed = [
        Finding(id="cors_arbitrary_origin", title="CORS reflect", category="cors", severity="high", endpoint="/api/me"),
        Finding(id="bopla_excessive_data", title="PII leak", category="bopla", severity="high", endpoint="/api/me"),
        Finding(id="open_redirect", title="Open redirect", category="open-redirect", severity="medium", endpoint="/redir"),
        Finding(id="oauth_redirect_uri", title="Loose OAuth", category="oauth-redirect", severity="high", endpoint="/authorize"),
        Finding(id="idor_1", title="IDOR", category="access-control", severity="high", endpoint="/orders/1"),
        Finding(id="mass_1", title="Mass Assign", category="mass-assignment", severity="high", endpoint="/users/1"),
        Finding(id="crlf_header_injection_confirmed", title="CRLF", category="crlf-injection", severity="high", endpoint="/set"),
        Finding(id="session_cookie_flags", title="Session", category="session", severity="medium", endpoint="/login"),
    ]
    chains = correlate_findings(confirmed)
    cids = {c.id for c in chains}
    assert {
        "chain_cors_api_exfil",
        "chain_open_redirect_oauth_theft",
        "chain_mass_assign_idor_privesc",
        "chain_crlf_session_cache_escalation",
    } <= cids
    cors_chain = next(c for c in chains if c.id == "chain_cors_api_exfil")
    assert cors_chain.severity == Severity.CRITICAL.value
    assert "Step 1:" in cors_chain.poc
    assert cors_chain.evidence["supporting"]


def test_core_cmd_analyze_correlates_dom_and_renders_appendix(ctx, monkeypatch):
    import main
    from checks import runner as cr

    with open(os.path.join(ctx.run_dir, "flows_A.jsonl"), "w") as fh:
        fh.write(json.dumps(FlowRecord("A", "GET", f"{BASE}/home?q=1", "127.0.0.1", "/home", status=200).to_dict()) + "\n")
        fh.write(json.dumps(FlowRecord("A", "GET", f"{BASE}/webauthn/options", "127.0.0.1", "/webauthn/options", status=200).to_dict()) + "\n")
    with open(os.path.join(ctx.run_dir, "dom_findings.jsonl"), "w") as fh:
        fh.write(json.dumps(Finding(
            id="dom_jwt",
            title="JWT stored in localStorage",
            category="jwt",
            severity=Severity.MEDIUM.value,
            confidence=Confidence.HIGH.value,
            endpoint="/app",
            evidence={"store": "localStorage", "status": 200},
        ).to_dict()) + "\n")

    monkeypatch.setattr(main, "_ctx", lambda run_dir=None: ctx)
    monkeypatch.setattr(cr, "run", lambda *a, **kw: [
        Finding(
            id="xss_reflected",
            title="Reflected XSS on /home",
            category="xss",
            severity=Severity.HIGH.value,
            confidence=Confidence.HIGH.value,
            endpoint="/home",
            evidence={"param": "q", "status": 200, "false_positive_assessment": "verified"},
        ),
        Finding(
            id="webauthn_present",
            title="WebAuthn ceremony observed",
            category="webauthn",
            severity=Severity.INFO.value,
            confidence=Confidence.MEDIUM.value,
            endpoint="/webauthn/options",
            evidence={"endpoint": "/webauthn/options"},
        ),
    ])

    args = SimpleNamespace(
        run_dir=ctx.run_dir,
        target=BASE,
        passive=True,
        no_recon=True,
        only=None,
        agent=False,
    )
    main.cmd_analyze(args)

    md_txt = open(os.path.join(ctx.run_dir, "report.md")).read()
    html_txt = open(os.path.join(ctx.run_dir, "report.html")).read()
    rep_json = json.load(open(os.path.join(ctx.run_dir, "report.json")))

    assert any(r["id"] == "chain_xss_jwt_ato" for r in rep_json)
    assert "Reproducible Verification Sequence" in md_txt
    assert "Step 1" in md_txt and ("curl -i -s" in md_txt or "localStorage" in md_txt)
    assert "Informational & Reconnaissance Surface Appendix" in md_txt
    assert "Informational &amp; Reconnaissance Surface Leads" in html_txt


def test_verification_verdict_separates_confirmed_plausible_heuristic():
    """Every finding gets an explicit verification verdict (research #1: unverified findings)."""
    raw = [
        Finding(id="ssrf_oob_confirmed", title="SSRF OOB hit", category="ssrf",
                severity=Severity.HIGH.value, evidence={"oob_url": "http://oob.example/x", "hits": 1}),
        Finding(id="idor_ato", title="IDOR cross-user", category="access-control",
                severity=Severity.HIGH.value, evidence={"ctrl_status": 200, "status": 200, "distinct_ids": ["7", "8"]}),
        Finding(id="redirect_uri_probe", title="redirect_uri replay", category="oauth-redirect",
                severity=Severity.MEDIUM.value, evidence={"replay_status": 200}),
        Finding(id="xss_dom_static", title="JS DOM sink", category="xss",
                severity=Severity.LOW.value, evidence={"param": "q", "context": "html_body"}),
        Finding(id="authn_bypass_401", title="bypass blocked", category="access-control",
                severity=Severity.MEDIUM.value, evidence={"ctrl_status": 200, "status": 403}),
    ]
    out = {f.id: (f.evidence or {}).get("verdict") for f in assign_verification_verdict(raw)}
    assert out["ssrf_oob_confirmed"] == "confirmed"      # direct OOB proof
    assert out["idor_ato"] == "confirmed"                # cross-user distinct ids + non-4xx control
    assert out["redirect_uri_probe"] == "plausible"      # active ran, no decisive proof
    assert out["xss_dom_static"] == "heuristic"          # passive/static pattern only
    assert out["authn_bypass_401"] == "heuristic"        # control returned 403 -> not a bypass
