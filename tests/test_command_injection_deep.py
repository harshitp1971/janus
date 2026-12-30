"""Regression tests for HackTricks Command Injection, Filter Bypasses & Argument Injection."""
from __future__ import annotations

import json
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import checks.runner as checks_runner
from checks.base import CheckInput
from core.models import Finding, FlowRecord, Severity
from core.oob import OOBManager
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


def test_cmdi_echo_concat_windows_bypass_arg_flag_and_fp_control(ctx, monkeypatch):
    from checks.detectors import command_surface as csmod

    called_urls: list[str] = []

    class CmdiClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            called_urls.append(url)
            p = urlparse(url)
            qs = parse_qs(p.query)

            if p.path == "/ping":
                val = (qs.get("host") or [""])[0]
                if "ar7k9z$(echo _cmd9x)" in val:
                    return _resp(200, "Output: 1.1.1.1ar7k9z_cmd9x")
                return _resp(200, "Output: 1.1.1.1")

            if p.path == "/arith":
                val = (qs.get("q") or [""])[0]
                if "ar7$((1337+3004))z" in val:
                    return _resp(200, "Eval=ar74341z")
                return _resp(200, "Eval=1")

            if p.path == "/waf_ifs":
                val = (qs.get("cmd") or [""])[0]
                if ";e'c'h'o'${IFS}ar7k9z\"\"_cmd9x;" in val:
                    return _resp(200, "ar7k9z_cmd9x")
                if any(c in val for c in (" ", "$(", "`")):
                    return _resp(403, "WAF blocked")
                return _resp(200, "ok")

            if p.path == "/git-clone":
                val = (qs.get("repo") or [""])[0]
                if val == "--help":
                    return _resp(200, "usage: git clone [<options>] [--] <repo> [<dir>]\n    --branch <name>")
                return _resp(400, '{"error":"bad repo"}')

            if p.path == "/echo_fp":
                # Literally reflects raw payload unparsed — MUST NOT match!
                val = (qs.get("q") or [""])[0]
                return _resp(200, f"You searched: {val}")

            if p.path == "/static_marker":
                # Always outputs marker in control too — MUST NOT match!
                return _resp(200, "fixed banner ar7k9z_cmd9x ar74341z usage: help")

            return _resp(200, "ok")

        def post(self, url, **kw):
            called_urls.append(url)
            p = urlparse(url)
            if p.path == "/win":
                obj = json.loads(kw["content"].decode())
                val = obj.get("target", "")
                if "& echo ar7k9z^_cmd9x &" in val:
                    return _resp(200, "srv\r\nar7k9z_cmd9x")
                return _resp(200, "srv")
            if p.path == "/brace_form":
                form_qs = parse_qs(str(kw.get("data") or ""))
                val = (form_qs.get("input") or [""])[0]
                if ";{printf,ar7k9z%s,_cmd9x};" in val:
                    return _resp(200, "ar7k9z_cmd9x")
                return _resp(200, "ok")
            return _resp(200, "ok")

        def close(self):
            pass

    monkeypatch.setattr(csmod, "SafeClient", CmdiClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/ping?host=1.1.1.1", "127.0.0.1", "/ping", status=200),
            FlowRecord("A", "GET", f"{BASE}/arith?q=1", "127.0.0.1", "/arith", status=200),
            FlowRecord("A", "GET", f"{BASE}/waf_ifs?cmd=1", "127.0.0.1", "/waf_ifs", status=200),
            FlowRecord("A", "GET", f"{BASE}/git-clone?repo=a.git", "127.0.0.1", "/git-clone", status=200),
            FlowRecord("A", "GET", f"{BASE}/echo_fp?q=1", "127.0.0.1", "/echo_fp", status=200),
            FlowRecord("A", "GET", f"{BASE}/static_marker?q=1", "127.0.0.1", "/static_marker", status=200),
            FlowRecord(
                "A", "POST", f"{BASE}/win", "127.0.0.1", "/win",
                req_headers={"Content-Type": "application/json"},
                req_body='{"target":"srv"}',
                status=200,
            ),
            FlowRecord(
                "A", "POST", f"{BASE}/brace_form", "127.0.0.1", "/brace_form",
                req_headers={"Content-Type": "application/x-www-form-urlencoded"},
                req_body="input=1",
                status=200,
            ),
            FlowRecord(
                "A", "POST", f"{BASE}/account/delete", "127.0.0.1", "/account/delete",
                req_headers={"Content-Type": "application/x-www-form-urlencoded"},
                req_body="confirm=1",
                status=200,
            ),
        ],
        "B": [],
    })
    out = csmod.run(_ci(ctx, store, {"detector_fn": "active", "active": True}))
    by_ep = {(f.endpoint, f.id): f for f in out}

    assert ("/ping", "command_injection_echo_confirmed") in by_ep
    assert ("/arith", "command_injection_echo_confirmed") in by_ep
    assert ("/win", "command_injection_echo_confirmed") in by_ep
    assert by_ep[("/win", "command_injection_echo_confirmed")].evidence["surface"] == "json"
    assert ("/waf_ifs", "command_injection_filter_bypass") in by_ep
    assert ("/brace_form", "command_injection_filter_bypass") in by_ep
    assert by_ep[("/brace_form", "command_injection_filter_bypass")].evidence["surface"] == "form"
    assert ("/git-clone", "command_injection_argument_flag") in by_ep
    assert not any(f.endpoint == "/echo_fp" for f in out)
    assert not any(f.endpoint == "/static_marker" for f in out)
    assert not any("/account/delete" in u for u in called_urls)


def test_cmdi_time_blind_jitter_control_and_oob_lookup(ctx, monkeypatch):
    from checks.detectors import command_surface as csmod

    clock = {"t": 100.0}
    monkeypatch.setattr(csmod, "_now", lambda: clock["t"])

    oob = OOBManager()
    oob.bind_in_process_base("http://127.0.0.1:5999")
    ctx.oob = oob

    class BlindCmdiClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            p = urlparse(url)
            val = (parse_qs(p.query).get("cmd") or [""])[0]
            if p.path == "/slow_exec":
                if ";sleep${IFS}2;" in val:
                    clock["t"] += 2.1
                elif ";sleep${IFS}0;" in val:
                    clock["t"] += 0.05
                else:
                    clock["t"] += 0.05
                return _resp(200, "queued")

            if p.path == "/jitter_fp":
                # Simulate noisy spike hitting both 2s payload and 0s control
                if ";sleep 2;" in val or ";sleep 0;" in val:
                    clock["t"] += 2.05
                else:
                    clock["t"] += 0.05
                return _resp(200, "ok")

            if p.path == "/async_job":
                clock["t"] += 0.02
                if "curl${IFS}" in val:
                    oob.record_hit(val)
                return _resp(202, "accepted")

            clock["t"] += 0.05
            return _resp(200, "ok")

        def close(self):
            pass

    monkeypatch.setattr(csmod, "SafeClient", BlindCmdiClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/slow_exec?cmd=ok", "127.0.0.1", "/slow_exec", status=200),
            FlowRecord("A", "GET", f"{BASE}/jitter_fp?cmd=ok", "127.0.0.1", "/jitter_fp", status=200),
            FlowRecord("A", "GET", f"{BASE}/async_job?cmd=sync", "127.0.0.1", "/async_job", status=200),
        ],
        "B": [],
    })
    out = csmod.run(_ci(ctx, store, {"detector_fn": "active", "active": True}))
    by_ep = {(f.endpoint, f.id): f for f in out}

    assert ("/slow_exec", "command_injection_time_blind") in by_ep
    assert by_ep[("/slow_exec", "command_injection_time_blind")].severity == Severity.CRITICAL.value
    assert not any(f.endpoint == "/jitter_fp" for f in out)
    assert ("/async_job", "command_injection_oob_confirmed") in by_ep


def test_cmdi_passive_windows_json_and_cross_layer_integration(ctx):
    from checks.detectors import command_surface as csmod
    from checks.postprocess import postprocess_findings
    from agent.strategy import Strategy, METHOD_LADDER, METHOD_PROBE_MAP
    from agent.deep_thinker import _compile_lens_hypotheses, cross_pollinate_hypotheses
    from agent.endpoint_hypothesizer import ALLOWED_CATEGORIES
    from agent.cli_expert import build_command_injection_commands

    store = FakeStore({
        "A": [
            FlowRecord(
                "A", "POST", f"{BASE}/convert", "127.0.0.1", "/convert",
                req_headers={"Content-Type": "application/json"},
                req_body='{"format":"png","file":"x.svg"}',
                status=500,
                resp_body="'ffmpeg' is not recognized as an internal or external command",
            ),
        ],
        "B": [],
    })
    passive = csmod.run(_ci(ctx, store, {"detector_fn": "passive"}))
    pids = {f.id for f in passive}
    assert "command_subprocess_error_leak" in pids
    assert any(f.id == "command_execution_input_surface" and f.evidence["surface"] == "json" for f in passive)

    sigs = checks_runner.load_signatures()
    assert any(s.get("id") == "command_surface_active" and s.get("active") is True for s in sigs)

    f_cmd = Finding(
        id="command_injection_filter_bypass",
        title="CMDi IFS Bypass",
        category="command-surface",
        severity="critical",
        confidence="high",
        endpoint="/convert",
        evidence={"evaluated_marker": "ar7k9z_cmd9x", "probe_url": f"{BASE}/convert?cmd=;echo"},
    )
    f_acc = Finding(
        id="access_control_bypass",
        title="Authz Bypass",
        category="access-control",
        severity="high",
        confidence="high",
        endpoint="/admin/convert",
    )
    processed = postprocess_findings([f_cmd, f_acc], correlate=True)
    proc_ids = {f.id for f in processed}
    assert "chain_command_surface_rce_escalation" in proc_ids
    cmd_proc = next(f for f in processed if f.id == "command_injection_filter_bypass")
    assert cmd_proc.evidence["verdict"] == "confirmed"
    assert any("ar7k9z_cmd9x" in step for step in (cmd_proc.evidence.get("repro_steps_curl") or []))

    assert "command-surface" in ALLOWED_CATEGORIES
    assert "cmdi_ifs_brace_quote_wildcard_bypass" in METHOD_LADDER["command-surface"]
    assert "cmdi_argument_flag_injection" in METHOD_PROBE_MAP
    assert any(c == "command-surface" for c, _ in Strategy().generate_mixed_methods({"file-upload"}))

    flows = [FlowRecord("A", "GET", f"{BASE}/ping?host=1.1.1.1", "127.0.0.1", "/ping", status=200)]
    lenses = _compile_lens_hypotheses(flows, already_found_cats=set())
    mixes = cross_pollinate_hypotheses(flows, existing_findings=[f_cmd])
    assert any(cat == "command-surface" for _l, cat, _h, _s in lenses)
    assert any(name == "cross_mix:cmdi_ifs_or_arg_bypass" for name, _c, _h, _s in mixes)

    cmds = build_command_injection_commands(f"{BASE}/ping", param="host")
    assert {"curl_cmdi_ifs_bypass", "curl_cmdi_brace_printf", "curl_cmdi_arg_help_flag"} <= set(cmds)
