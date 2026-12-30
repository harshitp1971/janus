"""Tests for agent/cli_expert.py — catalog, chain registration, parsing, and the
chain runner. The runner is exercised via a tiny fake tool (echo-based) so these
tests don't require subfinder/nuclei/etc. on PATH.
"""
from __future__ import annotations

import json
import os
import shutil

import pytest

from agent import cli_expert as ce
from agent.cli_expert import CliTool, Stage


# ----- catalog + lookup -------------------------------------------------------

def test_catalog_has_core_tools():
    cat = ce.catalog()
    for name in ("subfinder", "httpx", "nuclei", "gau", "dalfox", "jwt_tool"):
        assert name in cat, f"{name} missing from catalog"


def test_available_for_class_filters_by_path(monkeypatch):
    # pretend only 'curl' is available
    def fake_which(name):
        return "/usr/bin/curl" if name == "curl" else None
    monkeypatch.setattr(ce.shutil, "which", fake_which)
    cors_tools = ce.available_for_class("cors")
    names = {t.name for t in cors_tools}
    assert "curl" in names
    assert "httpx" not in names   # not on PATH in this monkeypatch


def test_preferred_tool_prefers_specific_purpose(monkeypatch):
    # everything available
    monkeypatch.setattr(ce.shutil, "which", lambda n: "/usr/bin/" + n)
    # xss has: dalfox(scan), kxss(scan), katana(discover), gau(discover), ...
    pick = ce.preferred_tool("xss")
    assert pick is not None
    assert pick.purpose in ("scan", "exploit")


def test_register_tool_extends_catalog():
    custom = CliTool(name="mytool", bin="mytool", purpose="scan",
                     vuln_classes=["xss"], takes="stdin", emits="lines")
    ce.register_tool(custom)
    assert "mytool" in ce.catalog()
    # cleanup — don't leak into other tests
    del ce._CATALOG["mytool"]


# ----- plan_for ---------------------------------------------------------------

def test_plan_for_unknown_class_has_no_chain():
    plan = ce.plan_for("nonexistent-class-xyz")
    assert plan.chain == []
    assert plan.available is False
    assert "no chain" in plan.notes.lower()


def test_plan_for_known_class_lists_chain(monkeypatch):
    # make everything 'available'
    monkeypatch.setattr(ce.shutil, "which", lambda n: "/usr/bin/" + n)
    plan = ce.plan_for("subdomain-takeover")
    assert plan.chain == ["subfinder", "dnsx", "httpx", "nuclei"]
    assert plan.available is True
    assert plan.missing == []


def test_plan_for_reports_missing_tools(monkeypatch):
    monkeypatch.setattr(ce.shutil, "which", lambda n: None)
    plan = ce.plan_for("subdomain-takeover")
    assert plan.available is False
    assert "subfinder" in plan.missing
    assert "nuclei" in plan.missing


# ----- output parsing ---------------------------------------------------------

def test_build_cmd_uses_arg_prefix():
    tool = CliTool("fake", "fake", "discover", takes="arg", arg_prefix="-d")
    cmd = ce._build_cmd(tool, [], "example.com", None)
    assert cmd == ["fake", "-d", "example.com"]


def test_build_cmd_positional_arg_without_prefix():
    tool = CliTool("fake", "fake", "fuzz", takes="arg")
    cmd = ce._build_cmd(tool, ["--flag"], "https://x/", None)
    assert cmd == ["fake", "--flag", "https://x/"]


def test_subfinder_catalog_entry_uses_d_flag():
    # regression: subfinder requires `-d <domain>` not positional
    t = ce._CATALOG["subfinder"]
    assert t.arg_prefix == "-d"


def test_parse_output_jsonl_extracts_url():
    tool = CliTool("fake", "fake", "scan", emits="jsonl")
    raw = ('{"url":"https://a.example.com"}\n'
           '{"host":"b.example.com"}\n'
           '{"other":"value"}\n'
           'not-json\n')
    lines, structured = ce._parse_output(tool, raw, None)
    assert "https://a.example.com" in lines
    assert "b.example.com" in lines
    assert "not-json" in lines           # non-json preserved as a line
    assert len(structured) == 3          # 3 valid json entries


def test_parse_output_plain_lines_strips_empty():
    tool = CliTool("fake", "fake", "discover", emits="lines")
    lines, structured = ce._parse_output(tool, "a\n\nb\n  \nc\n", None)
    assert lines == ["a", "b", "c"]
    assert structured == []


def test_parse_output_json_handles_ffuf_shape():
    tool = CliTool("fake", "fake", "fuzz", emits="json")
    raw = json.dumps({"results": [{"url": "https://x/1"}, {"url": "https://x/2"}]})
    lines, structured = ce._parse_output(tool, raw, None)
    assert lines == ["https://x/1", "https://x/2"]
    assert len(structured) == 1


def test_parse_output_reads_from_out_file(tmp_path):
    tool = CliTool("fake", "fake", "fuzz", emits="jsonl", output_flag="-o")
    out = tmp_path / "out.jsonl"
    out.write_text('{"url":"https://only-in-file.example"}\n')
    lines, structured = ce._parse_output(tool, "", str(out))
    assert lines == ["https://only-in-file.example"]


# ----- chain runner (end-to-end via echo-backed fake tools) -------------------

@pytest.fixture
def fake_echo_tool():
    """Register a trivial tool backed by /bin/cat (identity transform on stdin).
    This lets run_chain exercise the real subprocess path without external deps.
    """
    assert shutil.which("cat"), "cat must be on PATH for this test"
    t = CliTool(name="catpipe", bin="cat", purpose="discover",
                vuln_classes=["test"], takes="stdin", emits="lines")
    ce.register_tool(t)
    ce.register_chain("catpipe-chain", [Stage("catpipe"), Stage("catpipe")])
    yield t
    del ce._CATALOG["catpipe"]
    del ce.CHAINS["catpipe-chain"]


def test_run_chain_pipes_stage_output_into_next(fake_echo_tool):
    result = ce.run_chain("catpipe-chain", seed="hello-seed")
    assert result.ok is True
    assert result.chain == ["catpipe", "catpipe"]
    assert len(result.stages) == 2
    # seed went in; both stages echoed it
    assert "hello-seed" in result.output_lines
    for s in result.stages:
        assert s["rc"] == 0


def test_run_chain_unknown_class_fails_cleanly():
    r = ce.run_chain("no-such-class", seed="x")
    assert r.ok is False
    assert "no chain" in r.error


def test_run_chain_missing_tool_in_stage_recorded_as_error():
    stages = [Stage("totally-unknown-tool")]
    r = ce.run_chain("test", seed="x", stages=stages)
    assert r.ok is False
    assert r.stages[0]["error"] == "unknown tool"


def test_run_chain_handles_uninstalled_tool(monkeypatch):
    # pretend nothing is installed
    monkeypatch.setattr(ce.shutil, "which", lambda n: None)
    r = ce.run_chain("subdomain-takeover", seed="example.com")
    assert r.ok is False
    # every stage should report 'not installed'
    for s in r.stages:
        assert "not installed" in (s.get("error") or "")


# ----- summarize --------------------------------------------------------------

def test_summarize_compacts_result(fake_echo_tool):
    r = ce.run_chain("catpipe-chain", seed="hello")
    summary = ce.summarize(r)
    assert summary["chain"] == ["catpipe", "catpipe"]
    assert summary["ok"] is True
    assert len(summary["stages"]) == 2
    assert all("tool" in s and "rc" in s for s in summary["stages"])


# ----- missing-tool discovery, safe install & immediate escalation -----------

def test_tool_manager_full_registry_missing_for_and_fallback_install(ctx, monkeypatch):
    from tools import tool_manager as tm

    assert {"subfinder", "httpx", "nuclei", "dalfox", "arjun", "sqlmap", "nomore403", "ffuf"} <= set(tm.REGISTRY)
    # Deterministic regardless of which tools happen to be installed on the host:
    # with nothing installed, missing_for must surface the xss-class tool(s).
    with monkeypatch.context() as m:
        m.setattr(tm, "is_installed", lambda tool: False)
        assert tm.missing_for(["xss"])

    # Simulate pipx missing, python -m pip present, and post-install `arjun` becomes available
    installed_set: set[str] = set()
    ran_cmds: list[list[str]] = []

    def fake_which(name):
        if name == "pipx":
            return None
        if name.endswith("python") or name.endswith("python3") or "python3" in name or name in installed_set:
            return f"/usr/bin/{name}"
        return None

    def fake_run(cmd, **kw):
        ran_cmds.append(list(cmd))
        installed_set.add("arjun")
        return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    monkeypatch.setattr(tm.shutil, "which", fake_which)
    monkeypatch.setattr(tm.subprocess, "run", fake_run)

    res = tm.install_tool("arjun", audit=ctx.audit)
    assert res["ok"] is True
    assert ran_cmds and "-m" in ran_cmds[0] and "pip" in ran_cmds[0]


def test_tools_access_ensure_missing_tools_guardrail_and_cli_chain_auto_install(ctx, monkeypatch):
    from agent import capability_builder as cb
    from agent import cli_expert as ce
    from agent.operator import Operator
    from agent.tools_access import ToolsAccess
    from tools import tool_manager as tm

    prop = cb.plan_tool_install("dalfox")
    assert prop.install_cmd and "dalfox" in " ".join(prop.install_cmd)

    # Interactive=False, auto_install=False must safely refuse auto-install
    monkeypatch.setattr(ce.shutil, "which", lambda n: None)
    monkeypatch.setattr(tm.shutil, "which", lambda n: None)
    locked = ToolsAccess(ctx, Operator(interactive=False), allow_gated=False, auto_install=False)
    declined = locked.ensure_missing_tools(["dalfox"], reason="deep xss check")
    assert declined.ok is False and "declined" in declined.note

    # With auto_install=True, missing tool gets installed and chain executes immediately
    avail: set[str] = set()
    monkeypatch.setattr(ce.shutil, "which", lambda n: f"/usr/bin/{n}" if (n in avail or n == "go") else None)
    monkeypatch.setattr(tm.shutil, "which", lambda n: f"/usr/bin/{n}" if (n in avail or n == "go") else None)
    def fake_install_run(cmd, **kw):
        joined = " ".join(cmd)
        if "dalfox" in joined:
            avail.add("dalfox")

    monkeypatch.setattr(tm.subprocess, "run", fake_install_run)

    ce.register_chain("_test_install_chain", [Stage("dalfox")])
    executed: list[list[str]] = []
    monkeypatch.setattr(
        ce, "run_chain",
        lambda vc, seed, **kw: (executed.append([vc, seed]), ce.ChainResult(chain=["dalfox"], stages=[{"tool": "dalfox", "rc": 0}], ok=True))[1],
    )
    try:
        # auto_install=True installs missing tool even when allow_gated=False; allow_gated=True runs the chain too
        gated_tools = ToolsAccess(ctx, Operator(interactive=False), allow_gated=False, auto_install=True)
        inst = gated_tools.ensure_missing_tools("_test_install_chain", reason="need dalfox")
        assert inst.ok is True and "dalfox" in avail

        avail.clear()
        agent_tools = ToolsAccess(ctx, Operator(interactive=False), allow_gated=True, auto_install=True)
        res = agent_tools.cli_chain("_test_install_chain", "https://target.example", reason="need dalfox")
        assert res.ok is True
        assert "dalfox" in avail
        assert executed == [["_test_install_chain", "https://target.example"]]
    finally:
        del ce.CHAINS["_test_install_chain"]


def test_agent_self_improve_triggers_missing_tool_install_on_extended_and_keeps_staging_clean(ctx, tmp_path, monkeypatch):
    from agent.core import PentestAgent
    from agent import cli_expert as ce
    from agent.strategy import Strategy
    from core.models import FlowRecord
    from learning.memory import Memory
    from tools import tool_manager as tm

    with open(os.path.join(ctx.run_dir, "flows_A.jsonl"), "w") as f:
        f.write(json.dumps(FlowRecord("A", "GET", "http://127.0.0.1:5000/page?q=1", "127.0.0.1", "/page", status=200).to_dict()) + "\n")

    avail: set[str] = set()
    installed_calls: list[str] = []
    monkeypatch.setattr(ce.shutil, "which", lambda n: f"/usr/bin/{n}" if n in avail else None)
    monkeypatch.setattr(tm.shutil, "which", lambda n: f"/usr/bin/{n}" if n in avail else None)

    def fake_install_tool(name, **kw):
        installed_calls.append(name)
        avail.add("nomore403" if name == "nomore403" else name)
        return {"ok": True, "name": name}

    monkeypatch.setattr(tm, "install_tool", fake_install_tool)
    monkeypatch.setattr(
        ce, "run_chain",
        lambda vc, seed, **kw: ce.ChainResult(chain=["nomore403"], stages=[{"tool": "nomore403", "rc": 0}], ok=True),
    )

    # Probe ONLY access-control extended escalation quickly with mocked next_methods returning round 2
    agent = PentestAgent(ctx, base_url="http://127.0.0.1:5000", thinking_level="fast",
                         interactive=False, self_improve=True, auto_install_tools=True)
    agent.memory = Memory(str(tmp_path / "mem.jsonl"))
    agent.strategy = Strategy(agent.memory, None)
    # Limit METHOD_LADDER check via monkeypatch to access-control so test is instant
    import agent.capability_builder as cb_mod
    import agent.core as core_mod
    monkeypatch.setattr(cb_mod, "STAGING", str(tmp_path / "staging"))
    monkeypatch.setattr(core_mod, "METHOD_LADDER", {"access-control": ["path_norm_dotdot"]})
    monkeypatch.setattr(core_mod, "execute_probe", lambda *a, **kw: [])
    agent._self_improve()
    assert "nomore403" in installed_calls
    # Ensure registered categories don't create junk _staging TODO files
    staging_py = [fn for fn in os.listdir(os.path.join("agent", "_staging")) if fn.endswith(".py")]
    assert not staging_py
    assert not os.path.exists(str(tmp_path / "staging"))

