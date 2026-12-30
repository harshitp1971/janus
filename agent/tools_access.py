"""The agent's 'hands' — one gated, audited registry of every capability.

Design rule: the agent gets broad reach, including planning/installing missing
deep-testing tools on demand, while side-effectful actions (shell, tool install,
CLI chains) enforce operator confirmation (or explicit session allow_gated /
auto_install consent) and full audit logging.
"""
from __future__ import annotations

import shlex
import subprocess
from dataclasses import dataclass
from typing import Any

from agent.operator import Operator


@dataclass
class ToolResult:
    ok: bool
    data: Any = None
    note: str = ""


class ToolsAccess:
    def __init__(self, ctx, operator: Operator, allow_gated: bool = False,
                 auto_install: bool | None = None):
        self.ctx = ctx
        self.operator = operator
        self.allow_gated = allow_gated
        if auto_install is None:
            auto_install = bool(ctx.settings.get("agent", {}).get("auto_install_tools", False))
        self.auto_install = bool(auto_install or allow_gated)

    # ---- gated: terminal -----------------------------------------------------
    def terminal(self, command: str, reason: str = "") -> ToolResult:
        """Run a shell command — GATED. Dry-run unless the operator approves."""
        self.ctx.audit.record("terminal_request", command, reason=reason)
        approved = self.allow_gated or self.operator.confirm(f"Run command: {command!r}?")
        if not approved:
            return ToolResult(False, note="declined (dry-run): " + command)
        self.ctx.audit.record("terminal_run", command, reason="approved")
        try:
            out = subprocess.run(shlex.split(command), capture_output=True, text=True, timeout=120)
            return ToolResult(
                True,
                {"stdout": out.stdout[:4000], "stderr": out.stderr[:1000], "code": out.returncode},
            )
        except Exception as e:
            return ToolResult(False, note=str(e))

    # ---- gated: single tool install (via capability_builder) -----------------
    def ensure_tool(self, name: str, github_url: str = "") -> ToolResult:
        from agent import capability_builder as cb
        from agent import cli_expert
        if cli_expert.is_available(name):
            return ToolResult(True, "ALREADY_INSTALLED", note=f"{name} already available")
        proposal = cb.plan_tool_install(name, github_url)
        if not proposal.install_cmd:
            return ToolResult(False, note=f"no install plan for {name}")
        ok = cb.approve_install(
            proposal, self.operator, self.ctx.audit, allow_auto=self.auto_install
        )
        return ToolResult(ok, proposal.status, note=proposal.note)

    # ---- gated: batch detect & install missing tools for deep testing --------
    def ensure_missing_tools(self, tools_or_class: list[str] | str, reason: str = "") -> ToolResult:
        """Detect missing tools (for a vuln class or explicit list), obtain consent
        (auto_install / allow_gated or operator prompt), and install them cleanly."""
        from agent import capability_builder as cb
        from agent import cli_expert

        if isinstance(tools_or_class, str):
            plan = cli_expert.plan_for(tools_or_class)
            candidate_names = list(plan.chain)
        else:
            candidate_names = [str(n) for n in tools_or_class if n]

        if not candidate_names:
            return ToolResult(False, note="no tool candidates resolved")

        present = [n for n in candidate_names if cli_expert.is_available(n)]
        missing = [n for n in candidate_names if n not in present]
        if not missing:
            return ToolResult(True, {"already_present": present, "installed": [], "failed": []},
                              note="all required tools already installed")

        plans = [cb.plan_tool_install(n) for n in missing]
        installable = [p for p in plans if p.install_cmd]
        self.ctx.audit.record(
            "missing_tools_detected",
            ",".join(missing),
            reason=reason or "deep testing",
            installable=",".join(p.name for p in installable),
        )
        if not installable:
            return ToolResult(False, {"already_present": present, "installed": [], "failed": missing},
                              note=f"no install commands known for {missing}")

        cmd_preview = "; ".join(f"{p.name}: {' '.join(p.install_cmd)}" for p in installable)
        if not self.auto_install:
            if not self.operator.confirm(
                f"Agent wants deeper testing ({reason or 'escalation'}) using missing tool(s) "
                f"{[p.name for p in installable]}. Install now? ({cmd_preview})"
            ):
                self.ctx.audit.record("missing_tools_declined", ",".join(p.name for p in installable))
                return ToolResult(False, {"already_present": present, "installed": [], "failed": missing},
                                  note="operator declined missing-tool installation")

        installed: list[str] = []
        failed: list[str] = []
        for prop in installable:
            ok = cb.approve_install(prop, self.operator, self.ctx.audit, allow_auto=True)
            if ok:
                installed.append(prop.name)
            else:
                failed.append(prop.name)

        return ToolResult(
            bool(installed),
            {"already_present": present, "installed": installed, "failed": failed},
            note=f"installed={installed}, failed={failed}",
        )

    # ---- gated: build a detector --------------------------------------------
    def build_capability(self, category: str, description: str, llm) -> ToolResult:
        from agent import capability_builder as cb
        proposal = cb.build_detector(category, description, llm)
        return ToolResult(True, {"path": proposal.path}, note=proposal.note)

    # ---- active: scoped HTTP -------------------------------------------------
    def http_get(self, url: str, reason: str = "agent") -> ToolResult:
        from core.http import SafeClient
        from core.scope import ScopeError
        client = SafeClient(self.ctx)
        try:
            r = client.get(url, reason=reason)
            return ToolResult(r is not None, {"status": r.status_code if r else 0, "len": len(r.text) if r else 0})
        except ScopeError as e:
            return ToolResult(False, note=f"scope: {e}")
        finally:
            client.close()

    # ---- safe: browser verify ------------------------------------------------
    def browser_check(self, url: str) -> ToolResult:
        from agent.browser import BrowserVerify
        bv = BrowserVerify(self.ctx)
        try:
            return ToolResult(True, bv.check(url))
        except Exception as e:
            return ToolResult(False, note=str(e))
        finally:
            bv.close()

    # ---- safe: mailbox OTP ---------------------------------------------------
    def read_otp(self) -> ToolResult:
        from mailbox.reader import Mailbox
        mcfg = self.ctx.settings.get("mailbox", {})
        if not mcfg.get("enabled"):
            return ToolResult(False, note="mailbox disabled in settings")
        mb = Mailbox(self.ctx, mcfg.get("sender_allowlist"), mcfg.get("subject_patterns"),
                     mcfg.get("lookback_minutes", 10))
        try:
            return ToolResult(True, mb.fetch_latest())
        except Exception as e:
            return ToolResult(False, note=str(e))

    # ---- safe: operator handoff ---------------------------------------------
    def ask_operator(self, instruction: str) -> ToolResult:
        return ToolResult(True, self.operator.ask(instruction))

    # ---- active: CLI chain for a vuln class ---------------------------------
    def cli_chain(self, vuln_class: str, seed: str, reason: str = "",
                  install_missing: bool = True) -> ToolResult:
        """Run the registered CLI chain for a vuln class; if tools are missing and
        consent/auto_install applies, install them first and immediately proceed."""
        from agent import cli_expert

        plan = cli_expert.plan_for(vuln_class)
        self.ctx.audit.record(
            "cli_chain_request", vuln_class, reason=reason,
            chain=",".join(plan.chain), missing=",".join(plan.missing),
        )
        if not plan.chain:
            return ToolResult(False, note=f"no chain for '{vuln_class}'")

        if plan.missing and install_missing and (self.auto_install or self.operator.interactive):
            inst_res = self.ensure_missing_tools(plan.missing, reason=reason or f"CLI chain '{vuln_class}'")
            if inst_res.ok:
                plan = cli_expert.plan_for(vuln_class)

        if plan.missing and not self.allow_gated:
            # If every stage is still missing, fail cleanly without running empty tools
            if len(plan.missing) == len(plan.chain):
                return ToolResult(False, note=f"all stages missing: {plan.missing}")
            if not self.operator.confirm(
                f"Chain {plan.chain} missing: {plan.missing}. Run available stages anyway?"
            ):
                return ToolResult(False, note=f"declined; missing {plan.missing}")

        if not self.allow_gated and not self.operator.confirm(
            f"Run CLI chain {plan.chain} against {seed!r}?"
        ):
            return ToolResult(False, note="declined")

        result = cli_expert.run_chain(vuln_class, seed)
        self.ctx.audit.record(
            "cli_chain_run", vuln_class, reason="approved", summary=str(cli_expert.summarize(result)),
        )
        return ToolResult(result.ok, cli_expert.summarize(result), note=result.error or "")

    # ---- active: LLM-planned allowlisted & scope-gated CLI command ----------
    def run_planned_command(
        self,
        argv: list[str],
        reason: str = "",
        *,
        install_missing: bool = True,
        timeout: int = 120,
    ) -> ToolResult:
        """Validate `argv` via `cli_expert.sanitize_cli_argv`, auto-install vetted
        missing binary when enabled, confirm execution, and run with `shell=False`."""
        from agent import cli_expert
        from tools import tool_manager

        ok, clean_argv, why = cli_expert.sanitize_cli_argv(argv, self.ctx.scope)
        if not ok:
            self.ctx.audit.record("cli_command_rejected", str(argv)[:200], reason=why)
            return ToolResult(False, note=f"rejected: {why}")

        bin_name = clean_argv[0]
        if not cli_expert.is_available(bin_name):
            known_tool = bin_name in tool_manager.REGISTRY or bin_name in cli_expert.catalog()
            if known_tool and install_missing and (self.auto_install or self.operator.interactive):
                inst = self.ensure_missing_tools([bin_name], reason=reason or "LLM-planned CLI command")
                if not inst.ok and not cli_expert.is_available(bin_name):
                    return ToolResult(False, note=f"tool '{bin_name}' install failed: {inst.note}")
            elif not cli_expert.is_available(bin_name):
                return ToolResult(False, note=f"tool '{bin_name}' not installed")

        cmd_str = " ".join(shlex.quote(c) for c in clean_argv)
        self.ctx.audit.record("cli_planned_request", cmd_str, reason=reason)
        if not self.allow_gated and not self.operator.confirm(f"Run planned CLI command: {cmd_str}?"):
            return ToolResult(False, note="declined (requires --auto-cli or operator confirm)")

        try:
            proc = subprocess.run(clean_argv, shell=False, capture_output=True, text=True, timeout=timeout)
            raw = proc.stdout or ""
            cat_tool = cli_expert.catalog().get(bin_name)
            if cat_tool is not None:
                lines, structured = cli_expert._parse_output(cat_tool, raw, None)
            else:
                lines = [ln for ln in raw.splitlines() if ln.strip()][:50]
                structured = []
            self.ctx.audit.record("cli_planned_run", cmd_str, rc=proc.returncode, lines=len(lines))
            return ToolResult(
                proc.returncode == 0 or bool(lines),
                {
                    "cmd": clean_argv,
                    "rc": proc.returncode,
                    "output_lines": lines[:50],
                    "findings": structured[:20],
                    "stdout_sample": raw[:2000],
                    "stderr": (proc.stderr or "")[:500],
                },
                note="" if proc.returncode == 0 else f"exit code {proc.returncode}",
            )
        except Exception as exc:
            return ToolResult(False, note=str(exc))
