#!/usr/bin/env python3
"""Janus CLI.

Subcommands:
  run      full pipeline: capture (operator logs in A/B) -> recon -> checks -> report
  recon    recon only, against an existing run dir (or a base URL)
  checks   run detectors against an existing run dir
  report   regenerate the report for a run dir
  bench    run a lab from labs/registry.yaml and score it vs ground truth
  tools    show external tool availability (optionally --install)
  scope    test whether a host/URL is in scope
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from contextlib import contextmanager

from llm.client import load_dotenv
from core.config import build_context
from core.session_refresh import attach_session_refresher
from capture.launcher import CaptureSession
from recon import pipeline as recon_pipeline
from checks import runner as checks_runner
from report import generator as report_gen
from tools import tool_manager


def _ctx(run_dir=None):
    return build_context(run_dir=run_dir)


def _parse_only(args) -> set[str] | None:
    raw = getattr(args, "only", None)
    if not raw:
        return None
    cats = {c.strip().lower() for c in str(raw).split(",") if c.strip()}
    return cats or None


def _apply_runtime_flags(ctx, args) -> None:
    if getattr(args, "browser_verify", False):
        ctx.settings.setdefault("agent", {})["browser_verify"] = True
    if getattr(args, "browser_crawl", False):
        ctx.settings.setdefault("recon", {})["enable_browser_crawl"] = True
    if getattr(args, "workers", None):
        ctx.settings.setdefault("checks", {})["max_workers"] = int(args.workers)
    if getattr(args, "auth_macro", None):
        ctx.settings.setdefault("auth", {})["macro_path"] = str(args.auth_macro)
    if getattr(args, "auto_cli", False):
        ctx.settings.setdefault("agent", {})["auto_run_cli"] = True
    if getattr(args, "reverify", False):
        rv = ctx.settings.setdefault("reverify", {})
        rv["enabled"] = True
        if getattr(args, "reverify_trials", None):
            rv["trials"] = int(args.reverify_trials)


def _build_reverify_client(ctx, args):
    """Return a scope/ratelimit-gated SafeClient for the re-verification replay
    pass when enabled via --reverify or settings, else None (pass -> no-op)."""
    rv = ctx.settings.get("reverify", {}) or {}
    if not (getattr(args, "reverify", False) or rv.get("enabled")):
        return None
    if getattr(args, "passive", False):
        return None  # passive runs must send no target traffic
    from core.http import SafeClient
    return SafeClient(ctx)


def _run_auth_macro_for_users(ctx, macro_path: str) -> None:
    from agent.browser import load_auth_macro, run_auth_macro
    macro = load_auth_macro(macro_path)
    users_cfg = macro.get("users") or {"A": {}}
    for label in [u for u in ("A", "B") if u in users_cfg] or ["A"]:
        res = run_auth_macro(ctx, macro, user_label=label, write_flows=True)
        if res.get("ok"):
            print(f"[auth-macro] {label}: logged in -> flows={res.get('flows_written', 0)}")
        else:
            print(f"[auth-macro] {label}: warning: {res.get('error', 'login failed')}")


@contextmanager
def _managed_local_oob(ctx, args, *, passive: bool = False):
    """Optionally start LocalOOBServer for CLI active scans and tear down on exit."""
    oob_mgr = getattr(ctx, "oob", None)
    target = getattr(args, "target", None)
    explicit = getattr(args, "local_oob", None)
    want_local = (
        bool(explicit) if explicit is not None
        else bool(
            (ctx.settings.get("oob", {}) or {}).get("auto_local", False)
            or (ctx.settings.get("agent", {}) or {}).get("auto_local_oob", False)
        )
    )
    started = False
    if not passive and target and want_local and oob_mgr is not None and not oob_mgr.active:
        try:
            cb_base = oob_mgr.start_local_server()
            started = True
            print(f"[oob] local callback listener: {cb_base}")
        except Exception:
            started = False
    try:
        yield started
    finally:
        if started and oob_mgr is not None:
            oob_mgr.stop()


def _merge_oob_findings(ctx, findings: list) -> list:
    oob_mgr = getattr(ctx, "oob", None)
    if oob_mgr is None or not oob_mgr.active:
        return findings
    delayed = oob_mgr.collect_unclaimed_findings()
    if not delayed:
        return findings
    seen = {(f.id, f.endpoint, f.title) for f in findings}
    out = list(findings)
    for df in delayed:
        key = (df.id, df.endpoint, df.title)
        if key not in seen:
            seen.add(key)
            out.append(df)
    return out


def cmd_run(args):
    ctx = _ctx(run_dir=getattr(args, "run_dir", None))
    print(f"[*] Run dir: {ctx.run_dir}")
    tool_manager.ensure(["gau", "httpx", "katana"], auto=args.install_tools)

    _apply_runtime_flags(ctx, args)
    if getattr(args, "auth_macro", None):
        _run_auth_macro_for_users(ctx, args.auth_macro)
    elif not args.no_capture:
        port_a = ctx.settings["capture"]["port_a"]
        port_b = ctx.settings["capture"]["port_b"]
        cap = CaptureSession(ctx.run_dir, port_a, port_b)
        cap.start()
        chrome = None
        try:
            if args.chrome:
                from capture.chrome import ChromeLauncher
                chrome = ChromeLauncher()
                if not chrome.available():
                    print("[!] Chrome not found — falling back to manual proxy prompts.")
                    cap.prompt_logins(interactive=not args.non_interactive)
                else:
                    print(f"[A] Opening Chrome (proxy :{port_a}). Log in as User A, browse "
                          f"profile/settings/orders.")
                    chrome.launch("A", port_a, args.target or "about:blank")
                    input("    Press ENTER when User A is done... ")
                    print(f"[B] Opening a second Chrome (proxy :{port_b}). Log in as User B, "
                          f"same actions.")
                    chrome.launch("B", port_b, args.target or "about:blank")
                    input("    Press ENTER when User B is done... ")
            else:
                cap.prompt_logins(interactive=not args.non_interactive)
        finally:
            if chrome:
                chrome.close()
            cap.stop()

    _apply_runtime_flags(ctx, args)
    attach_session_refresher(ctx)

    if args.agent:
        from agent.core import PentestAgent
        agent = PentestAgent(ctx, base_url=args.target,
                             thinking_level=args.thinking,
                             interactive=not args.non_interactive,
                             auto_install_tools=bool(args.install_tools) or None,
                             browser_verify=True if getattr(args, "browser_verify", False) else None,
                             auto_local_oob=getattr(args, "local_oob", None))
        findings = agent.run(
            f"Test {args.target or 'captured flows'} for Auth/OAuth/API/Injection/XSS/ATO vulnerabilities"
        )
    else:
        with _managed_local_oob(ctx, args, passive=False):
            endpoints = recon_pipeline.run(ctx, args.target)
            print(f"[*] endpoints: {len(endpoints)}")
            findings = checks_runner.run(
                ctx, args.target, endpoints, categories=_parse_only(args), postprocess=False,
            )
            findings = _merge_oob_findings(ctx, findings)
            from capture.flow_store import FlowStore
            from checks.postprocess import postprocess_findings

            flows_a = list(FlowStore(ctx.run_dir).iter_flows("A"))
            findings = postprocess_findings(
                findings,
                flows=flows_a,
                endpoints=endpoints,
                base_url=args.target,
                scope=ctx.scope,
                audit=ctx.audit,
                reverify_client=_build_reverify_client(ctx, args),
                reverify_trials=int((ctx.settings.get('reverify', {}) or {}).get('trials', 1)),
                correlate=True,
            )
            report_gen.generate(ctx.run_dir, findings, args.target or "")

    print(f"[*] findings: {len(findings)}  ->  {os.path.join(ctx.run_dir, 'report.md')}")


def cmd_recon(args):
    ctx = _ctx(run_dir=args.run_dir)
    _apply_runtime_flags(ctx, args)
    eps = recon_pipeline.run(ctx, args.target)
    surf_path = os.path.join(ctx.run_dir, "attack_surface.json")
    print(f"[*] {len(eps)} endpoints -> {os.path.join(ctx.run_dir, 'master_endpoints.json')}")
    if os.path.isfile(surf_path):
        with open(surf_path) as fh:
            surf = json.load(fh) or {}
        tp = surf.get("tech_profile") or {}
        print(
            f"[*] tech={tp.get('technologies', [])} waf={tp.get('waf_cdn', [])} "
            f"specs={list((surf.get('discovered_specs') or {}).keys())} "
            f"sourcemaps={len(surf.get('exposed_sourcemaps') or [])} "
            f"secrets={len(surf.get('exposed_secrets') or [])}"
        )


def cmd_checks(args):
    ctx = _ctx(run_dir=args.run_dir)
    _apply_runtime_flags(ctx, args)
    if getattr(args, "auth_macro", None):
        _run_auth_macro_for_users(ctx, args.auth_macro)
    attach_session_refresher(ctx)
    with _managed_local_oob(ctx, args, passive=False):
        findings = checks_runner.run(
            ctx, args.target, categories=_parse_only(args), postprocess=False,
        )
        findings = _merge_oob_findings(ctx, findings)
        from capture.flow_store import FlowStore
        from checks.postprocess import postprocess_findings

        flows_a = list(FlowStore(ctx.run_dir).iter_flows("A"))
        findings = postprocess_findings(
            findings,
            flows=flows_a,
            endpoints=checks_runner._load_master_endpoints(ctx.run_dir),
            base_url=args.target,
            scope=ctx.scope,
            audit=ctx.audit,
            reverify_client=_build_reverify_client(ctx, args),
            reverify_trials=int((ctx.settings.get('reverify', {}) or {}).get('trials', 1)),
            correlate=True,
        )
        md, _ = report_gen.generate(ctx.run_dir, findings, args.target or "")
    print(f"[*] {len(findings)} findings -> {md}")


def cmd_report(args):
    ctx = _ctx(run_dir=args.run_dir)
    findings = checks_runner.run(ctx, args.target, categories=_parse_only(args), correlate=True)
    md, _ = report_gen.generate(ctx.run_dir, findings, args.target or "")
    print(md)


def cmd_bench(args):
    import yaml
    from benchmark import scorer, scorecard
    reg_path = "labs/registry.yaml"
    with open(reg_path) as f:
        registry = yaml.safe_load(f) or []
    labs = [l for l in registry if args.lab in (None, l["id"])]
    if not labs:
        print(f"No lab '{args.lab}' in {reg_path}")
        return
    scores = []
    for lab in labs:
        ctx = _ctx(run_dir=args.run_dir)
        findings = checks_runner.run(ctx, lab.get("base_url"))
        gt = scorer.load_ground_truth(lab["expected"])
        scores.append(scorer.score(findings, gt))
    print(scorecard.render(scores, version=args.version))
    if args.save:
        scorecard.append_ledger(scores, version=args.version)


def cmd_capture(args):
    """Start the proxy and let YOU drive your own browser. Ctrl-C to stop."""
    import subprocess
    import time
    run_dir = args.run_dir or os.path.join("runs", time.strftime("%Y%m%d-%H%M%S"))
    os.makedirs(run_dir, exist_ok=True)
    mitmdump = os.path.join(os.path.dirname(sys.executable), "mitmdump")
    if not os.path.exists(mitmdump):
        mitmdump = "mitmdump"
    addon = os.path.join(os.path.dirname(os.path.abspath(__file__)), "capture", "mitm_addon.py")
    h2_flag = "true" if getattr(args, "http2", True) else "false"
    proto_label = "HTTP/2 + HTTP/1.1 + WS" if h2_flag == "true" else "HTTP/1.1 + WS"
    print(f"[capture] run dir : {run_dir}")
    print(f"[capture] proxy   : 127.0.0.1:{args.port}  ({proto_label})")
    print(f"[capture] user    : {args.user}")
    print(f"[capture] -> point your Firefox proxy at 127.0.0.1:{args.port}, browse the target,")
    print(f"           then press Ctrl-C here. After that:")
    print(f"           ./janus analyze {run_dir} --target <url> [--passive]\n")
    cmd = [mitmdump, "-s", addon, "-p", str(args.port), "-q",
           "--set", f"http2={h2_flag}", "--set", f"user_label={args.user}",
           "--set", f"run_dir={run_dir}"]
    try:
        subprocess.run(cmd)
    except KeyboardInterrupt:
        pass
    print(f"\n[capture] stopped. Analyze:  ./janus analyze {run_dir} --target <url> --passive")


def _load_dom_findings(run_dir):
    import glob
    from core.models import Finding
    out = []
    for fp in glob.glob(os.path.join(run_dir, "dom_findings.jsonl")):
        for line in open(fp):
            if line.strip():
                d = json.loads(line)
                out.append(Finding(**{k: d.get(k) for k in Finding.__dataclass_fields__}))
    return out


def cmd_bridge(args):
    from bridge.server import serve
    serve(port=args.port, run_dir=args.run_dir)


def cmd_stop(args):
    """Stop capture proxy + bridge (e.g. once a lab is solved). Zero AI cost —
    pure process kill. Stopping capture also means no more data to read later."""
    import subprocess
    patterns = ["mitmdump -s", "main.py bridge", "main.py start"]
    stopped = 0
    for pat in patterns:
        r = subprocess.run(["pkill", "-f", pat])
        if r.returncode == 0:
            stopped += 1
    print(f"[stop] capture + bridge stopped." if stopped else "[stop] nothing was running.")


def cmd_start(args):
    """One command for a daily session: capture proxy + extension bridge together,
    sharing one run dir (with optional --auto-analyze passive watcher). Ctrl-C stops."""
    import subprocess
    import threading
    import time
    from bridge.server import serve
    run_dir = args.run_dir or os.path.join("runs", time.strftime("%Y%m%d-%H%M%S"))
    os.makedirs(run_dir, exist_ok=True)
    mitmdump = os.path.join(os.path.dirname(sys.executable), "mitmdump")
    if not os.path.exists(mitmdump):
        mitmdump = "mitmdump"
    addon = os.path.join(os.path.dirname(os.path.abspath(__file__)), "capture", "mitm_addon.py")
    h2_flag = "true" if getattr(args, "http2", True) else "false"
    proc = subprocess.Popen(
        [mitmdump, "-s", addon, "-p", str(args.port), "-q", "--set", f"http2={h2_flag}",
         "--set", f"user_label={args.user}", "--set", f"run_dir={run_dir}"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print(f"[start] capture proxy  : 127.0.0.1:{args.port}  (user {args.user})")
    print(f"[start] run dir        : {run_dir}")
    if getattr(args, "auto_analyze", False):
        from capture.watcher import watch_run
        t = threading.Thread(
            target=watch_run,
            kwargs={"run_dir": run_dir, "target": getattr(args, "target", None), "passive": True, "interval": 3.0},
            daemon=True,
        )
        t.start()
    try:
        serve(port=args.bridge_port, run_dir=run_dir)   # foreground until Ctrl-C
    finally:
        proc.terminate()
        print(f"\n[start] stopped. Analyze:  ./janus analyze {run_dir} --passive")


def cmd_watch(args):
    from capture.watcher import watch_run
    watch_run(args.run_dir, target=args.target, passive=not args.active, interval=args.interval)


def cmd_analyze(args):
    ctx = _ctx(run_dir=args.run_dir)
    _apply_runtime_flags(ctx, args)
    if getattr(args, "auth_macro", None) and not args.passive:
        _run_auth_macro_for_users(ctx, args.auth_macro)
    if not args.passive:
        attach_session_refresher(ctx)
    if getattr(args, "agent", False) and not args.passive:
        from agent.core import PentestAgent
        agent = PentestAgent(
            ctx,
            base_url=args.target,
            thinking_level=getattr(args, "thinking", "deep"),
            interactive=not getattr(args, "non_interactive", False),
            auto_install_tools=bool(getattr(args, "install_tools", False)) or None,
            browser_verify=True if getattr(args, "browser_verify", False) else None,
            auto_local_oob=getattr(args, "local_oob", None),
        )
        findings = agent.run(
            f"Analyze {args.target or ctx.run_dir} for Auth/OAuth/API/Injection/XSS/ATO vulnerabilities"
        )
        print(f"[*] AGENT: {len(findings)} findings -> {os.path.join(ctx.run_dir, 'report.md')} (+ report.html)")
        return
    with _managed_local_oob(ctx, args, passive=args.passive):
        endpoints = []
        if not args.no_recon:
            endpoints = recon_pipeline.run(ctx, args.target, passive=args.passive)
            print(f"[*] endpoints: {len(endpoints)}")
        findings = checks_runner.run(
            ctx, args.target, endpoints, passive=args.passive,
            categories=_parse_only(args), postprocess=False,
        )
        if not args.passive:
            findings = _merge_oob_findings(ctx, findings)
        dom_findings = _load_dom_findings(ctx.run_dir)   # include extension (DOM/storage) findings
        if dom_findings or findings:
            from capture.flow_store import FlowStore
            from checks.postprocess import postprocess_findings

            flows_a = list(FlowStore(ctx.run_dir).iter_flows("A"))
            findings = postprocess_findings(
                findings + dom_findings,
                flows=flows_a,
                endpoints=endpoints,
                base_url=args.target,
                scope=ctx.scope,
                audit=ctx.audit,
                reverify_client=_build_reverify_client(ctx, args),
                reverify_trials=int((ctx.settings.get('reverify', {}) or {}).get('trials', 1)),
                correlate=True,
            )
        md, _ = report_gen.generate(ctx.run_dir, findings, args.target or "")
    mode = "PASSIVE (no target traffic)" if args.passive else "ACTIVE"
    print(f"[*] {mode}: {len(findings)} findings -> {md} (+ report.html)")
    for f in sorted(findings, key=lambda x: x.severity):
        print(f"    [{f.severity.upper():8}] {f.category:18} {f.title}")


def cmd_login_attack(args):
    from engine.credential_attack import LoginAttacker
    from core.ratelimit import RateLimiter
    ctx = _ctx(run_dir=args.run_dir)
    if args.rps:
        ctx.ratelimit = RateLimiter(rps=args.rps, max_retries=2, backoff=5.0)
    ctx.scope.check(args.url)          # hard scope gate before any attack
    users = [l.strip() for l in open(args.users) if l.strip()]
    pws = [l.strip() for l in open(args.passwords) if l.strip()]
    print(f"[*] enumerating {len(users)} usernames against {args.url} ...")
    atk = LoginAttacker(ctx, args.url)
    try:
        res = atk.run(users, pws)
    finally:
        atk.close()
    if res.enum and res.enum.valid_usernames:
        print(f"[+] valid username(s): {res.enum.valid_usernames}")
    else:
        print("[-] no username stood out")
    if res.valid_username and res.valid_password:
        print(f"[+] CREDENTIALS FOUND: {res.valid_username} : {res.valid_password}")
    elif res.valid_username:
        print(f"[~] username {res.valid_username} found; password not in list")
    print(f"[*] {res.note}")


def cmd_oidc_ssrf(args):
    from engine.oidc_ssrf import OIDCRegistrationSSRF
    ctx = _ctx(run_dir=args.run_dir)
    ctx.scope.check(args.oauth_server)
    atk = OIDCRegistrationSSRF(ctx, args.oauth_server)
    try:
        res = atk.run(args.target_url)
    finally:
        atk.close()
    print(f"[*] registration_endpoint: {res.registration_endpoint}")
    print(f"[*] client_id: {res.client_id}")
    print(f"[*] {res.note}")
    if res.fetched:
        print("=== SSRF LOOT ===")
        print(res.fetched[:2000])


def cmd_tools(args):
    names = list(tool_manager.REGISTRY.keys())
    if getattr(args, "vuln_class", None):
        from agent import cli_expert
        plan = cli_expert.plan_for(args.vuln_class)
        names = plan.chain or [t.name for t in tool_manager.REGISTRY.values() if args.vuln_class in t.vuln_classes]
    if args.install:
        res = tool_manager.ensure(names, auto=True)
    else:
        st = tool_manager.status()
        res = {n: st.get(n, False) for n in names} if names else st
    for name, ok in res.items():
        print(f"  [{'✓' if ok else ' '}] {name}")


def cmd_scope(args):
    ctx = _ctx()
    ok = ctx.scope.allowed(args.host)
    print(f"{'IN SCOPE' if ok else 'OUT OF SCOPE'}: {args.host}")
    sys.exit(0 if ok else 1)


def cmd_learn(args):
    from learning.methodology import ingest_methodology
    from llm.client import LLM
    res = ingest_methodology(args.source, args.vuln_class, llm=LLM())
    print(f"[learn] playbook  -> {res['playbook']}")
    print(f"[learn] candidate -> {res['candidate']}")
    print("[learn] review the candidate YAML, then run: ./janus promote --approve <file>")


def cmd_research(args):
    from learning.research import research_to_playbook
    res = research_to_playbook(args.vuln_class, args.source, title=getattr(args, "title", ""))
    print(f"[research] playbook  -> {res['playbook']}")
    print(f"[research] candidate -> {res['candidate']}")
    if res.get("extracted_headers") or res.get("extracted_params"):
        print(f"[research] extracted headers={res['extracted_headers']} params={res['extracted_params']}")


def cmd_promote(args):
    from learning import promote
    if args.approve:
        dst = promote.approve_candidate(args.approve)
        print(f"[promote] activated -> {dst}")
        return
    cands = promote.list_candidates()
    if not cands:
        print("[promote] no pending candidate signatures.")
        return
    print("[promote] pending candidates:")
    for c in cands:
        print(f"  - {c}")


def cmd_cli(args):
    import shlex
    from agent import cli_expert
    from agent.operator import Operator
    from agent.tools_access import ToolsAccess
    from capture.flow_store import FlowStore
    from parser.oauth_flow import parse as parse_oauth

    ctx = _ctx(run_dir=args.run_dir)
    if args.target and args.target.startswith(("http://", "https://")):
        ctx.scope.check(args.target)

    plan = cli_expert.plan_for(args.vuln_class)
    print(f"[cli] class={args.vuln_class} chain={plan.chain} available={plan.available} missing={plan.missing}")

    if args.vuln_class == "jwt":
        tok = args.token
        if not tok and args.run_dir:
            oa = parse_oauth(FlowStore(ctx.run_dir), "A")
            tok = oa.id_token or (oa.bearer_jwts[0]["token"] if oa.bearer_jwts else None)
        if tok:
            cmds = cli_expert.build_jwt_commands(tok, args.target or "")
            print("[cli] HackTricks JWT commands:")
            for label, cmd in cmds.items():
                print(f"  {label:20}: {' '.join(shlex.quote(c) for c in cmd)}")
        else:
            print("[cli] tip: pass --token <JWT> or --run-dir <dir> to print ready jwt_tool/hashcat commands.")
    elif args.vuln_class == "nosqli" and args.target:
        cmds = cli_expert.build_nosql_commands(args.target)
        print("[cli] HackTricks NoSQLi commands:")
        for label, cmd in cmds.items():
            print(f"  {label:20}: {' '.join(shlex.quote(c) for c in cmd)}")
    elif args.vuln_class == "file-upload" and args.target:
        cmds = cli_expert.build_file_upload_commands(args.target)
        print("[cli] File-upload audit commands:")
        for label, cmd in cmds.items():
            print(f"  {label:20}: {' '.join(shlex.quote(c) for c in cmd)}")
    elif args.vuln_class == "web-cache-poisoning" and args.target:
        cmds = cli_expert.build_cache_commands(args.target)
        print("[cli] Cache-busted WCD / Cache Poisoning / CPDoS commands:")
        for label, cmd in cmds.items():
            print(f"  {label:20}: {' '.join(shlex.quote(c) for c in cmd)}")
    elif args.vuln_class == "403-and-401-bypasses" and args.target:
        cmds = cli_expert.build_403_commands(args.target)
        print("[cli] HackTricks 401/403 authorization consistency commands:")
        for label, cmd in cmds.items():
            print(f"  {label:20}: {' '.join(shlex.quote(c) for c in cmd)}")
    elif args.vuln_class in ("sqli", "injection-sqli-nosqli") and args.target:
        cmds = cli_expert.build_sqli_commands(args.target)
        print("[cli] SQLi verification commands:")
        for label, cmd in cmds.items():
            print(f"  {label:20}: {' '.join(shlex.quote(c) for c in cmd)}")
    elif args.vuln_class == "ssti" and args.target:
        cmds = cli_expert.build_ssti_commands(args.target)
        print("[cli] SSTI benign math probe commands:")
        for label, cmd in cmds.items():
            print(f"  {label:20}: {' '.join(shlex.quote(c) for c in cmd)}")
    elif args.vuln_class == "host-header-injection" and args.target:
        cmds = cli_expert.build_host_header_commands(args.target)
        print("[cli] Host Header verification commands:")
        for label, cmd in cmds.items():
            print(f"  {label:20}: {' '.join(shlex.quote(c) for c in cmd)}")

    if args.run:
        if not args.target:
            print("[cli] --target required with --run")
            sys.exit(1)
        ta = ToolsAccess(ctx, Operator(interactive=not args.non_interactive), allow_gated=args.yes)
        res = ta.cli_chain(args.vuln_class, args.target, reason=f"cli command for {args.vuln_class}")
        print(f"[cli] ok={res.ok} data={res.data} note={res.note}")


def cmd_import(args):
    from capture.importers import import_flows

    ctx = _ctx(run_dir=getattr(args, "run_dir", None))
    scope = None if getattr(args, "no_scope_filter", False) else ctx.scope
    variables: dict[str, str] = {}
    for item in getattr(args, "var", None) or []:
        if "=" in item:
            k, v = item.split("=", 1)
            variables[k.strip()] = v
    append = not bool(getattr(args, "replace", False))
    for user_label, path in (("A", getattr(args, "a", None)), ("B", getattr(args, "b", None))):
        if not path:
            continue
        res = import_flows(
            path,
            ctx.run_dir,
            user=user_label,
            fmt=getattr(args, "format", "auto"),
            scope=scope,
            variables=variables or None,
            append=append,
        )
        print(
            f"[import] user={user_label} format={res['format']} "
            f"imported={res['imported']} skipped={res['skipped_out_of_scope']} -> {res['flows_path']}"
        )


def cmd_ci(args):
    from report.ci_gate import evaluate_sarif_gate, render_github_annotations, render_markdown_summary

    fail_on = {x.strip().lower() for x in str(getattr(args, "fail_on", "critical,high")).split(",") if x.strip()}
    res = evaluate_sarif_gate(
        args.sarif,
        baseline_sarif=getattr(args, "baseline", None),
        fail_on=fail_on,
        only_verified=bool(getattr(args, "only_verified", False)),
    )
    if getattr(args, "github_annotations", False):
        anns = render_github_annotations(res)
        if anns:
            print(anns)
    md = render_markdown_summary(res)
    if getattr(args, "markdown_out", None):
        with open(args.markdown_out, "w", encoding="utf-8") as fh:
            fh.write(md)
    if getattr(args, "json_out", None):
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=2)
    print(
        f"[ci] total={res['total_findings']} new={res['new_count']} "
        f"blocking={res['blocking_count']} status={'FAIL' if res['should_fail'] else 'PASS'}"
    )
    if res["should_fail"]:
        sys.exit(1)


def main():
    load_dotenv()
    p = argparse.ArgumentParser(prog="janus", description="Auth/OAuth/ATO testing tool")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run"); r.set_defaults(fn=cmd_run)
    r.add_argument("--target", help="base URL of the app under test")
    r.add_argument("--agent", action="store_true", help="use the LLM agent orchestrator")
    r.add_argument("--thinking", default="deep", choices=["fast", "deep", "extended", "grandmaster"])
    r.add_argument("--no-capture", action="store_true", help="skip live capture")
    r.add_argument("--chrome", action="store_true",
                   help="auto-launch dedicated Chrome instances for A/B capture (macOS/Linux)")
    r.add_argument("--non-interactive", action="store_true")
    r.add_argument("--run-dir", default=None, help="use existing run directory with captured flows")
    r.add_argument("--install-tools", action="store_true", default=True)
    r.add_argument("--only", default=None, help="comma-separated vuln categories (e.g. xss,cors)")
    r.add_argument("--local-oob", dest="local_oob", action="store_true", default=None, help="start built-in local OOB listener")
    r.add_argument("--no-local-oob", dest="local_oob", action="store_false", help="disable local OOB listener")
    r.add_argument("--browser-verify", action="store_true", help="verify XSS/CSPT/PP findings via Playwright")
    r.add_argument("--reverify", action="store_true", help="independently replay confirmed/plausible PoCs + negative control; demote non-reproducible")
    r.add_argument("--reverify-trials", dest="reverify_trials", type=int, default=None, help="replay trials per finding for --reverify (default 1; higher catches flaky signals)")
    r.add_argument("--browser-crawl", action="store_true", help="crawl SPAs via headless Playwright during recon")
    r.add_argument("--workers", type=int, default=None, help="parallel detector worker count (default: 4)")
    r.add_argument("--auth-macro", default=None, help="YAML Playwright login macro for automated A/B login & 401 refresh")
    r.add_argument("--auto-cli", action="store_true", help="allow agent to auto-run allowlisted, scope-gated CLI commands")

    rc = sub.add_parser("recon"); rc.set_defaults(fn=cmd_recon)
    rc.add_argument("run_dir"); rc.add_argument("--target")
    rc.add_argument("--browser-crawl", action="store_true", help="crawl SPAs via headless Playwright")

    ck = sub.add_parser("checks"); ck.set_defaults(fn=cmd_checks)
    ck.add_argument("run_dir"); ck.add_argument("--target")
    ck.add_argument("--only", default=None, help="comma-separated vuln categories (e.g. xss,cors)")
    ck.add_argument("--local-oob", dest="local_oob", action="store_true", default=None, help="start built-in local OOB listener")
    ck.add_argument("--no-local-oob", dest="local_oob", action="store_false", help="disable local OOB listener")
    ck.add_argument("--browser-verify", action="store_true", help="verify XSS/CSPT/PP findings via Playwright")
    ck.add_argument("--reverify", action="store_true", help="independently replay confirmed/plausible PoCs + negative control; demote non-reproducible")
    ck.add_argument("--reverify-trials", dest="reverify_trials", type=int, default=None, help="replay trials per finding for --reverify (default 1; higher catches flaky signals)")
    ck.add_argument("--workers", type=int, default=None, help="parallel detector worker count (default: 4)")
    ck.add_argument("--auth-macro", default=None, help="YAML Playwright login macro for 401 auto-refresh")

    rp = sub.add_parser("report"); rp.set_defaults(fn=cmd_report)
    rp.add_argument("run_dir"); rp.add_argument("--target")
    rp.add_argument("--only", default=None, help="comma-separated vuln categories (e.g. xss,cors)")

    b = sub.add_parser("bench"); b.set_defaults(fn=cmd_bench)
    b.add_argument("run_dir"); b.add_argument("--lab", default=None)
    b.add_argument("--version", default="0.1.0"); b.add_argument("--save", action="store_true")

    br = sub.add_parser("bridge"); br.set_defaults(fn=cmd_bridge)
    br.add_argument("--port", type=int, default=8099)
    br.add_argument("--run-dir", default=None)

    sp = sub.add_parser("stop"); sp.set_defaults(fn=cmd_stop)

    st = sub.add_parser("start"); st.set_defaults(fn=cmd_start)
    st.add_argument("--port", type=int, default=8080, help="capture proxy port")
    st.add_argument("--bridge-port", type=int, default=8099)
    st.add_argument("--user", default="A")
    st.add_argument("--run-dir", default=None)
    st.add_argument("--target", default=None, help="optional target URL for auto-analyze")
    st.add_argument("--auto-analyze", action="store_true", help="continuously run passive checks as traffic is captured")
    st.add_argument("--no-http2", dest="http2", action="store_false", default=True, help="disable HTTP/2 in capture proxy")

    wt = sub.add_parser("watch", help="auto-analyze captured logs continuously as new traffic arrives")
    wt.set_defaults(fn=cmd_watch)
    wt.add_argument("run_dir")
    wt.add_argument("--target", default=None)
    wt.add_argument("--active", action="store_true", help="allow active checks (default: passive zero-traffic)")
    wt.add_argument("--interval", type=float, default=2.0)

    cap = sub.add_parser("capture"); cap.set_defaults(fn=cmd_capture)
    cap.add_argument("--port", type=int, default=8080)
    cap.add_argument("--user", default="A", help="label this capture (A or B)")
    cap.add_argument("--run-dir", default=None)
    cap.add_argument("--no-http2", dest="http2", action="store_false", default=True, help="disable HTTP/2 in capture proxy")

    an = sub.add_parser("analyze"); an.set_defaults(fn=cmd_analyze)
    an.add_argument("run_dir")
    an.add_argument("--target", help="base URL (for recon in active mode)")
    an.add_argument("--passive", action="store_true",
                    help="analyze captured traffic only — send NOTHING new to the target")
    an.add_argument("--no-recon", action="store_true",
                    help="active checks (IDOR swap) but skip recon crawling/probing")
    an.add_argument("--only", default=None, help="comma-separated vuln categories (e.g. xss,cors)")
    an.add_argument("--agent", action="store_true", help="run AI agent / DeepThinker / Self-Improve over captured traffic")
    an.add_argument("--thinking", default="deep", choices=["fast", "deep", "extended", "grandmaster"])
    an.add_argument("--non-interactive", action="store_true")
    an.add_argument("--install-tools", action="store_true")
    an.add_argument("--local-oob", dest="local_oob", action="store_true", default=None, help="start built-in local OOB listener")
    an.add_argument("--no-local-oob", dest="local_oob", action="store_false", help="disable local OOB listener")
    an.add_argument("--browser-verify", action="store_true", help="verify XSS/CSPT/PP findings via Playwright")
    an.add_argument("--reverify", action="store_true", help="independently replay confirmed/plausible PoCs + negative control; demote non-reproducible")
    an.add_argument("--reverify-trials", dest="reverify_trials", type=int, default=None, help="replay trials per finding for --reverify (default 1; higher catches flaky signals)")
    an.add_argument("--browser-crawl", action="store_true", help="crawl SPAs via headless Playwright during recon")
    an.add_argument("--workers", type=int, default=None, help="parallel detector worker count (default: 4)")
    an.add_argument("--auth-macro", default=None, help="YAML Playwright login macro for automated A/B login & 401 refresh")
    an.add_argument("--auto-cli", action="store_true", help="allow agent to auto-run allowlisted, scope-gated CLI commands")

    la = sub.add_parser("login-attack"); la.set_defaults(fn=cmd_login_attack)
    la.add_argument("--url", required=True, help="login POST endpoint")
    la.add_argument("--users", required=True, help="username wordlist file")
    la.add_argument("--passwords", required=True, help="password wordlist file")
    la.add_argument("--rps", type=float, default=0, help="requests/sec override (labs tolerate more)")
    la.add_argument("--run-dir", default=None)

    os_ = sub.add_parser("oidc-ssrf"); os_.set_defaults(fn=cmd_oidc_ssrf)
    os_.add_argument("--oauth-server", required=True, help="OIDC server base URL")
    os_.add_argument("--target-url", required=True,
                     help="SSRF target, e.g. http://169.254.169.254/latest/meta-data/...")
    os_.add_argument("--run-dir", default=None)

    t = sub.add_parser("tools"); t.set_defaults(fn=cmd_tools)
    t.add_argument("--install", action="store_true")
    t.add_argument("--class", dest="vuln_class", default=None, help="filter/install tools for a vuln class (e.g. xss, recon, jwt)")

    s = sub.add_parser("scope"); s.set_defaults(fn=cmd_scope)
    s.add_argument("host")

    lr = sub.add_parser("learn", help="ingest new methodology/notes into playbook + candidate probe")
    lr.set_defaults(fn=cmd_learn)
    lr.add_argument("--class", dest="vuln_class", required=True, help="vuln class slug (e.g. oauth-modern, xss)")
    lr.add_argument("--from", dest="source", required=True, help="path to markdown/notes file or inline text")

    rs = sub.add_parser("research", help="ingest CVE/writeup/advisory URL or file into playbook + staged probe")
    rs.set_defaults(fn=cmd_research)
    rs.add_argument("--class", dest="vuln_class", required=True, help="vuln class slug")
    rs.add_argument("--from", dest="source", required=True, help="file path, advisory URL, or inline text")
    rs.add_argument("--title", default="", help="optional playbook title")

    pr = sub.add_parser("promote", help="list or approve candidate signatures into checks/knowledge/")
    pr.set_defaults(fn=cmd_promote)
    pr.add_argument("--approve", default=None, help="candidate id or file path to activate")

    cl = sub.add_parser("cli", help="plan or run CLI-level security tool chains (jwt, xss, cors, oauth, api-auth)")
    cl.set_defaults(fn=cmd_cli)
    cl.add_argument("--class", dest="vuln_class", required=True, help="vuln class (e.g. jwt, xss, oauth, api-auth, cors)")
    cl.add_argument("--target", default=None, help="target URL or domain")
    cl.add_argument("--run-dir", default=None, help="optional run dir to pull captured JWTs")
    cl.add_argument("--token", default=None, help="optional JWT string for jwt_tool/hashcat command generation")
    cl.add_argument("--run", action="store_true", help="execute the CLI chain (operator-gated)")
    cl.add_argument("--yes", action="store_true", help="auto-approve gated CLI execution")
    cl.add_argument("--non-interactive", action="store_true")

    ui_p = sub.add_parser("ui", help="launch local HTML triage UI for a run directory")
    ui_p.set_defaults(fn=cmd_ui)
    ui_p.add_argument("run_dir", help="path to Janus run directory (e.g. runs/latest)")
    ui_p.add_argument("--port", type=int, default=8787, help="loopback TCP port (default: 8787)")
    ui_p.add_argument("--open", dest="open_browser", action="store_true", default=False, help="open UI URL in default browser")

    im_p = sub.add_parser("import", help="import HAR, Burp Suite XML, or Postman v2.1 flows into a run directory")
    im_p.set_defaults(fn=cmd_import)
    im_p.add_argument("--a", default=None, help="path to User A capture (.har / .xml / Postman .json)")
    im_p.add_argument("--b", default=None, help="path to User B capture (.har / .xml / Postman .json)")
    im_p.add_argument("--run-dir", default=None, help="destination run directory (default: runs/<timestamp>)")
    im_p.add_argument("--format", default="auto", choices=["auto", "har", "burp", "postman"], help="input format")
    im_p.add_argument("--var", action="append", default=[], help="Postman variable override (KEY=VALUE)")
    im_p.add_argument("--replace", action="store_true", help="overwrite existing flows_<user>.jsonl instead of appending")
    im_p.add_argument("--no-scope-filter", action="store_true", help="import all hosts without filtering by config/scope.txt")

    ci_p = sub.add_parser("ci", help="CI/CD SARIF differential PR gate")
    ci_p.set_defaults(fn=cmd_ci)
    ci_p.add_argument("--sarif", required=True, help="path to current report.sarif")
    ci_p.add_argument("--baseline", default=None, help="path to baseline report.sarif for differential comparison")
    ci_p.add_argument("--fail-on", default="critical,high", help="comma-separated severities that fail the gate")
    ci_p.add_argument("--only-verified", action="store_true", help="fail only on confirmed/verified new findings")
    ci_p.add_argument("--github-annotations", action="store_true", help="emit GitHub Actions ::error/::warning annotations")
    ci_p.add_argument("--markdown-out", default=None, help="optional path to write Markdown PR summary")
    ci_p.add_argument("--json-out", default=None, help="optional path to write JSON gate evaluation")

    args = p.parse_args()
    args.fn(args)


def cmd_ui(args):
    from ui.server import serve_ui
    serve_ui(args.run_dir, port=getattr(args, "port", 8787), open_browser=bool(getattr(args, "open_browser", False)))


if __name__ == "__main__":
    main()
