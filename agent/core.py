"""ReAct-style orchestrator with real probe execution and self-improvement loop.

The agent CHOOSES which deterministic module / YAML probe / external CLI chain
to run, reflects on observations, re-plans when needed, and executes untried
methodology probes during self-improvement so successful methods are promoted
for future runs.
"""
from __future__ import annotations

from agent import capability_builder as cb
from agent import deep_thinker, grounding
from agent.operator import Operator
from agent.planner import build_target_profile, create_plan
from agent.reflector import reflect
from agent.strategy import METHOD_LADDER, METHOD_PROBE_MAP, Strategy
from agent.tools_access import ToolsAccess
from capture.flow_store import FlowStore
from checks import runner as checks_runner
from core.session_refresh import attach_session_refresher
from engine.yaml_probe import execute_probe
from learning.memory import Memory
from learning import promote
from learning.target_memory import TargetMemory
from llm.client import LLM
from parser.identity import learn as learn_identities
from recon import pipeline as recon_pipeline
from report import generator as report_gen


class PentestAgent:
    def __init__(self, ctx, base_url=None, thinking_level="deep",
                 max_iterations=20, interactive=True, self_improve=True,
                 auto_install_tools: bool | None = None,
                 browser_verify: bool | None = None,
                 auto_local_oob: bool | None = None):
        self.ctx = ctx
        self.base_url = base_url
        self.thinking_level = thinking_level
        self.max_iterations = max_iterations
        self.self_improve = self_improve
        agent_cfg = ctx.settings.get("agent", {}) or {}
        self.browser_verify = (
            bool(agent_cfg.get("browser_verify", False))
            if browser_verify is None else bool(browser_verify)
        )
        self.auto_local_oob = (
            bool(agent_cfg.get("auto_local_oob", False))
            if auto_local_oob is None else bool(auto_local_oob)
        )
        self.auto_run_cli = bool(agent_cfg.get("auto_run_cli", False))
        self.llm = LLM(
            model=agent_cfg.get("model", "claude-sonnet-4-5"),
            enabled=bool(agent_cfg.get("enabled", True)),
        )
        self.operator = Operator(interactive=interactive)
        self.memory = Memory()
        self.target_memory = TargetMemory()
        self.strategy = Strategy(self.memory, self.llm)
        self.tools = ToolsAccess(
            ctx,
            self.operator,
            allow_gated=self.auto_run_cli,
            auto_install=auto_install_tools,
        )
        self.history: list[dict] = []
        self.findings: list = []

    def _target_sig(self) -> str:
        oa = None
        try:
            from parser.oauth_flow import parse as po
            oa = po(FlowStore(self.ctx.run_dir), "A")
        except Exception:
            pass
        bits = []
        if oa and oa.id_token_header:
            bits.append("jwt:" + (oa.id_token_header.get("alg", "?")))
        elif oa and getattr(oa, "bearer_jwts", None):
            alg = oa.bearer_jwts[0].get("header", {}).get("alg", "?")
            bits.append(f"bearer_jwt:{alg}")
        if oa and oa.authorize_url:
            bits.append("oauth")
        if oa and getattr(oa, "dpop_proofs", None):
            bits.append("dpop")
        prof = build_target_profile(self.ctx)
        if prof.get("has_jwt") and not any(b.startswith(("jwt", "bearer_jwt")) for b in bits):
            bits.append("jwt")
        for flag, tag in (
            ("has_html", "html"),
            ("has_post_flows", "post"),
            ("has_ab_users", "ab"),
            ("has_js", "js"),
            ("has_dom_sinks", "dom"),
            ("has_graphql", "graphql"),
            ("has_saml", "saml"),
            ("has_webauthn", "webauthn"),
            ("has_mfa", "mfa"),
            ("has_password_reset", "reset"),
            ("has_upload", "upload"),
            ("has_admin_surface", "admin"),
            ("has_idor_surface", "idor"),
            ("has_ssrf_surface", "ssrf"),
            ("has_injection_surface", "sqli"),
            ("has_cookie_auth", "cookie"),
            ("has_cache_surface", "cache"),
            ("has_takeover_surface", "takeover"),
            ("has_websocket", "ws"),
            ("has_xml_surface", "xml"),
            ("has_traversal_surface", "traversal"),
            ("has_commerce_surface", "commerce"),
            ("has_deser_surface", "deser"),
            ("has_style_less_surface", "style"),
            ("has_xs_leak_surface", "xsleak"),
            ("has_http2_surface", "h2"),
            ("has_cspt_surface", "cspt"),
        ):
            if prof.get(flag):
                bits.append(tag)
        for waf in prof.get("waf_cdn", []) or []:
            tag = f"waf:{str(waf).lower()}"
            if tag not in bits:
                bits.append(tag)
        for fw in prof.get("frameworks", []) or []:
            if fw not in bits:
                bits.append(fw)
        return ",".join(bits) or "generic"

    def _categories_for_task(self, task: str) -> set[str] | None:
        """Map a planner active-check step description to canonical knowledge categories.
        Returns None when the step is generic (runs all active categories)."""
        t = (task or "").lower()
        cats: set[str] = set()
        is_native_only = any(nk in t for nk in ("oauth-native", "loopback", "custom scheme", "native oauth")) and "oauth," not in t and "core" not in t
        if (not is_native_only and any(k in t for k in ("oauth", "jwt", "core", "account-linking", "linking", "login bypass", "api auth", "open-redirect", "host-header", "cache", "hop-by-hop", "403", "401"))):
            cats |= {
                "oauth-redirect", "oauth-csrf", "oauth-pkce", "oauth-flow", "oauth-modern",
                "oauth-mixup", "oauth-code", "oauth-scope", "oauth-userinfo",
                "account-linking", "jwt", "access-control", "cors", "headers",
                "open-redirect", "host-header-injection", "web-cache-poisoning", "session", "cspt",
            }
        if any(k in t for k in ("swap", "idor", "bola", "bfla", "bopla", "mass", "invalidation", "stored xss")):
            cats |= {"access-control", "mass-assignment", "session", "xss"}
        if "graphql" in t:
            cats |= {"graphql", "access-control"}
        if any(k in t for k in ("mfa", "otp", "password", "reset", "saml", "webauthn", "federation")):
            cats |= {"mfa", "password-reset", "saml", "webauthn"}
        if any(k in t for k in ("xss", "cspt", "dom", "csti", "css", "less", "xs-leak", "isolation", "csrf", "cors", "headers", "websocket", "cswsh", "prototype", "crlf")):
            cats |= {"xss", "cspt", "csrf", "cors", "headers", "session", "websocket", "prototype-pollution", "crlf-injection", "ssti", "path-traversal", "ssrf"}
        if any(k in t for k in ("sqli", "sql", "nosqli", "ssti", "polyglot", "ssrf", "xxe", "traversal", "smuggling", "http/2", "http2", "h2c", "deserialization", "business-logic", "upload", "race", "subdomain", "takeover", "secrets", "cloud", "crlf", "command")):
            cats |= {
                "injection-sqli-nosqli", "nosqli", "ssti", "ssrf", "xxe",
                "path-traversal", "http-smuggling", "deserialization", "business-logic",
                "file-upload", "race-conditions", "subdomain-takeover",
                "secrets-exposure", "crlf-injection", "command-surface",
            }
        if any(k in t for k in ("modern-api", "next.js", "nextjs", "rsc", "server action", "trpc", "grpc", "sse")):
            cats.add("modern-api")
        if any(k in t for k in ("ai-security", "llm", "rag", "mcp", "ai/", " ai ", "thread", "tool ssrf")):
            cats.add("ai-security")
        if any(k in t for k in ("webhook", "hmac", "async job", "callback signature")):
            cats.add("webhook-security")
        if any(k in t for k in ("oauth-native", "loopback", "custom scheme", "native oauth", "rfc 8252", "desktop oauth")):
            cats.add("oauth-native")
        return cats or None

    def _resolve_endpoints(self, *, passive_recon: bool = False) -> list:
        """Load persisted `master_endpoints.json` when captured flows exist instead of
        dropping endpoints due to `profile['recon_endpoints']` being an int count."""
        has_flows = bool(list(FlowStore(self.ctx.run_dir).iter_flows("A"))[:1])
        if has_flows:
            loaded = checks_runner._load_master_endpoints(self.ctx.run_dir)
            print(f"[agent] reusing {len(loaded)} endpoints from captured flows / master_endpoints.json")
            return loaded
        return recon_pipeline.run(self.ctx, self.base_url, passive=passive_recon)

    def _ingest_passive_leads(self) -> int:
        """Load browser extension DOM findings and passive A/B leak / ObjectId leads."""
        before = len(self.findings)
        try:
            from capture import watcher as cap_watcher
            self._merge_findings(cap_watcher._load_dom_findings(self.ctx.run_dir))
            self._merge_findings(cap_watcher.passive_ab_and_object_leads(self.ctx.run_dir))
        except Exception:
            import glob, json as _json, os as _os
            from core.models import Finding as _Finding
            for fp in glob.glob(_os.path.join(self.ctx.run_dir, "dom_findings.jsonl")):
                with open(fp) as _fh:
                    for _ln in _fh:
                        if _ln.strip():
                            _d = _json.loads(_ln)
                            self._merge_findings([_Finding(**{k: _d.get(k) for k in _Finding.__dataclass_fields__})])
        return len(self.findings) - before

    def _merge_findings(self, new_findings: list) -> None:
        seen = {(f.id, f.endpoint, f.title) for f in self.findings}
        for nf in new_findings or []:
            key = (nf.id, nf.endpoint, nf.title)
            if key not in seen:
                seen.add(key)
                self.findings.append(nf)

    def _adapt_from_telemetry(self, r: dict, obs: dict, profile: dict,
                              covered_categories: set[str], steps_queue: list[dict],
                              seen_tasks: set[str]) -> None:
        """Act on Reflector output and live HTTP status telemetry (rate limits,
        newly discovered attack surfaces from recon, and adaptive pacing)."""
        tel = getattr(self.ctx, "http_telemetry", None) or {}
        if isinstance(tel, dict) and tel.get(429, 0) >= 3:
            new_rps = self.ctx.ratelimit.reduce_rps(factor=0.5, floor=0.5)
            tel[429] = 0
            self.ctx.audit.record("adaptive_pacing_backoff", self.base_url or "", new_rps=new_rps)

        # Dynamically inject uncovered surface checks if recon discovered new tech after planning
        next_step_num = len(steps_queue) + len(self.history) + 2
        if profile.get("has_websocket") and "websocket" not in covered_categories:
            t = "run WebSocket CSWSH and transport checks"
            if t not in seen_tasks:
                seen_tasks.add(t)
                steps_queue.insert(0, {"step": next_step_num, "task": t, "success_criteria": "websocket verdict"})
                next_step_num += 1
        if profile.get("has_xml_surface") and "xxe" not in covered_categories:
            t = "run XXE XML parser checks"
            if t not in seen_tasks:
                seen_tasks.add(t)
                steps_queue.insert(0, {"step": next_step_num, "task": t, "success_criteria": "xxe verdict"})
                next_step_num += 1
        if profile.get("has_deser_surface") and "deserialization" not in covered_categories:
            t = "run deserialization parser checks"
            if t not in seen_tasks:
                seen_tasks.add(t)
                steps_queue.insert(0, {"step": next_step_num, "task": t, "success_criteria": "deser verdict"})
                next_step_num += 1
        if profile.get("has_style_less_surface") and not ({"xss", "path-traversal", "ssrf"} <= covered_categories):
            t = "run CSS injection and LESS LFI/SSRF checks"
            if t not in seen_tasks:
                seen_tasks.add(t)
                steps_queue.insert(0, {"step": next_step_num, "task": t, "success_criteria": "css/less verdict"})
                next_step_num += 1
        if profile.get("has_xs_leak_surface") and "headers" not in covered_categories:
            t = "run XS-Leak isolation and cross-site search checks"
            if t not in seen_tasks:
                seen_tasks.add(t)
                steps_queue.insert(0, {"step": next_step_num, "task": t, "success_criteria": "xs-leak verdict"})
                next_step_num += 1
        if profile.get("has_http2_surface") and "http-smuggling" not in covered_categories:
            t = "run HTTP/2 SETTINGS posture and smuggling checks"
            if t not in seen_tasks:
                seen_tasks.add(t)
                steps_queue.insert(0, {"step": next_step_num, "task": t, "success_criteria": "http2 posture verdict"})
                next_step_num += 1
        if profile.get("has_cspt_surface") and "cspt" not in covered_categories:
            t = "run CSPT source-to-fetch and Cache Deception ATO checks"
            if t not in seen_tasks:
                seen_tasks.add(t)
                steps_queue.insert(0, {"step": next_step_num, "task": t, "success_criteria": "cspt and cache deception verdict"})
                next_step_num += 1
        if profile.get("has_modern_api_surface") and "modern-api" not in covered_categories:
            t = "run modern-api Next.js RSC Server-Action tRPC gRPC SSE checks"
            if t not in seen_tasks:
                seen_tasks.add(t)
                steps_queue.insert(0, {"step": next_step_num, "task": t, "success_criteria": "modern-api verdict"})
                next_step_num += 1
        if profile.get("has_ai_surface") and "ai-security" not in covered_categories:
            t = "run ai-security LLM RAG tenant isolation and tool SSRF checks"
            if t not in seen_tasks:
                seen_tasks.add(t)
                steps_queue.insert(0, {"step": next_step_num, "task": t, "success_criteria": "ai-security verdict"})
                next_step_num += 1

        pivots = r.get("pivot_actions") or []
        if "run_cli_gap_tools" in pivots and self.base_url:
            t = "run deep-thinker lateral probes, CLI gap tools and attack-chain synthesis"
            if t not in seen_tasks:
                seen_tasks.add(t)
                steps_queue.append({"step": next_step_num, "task": t, "success_criteria": "cli & deep pivot"})

        if r.get("strategy_change_needed") and obs.get("error"):
            print(f"[agent] reflection triggered fallback for step {obs}: {r.get('recommendation','')}")

    def _ingest_cli_tool_results(self, category: str, tr_data: Any, endpoints: list) -> int:
        """Merge verified CLI tool outputs (nuclei/dalfox/gau/katana/arjun/ffuf) into
        recon endpoints & findings so external CLI scans directly strengthen reasoning."""
        if not isinstance(tr_data, dict):
            return 0
        added = 0
        from core.models import Confidence, Endpoint, Finding, Severity
        from urllib.parse import urlparse

        # Ingest discovered URLs from stages/output_lines into endpoint surface
        known_urls = {
            (e.get("url_template", "") if isinstance(e, dict) else getattr(e, "url_template", ""))
            for e in endpoints
        }
        for line in (tr_data.get("output_lines") or [])[:30]:
            u = str(line).strip()
            if u.startswith(("http://", "https://")) and self.ctx.scope.allowed(u):
                path = urlparse(u).path or "/"
                if path not in known_urls:
                    known_urls.add(path)
                    endpoints.append(Endpoint("GET", path, "cli", Confidence.MEDIUM.value, alive=True))

        # Ingest explicit structured vulnerability matches
        raw_findings = tr_data.get("findings")
        if isinstance(raw_findings, int) and raw_findings > 0:
            # Summary-only dict from cli_expert.summarize(): record lead if no individual items
            stages = tr_data.get("stages") or []
            tool_names = [s.get("tool", "cli") for s in stages if isinstance(s, dict)]
            self._merge_findings([Finding(
                id=f"cli_{category}_{'_'.join(tool_names)[:24]}",
                title=f"External CLI tool ({', '.join(tool_names)}) reported {raw_findings} signal(s) for {category}",
                category=category,
                severity=Severity.MEDIUM.value,
                confidence=Confidence.MEDIUM.value,
                endpoint=urlparse(self.base_url or "/").path or "/",
                evidence={"tool_chain": tool_names, "cli_findings": raw_findings, "status": 200},
            )])
            added += raw_findings
        elif isinstance(raw_findings, list):
            for item in raw_findings[:10]:
                if not isinstance(item, dict):
                    continue
                target_u = str(item.get("matched-at") or item.get("url") or self.base_url or "/")
                ep = urlparse(target_u).path if target_u.startswith(("http://", "https://")) else target_u
                self._merge_findings([Finding(
                    id=f"cli_{category}_{str(item.get('template-id') or 'hit')[:24]}",
                    title=str(item.get("info", {}).get("name") if isinstance(item.get("info"), dict) else item.get("title") or f"CLI {category} finding"),
                    category=category,
                    severity=str(item.get("severity") or Severity.MEDIUM.value).lower(),
                    confidence=Confidence.HIGH.value,
                    endpoint=ep or "/",
                    evidence={"probe_url": target_u, "tool_data": item, "status": 200},
                )])
                added += 1
        return added

    def _run_browser_verify_pass(self) -> None:
        """Optionally verify XSS, CSPT, DOM Clobbering, and Client-Side Prototype
        Pollution candidates in headless Playwright when enabled."""
        if not self.browser_verify:
            return
        if self.thinking_level not in ("deep", "extended", "grandmaster"):
            return
        from agent.browser import BrowserVerify
        bv = BrowserVerify(self.ctx)
        if not bv.available():
            return
        try:
            checked = 0
            for f in self.findings:
                if not f.endpoint or f.evidence.get("browser_confirmed"):
                    continue
                target_u = f.evidence.get("probe_url") or (
                    self.base_url.rstrip("/") + f.endpoint if self.base_url and f.endpoint.startswith("/") else ""
                )
                if not target_u or not self.ctx.scope.allowed(target_u):
                    continue
                if f.category == "xss":
                    if "clobber" in (f.id or "").lower():
                        res = bv.verify_dom_clobbering(target_u)
                        ok = bool(res.get("clobbered"))
                    else:
                        res = bv.verify_reflected_url(target_u)
                        ok = res.get("classification") == "confirmed_unsafe_flow"
                elif f.category == "cspt":
                    param = str(f.evidence.get("param") or "")
                    res = bv.verify_cspt(
                        target_u,
                        param=param if param and param != "url_path" and "," not in param else "",
                        canary="ar7k9z_cspt",
                    )
                    ok = bool(res.get("cspt_triggered"))
                    if res.get("matched_requests"):
                        f.evidence["browser_cspt_requests"] = res["matched_requests"][:3]
                elif f.category == "prototype-pollution":
                    res = bv.verify_client_prototype_pollution(target_u)
                    ok = bool(res.get("polluted"))
                else:
                    continue
                f.evidence["browser_verification"] = res.get("classification", "checked")
                if ok:
                    f.evidence["browser_confirmed"] = True
                    f.confidence = "high"
                checked += 1
                if checked >= 6:
                    break
        except Exception:
            pass
        finally:
            bv.close()

    def run(self, goal: str):
        attach_session_refresher(self.ctx)
        if self.llm.available():
            print(f"[agent] llm: provider={self.llm.provider} model={self.llm.model}")
        else:
            print("[agent] llm: disabled (deterministic mode)")
        profile = build_target_profile(self.ctx)
        if self.base_url:
            prior = self.target_memory.load(self.base_url)
            if prior.get("runs"):
                profile["prior_target_intel"] = {
                    "runs": prior.get("runs", 0),
                    "waf_cdn": prior.get("waf_cdn", []),
                    "effective_methods": prior.get("effective_methods", {}),
                }
        try:
            plan = create_plan(goal, self.llm, target_profile=profile)
        except Exception as exc:
            print(f"[agent] LLM plan failed ({exc}), using default plan")
            plan = {"plan": [
                {"step": 1, "task": "Recon & endpoint parsing"},
                {"step": 2, "task": "Passive checks"},
                {"step": 3, "task": "Active checks (access-control, oauth, xss, cors, secrets)"},
                {"step": 4, "task": "Deep-think & lateral chaining"},
                {"step": 5, "task": "Report"},
            ], "reasoning": "default fallback plan"}
        print(f"[agent] plan: {len(plan['plan'])} steps — {plan.get('reasoning','')}")
        endpoints = []
        covered_categories: set[str] = set()
        ran_active = False
        ran_full_active = False
        deep_think_done = False

        started_local_oob = False
        oob_mgr = getattr(self.ctx, "oob", None)
        if self.base_url and oob_mgr is not None and not oob_mgr.active and self.auto_local_oob:
            try:
                oob_mgr.start_local_server()
                started_local_oob = True
            except Exception:
                started_local_oob = False

        try:
            steps_queue = list(plan["plan"])
            seen_tasks = {str(s.get("task", "")).lower() for s in steps_queue}
            executed = 0
            while steps_queue and executed < self.max_iterations:
                step = steps_queue.pop(0)
                executed += 1
                task = step["task"].lower()
                print(f"[agent] step {step['step']}: {step['task']}")
                try:
                    if "passive" in task:
                        res = checks_runner.run(self.ctx, self.base_url, endpoints, passive=True)
                        self._merge_findings(res)
                        leads = self._ingest_passive_leads()
                        obs = {"passive_findings": len(res), "passive_leads": leads}
                    elif any(k in task for k in ("deep-think", "lateral", "chain")):
                        # Sweep any recon-recommended active categories not yet hit by targeted waves
                        rec_cats = {str(c).lower() for c in (profile.get("recommended_categories") or [])}
                        uncovered = rec_cats - covered_categories
                        swept = 0
                        if uncovered and not ran_full_active:
                            res = checks_runner.run(self.ctx, self.base_url, endpoints, passive=False, categories=uncovered)
                            self._merge_findings(res)
                            covered_categories |= uncovered
                            swept = len(res)
                            ran_active = True
                        deep_hits = 0
                        if not self.self_improve and self.thinking_level in ("deep", "extended", "grandmaster"):
                            flows = list(FlowStore(self.ctx.run_dir).iter_flows("A"))
                            identities = learn_identities(FlowStore(self.ctx.run_dir)) if flows else {}
                            if flows:
                                hits, _trace = deep_thinker.think_and_test(
                                    self.ctx, flows, identities, self.findings,
                                    base_url=self.base_url, llm=self.llm, strategy=self.strategy,
                                    surface=profile, endpoints=endpoints,
                                    max_passes=2 if self.thinking_level in ("extended", "grandmaster") else 1,
                                )
                                self._merge_findings(hits)
                                deep_hits = len(hits)
                                deep_think_done = True
                        elif self.self_improve:
                            self._self_improve(endpoints=endpoints, profile=profile)
                            deep_think_done = True
                        if oob_mgr is not None and oob_mgr.active:
                            self._merge_findings(oob_mgr.collect_unclaimed_findings())
                        chains = deep_thinker.synthesize_verified_chains(self.findings)
                        self._merge_findings(chains)
                        obs = {"uncovered_swept": swept, "deep_hits": deep_hits, "chains": len(chains)}
                    elif any(k in task for k in ("recon", "endpoint", "identit", "parse")):
                        if self.base_url:
                            if not endpoints:
                                endpoints = self._resolve_endpoints(passive_recon=False)
                            profile = build_target_profile(self.ctx)
                        obs = {
                            "endpoints": len(endpoints),
                            "flows_a": profile.get("flows_a", 0),
                            "tech_stack": profile.get("tech_stack", []),
                        }
                    elif any(k in task for k in ("check", "active", "redirect", "swap", "idor",
                                                 "bola", "bfla", "bopla", "mass", "invalidation",
                                                 "jwt", "oauth", "graphql",
                                                 "xss", "cors", "headers", "saml", "webauthn",
                                                 "sqli", "sql", "ssti", "nosqli", "ssrf", "xxe",
                                                 "traversal", "smuggling", "deserialization", "business-logic",
                                                 "websocket", "cswsh", "crlf", "secrets", "cloud", "command",
                                                 "csrf", "upload", "cache", "race", "session",
                                                 "mfa", "otp", "password", "prototype",
                                                 "subdomain", "takeover", "open-redirect",
                                                 "css", "less", "xs-leak", "http/2", "http2", "polyglot",
                                                 "modern-api", "next.js", "nextjs", "rsc", "server action",
                                                 "trpc", "grpc", "sse", "ai-security", "llm", "rag", "mcp",
                                                 "webhook", "oauth-native", "loopback", "custom scheme")):
                        if not endpoints and self.base_url:
                            endpoints = self._resolve_endpoints(passive_recon=False)
                            profile = build_target_profile(self.ctx)
                        step_cats = self._categories_for_task(task)
                        if step_cats and not ran_full_active:
                            res = checks_runner.run(
                                self.ctx, self.base_url, endpoints, passive=False, categories=step_cats
                            )
                            covered_categories |= step_cats
                        else:
                            res = checks_runner.run(self.ctx, self.base_url, endpoints, passive=False)
                            ran_full_active = True
                        ran_active = True
                        self._merge_findings(res)
                        obs = {
                            "findings": len(res),
                            "categories": sorted(step_cats) if step_cats else ["all"],
                            "total_findings": len(self.findings),
                        }
                    elif any(k in task for k in ("cli", "tool", "fuzz")):
                        if self.operator.interactive or self.tools.auto_install:
                            self.tools.ensure_missing_tools("recon", reason=step["task"])
                        tr = self.tools.cli_chain("recon", self.base_url or "")
                        planned_ran = 0
                        if self.llm.available() and self.base_url and (self.operator.interactive or self.tools.allow_gated):
                            from agent import cli_expert
                            for cmd_spec in cli_expert.llm_plan_cli_commands(
                                self.llm, self.ctx.scope, self.base_url,
                                surface=profile,
                                categories=sorted(set(METHOD_LADDER.keys()) - covered_categories)[:6],
                            ):
                                cmd_res = self.tools.run_planned_command(cmd_spec["argv"], reason=cmd_spec["reason"])
                                if cmd_res.ok:
                                    planned_ran += 1
                                    self._ingest_cli_tool_results(cmd_spec["category"], cmd_res.data, endpoints)
                            for _cd_argv in cli_expert.build_content_discovery_commands(self.base_url).values():
                                _cd_res = self.tools.run_planned_command(_cd_argv, reason="content discovery (directories.txt)")
                                if _cd_res.ok:
                                    planned_ran += 1
                                    self._ingest_cli_tool_results("access-control", _cd_res.data, endpoints)
                        obs = {"cli_ok": tr.ok, "planned_cli_ran": planned_ran, "note": tr.note}
                    elif "report" in task:
                        obs = {"report_deferred": True}
                    else:
                        obs = {"skipped": step["task"]}
                except Exception as e:
                    obs = {"error": str(e)}

                r = reflect(step, obs, self.llm, self.thinking_level, history=self.history)
                self.history.append({"step": step, "obs": obs, "reflect": r})
                self._adapt_from_telemetry(r, obs, profile, covered_categories, steps_queue, seen_tasks)

            self._ingest_passive_leads()

            if not deep_think_done:
                if not ran_active and self.base_url:
                    res = checks_runner.run(self.ctx, self.base_url, endpoints, passive=False)
                    self._merge_findings(res)
                if self.self_improve:
                    self._self_improve(endpoints=endpoints, profile=profile)
                elif self.thinking_level in ("deep", "extended", "grandmaster"):
                    flows = list(FlowStore(self.ctx.run_dir).iter_flows("A"))
                    identities = learn_identities(FlowStore(self.ctx.run_dir)) if flows else {}
                    if flows:
                        deep_hits, trace = deep_thinker.think_and_test(
                            self.ctx, flows, identities, self.findings,
                            base_url=self.base_url, llm=self.llm, strategy=self.strategy,
                            surface=profile, endpoints=endpoints,
                            max_passes=2 if self.thinking_level in ("extended", "grandmaster") else 1,
                        )
                        if deep_hits:
                            self._merge_findings(deep_hits)
                        print(f"[deep-think] tested {len(trace)} lateral hypotheses -> {len(deep_hits)} confirmed")

            if oob_mgr is not None and oob_mgr.active:
                self._merge_findings(oob_mgr.collect_unclaimed_findings())

            self._run_browser_verify_pass()

            # Unified post-processing: grounding + calibration + cross-detector dedup +
            # consolidated exploit-chain correlation + reproducible multi-step curl PoCs
            from checks.postprocess import postprocess_with_rejected

            flows = list(FlowStore(self.ctx.run_dir).iter_flows("A"))
            self.findings, rejected = postprocess_with_rejected(
                self.findings,
                flows=flows,
                endpoints=endpoints,
                base_url=self.base_url,
                scope=self.ctx.scope,
                audit=self.ctx.audit,
                correlate=True,
                target_memory=self.target_memory,
            )
            if rejected:
                print(f"[grounding] filtered {len(rejected)} ungrounded/weak finding(s)")

            if self.base_url:
                try:
                    self.target_memory.update_from_run(
                        self.base_url, profile, self.findings, rejected=rejected,
                        surface=profile, endpoints=endpoints,
                    )
                except Exception:
                    pass

            report_gen.generate(self.ctx.run_dir, self.findings, self.base_url or "")
            if self.llm.error_count and self.llm.last_error:
                print(f"[agent] llm warnings ({self.llm.error_count}): {self.llm.last_error}")
            return self.findings
        finally:
            if started_local_oob and oob_mgr is not None:
                oob_mgr.stop()

    # ------------------------------------------------------------------ #
    def _execute_method_probe(self, category: str, method: str,
                              flows: list, identities: dict) -> tuple[bool, list, dict | None]:
        spec = METHOD_PROBE_MAP.get(method)
        if not spec or not flows:
            return False, [], None
        sig = {
            "id": f"auto_{category}_{method}",
            "title": f"{category} via {method}",
            "category": category,
            "severity": "medium",
            "probe": spec,
        }
        hits = execute_probe(self.ctx, sig, flows, identities, self.base_url)
        return bool(hits), hits, spec

    def _self_improve(self, endpoints=None, profile=None):
        """For each vuln class that produced nothing, escalate methods/thinking,
        actually execute mapped YAML probes, install missing deep-testing CLI tools
        on demand when authorized, record real outcomes, and propose building a
        detector ONLY for classes lacking registered coverage."""
        found_cats = {f.category for f in self.findings}
        target_sig = self._target_sig()
        store = FlowStore(self.ctx.run_dir)
        flows = list(store.iter_flows("A"))
        identities = learn_identities(store) if flows else {}
        if endpoints is None:
            endpoints = checks_runner._load_master_endpoints(self.ctx.run_dir)
        registered_cats = {
            (s.get("category") or "").lower()
            for s in checks_runner.load_signatures()
            if s.get("detector")
        } | {"headers", "403-and-401-bypasses"}

        # Lateral multi-lens + Cross-Pollination deep thinking
        if flows and self.thinking_level in ("deep", "extended", "grandmaster"):
            deep_hits, trace = deep_thinker.think_and_test(
                self.ctx, flows, identities, self.findings,
                base_url=self.base_url, llm=self.llm, strategy=self.strategy,
                surface=profile, endpoints=endpoints,
                max_passes=2 if self.thinking_level in ("extended", "grandmaster") else 1,
            )
            if deep_hits:
                self._merge_findings(deep_hits)
                found_cats = {f.category for f in self.findings}
            print(f"[deep-think] tested {len(trace)} lateral/mixed hypotheses -> {len(deep_hits)} confirmed")

        # Execute Strategy cross-vulnerability mix suggestions if any mapped probes exist
        for mix_cat, mix_method in self.strategy.generate_mixed_methods(found_cats, target_sig):
            if mix_method in METHOD_PROBE_MAP:
                ok_m, hits_m, spec_m = self._execute_method_probe(mix_cat, mix_method, flows, identities)
                if ok_m:
                    self._merge_findings(hits_m)
                    found_cats = {f.category for f in self.findings}
                    self.strategy.learn_from_success(mix_cat, mix_method, f"Cross-mix hit: {hits_m[0].endpoint}", probe=spec_m)

        for category in METHOD_LADDER:
            if category in found_cats:
                self.strategy.record_result(category, "existing_detector", target_sig,
                                            "found", confidence=80)
                continue

            cracked = False
            for rnd in range(4):          # fast -> deep -> extended -> novel
                dec = self.strategy.next_methods(category, target_sig, attempt_round=rnd)
                print(f"[self-improve] {category} @ {dec.thinking_level}: "
                      f"{len(dec.methods)} methods; {dec.reasoning}")
                if dec.hypotheses:
                    print(f"               why-not: {dec.hypotheses}")

                # Prioritize untried methods that actually have executable YAML probes first
                probeable = [m for m in dec.methods if m in METHOD_PROBE_MAP]
                non_probeable = [m for m in dec.methods if m not in METHOD_PROBE_MAP]
                batch = (probeable + non_probeable)[:3]
                for method in batch:
                    ok, hits, spec = self._execute_method_probe(category, method, flows, identities)
                    if ok:
                        self._merge_findings(hits)
                        self.strategy.learn_from_success(
                            category, method,
                            f"Probe matched on {hits[0].endpoint}: {hits[0].evidence}",
                            probe=spec,
                        )
                        cracked = True
                        break
                    self.strategy.record_result(category, method, target_sig, "not_found")

                if cracked:
                    break
                if dec.thinking_level == "extended" and self.base_url:
                    from agent import cli_expert
                    cli_plan = cli_expert.plan_for(category)
                    if cli_plan.chain:
                        if cli_plan.missing and (self.operator.interactive or self.tools.auto_install):
                            self.tools.ensure_missing_tools(
                                cli_plan.missing,
                                reason=f"deep testing for {category}",
                            )
                            cli_plan = cli_expert.plan_for(category)
                        if cli_plan.available or (
                            len(cli_plan.missing) < len(cli_plan.chain)
                            and (self.operator.interactive or self.tools.allow_gated)
                        ):
                            tr = self.tools.cli_chain(
                                category,
                                self.base_url,
                                reason=f"self-improve CLI chain for {category}",
                                install_missing=False,
                            )
                            if tr.ok and isinstance(tr.data, dict):
                                self._ingest_cli_tool_results(category, tr.data, endpoints)
                                if tr.data.get("findings"):
                                    self.strategy.record_result(
                                        category, f"cli:{','.join(cli_plan.chain)}",
                                        target_sig, "found", confidence=75,
                                    )
                                    cracked = True
                                    break
                        if not cracked and self.llm.available() and (self.operator.interactive or self.tools.allow_gated):
                            for cmd_spec in cli_expert.llm_plan_cli_commands(
                                self.llm, self.ctx.scope, self.base_url,
                                surface=profile, categories=[category], max_commands=1,
                            ):
                                cmd_res = self.tools.run_planned_command(cmd_spec["argv"], reason=cmd_spec["reason"])
                                if cmd_res.ok and isinstance(cmd_res.data, dict):
                                    added = self._ingest_cli_tool_results(category, cmd_res.data, endpoints)
                                    if added > 0:
                                        self.strategy.record_result(category, f"llm_cli:{cmd_spec['tool']}", target_sig, "found", confidence=75)
                                        cracked = True
                                        break
                if dec.thinking_level == "novel":
                    if category.lower() not in registered_cats:
                        self._propose_capability(category, dec)
                    break

    def _propose_capability(self, category: str, dec):
        """No existing detector cracked it -> stage a new detector + candidate sig."""
        desc = f"Escalated methods exhausted for {category}. Hypotheses: {dec.hypotheses}"
        proposal = cb.build_detector(category, desc, self.llm)
        cand = promote.propose_signature(
            title=f"auto {category} detector",
            category=category, severity="medium", detector=proposal.name,
            applies_when="", rationale=desc)
        print(f"[self-improve] staged detector -> {proposal.path}")
        print(f"[self-improve] candidate signature -> {cand}  (needs operator review)")
        self.ctx.audit.record("capability_proposed", category,
                              reason="class unsolved by current detectors",
                              detector=proposal.path, candidate=cand)
