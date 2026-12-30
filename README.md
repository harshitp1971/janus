# Janus

[![License: GPLv3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE) ![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg) ![Detectors](https://img.shields.io/badge/detectors-52-brightgreen.svg) ![Signatures](https://img.shields.io/badge/signatures-105-brightgreen.svg) ![Tests](https://img.shields.io/badge/tests-287-brightgreen.svg) ![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)

Human-in-the-loop, AI-assisted **Auth / OAuth / API / Web** security assessment engine.
You drive the browser login so MFA/CAPTCHA/anti-bot checks stay clean; Janus captures dual-account (`A` / `B`) HTTP traffic, maps the attack surface with adaptive multi-wave recon, runs negative-controlled active and passive checks, calibrates and correlates findings into multi-step exploit chains, and generates Markdown, JSON, and interactive HTML reports with reproducible `curl` sequences.

*Named for Janus, the two-faced Roman god of gates and duality — two accounts (`A`/`B`) diffed, two operators (you and the AI) taking turns, and every doorway (auth, session, API) probed from both sides.*

> ⚠️ **Authorized targets only.** Use Janus exclusively on your own applications, the bundled offline labs, CTF targets, or bug-bounty programs whose policy explicitly permits automated testing — restricted to the in-scope hosts you list in `config/scope.txt`. Janus enforces a hard scope gate (`core/scope.py`), engagement-ID allowlists (`core/engagement.py`), polite pacing with no WAF/bot-detection evasion (`core/ratelimit.py`), non-destructive probes, and append-only audit logging (`core/audit.py`). You are responsible for holding authorization — see [Legal / Authorized Use](#legal--authorized-use).

Related docs: [SETUP.md](SETUP.md) · [DESIGN.md](DESIGN.md) · [METHODOLOGY.md](METHODOLOGY.md) · [TESTING.md](TESTING.md) · [FIREFOX.md](FIREFOX.md)

**Contents:** [Capabilities](#key-capabilities) · [Install](#install--setup) · [Quick start](#quick-start-offline-verified-labs) · [Live workflows](#live-bug-bounty--authorized-workflows) · [CLI reference](#cli-command-reference) · [Architecture](#repository-architecture) · [Legal](#legal--authorized-use)

---

## Key Capabilities

- **52 Detector Modules & 105 Knowledge Signatures** (`checks/detectors/`, `checks/knowledge/`):
  - **Authentication, OAuth/OIDC, SAML & Session:** Redirect URI parser bypasses, PKCE/state CSRF, DPoP/PAR/JAR/Device-Code, OAuth nOAuth/identity linking, SAML XML signature stripping & active XSW/NameID comment truncation, WebAuthn ceremony/UV=0/replay checks, JWT (`alg:none`, `kid` traversal/SQLi, `jku`/`x5u` OOB, key confusion, JWE downgrade, cracking), MFA/OTP step-skip & rate-limit checks, password-reset Host poisoning/HPP, cookie flags & post-logout invalidation.
  - **Access Control & Business Logic:** 3-way A/B cross-user BOLA/IDOR, Relay Global ID / UUIDv1 / ObjectId analysis, BFLA & edge/middleware/special-header bypasses (`X-Middleware-Subrequest`, Hop-by-Hop `Connection` stripping, CDN IP/scheme headers, path normalization, empty-token truthiness), BOPLA & mass-assignment, workflow step-skip & negative quantity tampering, GraphQL introspection bypass, schema-driven unauthenticated queries & mutation BOLA/BFLA.
  - **Injection, Parser & Infrastructure:** SQLi (GET, nested JSON, GraphQL args, XML, Cookies, headers, multi-quote/paren breakout, ORDER BY, bounded sleep, OOB, **second-order stored SQLi**), NoSQLi (`$ne`/`$gt`/`$where`/`$expr`/Prisma/Mongoose/regex bisection), SSTI (multi-engine math, `[1337*3]`, multi-delimiter & header polyglots + **second-order stored SSTI**), multi-context XSS (DOM static taint + SSR hydration + CSP/Trusted Types + CSTI + CSS stylesheet/style injection + optional Playwright confirmation), SSRF (query/JSON/form/`X-WAP-Profile` header/LESS `@import` OOB, parser differentials, HTML-to-PDF renderers, auto OIDC DCR), XXE (internal entity + OOB DTD), CSRF, CORS & XS-Leaks (`COOP`/`CORP`/Fetch-Metadata/`xs_leak_search_oracle`), Host header injection (`X-Forwarded-Port`, raw HTTP/1.1), Web Cache Poisoning / Deception / CPDoS (HMO, Hop-by-Hop `Connection`, single-byte `Range`), CRLF injection & double-CRLF response splitting, Prototype Pollution (SSPP + client query), Path Traversal (GET/POST/LESS `@import (inline)` LFI), HTTP Request Smuggling & HTTP/2 `SETTINGS` posture / `h2c` upgrade audit, Deserialization parser differentials, File Upload (MIME mismatch, magic-byte/re-encode, Zip Slip, SVG inline XXE, CSV formula injection), Subdomain Takeover, WebSocket CSWSH, Secrets/SourceMaps/Cloud Bucket Exposure, and passive OS Command Surface audit.
- **Unified Post-Processing & 28-Rule Exploit Correlator** (`checks/postprocess.py`, `checks/correlator.py`):
  - Grounding sanity filter (`agent/grounding.py`), evidence-based confidence calibration, passive+active canonical deduplication, redundant `INFO` surface suppression, consolidated P1/P2 compound attack-chain synthesis (shared across both CLI core runs and `--agent` mode), and multi-step `Step 1 (Control) -> Step 2 (Probe) -> Expected Signal` `curl` PoCs.
- **Adaptive Multi-Wave Recon** (`recon/`): OpenAPI/Swagger/GraphQL spec discovery, JS & SourceMap secret/endpoint/sink extraction (`recon/js_analyze.py`), CT-log/subfinder/dnsx subdomain mapping, adaptive hypothesis probing with soft-404 suppression (`recon/recon_agent.py`), and optional headless Playwright SPA crawl (`recon.enable_browser_crawl` in `config/settings.yaml`).
- **Optional Multi-Provider Agent Orchestrator** (`agent/`, `llm/client.py`): Supports Anthropic, OpenAI-compatible, Gemini, and Ollama via `JANUS_LLM_PROVIDER` (or auto-detected env keys `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `OLLAMA_HOST`). All core scanning works deterministically with zero LLM keys configured.

---

## Install & Setup

```bash
# Quick setup via bundled helper (creates .venv + installs requirements)
bash setup.sh

# Or manual virtualenv install
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/pip install -r requirements-dev.txt   # test + lint tools (optional)

# Check optional external Go/CLI recon tools (subfinder, httpx, dnsx, nuclei, dalfox, etc.)
./janus tools
./janus tools --install
```

*(You can invoke `./janus ...` directly — it automatically runs inside `.venv/bin/python`.)*

---

## Quick Start (Offline Verified Labs)

Janus ships four offline vulnerable labs with ground-truth benchmarks in `labs/registry.yaml`:

```bash
# Terminal 1: launch one of the offline labs
.venv/bin/python labs/local_oauth/app.py        # http://127.0.0.1:5000 (local-oauth-01)
.venv/bin/python labs/advanced_auth/app.py      # http://127.0.0.1:5001 (advanced-auth-01)
.venv/bin/python labs/grandmaster_lab/app.py    # http://127.0.0.1:5002 (grandmaster-01)

# Terminal 2: seed A/B captures and benchmark against expected ground truth
.venv/bin/python labs/local_oauth/seed_capture.py runs/local
./janus bench runs/local --lab local-oauth-01

# Full test suite (287 unit & end-to-end tests)
.venv/bin/pytest -q
```

---

## Live Bug-Bounty / Authorized Workflows

1. **Configure scope first** (`config/scope.txt`), then verify with `./janus scope target.example`.
2. **Capture + passive watcher + extension bridge (recommended daily workflow):**
   ```bash
   # Starts mitmproxy (:8080) + browser extension bridge (:8099) + optional passive auto-analyzer
   ./janus start --target https://target.example --user A --auto-analyze
   # When done capturing, run ./janus stop
   ```
   Or capture User `A` and User `B` separately (`./janus capture --port 8080 --user A --run-dir runs/sess1`), then analyze:
   ```bash
   # Passive-only zero-traffic audit (writes report.md, report.html, report.json)
   ./janus analyze runs/sess1 --target https://target.example --passive

   # Full active assessment with unified postprocess + exploit chains
   ./janus analyze runs/sess1 --target https://target.example

   # Deep AI-orchestrated lateral thinking & chaining (--thinking fast|deep|extended|grandmaster)
   ./janus analyze runs/sess1 --target https://target.example --agent --thinking grandmaster
   ```
3. **Targeted category runs & Chrome auto-launch:**
   ```bash
   ./janus run --target https://target.example --chrome --only oauth-redirect,jwt,xss,ssrf
   ./janus checks runs/sess1 --target https://target.example --only crlf-injection,secrets-exposure
   ```

---

## CLI Command Reference

| Command | Purpose |
|---|---|
| `./janus run --target <url> [--chrome] [--agent] [--only cats]` | Full capture -> recon -> checks -> postprocess -> report workflow |
| `./janus start [--port 8080] [--bridge-port 8099] [--auto-analyze]` | Start capture proxy + extension bridge together (`stop` stops both) |
| `./janus capture [--port 8080] [--user A\|B] [--run-dir dir]` | Standalone mitmproxy HTTP/1.1 traffic capture |
| `./janus watch <run_dir> [--target url] [--active]` | Continuous watcher analyzing flows as traffic arrives |
| `./janus analyze <run_dir> --target <url> [--passive] [--agent]` | Run recon + checks + DOM ingestion + correlator -> `report.{md,html,json}` |
| `./janus recon <run_dir> --target <url>` | Run multi-wave recon only (`master_endpoints.json`, `attack_surface.json`) |
| `./janus checks <run_dir> --target <url> [--only cats]` | Re-run detectors + post-processing against an existing run directory |
| `./janus report <run_dir> --target <url>` | Re-run checks and regenerate reports |
| `./janus bench <run_dir> [--lab id] [--save]` | Score detector accuracy against `labs/expected/*.yaml` |
| `./janus login-attack --url <login> --users u.txt --passwords p.txt` | Scope-gated username enumeration & credential spray check |
| `./janus oidc-ssrf --oauth-server <url> --target-url <cb>` | Manual RFC 7591 OIDC Dynamic Client Registration `logo_uri` SSRF probe |
| `./janus cli --class <vuln_class> [--target url] [--run]` | Plan/run external CLI chains (`jwt_tool`, `dalfox`, `nuclei`, `sqlmap`, etc.) |
| `./janus learn / research / promote` | Ingest new writeups into `methodology/*.md` (55 playbooks) & approve staged YAMLs |
| `./janus tools [--install] / scope <host>` | Inspect/install CLI tools and check scope rules |

---

## Repository Architecture

```text
janus / main.py       CLI entrypoint & workflow orchestration
core/                      Scope, rate-limiting, audit ledger, SafeClient HTTP, OOB manager
capture/                   mitmproxy addon, dual-user FlowStore, Chrome launcher, live watcher
bridge/ & extension/       Browser extension & local bridge for live DOM/localStorage capture
parser/                    OAuth/OIDC/JWT extraction and A/B identity diff learning
recon/                     Multi-wave recon, JS/SourceMap analyzer, spec discovery, Playwright SPA crawl
checks/
  detectors/               52 security detector modules (passive + active)
  knowledge/               105 declarative YAML knowledge signatures
  correlator.py            Consolidated 28-rule P1/P2 exploit-chain synthesizer
  postprocess.py           Unified grounding, confidence calibration, dedup, info triage & curl PoCs
  runner.py                Knowledge signature dispatcher & post-processing entrypoint
engine/                    3-way semantic diffing, auth replay, synchronized H2 race_burst, yaml_probe
agent/                     ReAct planner, DeepThinker mixer, Strategy ladder, Reflector, Grounding, CLI Expert
learning/                  Target memory, methodology RAG (55 playbooks in methodology/), research ingestion
report/                    Markdown, JSON, and interactive XSS-escaped HTML reports with Info Appendix
labs/ & tests/             Offline vulnerable apps, expected benchmarks, and 287 pytest tests
```

---

## Legal / Authorized Use

Janus is an **offensive** security tool. Run it only against:

- your own applications and infrastructure;
- the intentionally-vulnerable labs bundled in `labs/`, and training targets (PortSwigger Web Security Academy, Hack The Box, TryHackMe);
- CTF / hackathon targets; and
- bug-bounty programs whose policy **explicitly permits automated testing**, limited to the in-scope hosts you declare in `config/scope.txt`.

Fill `config/scope.txt` honestly — every out-of-scope request is dropped, logged, and never sent. Janus does not evade detection and respects rate limits, so its traffic stays legitimate, attributable, and report-ready. Testing systems you are not authorized to test is illegal; you alone are responsible for how you use this tool. Provided under the [GNU GPL-3.0](LICENSE) (copyleft — derivatives must stay open source) with no warranty; copyright (C) 2026 Harshit Patel.
