<p align="center">
  <img src="docs/janus-logo.svg" width="116" alt="Janus logo" />
</p>

<h1 align="center">Janus</h1>

<p align="center">
  <strong>Human-in-the-loop, AI-assisted Auth / OAuth / API / Web security assessment engine.</strong>
</p>

<p align="center">
  Dual-account (A/B) differential testing · 52 detectors · 105 knowledge signatures ·<br/>
  28-rule exploit-chain correlation · Markdown / JSON / interactive-HTML / SARIF reports.
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: GPLv3" src="https://img.shields.io/badge/License-GPLv3-blue.svg"></a>
  <img alt="Python" src="https://img.shields.io/badge/python-3.10%2B-blue.svg">
  <img alt="Detectors" src="https://img.shields.io/badge/detectors-52-brightgreen.svg">
  <img alt="Signatures" src="https://img.shields.io/badge/signatures-105-brightgreen.svg">
  <img alt="Playbooks" src="https://img.shields.io/badge/methodology-55%20playbooks-brightgreen.svg">
  <img alt="Tests" src="https://img.shields.io/badge/tests-305-brightgreen.svg">
  <img alt="PRs welcome" src="https://img.shields.io/badge/PRs-welcome-brightgreen.svg">
</p>

> ⚠️ **Authorized targets only.** Use Janus **exclusively** on your own applications, the bundled offline labs, CTF targets, or bug-bounty programs whose policy **explicitly permits automated testing** — and only against the in-scope hosts you list in `config/scope.txt`. Janus enforces a hard scope gate, engagement-ID allowlists, polite pacing with **no WAF/bot-detection evasion**, non-destructive probes, and append-only audit logging. **Testing systems you are not authorized to test is illegal — you alone are responsible.** See [Legal / Authorized use](#-legal--authorized-use).

*Named for **Janus**, the two-faced Roman god of gates and duality — two accounts (`A`/`B`) diffed, two operators (you and the AI) taking turns, and every doorway (auth, session, API) probed from both sides.*

---

## Contents

[Why Janus](#-why-janus) · [Capabilities](#-key-capabilities) · [Install](#-install--setup) · [Quick start](#-quick-start-offline-labs) · [Usage: do's & don'ts](#-usage--dos--donts) · [CLI reference](#-cli-reference) · [Safety & guardrails](#-safety--guardrails) · [Architecture](#-architecture) · [Contributing](#-contributing) · [Security](#-security) · [License](#-license) · [Legal](#-legal--authorized-use)

---

## 🔭 Why Janus

Most scanners either drive the whole login (and get flagged by Cloudflare / bot-detection / MFA) or test only a single account. Janus flips this:

- **You** drive the browser login, so MFA / CAPTCHA / anti-bot checks stay clean.
- **Janus** captures dual-account (`A` / `B`) HTTP traffic, maps the attack surface with adaptive multi-wave recon, runs negative-controlled active **and** passive checks, calibrates and correlates findings into multi-step exploit chains, and generates reports with reproducible `curl` sequences.
- The **deterministic core runs with zero LLM keys**; an optional multi-provider agent (Anthropic / OpenAI-compatible / Gemini / Ollama) only *orchestrates* the proven modules on top.

It's built for **bug-bounty**, **penetration testing**, **CTF**, and **AppSec** workflows — OAuth/OIDC, JWT, SAML, session, IDOR/BOLA, SSRF, XSS, SQLi, and more.

---

## 🧠 Key capabilities

- **52 detector modules & 105 knowledge signatures** (`checks/detectors/`, `checks/knowledge/`)
  - **Auth, OAuth/OIDC, SAML & session:** redirect-URI parser bypasses, PKCE/state CSRF, DPoP/PAR/JAR/device-code, nOAuth/identity-linking, SAML XSW & signature stripping, WebAuthn ceremony/UV=0/replay, JWT (`alg:none`, `kid` traversal/SQLi, `jku`/`x5u` OOB, key confusion, cracking), MFA/OTP step-skip, password-reset host poisoning, cookie flags & post-logout invalidation, **account pre-hijacking**.
  - **Access control & business logic:** 3-way A/B cross-user BOLA/IDOR, Relay Global ID / UUIDv1 / ObjectId analysis, BFLA & middleware/header bypasses (`X-Middleware-Subrequest`, hop-by-hop, path normalization), BOPLA & mass-assignment, workflow step-skip, GraphQL introspection/BOLA.
  - **Injection, parser & infra:** SQLi (incl. second-order), NoSQLi, SSTI, multi-context XSS (+ DOM clobbering), SSRF (+ DNS-rebinding methodology), XXE, CSRF, CORS & XS-Leaks, host-header injection, web cache poisoning/deception, CRLF, prototype pollution, path traversal, HTTP request smuggling & HTTP/2 posture, deserialization, file upload, subdomain takeover, WebSocket CSWSH, secrets/sourcemap/bucket exposure, HTTP parameter pollution.
- **28-rule exploit-chain correlator** + unified post-processing: grounding, evidence-based confidence calibration, dedup, INFO triage, and multi-step `Step 1 (control) → Step 2 (probe) → expected signal` `curl` PoCs.
- **Adaptive multi-wave recon:** OpenAPI/Swagger/GraphQL discovery, JS & sourcemap secret/endpoint extraction, CT-log/subfinder/dnsx subdomains, soft-404-suppressed hypothesis probing, optional headless Playwright SPA crawl.
- **55 methodology playbooks** (`methodology/*.md`) fed into a RAG the agent reasons over — including current techniques (OWASP LLM Top 10, CSPT2CSRF, DoubleClickjacking, wildcard Web Cache Deception, OAuth cookie-tossing).
- **Optional AI agent** with a fast→deep→extended→novel strategy ladder, web research (incl. CVE lookup), and **allowlisted + scope-gated + audited** CLI orchestration — the agent decides *what* to run; the safety layer decides *whether* it runs.
- **Reporting:** Markdown, JSON, interactive XSS-escaped HTML, and SARIF v2.1.0, with a CI/CD differential PR gate.

---

## 📦 Install & setup

```bash
# One-shot: creates .venv, installs runtime + dev deps, runs the test suite
bash setup.sh
```

<details>
<summary>Manual install</summary>

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/pip install -r requirements-dev.txt   # test + lint tools (optional)
```
</details>

```bash
# Copy the config templates, then edit with YOUR authorized scope:
cp config/scope.example.txt config/scope.txt
cp config/engagement.example.yaml config/engagement.yaml   # optional entity guardrail

# Check / install optional external Go/CLI recon tools (subfinder, httpx, katana, nuclei, ffuf, …)
./janus tools
./janus tools --install
```

Requires **Python 3.10+**. `./janus …` auto-runs inside `.venv/bin/python`.

---

## 🚀 Quick start (offline labs)

Janus ships four intentionally-vulnerable offline labs with ground-truth benchmarks — no external target needed:

```bash
# Terminal 1 — launch a lab
.venv/bin/python labs/local_oauth/app.py        # http://127.0.0.1:5000  (local-oauth-01)

# Terminal 2 — seed A/B captures and score against ground truth
.venv/bin/python labs/local_oauth/seed_capture.py runs/local
./janus bench runs/local --lab local-oauth-01

# Full test suite
.venv/bin/pytest -q      # or: make test
```

---

## 🛠️ Usage — do's & don'ts

### ✅ Do

- Run Janus **only** against assets you own, the bundled labs, CTF/training targets, or a bug-bounty program that **allows automated testing**.
- Put **only authorized hosts** in `config/scope.txt`, then confirm: `./janus scope target.example`.
- Drive the login yourself in the browser; let Janus observe via the proxy.
- Start with offline labs and a **passive** pass before going active.
- Respect program rate limits and rules of engagement.

### ⛔ Don't

- **Don't** test any host that isn't in your authorized scope / `config/scope.txt`.
- **Don't** disable or patch out the scope gate, rate limiter, or audit log.
- **Don't** use Janus to evade WAF / bot-detection / CAPTCHA — it won't, by design, and doing so invalidates bug-bounty reports.
- **Don't** point the agent's CLI/tools at out-of-scope targets, or run active/gated modes against production you don't own.
- **Don't** commit `runs/`, `*.mitm`, a real `config/scope.txt` / `config/engagement.yaml`, or `.env` — they are git-ignored for a reason.

### Typical workflow

```bash
# 1) Configure scope first, then capture A/B traffic (you log in manually)
./janus start --target https://target.example --user A --auto-analyze
# (log in as A, browse key pages; repeat for B; then:)   ./janus stop

# 2) Passive-only, zero-traffic audit  → report.md / report.html / report.json
./janus analyze runs/sess1 --target https://target.example --passive

# 3) Full active assessment with exploit-chain correlation
./janus analyze runs/sess1 --target https://target.example

# 4) Targeted category run (+ Chrome auto-launch)
./janus run --target https://target.example --chrome --only oauth-redirect,jwt,xss,ssrf
```

### ⚠️ Commands to use with care (active / gated)

These send active probes, run external tools, or install binaries — **authorized scope only**:

| Command / flag | What it does |
|---|---|
| `./janus run --agent --thinking grandmaster --auto-cli --install-tools` | Full autonomous run: the agent plans + runs **allowlisted, scope-gated** CLI tools without per-command prompts, and installs missing vetted tools on consent |
| `./janus cli --class <vuln_class> --run` | Plans and runs an external CLI chain (`jwt_tool`, `dalfox`, `nuclei`, `sqlmap`, `ffuf`, …) for a class |
| `./janus login-attack --url <login> --users u.txt --passwords p.txt` | Scope-gated username-enumeration / credential-spray — only where the program allows and there's **no lockout risk** |
| `./janus oidc-ssrf --oauth-server <url> --target-url <cb>` | Active RFC 7591 OIDC Dynamic Client Registration `logo_uri` SSRF probe |

Everything above still passes the scope gate, rate limiter, and audit log. Nothing destructive runs, and tool installs / shell commands require consent (`--install-tools` / `--auto-cli`) or an interactive prompt.

---

## 📟 CLI reference

| Command | Purpose |
|---|---|
| `./janus run --target <url> [--chrome] [--agent] [--only cats]` | Full capture → recon → checks → postprocess → report |
| `./janus start [--port 8080] [--bridge-port 8099] [--auto-analyze]` | Start capture proxy + extension bridge (`stop` stops both) |
| `./janus capture [--port 8080] [--user A\|B] [--run-dir dir]` | Standalone mitmproxy HTTP/1.1 capture |
| `./janus watch <run_dir> [--target url] [--active]` | Continuous watcher analyzing flows as traffic arrives |
| `./janus analyze <run_dir> --target <url> [--passive] [--agent]` | Recon + checks + correlator → `report.{md,html,json}` |
| `./janus recon <run_dir> --target <url>` | Multi-wave recon only (`master_endpoints.json`, `attack_surface.json`) |
| `./janus checks <run_dir> --target <url> [--only cats]` | Re-run detectors + post-processing on an existing run |
| `./janus report <run_dir> --target <url>` | Re-run checks and regenerate reports |
| `./janus bench <run_dir> [--lab id] [--save]` | Score detector accuracy against `labs/expected/*.yaml` |
| `./janus cli --class <vuln_class> [--run]` | Plan/run external CLI chains |
| `./janus login-attack / oidc-ssrf` | Scope-gated credential-spray / manual OIDC-SSRF probe |
| `./janus learn / research / promote` | Ingest writeups into `methodology/*.md` (55 playbooks) & approve staged YAMLs |
| `./janus tools [--install] / scope <host>` | Inspect/install CLI tools and check scope rules |

---

## 🔒 Safety & guardrails

Safety is built in, not bolted on:

- **Scope gate** (`core/scope.py`) — imported by capture, recon, engine, and checks. Any request to a non-scope host is dropped, logged, and never sent.
- **Engagement allowlist** (`core/engagement.py`) — optional per-entity (ObjectId) guardrail so you never touch another tenant's data.
- **Rate limiting + backoff** (`core/ratelimit.py`) — polite pacing; on 429/403 it slows down, never rotates IP/UA.
- **Append-only audit log** (`core/audit.py`) — every outbound request recorded for accountability and report-writing.
- **Allowlisted, gated agent hands** (`agent/tools_access.py`) — shell commands and external-CLI execution are sanitized against a binary allowlist + scope and require consent or an operator prompt. The agent **proposes**; the operator **approves**.
- **No credential handling** — you always type passwords / OTPs; Janus never does.

---

## 🏗️ Architecture

```text
janus / main.py       CLI entrypoint & workflow orchestration
core/                 Scope, rate-limiting, audit ledger, SafeClient HTTP, OOB manager, engagement
capture/ bridge/ extension/   mitmproxy addon, dual-user FlowStore, Chrome launcher, live DOM/localStorage bridge
parser/               OAuth/OIDC/JWT extraction and A/B identity diff learning
recon/                Multi-wave recon, JS/sourcemap analyzer, spec discovery, Playwright SPA crawl
checks/
  detectors/          52 security detector modules (passive + active)
  knowledge/          105 declarative YAML knowledge signatures
  correlator.py       28-rule P1/P2 exploit-chain synthesizer
  postprocess.py      Grounding, confidence calibration, dedup, info triage & curl PoCs
engine/               3-way diffing, byte-faithful replay, H2 race, yaml_probe, OIDC-SSRF
agent/                ReAct planner, strategy ladder, deep-thinker, reflector, grounding, CLI expert, web research
learning/             Target memory, methodology RAG (55 playbooks), research ingestion
report/               Markdown, JSON, interactive HTML, and SARIF reports
labs/ & tests/        Offline vulnerable apps, expected benchmarks, and a 305-test suite
```

---

## 🤝 Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Adding a check is usually a new YAML signature in `checks/knowledge/` plus (if needed) a detector in `checks/detectors/`; add an offline lab + ground truth and keep `pytest` green. By contributing you agree your contributions are licensed under GPL-3.0 (inbound = outbound).

## 🔐 Security

Found a vulnerability **in Janus itself**? Please report it privately — see [SECURITY.md](SECURITY.md). Never commit captured target data (`runs/`, `*.mitm`) or real scope/engagement files.

## 📄 License

[GNU GPL-3.0](LICENSE) — copyleft; derivatives must stay open source. Copyright © 2026 Harshit Patel.

## ⚖️ Legal / Authorized use

Janus is an **offensive** security tool. Run it only against:

- your own applications and infrastructure;
- the intentionally-vulnerable labs bundled in `labs/`, and training targets (PortSwigger Web Security Academy, Hack The Box, TryHackMe);
- CTF / hackathon targets; and
- bug-bounty programs whose policy **explicitly permits automated testing**, limited to the in-scope hosts you declare in `config/scope.txt`.

Fill `config/scope.txt` honestly — every out-of-scope request is dropped, logged, and never sent. Janus does not evade detection and respects rate limits, so its traffic stays legitimate, attributable, and report-ready. **Testing systems you are not authorized to test is illegal; you alone are responsible for how you use this tool.** Provided under the GPL-3.0 with no warranty.
