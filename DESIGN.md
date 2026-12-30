# Janus — Design & Engineering Blueprint

> Human-in-the-loop, AI-assisted authentication & OAuth/account-takeover testing tool.
> Built for **CTF, PortSwigger labs, hackathons, and authorized bug-bounty targets only.**
> Operator handles login/logout manually (avoids automation detection); the tool captures,
> gathers endpoints, reasons, and tests.

---

## 1. Design principles (non-negotiable)

1. **Deterministic core first, LLM on top.** Phases 0–5 work with zero LLM calls. The agent
   (Phase 6) only *orchestrates* proven modules. If the LLM is down, the core tool still runs.
2. **Operator-in-the-loop for auth.** The tool never drives Google/live login. It asks the
   operator to log in; it only *observes* via proxy. This is the whole reason it beats a
   scripted scanner against modern (Cloudflare/bot-detected) targets.
3. **Scope is a hard gate.** Every outbound request passes a scope check. Out-of-scope = dropped,
   logged, never sent. No exceptions.
4. **No evasion.** Respect rate limits, real User-Agent, backoff on block — never bypass WAF/bot
   protection. (Keeps bug-bounty reports valid.)
5. **Fidelity over convenience.** Requests are replayed byte-faithfully from raw captured flows;
   we swap only auth material. Prevents false negatives from reconstruction drift.
6. **Signal over status.** Findings come from *diffing* baseline vs manipulated responses
   (status + length + key fields), never a lone status code. Low false-positive rate.
7. **Knowledge as data.** Each vulnerability is a YAML signature, not hardcoded logic. New bug
   → new YAML. Tool stays current without code changes.

---

## 2. End-to-end runtime (how an operator actually uses it)

```
ONE-TIME SETUP
  • Install mitmproxy CA cert in the browser
  • Fill config/scope.txt  (in-scope hosts — e.g. the PortSwigger lab domain)
  • Configure FoxyProxy: Profile A → :8080, Profile B → :8081

A RUN  (janus run --target <lab-url>)
  1. START CAPTURE      tool launches mitmproxy on :8080 and :8081, raw-flow recording on
  2. OPERATOR: USER A   tool prompts → you log in as A in Profile A, browse key pages
                        (profile, settings, orders), then press ENTER
  3. OPERATOR: USER B   tool prompts → log in as B in Profile B, same actions, press ENTER
  4. STOP CAPTURE       flows saved to runs/<ts>/flows_a.mitm, flows_b.mitm + index.json
  5. RECON (auto)       wayback/gau → scope filter → httpx live-check → katana JS crawl
                        → js_analyze → master_endpoints.json (tagged captured/wayback)
  6. PARSE (auto)       oauth_flow extract (authorize/token/id_token/state/code/nonce)
                        + identity diff (auto-learn A's & B's userIDs/emails/account IDs)
  7. CHECK (auto)       run all applicable knowledge signatures + A/B swap engine
                        — some checks ask operator to confirm a login/consent step live
  8. REPORT             runs/<ts>/report.md + report.json (findings, severity, evidence, PoC)

OPTIONAL — AGENT MODE  (janus run --agent --thinking deep)
  Same pipeline, but an LLM plan→act→reflect loop decides check order, retries failures,
  parses messy JS, and pauses to ask the operator when it needs a live login/consent.
```

The key UX idea: **the tool and the operator take turns.** Automated where safe (recon, replay,
diffing); human where detection/consent matters (login). The agent knows when to hand control back.

---

## 3. Full project structure

```
Janus/
├── DESIGN.md                   # this file — the blueprint
├── README.md                   # setup + usage
├── requirements.txt
├── main.py                     # CLI entrypoint: run / recon / report subcommands
│
├── config/
│   ├── scope.txt               # in-scope hosts/regex — HARD gate
│   ├── settings.yaml           # ports, rate limits, paths, thinking level, flags
│   └── payloads/               # redirect_uri, jwt, param-mining wordlists
│
├── core/
│   ├── scope.py                # Scope gate — single source of truth for "allowed?"
│   ├── ratelimit.py            # polite pacing + backoff
│   ├── audit.py                # append-only log of every outbound request (accountability)
│   └── models.py               # dataclasses: FlowRecord, Endpoint, Identity, Finding
│
├── capture/
│   ├── mitm_addon.py           # mitmproxy addon: raw flow save + index.json, A/B by port
│   └── flow_store.py           # load / query / iterate / replay-source for flows
│
├── mailbox/
│   ├── reader.py               # read-only inbox (IMAP / Gmail API), scoped fetch
│   └── otp_extract.py          # pull OTP / magic-link / reset-token via patterns
│
├── recon/
│   ├── wayback.py              # CDX + gau → historical URLs
│   ├── livecheck.py            # httpx probe → live/dead + categorize (html/api/js)
│   ├── js_crawl.py             # katana crawl + JS file collection
│   └── js_analyze.py           # beautify + endpoint/param/secret/source-map extraction
│
├── parser/
│   ├── oauth_flow.py           # extract OAuth/OIDC params from captured flows
│   └── identity.py             # A/B response diff → learn each user's identifiers
│
├── engine/
│   ├── replay.py               # byte-faithful replay; swap only auth material
│   └── diff.py                 # baseline vs manipulated diff (status+len+key fields)
│
├── checks/
│   ├── runner.py               # loads knowledge signatures, dispatches to detectors
│   ├── detectors/              # Python logic each signature type can call
│   │   ├── redirect_uri.py
│   │   ├── csrf_state.py
│   │   ├── code_replay.py
│   │   ├── pkce.py             # includes PKCE downgrade
│   │   ├── mixup.py            # iss/aud validation (COAT/CORF)
│   │   ├── jwt_checks.py       # alg:none, confusion, jku/jwk/kid injection, kid-SQLi
│   │   ├── email_claim_trust.py# nOAuth — unverified email linking
│   │   ├── account_linking.py  # pre-account takeover
│   │   ├── device_flow.py      # device code abuse (conditional)
│   │   ├── session_lifecycle.py# logout / password-change invalidation
│   │   └── idor_ato.py         # A/B swap — core
│   └── knowledge/              # vuln signatures as DATA (YAML) — RFC 9700 mapped
│       ├── noauth.yaml
│       ├── pkce.yaml
│       ├── redirect_uri.yaml
│       ├── jwt.yaml
│       ├── ...                 # add a YAML to add a check
│       └── _candidates/        # auto-proposed signatures — inactive until operator approves
│
├── agent/                      # Phase 6 — thinking layer (optional wrapper)
│   ├── core.py                 # ReAct loop + self-improvement loop
│   ├── planner.py              # goal → ordered sub-tasks
│   ├── reflector.py            # self-critique, confidence, re-plan
│   ├── strategy.py             # adaptive 'thinking level' ladder + new-method hypotheses
│   ├── capability_builder.py   # draft a new detector / plan a tool install (GATED)
│   ├── tools_access.py         # the agent's gated, audited 'hands' (terminal/http/browser/mail)
│   ├── browser.py              # agent-driven browser to VERIFY (consent/login/JS state)
│   ├── operator.py             # "ask the human" channel (login / consent / CAPTCHA handoff)
│   └── _staging/               # auto-generated detectors land here — NOT auto-loaded
│
├── learning/                   # Phase 9 — self-improvement (knowledge, not weights)
│   ├── memory.py               # append-only attempt log: what was tried + outcome
│   └── promote.py              # confirmed new bug → candidate knowledge signature
│
├── llm/
│   └── client.py               # Claude API wrapper; fast / deep / extended modes
│
├── tools/
│   └── tool_manager.py         # detect + auto-install gau/httpx/katana/jwt_tool from GitHub
│
├── report/
│   ├── generator.py            # findings → markdown + JSON
│   └── templates/              # report layout, PoC scaffolds
│
├── labs/                       # training/benchmark targets (see TESTING.md)
│   ├── registry.yaml           # catalogue of every lab/CTF
│   ├── expected/               # ground-truth: known bugs per lab
│   └── local_oauth/            # our own mini vulnerable OAuth app (offline test target)
│
├── benchmark/
│   ├── scorer.py               # diff findings vs ground truth → TP/FP/FN, P/R/F1
│   ├── scorecard.py            # per-run scorecard (md + json)
│   └── ledger.jsonl            # version-over-version ranking (solved N/M, F1, points)
│
└── runs/
    └── <timestamp>/            # per-run artifacts: flows, endpoints, findings, report, scorecard
```

---

## 4. Core data models (the contracts between modules)

```python
# core/models.py  (shape, not final code)

FlowRecord:
    user: "A" | "B" | None          # which profile captured it (by port)
    method, url, host, path
    req_headers, req_body           # kept raw for fidelity
    status, resp_headers, resp_body
    raw_ref: path+offset in .mitm   # byte-faithful replay source
    timestamp

Endpoint:                            # one row of master_endpoints.json
    method, url_template            # /api/user/{id}/profile
    source: "captured" | "wayback" | "js"
    confidence: high | medium | low
    alive: bool                     # from httpx
    id_params: [..]                 # params that look like identifiers
    seen_values: {..}               # example values observed

Identity:                            # learned per user from A/B diff
    user: "A" | "B"
    user_id, email, account_id, tokens, cookies, jwt_claims

Finding:
    id, title, category
    severity: critical|high|medium|low
    rfc9700_ref, cve_examples
    endpoint, evidence              # baseline vs manipulated diff
    poc                             # reproducible request(s)
    confidence
```

**Knowledge signature schema** (`checks/knowledge/*.yaml`):

```yaml
id: pkce_downgrade
title: PKCE downgrade accepted
category: oauth-pkce
severity: high
rfc9700_ref: "Section 2.1.1"
cve_examples: ["GHSA-mrx3-gxjx-hjqj"]
applies_when: "authorize request contained code_challenge"
detector: pkce            # which checks/detectors/*.py handles it
test:
  action: replay_token_exchange
  mutate: drop code_verifier
success_signal:            # vulnerable if ALL true
  status: 200
  body_contains: access_token
```

---

## 5. Module engineering (responsibility + I/O)

| Module | Input | Output | Engineering note |
|---|---|---|---|
| `core/scope` | host/url | allow/deny | Called by **every** module before any outbound request |
| `capture/mitm_addon` | live traffic | raw `.mitm` + `index.json` | A/B split by listen port; raw bytes for fidelity |
| `recon/wayback` | scope hosts | historical URLs | gau/waybackurls; scope-filtered immediately |
| `recon/livecheck` | URLs | alive + category | httpx; keeps 401/403 (protected, interesting) |
| `recon/js_crawl` + `js_analyze` | live site + JS | endpoints, params, secrets, source maps | beautify; regex pre-filter before any LLM read |
| `parser/oauth_flow` | captured flows | OAuth param set | finds authorize/token/userinfo + OIDC discovery |
| `parser/identity` | A & B flows | per-user identifiers | **diff** A vs B to auto-learn IDs — no hardcoding |
| `engine/replay` | FlowRecord + swap | response | byte-faithful; swaps only Cookie/Bearer |
| `engine/diff` | baseline, mutated | signal | status+len+key-field comparison |
| `checks/runner` | signatures + data | Findings | loads YAML, dispatches to detectors |
| `agent/core` | goal | run control | plan→act→reflect; calls `operator` for logins |
| `report/generator` | Findings | md + json | RFC 9700 mapped, PoC included |

---

## 6. Control flow & orchestration

**Deterministic run (`main.py run`):**
```
load config + scope
  → tool_manager.ensure(gau, httpx, katana)
  → capture.start(A:8080, B:8081)
  → operator prompt: login A → login B → stop
  → recon.run()        (wayback → livecheck → js)
  → parser.run()       (oauth_flow + identity)
  → checks.runner.run()(signatures + engine swap/replay/diff)
  → report.generate()
```

**Agent run (`--agent`)** wraps the same modules:
```
planner.create_plan(goal)                # e.g. "find ATO on this OAuth flow"
loop (max_iters):
    task = next sub-task
    decision = actor.think(task, history) # which module/tool, what params
    if decision needs a live login:
        operator.ask("log in as B and press enter")   # human-in-loop
    obs = execute(decision)               # call the deterministic module
    reflection = reflector.reflect(decision, obs)  # confidence, root cause
    if low confidence / strategy change: re-plan
report.generate()
```

The agent never invents HTTP logic — it only *chooses* which deterministic module to run and
with what inputs. All actual testing is the proven core.

---

## 7. Safety engineering (built-in, not bolted on)

- **Scope gate** in `core/scope.py` — imported by capture, recon, engine, checks. A request to a
  non-scope host raises and is logged, never sent.
- **Dry-run mode** — `--dry-run` prints every request it *would* send without sending.
- **Rate limiting + backoff** — `core/ratelimit.py`; on 429/403 it slows, never rotates IP/UA.
- **Audit log** — `core/audit.py` appends every outbound request (time, url, reason) for
  accountability and for writing accurate bug-bounty reports.
- **No credential handling** — the operator always types passwords/OTP; the tool never does.

---

## 8. Vulnerability coverage (what it finds)

Single-account checks: redirect_uri bypass, state/CSRF, code replay, PKCE (incl. downgrade),
mix-up (iss/aud), JWT (alg:none / confusion / jku·jwk·kid injection / kid-SQLi), nOAuth email-claim
trust, device-code abuse, session/logout invalidation, verbose-error info leak, JS secret leak.

Two-account checks (the reason A **and** B are captured): horizontal IDOR, vertical priv-esc,
mass assignment, pre-account-takeover / account linking. These run through the **swap + diff engine**.

Email-gated checks (unlocked by the mailbox module): password-reset poisoning, reset-token
reuse/predictability, OTP leak/reuse/brute, magic-link reuse, and email-verification bypass
(the receive-the-mail half of nOAuth / pre-ATO).

Out of scope by design: XSS/SQLi/SSRF and other non-auth bug classes (different tool). Tight scope
= trustworthy results. (JS analysis still *flags* XSS sinks that chain into OAuth token theft.)

---

## 9. Build phases (order we implement)

| Phase | Deliverable | Verified on |
|---|---|---|
| **0** | Scaffold, config, scope gate, models, tool_manager | installs + scope unit test |
| **1** | Capture core (mitm addon, A/B, flow_store) | PortSwigger OAuth lab login captured |
| **2** | Recon (wayback → httpx → katana → js_analyze) | real endpoints discovered |
| **3** | Parser (oauth_flow + identity A/B diff) | IDs/tokens extracted |
| **4** | Checks runner + knowledge signatures + detectors | known lab bug detected |
| **5** | Swap/replay/diff engine (IDOR/ATO core) | A/B IDOR caught |
| **6** | Agent + thinking layer + operator channel | autonomous run |
| **7** | Report generator | clean md/json output |
| **8** | Benchmark harness (scorer + scorecard + ledger) | labs scored, ranking tracked |

Phases 0–5 are deterministic and independently testable. Phase 6 adds the LLM wrapper.
The ground-truth format + lab registry are set up in Phase 0, so every phase is validated against
real labs from day one (full benchmark scoring lands in Phase 8). See **TESTING.md** for the
scoring model, scorecard, leaderboard/ledger, lab-intake flow, and CI regression.

---

## 10. Tech stack

Python 3 · mitmproxy · httpx / katana / gau (Go binaries, auto-installed) · js-beautify ·
pyjwt · requests/httpx-client · PyYAML · Playwright (optional, scripted replay only) ·
anthropic SDK (Phase 6 only).

---

## 11. Email/OTP & browser-verify (operator-trusted capabilities)

Some auth/ATO flows can't be tested from captured HTTP alone — they gate on a code sent to
email, or need a browser to confirm client-side state. Two scoped capabilities cover this.

### Mailbox (read-only OTP / link retrieval) — `mailbox/`
- **Purpose:** during a flow, fetch the OTP / magic-link / reset-token the app emailed, so the
  agent can continue (and test reuse/predictability/leakage of that code).
- **Engineering:** connect read-only via IMAP or Gmail API; fetch is **scoped** — sender
  allowlist + recent timestamp + subject/body regex. `otp_extract.py` pulls the code/link.
  Never send, never delete, never read unrelated mail. Every read goes to the audit log.
- **Account policy (important):** prefer a **dedicated test mailbox** that owns test users A and B
  — not the operator's personal Gmail. If personal Gmail is unavoidable, it stays read-only and
  tightly scoped as above. Credentials (app-password / OAuth token) live in `config/`, never
  hardcoded, never printed.

### Browser-verify — `agent/browser.py` + `agent/operator.py`
- **Purpose:** when terminal/HTTP isn't enough, the agent drives a real browser to *check* —
  inspect a consent screen, confirm a login took effect, read JS-rendered state.
- **Manual handoff:** anything the tool must not automate (login on a bot-detected IdP, consent
  approval, CAPTCHA) is pushed to the operator via `operator.py` — "do this in your browser,
  press enter" — exactly the turn-taking model from §2. The agent resumes after.
- **Scope gate still applies:** browser navigation passes `core/scope.py` like every other request.

## 12. Self-improvement / adaptive learning (Phase 9)

Janus gets better at finding bugs over time — not by retraining a model, but by
**accumulating knowledge and adapting strategy**. Three mechanisms, all guard-railed:

### a) Memory — `learning/memory.py`
Every attempt (vuln class, method, target signature, outcome) is appended to
`learning/memory.jsonl`. Next run, the strategy engine prefers methods that *worked*
before on similar targets and skips dead ends. The target signature records tech/flow
shape only — never PII.

### b) Adaptive thinking ladder — `agent/strategy.py`
When a class yields nothing, the agent escalates through thinking levels
`fast → deep → extended → novel`, drawing methods from a per-class ladder
(`METHOD_LADDER`) plus memory. At the `novel` level, if the LLM is available, it
generates **new hypotheses** — *"why did the standard methods fail, what different
method to try"* — and those new methods extend the ladder. That is the "new thinking
level for the next bug": the method set grows from experience.

### c) Capability building — `agent/capability_builder.py` (GATED)
If a bug class has **no detector at all**, the agent drafts one (LLM-written) into
`agent/_staging/` and proposes a candidate signature in `checks/knowledge/_candidates/`.
Neither is auto-loaded. Missing external tools are **planned** (dry-run) and installed
only after the operator approves.

### Safety model for autonomy
- **Low-risk → auto:** memory writes, thinking escalation, candidate-signature proposals.
- **High-risk → operator-approved:** running shell commands, installing tools, activating
  generated detector code. `agent/tools_access.py` enforces this: tools are tagged
  `safe | active | gated`; `gated` needs a human yes; every call is audited.
- The agent **proposes**, the operator **approves**. Generated code never executes and no
  software installs without an explicit confirmation. Scope + rate-limit + no-evasion still
  apply to everything.

This is genuine self-improvement (detection coverage and strategy expand run over run)
with accountability — the property that makes it safe to run and credible as a product.

## 13. Legal / usage boundary

Use only against: your own apps, intentionally-vulnerable labs (PortSwigger, HTB, TryHackMe),
CTF/hackathon targets, and bug-bounty programs **where automated testing is in scope**. Fill
`scope.txt` honestly. The tool does not evade detection and respects rate limits so that its
activity is legitimate, attributable, and report-ready.
```
