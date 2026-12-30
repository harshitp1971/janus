# Changelog

All notable changes to Janus are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to
follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- Relicensed from MIT to **GNU GPL-3.0** (copyleft; contributions inbound = outbound).

### Added
- Agent autonomy: **ffuf content-discovery** wired to the bundled `directories.txt`,
  and **CVE-aware research** (recent CVEs for the target's frameworks) folded into the
  strategy ladder — additive, within the allowlist + scope-gate + audit + operator-approval
  rails (no rewrite of the tested ReAct/strategy core).
- Expanded the methodology knowledge base to **55 playbooks** (RAG-ingested):
  - Deepened AI/LLM-RAG-agent security (OWASP LLM Top 10 2025), XXE, insecure
    deserialization, secrets/source-map exposure, and modern-API surfaces (incl.
    Next.js CVE-2025-29927).
  - Added **DOM clobbering**, **dependency confusion**, **DoubleClickjacking**, and
    **OAuth advanced ATO chains** (cookie tossing CVE-2024-21583, "dirty dancing",
    redirect path confusion); folded the 2024 **wildcard Web Cache Deception**
    variant ("Gotta Cache 'em all") into the cache playbook.
  - Added **CSS injection / scriptless exfiltration**, **DNS rebinding** (SSRF TOCTOU),
    **HTTP parameter pollution**, and **postMessage** cross-window messaging playbooks.
  - Added **account pre-hijacking** (USENIX 2022 pre-registration attacks: classic-federated
    merge, unexpired session, trojan identifier, unexpired email-change, non-verifying IdP).
- Bundled a curated high-signal `config/payloads/directories.txt` (317 hidden dirs/files)
  for content discovery (`ffuf`); documented in `config/payloads/WORDLISTS.md`.

## [0.1.0] — 2026-12-30

Initial public release.

### Added
- **Human-in-the-loop capture** — mitmproxy addon with dual-account (`A`/`B`)
  flow splitting, Chrome launcher, a live watcher, and a browser-extension
  bridge for DOM / localStorage capture.
- **Adaptive multi-wave recon** — Wayback/gau, httpx live-check, katana JS crawl,
  JS & SourceMap analysis, OpenAPI/GraphQL spec discovery, subdomain mapping,
  and an optional headless Playwright SPA crawl.
- **52 detector modules** and **105 declarative YAML knowledge signatures**
  across OAuth/OIDC/SAML/JWT/WebAuthn/session/MFA auth, access control and
  business logic, and injection/parser/infrastructure classes (SQLi, NoSQLi,
  SSTI, XSS, SSRF, XXE, CSRF, CORS, request smuggling, and more).
- **28-rule exploit-chain correlator** plus unified post-processing (grounding,
  confidence calibration, dedup, INFO triage, and reproducible `curl` PoCs).
- **Optional multi-provider agent orchestrator** (Anthropic, OpenAI-compatible,
  Gemini, Ollama); the deterministic core runs with zero LLM keys.
- **Reporting** in Markdown, JSON, interactive HTML, and SARIF v2.1.0, with a
  CI/CD differential SARIF PR gate (`janus ci`).
- **Safety** — hard scope gate, engagement-ID allowlist, rate limiting with no
  evasion, and append-only audit logging.
- Four offline vulnerable labs with ground-truth benchmarks and a 287-test suite.

[Unreleased]: https://github.com/harshitp1971/janus/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/harshitp1971/janus/releases/tag/v0.1.0
