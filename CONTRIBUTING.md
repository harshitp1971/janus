# Contributing to Janus

Thanks for your interest in improving Janus. This is an offensive security tool;
please read the authorized-use boundary in the [README](README.md) before using it.

## Development setup

```bash
bash setup.sh              # creates .venv, installs deps, runs the test suite
cp .env.example .env       # (optional) add LLM keys for --agent mode
cp config/scope.example.txt config/scope.txt
./janus bench runs/local --lab local-oauth-01   # smoke-test against an offline lab
```

Run the tests:

```bash
.venv/bin/pytest -q                 # full suite
.venv/bin/pytest -q -m "not slow"   # skip slow lab / large-wordlist tests
```

## How the pieces fit

- **`checks/knowledge/*.yaml`** — vulnerability signatures as *data*. Adding a new
  check is usually a new YAML file that points at a detector; no core changes needed.
- **`checks/detectors/*.py`** — the Python logic a signature dispatches to.
- **`labs/`** + **`labs/expected/*.yaml`** — offline vulnerable apps with ground truth;
  score detector accuracy with `./janus bench`.

## Adding a detector or signature

1. Add the signature YAML under `checks/knowledge/` (see existing files for the schema).
2. If it needs new logic, add/extend a module in `checks/detectors/`.
3. Add (or extend) an offline lab + an `labs/expected/*.yaml` ground-truth entry.
4. `./janus bench` should show the new true-positive without new false-positives.
5. `pytest -q` must stay green.

## Ground rules

- **Authorized targets only.** Never add real target hosts, live findings, captured
  traffic (`runs/`, `*.mitm`), or real `config/scope.txt` / `config/engagement.yaml`
  to a commit — they are git-ignored for a reason.
- **No evasion.** Don't add WAF/bot-detection/CAPTCHA bypasses or rate-limit evasion.
- Keep the deterministic core working with **zero** LLM keys; the agent layer is optional.
- Prefer small, signal-driven checks (diff baseline vs. mutated) over status-code guesses.

## License of contributions

By contributing, you agree that your contributions are licensed under the project's
license, **GNU GPL-3.0** (inbound = outbound).
