# Janus — Operator Setup & What You Do

A checklist of what **you** (the operator) do. Janus handles the rest.

## 1. Install (one time) — macOS, no pip headaches

macOS system Python blocks `pip` (PEP 668). Janus sidesteps this with a private
venv. You never run `pip` or `python` directly — just `./setup.sh` once, then `./janus`.

```bash
cd Janus
./setup.sh            # builds .venv, installs everything incl. mitmproxy, runs tests
```

Verify, fully offline:
```bash
./.venv/bin/python labs/local_oauth/app.py &            # bundled vulnerable app
./.venv/bin/python labs/local_oauth/seed_capture.py runs/local
./janus bench runs/local --lab local-oauth-01      # -> SOLVED 1/1
```

## 2. Real runs with YOUR OWN Firefox (recommended for bug bounty)

Janus only *observes* your browser. Use your real Firefox so traffic looks like a
normal user (a throwaway automated browser is what gets flagged, not the proxy).

**Detection reality:** *Passive capture* of your own browsing = invisible to the target.
The risk is only in *active* testing (replay/brute/payloads). So the workflow separates
them, and gives a `--passive` analysis that sends **zero** new requests to the target.

### One-time Firefox setup
- **Install mitmproxy CA into Firefox** (Firefox has its own cert store):
  start `./janus capture`, then in Firefox visit `http://mitm.it`, download the
  **Firefox** cert, Settings → Privacy & Security → Certificates → *View Certificates* →
  *Import* → trust for websites. (Tip: use a dedicated Firefox **profile** via
  `firefox -P` so only testing traffic is proxied.)
- **Set Firefox proxy:** Settings → Network → *Manual proxy* → HTTP/HTTPS/SOCKS =
  `127.0.0.1` port `8080`. (For a second user, a second profile on `8081`.)

### The workflow (two commands)

```bash
# 1) START CAPTURE — then browse the target freely in Firefox; Ctrl-C when done
./janus capture --user A                 # proxy on :8080, writes runs/<ts>/
#    (for a second account: ./janus capture --user B --port 8081 --run-dir runs/<ts>)

# 2a) PASSIVE analysis — finds bugs from captured traffic, sends NOTHING to the target
./janus analyze runs/<ts> --passive

# 2b) ACTIVE analysis — recon + active checks (redirect_uri test, IDOR swap); rate-limited
./janus analyze runs/<ts> --target https://<host>
```

**Fill `config/scope.txt`** honestly first — only hosts you're authorized to test. On live
bug-bounty targets, start with `--passive`, and respect the program's automation policy
before any active pass.

## 3. Optional capabilities

| Want | Do |
|---|---|
| External recon tools (gau/httpx/katana) | `./janus tools --install` (needs Go) |
| LLM agent (plan→act→reflect, self-improve) | `export ANTHROPIC_API_KEY=...` then add `--agent` |
| Email OTP/link reading | set `mailbox.enabled: true` + `JANUS_MAIL_*` env (use a **dedicated test mailbox**) |

## 4. Add your own lab to the benchmark

1. Register it in `labs/registry.yaml` (id, base_url, expected file).
2. Write ground truth in `labs/expected/<id>.yaml` (the known bugs).
3. `python main.py bench <run_dir> --lab <id> --save` → scorecard + ledger entry.

## What stays YOUR job (by design)

- Logging in / consent / solving CAPTCHAs (Janus asks, you do it).
- Approving anything high-risk: shell commands, tool installs, activating
  auto-generated detectors (Janus proposes, you confirm).
- Keeping `scope.txt` correct and only testing authorized targets.
