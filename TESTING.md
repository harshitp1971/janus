# Janus — Testing, Ground Truth & Benchmark

> How we prove Janus actually works, measure it objectively, and track it improving
> version over version. This is also the **product trust-signal**: a reproducible benchmark
> ("solved N/M labs, precision X%, recall Y%") is what makes this credible on GitHub and
> sellable to corporate security.

---

## 1. Why a benchmark (not just "it ran")

A security tool is only as good as its **measured** detection quality. We treat every
intentionally-vulnerable lab and CTF as **ground truth**: we know exactly what bugs are in it,
so we can score Janus precisely — what it caught, what it missed, and what it wrongly flagged.

Three things this gives us:
1. **Regression safety** — a code change that breaks a checker shows up immediately.
2. **Objective progress** — "v0.3 solved 14/20 labs, v0.4 solves 18/20" is real, not vibes.
3. **A product claim** — corporate buyers trust numbers backed by a reproducible suite.

---

## 2. Lab registry — `labs/registry.yaml`

Every lab/CTF Janus is tested against is catalogued:

```yaml
- id: portswigger-oauth-01
  name: "OAuth linking with unverified email"
  platform: portswigger          # portswigger | crapi | vampi | juiceshop | custom | ctf
  category: [account-linking, oauth]
  url_or_setup: "https://portswigger.net/web-security/oauth/lab-..."
  access: external                # external | docker | local
  difficulty: medium
  added_by: operator
  expected: labs/expected/portswigger-oauth-01.yaml
```

The operator adds a lab here, points it at its ground-truth file, and it enters the suite.

---

## 3. Ground-truth format — `labs/expected/<id>.yaml`

The known-correct answer for a lab: the bugs that *should* be found.

```yaml
lab_id: portswigger-oauth-01
expected_findings:
  - category: email-claim-trust        # must map to a checker category
    severity: critical
    endpoint_hint: "/oauth-linking"
    must_find: true                     # counts against recall if missed
    notes: "unverified email auto-links accounts (nOAuth class)"
  - category: csrf-state
    severity: high
    must_find: true
allowed_absent: []                      # bugs that may or may not be present (no penalty)
known_false_positive_traps:             # things that look vulnerable but aren't
  - endpoint: "/public/info"
    reason: "intentionally public — flagging it is a FALSE POSITIVE"
solve_criteria:
  require_all_must_find: true           # "solved" = every must_find caught
  max_false_positives: 0                # with no FP on critical/high
```

---

## 4. Scoring model (precise, reproducible)

For each lab, compare Janus's findings to ground truth:

- **TP** (true positive): a `must_find` bug correctly reported
- **FN** (false negative): a `must_find` bug missed
- **FP** (false positive): a reported bug that isn't in ground truth (esp. `known_false_positive_traps`)

Metrics:
```
Recall     = TP / (TP + FN)          # did we find the bugs?
Precision  = TP / (TP + FP)          # were our findings real?
F1         = 2·P·R / (P + R)
```

Severity weights (for weighted score): `critical=10, high=5, medium=2, low=1`.

```
Lab score  = Σ(weight of each TP) − (FP_penalty × Σ weight of each FP)
Solved?    = require_all_must_find met AND false_positives ≤ max_false_positives
```

`FP_penalty` is tunable (default 1.0) — a tool that cries wolf is worse than one that misses.

---

## 5. Per-run scorecard — `runs/<ts>/scorecard.json` + `.md`

```
Janus Benchmark — v0.4.0 (commit a1b2c3d)  —  2025-XX-XX
──────────────────────────────────────────────────────────
Lab                         Solved  TP  FN  FP  Recall  Prec   Score
portswigger-oauth-01          ✓      2   0   0   100%   100%    15
crapi-bola-jwt                ✓      4   0   1    100%   80%     18
vampi-weakkey                 ✗      1   1   0    50%   100%     5
custom-noauth-lab             ✓      3   0   0   100%   100%    25
──────────────────────────────────────────────────────────
SOLVED: 14 / 16 labs   |   Overall F1: 0.91   |   Points: 212
```

This single screen is the health of the whole tool at a glance.

---

## 6. Leaderboard / progress ledger — `benchmark/ledger.jsonl`

Every benchmark run appends one line: `{version, commit, date, solved, total, f1, points}`.
This is the **ranking over time** — we can plot "labs solved" climbing across versions, and any
drop is an instant regression alarm. It's also the public-facing number for the README/GitHub.

```
v0.1  →  3/16 solved,  F1 0.42
v0.2  →  7/16 solved,  F1 0.61
v0.3  → 11/16 solved,  F1 0.78
v0.4  → 14/16 solved,  F1 0.91   ← current
```

---

## 7. Run modes & CLI

```
janus bench --lab portswigger-oauth-01     # one lab, full scorecard
janus bench --suite all                     # whole registry, leaderboard update
janus bench --suite oauth                   # by category tag
janus bench --compare v0.3 v0.4             # diff two ledger entries
```

A lab run = normal Janus pipeline (capture → recon → parse → checks) + a **scoring step**
that diffs findings against the lab's ground truth.

---

## 8. Lab intake flow (how the operator adds a lab / CTF)

```
1. Operator provides the lab   (URL, or docker-compose, or local app) + how to log in
2. Operator (or agent) runs it once to capture flows
3. Operator writes labs/expected/<id>.yaml  — the known bugs  (ground truth)
4. Register it in labs/registry.yaml
5. janus bench --lab <id>   → scorecard
6. Ledger updates; the lab is now part of regression forever
```

For CTF-style "solve it" labs, ground truth = the intended vuln(s); **solved = found them all
with no false positive**. The same scoring applies — "how many CTFs solved" falls straight out
of the `solved` count in the ledger.

---

## 9. CI regression (GitHub Actions)

On every PR: spin up the Docker labs (crAPI/VAmPI/Juice Shop/custom), run
`janus bench --suite all`, and **fail the build if `solved` drops** vs the last ledger entry
or precision falls below threshold. This is how the GitHub repo stays trustworthy as contributors
add checks.

---

## 10. Toward product / corporate

The benchmark is the business asset, not an afterthought:
- **Reproducible proof** — buyers can run the suite themselves and see the numbers.
- **Coverage map** — `solved` per category shows exactly which auth-bug classes are covered.
- **Confidence scoring** — precision metric lets enterprise users trust low-FP output in CI/CD.
- **Versioned trust** — the ledger shows the tool measurably improving, not stagnating.

Build order note: the scoring harness (this doc) is implemented as **Phase 8**, but the ground-truth
format and registry are set up early (Phase 0) so every later phase is validated against real labs
from day one.
