# Verification & Precision — the #1 discipline (2026)

> Field evidence (ATOBench, "Hackers or hallucinators?", XBOW benchmarks, the 2026 LLM-pentest
> surveys): the dominant failure mode of automated/LLM pentest tools is **unverified /
> hallucinated findings reported as if confirmed**, not missing coverage. Janus already
> has broad detector coverage (47+); the leverage is in **precision and verification**.

## The verdict model (enforced in `checks/postprocess.py`)

Every finding is tagged `evidence["verdict"]`:

| verdict | meaning | report action |
|---|---|---|
| `confirmed` | direct proof — OOB callback hit, distinct cross-user IDs returned, cracked secret, confirmed write, non-4xx control↔bypass differential | submit-grade |
| `plausible` | an active probe ran and showed a differential, but no decisive proof | verify before submit |
| `heuristic` | passive/static pattern match only | a *lead*, never a submission on its own |

Rule of thumb: **never submit a `heuristic` finding.** A static pattern (JS sink, header
smell, substring match) is a hypothesis. Confirm it with an active control↔test differential
or an OOB callback first.

## Precision anti-patterns we have removed (learn from these)

1. **Co-occurrence ≠ dataflow.** A DOM *source* (`document.cookie`, `location.hash`) and a
   *sink* (`innerHTML`) appearing in the same (minified) file is NOT XSS. Only pair a sink
   with a source that is *proximate* (same window/statement). `recon/js_analyze.py` no longer
   falls back to file-wide sources.
2. **`setTimeout`/`setInterval` are eval-like ONLY with a string first arg.** A function arg
   (`setTimeout(function(){...})`) is safe — was the single biggest false positive.
3. **`.append()`/`.prepend()` are not DOM-HTML sinks** — they matched `Headers.append`,
   `FormData.append`, array ops. Only jQuery `.html()` is a sink.
4. **Substring context gates lie.** Gating "OAuth token leak" on `"code" in body` fires on
   `encode`/`decode`/`barcode` in every file. Require word-boundary token keywords
   (`access_token`, `id_token`) OR an actual OAuth-flow endpoint path, AND exclude benign
   embed/widget/analytics libraries that legitimately `postMessage('*')` for resize.

## Scope discipline (bug-bounty survival)

- Read the brief's **exact** in-scope target list AND out-of-scope exclusions every engagement.
  Wildcards (`*.example.com`, `*.staging.example`) expand the surface; named exclusions
  (`training.example.com`) override the wildcard.
- A finding that only *bypasses a rate limit* is usually out of scope **unless** the program
  explicitly carves out an exception (e.g. "except where you are able to bypass OTP controls")
  — and even then, **demonstrate the actual bypass**, not just the weakened control, or expect
  an N/A. Submitting unverified / out-of-scope reports costs points.
- Untrusted-content domains (user-content CDNs) need **escalated, first-party impact**;
  "could also be done by uploading a custom template" = reject.

## Recon chaining that found real surface

Multi-source passive enum → active DNS brute → probe → CNAME/takeover triage:

```
# passive (no target traffic): crt.sh + certspotter + hackertarget + rapiddns + OTX
# active resolution: dnsx over a candidate list (word x apex)
# probe: httpx/curl for status + title + server + Access-Control headers
# takeover: dig CNAME; S3-website 404 -> NoSuchBucket (claimable) vs NoSuchKey (exists);
#           ghs.googlehosted.com 404 = dangling but NOT claimable (needs domain verification)
```

Prometheus/Grafana/Jenkins/`*.staging.*` names in CT logs are high-value — but confirm they
still resolve (CT logs keep decommissioned hosts).

## Auth brute-force protection — how to judge it

OTP/login rate-limiting is only effective when it is **per-account or per-IP**. A **per-session**
limit that resets on a fresh login (while `/login` itself is unthrottled) is a real weakness —
but it is a *control-strength* finding, not a demonstrated 2FA bypass, until you actually guess
a valid code. Prove the full bypass (never with a victim's password you were handed, never with
abusive high-volume traffic) or report it honestly as what it is.
