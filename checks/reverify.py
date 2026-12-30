"""Independent re-verification (replay) pass for Janus findings.

The #1 failure mode of automated/LLM pentest tools is reporting a one-shot,
non-reproducible signal as if it were confirmed (a rate-limit blip, a cached
response, a transient 200). This module adds a *second, isolated* pass that
takes findings already tagged ``confirmed`` / ``plausible`` by
``postprocess.assign_verification_verdict`` and tries to reproduce them:

  1. Replay the finding's probe request (N trials).
  2. Replay a negative control (an explicit control request, or the same
     request with the injected headers/params stripped).
  3. A finding is **reproduced** only when the positive signal holds on the
     probe *and* does NOT hold on the control. Anything that fails to
     reproduce, or whose control also fires (no real differential), is
     **demoted** (confirmed -> plausible, plausible -> heuristic).

Design rules that keep this safe and precise:

* **Conservative on ambiguity.** If the probe cannot be replayed at all — no
  replayable signature, out of scope, network error, no response — the verdict
  is left *unchanged* and tagged ``skipped``. We never demote a real bug just
  because an endpoint was transiently unreachable.
* **Only demote on positive evidence of a false positive** (a response came
  back and the signal was absent, or the control fired too).
* **Detector-agnostic.** Works off the existing evidence contract
  (``probe_url``, ``method``, ``evaluated_marker``, ``ctrl_status``, injected
  headers). Detectors may also emit an explicit ``evidence["replay"]`` block
  (see ``_signature_from_evidence``) for precise control.
* **Live HTTP, so opt-in.** Does nothing unless a client is passed in. The
  client is expected to enforce scope + rate-limiting (``core.http.SafeClient``).

The pass mutates only verdict + confidence and annotates
``evidence["reverify"]``; it never invents or drops findings.
"""
from __future__ import annotations

import copy
import time
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urlparse

from core.models import Confidence, Finding

# Statuses that mean "blocked / not accepting" — a positive bypass/injection
# signal cannot legitimately rest on one of these.
_BLOCKED_STATUS = frozenset({401, 403, 404, 429, 500, 502, 503, 504})

# Verdicts this pass will attempt to re-verify. ``heuristic`` findings are
# passive/static by definition and carry no active signal to replay.
_REVERIFIABLE_VERDICTS = frozenset({"confirmed", "plausible"})

_DEMOTE = {"confirmed": "plausible", "plausible": "heuristic"}

# Evidence keys (in priority order) that may hold the probe URL.
_PROBE_URL_KEYS = ("probe_url", "bypass_url", "mutated_url", "replay_url", "url")


@dataclass
class ReplaySignature:
    """A reproducible HTTP probe + optional negative control + a signal check."""

    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: Optional[str] = None
    # Positive signal: the probe response must contain `marker`, and/or match
    # `expect_status`. At least one must be set for the signature to be usable.
    marker: Optional[str] = None
    expect_status: Optional[int] = None
    # Negative control. control_url None + strip_headers => reuse probe URL
    # without the injected headers as the control.
    control_url: Optional[str] = None
    control_headers: dict[str, str] = field(default_factory=dict)
    control_body: Optional[str] = None
    strip_headers: list[str] = field(default_factory=list)
    timing: bool = False

    def has_signal(self) -> bool:
        return bool(self.marker) or self.expect_status is not None


# --------------------------------------------------------------------------- #
# Evidence -> ReplaySignature
# --------------------------------------------------------------------------- #

def _first_http_url(ev: dict[str, Any], keys: tuple[str, ...]) -> str:
    for k in keys:
        v = ev.get(k)
        if isinstance(v, str) and v.startswith(("http://", "https://")):
            return v
    return ""


def _coerce_headers(raw: Any) -> dict[str, str]:
    """Normalize the several header shapes detectors emit into a flat dict."""
    out: dict[str, str] = {}
    if isinstance(raw, dict):
        for k, v in raw.items():
            if isinstance(k, str):
                out[k] = "" if v is None else str(v)
    elif isinstance(raw, (list, tuple)):
        for item in raw:
            if isinstance(item, dict):
                name = item.get("name") or item.get("header") or item.get("key")
                if name:
                    out[str(name)] = str(item.get("value", ""))
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                out[str(item[0])] = str(item[1])
            elif isinstance(item, str) and ":" in item:
                name, _, val = item.partition(":")
                out[name.strip()] = val.strip()
    elif isinstance(raw, str) and ":" in raw:
        name, _, val = raw.partition(":")
        out[name.strip()] = val.strip()
    return out


def _explicit_signature(replay: dict[str, Any]) -> Optional[ReplaySignature]:
    """Build a signature from a detector-provided explicit ``replay`` block."""
    url = str(replay.get("url") or "")
    if not url.startswith(("http://", "https://")):
        return None
    control = replay.get("control") if isinstance(replay.get("control"), dict) else {}
    expect_status = replay.get("expect_status")
    sig = ReplaySignature(
        method=str(replay.get("method") or "GET").upper(),
        url=url,
        headers=_coerce_headers(replay.get("headers")),
        body=replay.get("body") if isinstance(replay.get("body"), str) else None,
        marker=str(replay["expect_marker"]) if replay.get("expect_marker") else None,
        expect_status=int(expect_status) if isinstance(expect_status, int) else None,
        control_url=(control.get("url") if isinstance(control.get("url"), str) else None),
        control_headers=_coerce_headers(control.get("headers")),
        control_body=control.get("body") if isinstance(control.get("body"), str) else None,
        strip_headers=[str(h) for h in (replay.get("strip_headers") or []) if h],
        timing=bool(replay.get("timing")),
    )
    return sig if sig.has_signal() else None


def _signature_from_evidence(ev: dict[str, Any], fid: str) -> Optional[ReplaySignature]:
    """Derive a replay signature from a finding's evidence, or None if the
    finding carries nothing reproducible over a single HTTP exchange.

    A detector may bypass derivation entirely by emitting an explicit
    ``evidence["replay"] = {"method","url","headers","body","expect_marker",
    "expect_status","strip_headers","control":{"url","headers","body"}}`` block.
    """
    if not isinstance(ev, dict):
        return None

    if isinstance(ev.get("replay"), dict):
        explicit = _explicit_signature(ev["replay"])
        if explicit is not None:
            return explicit

    # OOB / cross-user / cracked-secret / browser proofs are not reproducible
    # by a synchronous single-request replay — leave them to their own verdict.
    if any(ev.get(k) for k in ("oob_url", "oob_callback", "cracked_secret", "distinct_ids")):
        return None
    if ev.get("browser_confirmed") is True or ev.get("browser_verification"):
        return None

    url = _first_http_url(ev, _PROBE_URL_KEYS)
    if not url:
        return None

    headers = _coerce_headers(ev.get("inject_headers") or ev.get("injected_header") or ev.get("header"))
    # Some detectors store a single header name + payload separately.
    if not headers and isinstance(ev.get("header"), str) and ev.get("probe"):
        headers = {str(ev["header"]): str(ev["probe"])}

    marker = ev.get("evaluated_marker") or ev.get("reflected_marker") or ev.get("canary")
    status = ev.get("status") or ev.get("mutated_status") or ev.get("replay_status")
    expect_status = int(status) if isinstance(status, int) and status not in _BLOCKED_STATUS else None

    sig = ReplaySignature(
        method=str(ev.get("method") or "GET").upper(),
        url=url,
        headers=headers,
        body=ev.get("mutated_body") if isinstance(ev.get("mutated_body"), str) else None,
        marker=str(marker) if marker else None,
        expect_status=expect_status,
        control_url=_first_http_url(ev, ("control_url", "ctrl_url", "baseline_url")) or None,
        # If we injected headers, the natural negative control is the same
        # request without them.
        strip_headers=list(headers.keys()),
        timing=bool("time_blind" in fid or ev.get("delay_ms") or ev.get("bounded_sleep")),
    )
    return sig if sig.has_signal() else None


# --------------------------------------------------------------------------- #
# Replay execution
# --------------------------------------------------------------------------- #

def _send(client: Any, method: str, url: str, headers: dict[str, str], body: Optional[str], reason: str):
    """Call a SafeClient-like client. Returns (response_or_None, elapsed_seconds)."""
    kwargs: dict[str, Any] = {"reason": reason}
    if headers:
        kwargs["headers"] = headers
    if body is not None:
        kwargs["content"] = body
    t0 = time.monotonic()
    try:
        resp = client.request(method, url, **kwargs)
    except TypeError:
        # Client that does not accept `reason`/`content` kwargs — retry minimal.
        try:
            resp = client.request(method, url, headers=headers or None)
        except Exception:
            return None, 0.0
    except Exception:
        return None, 0.0
    return resp, time.monotonic() - t0


def _signal_holds(resp: Any, sig: ReplaySignature) -> Optional[bool]:
    """True/False whether the positive signal is present; None if unknowable."""
    if resp is None:
        return None
    status = getattr(resp, "status_code", None)
    body = getattr(resp, "text", "") or ""
    if sig.marker:
        # A marker can only be judged present/absent once we have a body.
        return sig.marker in body
    if sig.expect_status is not None:
        if status is None:
            return None
        return int(status) == sig.expect_status and int(status) not in _BLOCKED_STATUS
    return None


def _control_signature(sig: ReplaySignature) -> Optional[ReplaySignature]:
    """Derive the negative-control request from a probe signature, or None when
    no meaningful control can be formed (so control is simply not asserted)."""
    if sig.control_url or sig.control_headers or sig.control_body is not None:
        return ReplaySignature(
            method=sig.method,
            url=sig.control_url or sig.url,
            headers=sig.control_headers,
            body=sig.control_body,
            marker=sig.marker,
            expect_status=sig.expect_status,
        )
    if sig.strip_headers and sig.headers:
        remaining = {k: v for k, v in sig.headers.items() if k not in sig.strip_headers}
        # Dropping the injected headers IS the control.
        return ReplaySignature(
            method=sig.method,
            url=sig.url,
            headers=remaining,
            body=sig.body,
            marker=sig.marker,
            expect_status=sig.expect_status,
        )
    return None


@dataclass
class ReplayOutcome:
    status: str          # reproduced | not_reproduced | control_fired | skipped | error
    trials: int = 0
    probe_fired: int = 0
    control_checked: bool = False
    control_fired: bool = False
    detail: str = ""


def _replay_once(client: Any, sig: ReplaySignature, trials: int, reason: str) -> ReplayOutcome:
    trials = max(1, int(trials))
    probe_fired = 0
    saw_response = False
    for _ in range(trials):
        resp, _elapsed = _send(client, sig.method, sig.url, sig.headers, sig.body, reason)
        held = _signal_holds(resp, sig)
        if resp is not None:
            saw_response = True
        if held is True:
            probe_fired += 1
        elif held is None and resp is None:
            # could not reach target this attempt
            continue

    if not saw_response:
        return ReplayOutcome("skipped", trials=trials, detail="no response from target (scope/network)")

    # Require the probe to fire on *every* trial — one flaky success is exactly
    # the false positive we are trying to catch (esp. timing-based).
    if probe_fired < trials:
        return ReplayOutcome(
            "not_reproduced", trials=trials, probe_fired=probe_fired,
            detail=f"signal held {probe_fired}/{trials} replays",
        )

    # Probe reproduced on every trial — now assert the negative control.
    control = _control_signature(sig)
    if control is not None:
        c_resp, _ = _send(client, control.method, control.url, control.headers, control.body, reason + "_control")
        c_held = _signal_holds(c_resp, control)
        if c_held is True:
            return ReplayOutcome(
                "control_fired", trials=trials, probe_fired=probe_fired,
                control_checked=True, control_fired=True,
                detail="negative control produced the same signal — no real differential",
            )
        return ReplayOutcome(
            "reproduced", trials=trials, probe_fired=probe_fired,
            control_checked=True, control_fired=False,
            detail="probe reproduced; negative control rejected",
        )

    return ReplayOutcome(
        "reproduced", trials=trials, probe_fired=probe_fired,
        detail="probe reproduced (no control available to assert)",
    )


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #

def reverify_findings(
    findings: list[Finding],
    client: Any,
    *,
    trials: int = 1,
    audit: Any = None,
    only_verdicts: frozenset[str] = _REVERIFIABLE_VERDICTS,
) -> list[Finding]:
    """Replay each confirmed/plausible finding's PoC + negative control and
    demote anything that fails to reproduce.

    `client` is any object exposing a SafeClient-like ``request(method, url,
    headers=, content=, reason=)`` that returns an httpx-style response (or
    None when the request was dropped). When `client` is None this is a no-op.
    """
    if client is None or not findings:
        return list(findings or [])

    out: list[Finding] = []
    for orig in findings:
        f = copy.copy(orig)
        ev = dict(f.evidence or {})
        verdict = str(ev.get("verdict") or "heuristic").lower()

        if verdict not in only_verdicts:
            out.append(f)
            continue

        sig = _signature_from_evidence(ev, (f.id or "").lower())
        if sig is None:
            ev["reverify"] = {"status": "skipped", "detail": "no replayable signature"}
            f.evidence = ev
            out.append(f)
            continue

        reason = f"reverify:{f.id}"
        try:
            outcome = _replay_once(client, sig, trials, reason)
        except Exception as exc:  # never let re-verification crash the pipeline
            ev["reverify"] = {"status": "error", "detail": str(exc)[:200]}
            f.evidence = ev
            out.append(f)
            continue

        ev["reverify"] = {
            "status": outcome.status,
            "trials": outcome.trials,
            "probe_fired": outcome.probe_fired,
            "control_checked": outcome.control_checked,
            "control_fired": outcome.control_fired,
            "detail": outcome.detail,
        }

        if outcome.status == "reproduced":
            # Second, independent confirmation — lock confidence high.
            ev["verdict"] = "confirmed"
            f.confidence = Confidence.HIGH.value
        elif outcome.status in ("not_reproduced", "control_fired"):
            new_verdict = _DEMOTE.get(verdict, verdict)
            ev["verdict"] = new_verdict
            ev["reverify_demoted_from"] = verdict
            if (f.confidence or "").lower() == Confidence.HIGH.value:
                f.confidence = Confidence.MEDIUM.value
            if audit is not None:
                try:
                    audit.record(
                        "reverify_demote", f.endpoint or f.id,
                        reason=outcome.status, finding_id=f.id,
                        detail=outcome.detail,
                    )
                except Exception:
                    pass
        # skipped / error -> verdict untouched

        f.evidence = ev
        out.append(f)
    return out
