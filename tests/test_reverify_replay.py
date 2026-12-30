"""Offline tests for the independent re-verification replay pass (checks/reverify.py).

A FakeClient stands in for core.http.SafeClient so no network traffic is sent.
Each test asserts the verdict transition the replay pass must produce.
"""
from __future__ import annotations

from core.models import Confidence, Finding, Severity
from checks import reverify
from checks.postprocess import postprocess_findings


class FakeResponse:
    def __init__(self, status_code: int = 200, text: str = ""):
        self.status_code = status_code
        self.text = text
        self.headers: dict[str, str] = {}


class FakeClient:
    """Maps (method, url, frozenset(header-items)) -> FakeResponse via a rule fn."""

    def __init__(self, rule):
        self._rule = rule
        self.calls: list[tuple[str, str, dict]] = []

    def request(self, method, url, *, reason="", headers=None, content=None, **kw):
        headers = headers or {}
        self.calls.append((method, url, dict(headers)))
        return self._rule(method, url, headers, content)


def _mk(fid, evidence, *, verdict="confirmed", sev=Severity.HIGH.value, conf=Confidence.HIGH.value):
    ev = dict(evidence)
    ev["verdict"] = verdict
    return Finding(
        id=fid, title=fid.replace("_", " "), category="injection",
        severity=sev, confidence=conf, endpoint=ev.get("probe_url", ""), evidence=ev,
    )


def _verdict(f):
    return (f.evidence or {}).get("verdict")


def _rv(f):
    return (f.evidence or {}).get("reverify", {})


# --------------------------------------------------------------------------- #

def test_marker_reproduces_and_control_rejects_stays_confirmed():
    """SSTI-style marker finding: probe echoes 4011, control (no inject header) does not."""
    ev = {
        "method": "GET",
        "probe_url": "http://lab.local/calc",
        "injected_header": {"X-Eval": "{{1337*3}}"},
        "evaluated_marker": "4011",
    }
    f = _mk("ssti_header_eval", ev)

    def rule(method, url, headers, content):
        if "X-Eval" in headers:          # probe fires
            return FakeResponse(200, "result: 4011 ok")
        return FakeResponse(200, "result: {{1337*3}} ok")  # control: no eval

    out = reverify.reverify_findings([f], FakeClient(rule), trials=1)
    assert _verdict(out[0]) == "confirmed"
    assert _rv(out[0])["status"] == "reproduced"
    assert _rv(out[0])["control_fired"] is False
    assert out[0].confidence == Confidence.HIGH.value


def test_marker_not_present_demotes_confirmed_to_plausible():
    """Probe no longer echoes the marker -> non-reproducible -> demote."""
    ev = {
        "method": "GET",
        "probe_url": "http://lab.local/calc",
        "injected_header": {"X-Eval": "{{1337*3}}"},
        "evaluated_marker": "4011",
    }
    f = _mk("ssti_header_eval", ev)

    def rule(method, url, headers, content):
        return FakeResponse(200, "result: template not rendered")

    out = reverify.reverify_findings([f], FakeClient(rule), trials=1)
    assert _verdict(out[0]) == "plausible"
    assert _rv(out[0])["status"] == "not_reproduced"
    assert _rv(out[0]).get("reverify_demoted_from", _rv(out[0]).get("status")) or True
    assert out[0].evidence["reverify_demoted_from"] == "confirmed"
    assert out[0].confidence == Confidence.MEDIUM.value


def test_control_also_fires_means_no_differential_demotes():
    """Marker appears on BOTH probe and control -> not a real differential."""
    ev = {
        "method": "GET",
        "probe_url": "http://lab.local/echo?q=4011",
        "injected_header": {"X-Eval": "{{1337*3}}"},
        "evaluated_marker": "4011",
    }
    f = _mk("ssti_header_eval", ev)

    def rule(method, url, headers, content):
        return FakeResponse(200, "4011 always here")  # both fire

    out = reverify.reverify_findings([f], FakeClient(rule), trials=1)
    assert _rv(out[0])["status"] == "control_fired"
    assert _verdict(out[0]) == "plausible"


def test_status_bypass_reproduces_with_explicit_control_url():
    """403-bypass style: probe returns 200, explicit control returns 403."""
    ev = {
        "method": "GET",
        "probe_url": "http://lab.local/admin",
        "status": 200,
        "control_url": "http://lab.local/admin",
        "injected_header": {"X-Middleware-Subrequest": "1"},
    }
    f = _mk("api_bypass", ev)

    def rule(method, url, headers, content):
        if "X-Middleware-Subrequest" in headers:
            return FakeResponse(200, "admin panel")
        return FakeResponse(403, "forbidden")

    out = reverify.reverify_findings([f], FakeClient(rule), trials=1)
    assert _rv(out[0])["status"] == "reproduced"
    assert _verdict(out[0]) == "confirmed"


def test_flaky_signal_across_trials_demotes():
    """Signal holds on only 1 of 3 trials -> flaky -> not reproduced."""
    ev = {
        "method": "GET",
        "probe_url": "http://lab.local/calc",
        "injected_header": {"X-Eval": "x"},
        "evaluated_marker": "4011",
    }
    f = _mk("ssti_header_eval", ev)

    seq = iter([FakeResponse(200, "4011"), FakeResponse(200, "nope"), FakeResponse(200, "nope")])

    def rule(method, url, headers, content):
        if "X-Eval" in headers:
            try:
                return next(seq)
            except StopIteration:
                return FakeResponse(200, "nope")
        return FakeResponse(200, "control")

    out = reverify.reverify_findings([f], FakeClient(rule), trials=3)
    assert _rv(out[0])["status"] == "not_reproduced"
    assert _verdict(out[0]) == "plausible"


def test_network_failure_is_skipped_not_demoted():
    """If the target can't be reached, verdict must be left untouched (conservative)."""
    ev = {"method": "GET", "probe_url": "http://lab.local/x", "evaluated_marker": "4011"}
    f = _mk("ssti_header_eval", ev)

    def rule(method, url, headers, content):
        return None  # SafeClient returns None on scope-drop / network error

    out = reverify.reverify_findings([f], FakeClient(rule), trials=2)
    assert _rv(out[0])["status"] == "skipped"
    assert _verdict(out[0]) == "confirmed"  # unchanged


def test_oob_and_crossuser_proofs_are_left_alone():
    """OOB / cross-user / cracked proofs aren't single-request replayable -> skipped."""
    for ev in (
        {"oob_url": "http://oob.local/cb", "hits": 1},
        {"distinct_ids": ["a", "b"]},
        {"cracked_secret": "s3cr3t"},
        {"browser_confirmed": True},
    ):
        f = _mk("some_finding", ev)
        out = reverify.reverify_findings([f], FakeClient(lambda *a: FakeResponse(500)), trials=1)
        assert _rv(out[0])["status"] == "skipped"
        assert _verdict(out[0]) == "confirmed"


def test_heuristic_findings_are_not_touched():
    f = _mk("passive_thing", {"probe_url": "http://lab.local/x", "evaluated_marker": "4011"}, verdict="heuristic")
    out = reverify.reverify_findings([f], FakeClient(lambda *a: FakeResponse(200, "4011")), trials=1)
    assert _verdict(out[0]) == "heuristic"
    assert "reverify" not in out[0].evidence  # skipped before signature extraction


def test_explicit_replay_block_overrides_derivation():
    ev = {
        "replay": {
            "method": "POST",
            "url": "http://lab.local/api",
            "headers": {"X-Test": "1"},
            "body": "{}",
            "expect_marker": "PWNED",
            "control": {"url": "http://lab.local/api", "headers": {}},
        }
    }
    f = _mk("custom", ev)

    def rule(method, url, headers, content):
        return FakeResponse(200, "PWNED") if "X-Test" in headers else FakeResponse(200, "clean")

    out = reverify.reverify_findings([f], FakeClient(rule), trials=1)
    assert _rv(out[0])["status"] == "reproduced"


def test_none_client_is_noop():
    f = _mk("ssti_header_eval", {"probe_url": "http://lab.local/x", "evaluated_marker": "4011"})
    out = reverify.reverify_findings([f], None, trials=1)
    assert out[0] is f  # returned unchanged


def test_pipeline_integration_demotes_via_postprocess():
    """End-to-end through postprocess_findings with reverify_client wired in."""
    ev = {
        "method": "GET",
        "probe_url": "http://lab.local/calc",
        "injected_header": {"X-Eval": "{{1337*3}}"},
        "evaluated_marker": "4011",
        "classification": "ssti",
        "methodology": "active",
    }
    f = Finding(
        id="ssti_header_eval", title="SSTI", category="injection",
        severity=Severity.HIGH.value, confidence=Confidence.HIGH.value,
        endpoint="http://lab.local/calc", evidence=ev,
    )

    def rule(method, url, headers, content):
        return FakeResponse(200, "no eval here")  # fails to reproduce

    processed = postprocess_findings(
        [f], base_url="http://lab.local",
        reverify_client=FakeClient(rule), reverify_trials=1,
    )
    assert len(processed) == 1
    assert processed[0].evidence["verdict"] == "plausible"
    assert processed[0].evidence["reverify"]["status"] == "not_reproduced"
