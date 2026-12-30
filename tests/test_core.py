from core.scope import Scope, ScopeError
import pytest


def test_scope_exact_suffix_regex():
    s = Scope(hosts=["localhost"], suffixes=[".web-security-academy.net"],
              regexes=[])
    assert s.allowed("localhost")
    assert s.allowed("https://abc.web-security-academy.net/x")
    assert not s.allowed("evil.com")


def test_scope_check_raises():
    s = Scope(hosts=["localhost"])
    with pytest.raises(ScopeError):
        s.check("https://evil.com/")


def test_scorer_solved(tmp_path):
    from benchmark import scorer
    from core.models import Finding
    gt = {
        "lab_id": "t", "expected_findings": [
            {"category": "access-control", "severity": "high", "must_find": True},
            {"category": "oauth-csrf", "severity": "high", "must_find": True},
        ],
        "solve_criteria": {"require_all_must_find": True, "max_false_positives": 0},
    }
    findings = [Finding(id="1", title="a", category="access-control", severity="high"),
                Finding(id="2", title="b", category="oauth-csrf", severity="high")]
    s = scorer.score(findings, gt)
    assert s.solved and s.fn == 0 and s.fp == 0
    assert s.precision == 1.0 and s.recall == 1.0


def test_scorer_false_positive(tmp_path):
    from benchmark import scorer
    from core.models import Finding
    gt = {"lab_id": "t",
          "expected_findings": [{"category": "oauth-csrf", "severity": "high", "must_find": True}],
          "solve_criteria": {"require_all_must_find": True, "max_false_positives": 0}}
    findings = [Finding(id="1", title="a", category="oauth-csrf", severity="high"),
                Finding(id="2", title="b", category="not-expected", severity="high")]
    s = scorer.score(findings, gt)
    assert s.fp == 1 and not s.solved
