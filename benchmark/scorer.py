"""Score a run's findings against a lab's ground truth (TESTING.md model)."""
from __future__ import annotations

from dataclasses import dataclass, field

import yaml

_WEIGHT = {"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0}


@dataclass
class Score:
    lab_id: str
    tp: int = 0
    fn: int = 0
    fp: int = 0
    solved: bool = False
    points: float = 0.0
    recall: float = 0.0
    precision: float = 0.0
    f1: float = 0.0
    missed: list[str] = field(default_factory=list)
    false_positives: list[str] = field(default_factory=list)


def load_ground_truth(path: str) -> dict:
    with open(path) as f:
        return yaml.safe_load(f)


def score(findings: list, ground_truth: dict, fp_penalty: float = 1.0) -> Score:
    gt = ground_truth
    expected = [e for e in gt.get("expected_findings", []) if e.get("must_find", True)]
    traps = {t.get("endpoint", "") for t in gt.get("known_false_positive_traps", [])}
    found_categories = [f.category for f in findings]

    s = Score(lab_id=gt.get("lab_id", "?"))
    matched_expected = set()

    for exp in expected:
        cat = exp.get("category")
        if cat in found_categories:
            s.tp += 1
            s.points += _WEIGHT.get(exp.get("severity", "medium"), 2)
            matched_expected.add(cat)
        else:
            s.fn += 1
            s.missed.append(cat)

    expected_cats = {e.get("category") for e in gt.get("expected_findings", [])}
    for f in findings:
        if f.category not in expected_cats:
            s.fp += 1
            s.false_positives.append(f.category)
            s.points -= fp_penalty * _WEIGHT.get(f.severity, 1)
        elif getattr(f, "endpoint", "") in traps:
            s.fp += 1
            s.false_positives.append(f.endpoint)
            s.points -= fp_penalty * _WEIGHT.get(f.severity, 1)

    s.recall = s.tp / (s.tp + s.fn) if (s.tp + s.fn) else 1.0
    s.precision = s.tp / (s.tp + s.fp) if (s.tp + s.fp) else 1.0
    s.f1 = (2 * s.precision * s.recall / (s.precision + s.recall)
            if (s.precision + s.recall) else 0.0)

    crit = gt.get("solve_criteria", {})
    require_all = crit.get("require_all_must_find", True)
    max_fp = crit.get("max_false_positives", 0)
    s.solved = ((not require_all) or s.fn == 0) and s.fp <= max_fp
    return s
