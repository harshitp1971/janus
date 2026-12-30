"""Render a scorecard and append to the version ledger."""
from __future__ import annotations

import json
import os
import subprocess
import time

from benchmark.scorer import Score

LEDGER = os.path.join(os.path.dirname(__file__), "ledger.jsonl")


def _git_commit() -> str:
    try:
        return subprocess.run(["git", "rev-parse", "--short", "HEAD"],
                              capture_output=True, text=True).stdout.strip() or "nogit"
    except Exception:
        return "nogit"


def render(scores: list[Score], version: str = "0.1.0") -> str:
    solved = sum(1 for s in scores if s.solved)
    total = len(scores)
    f1 = sum(s.f1 for s in scores) / total if total else 0.0
    points = sum(s.points for s in scores)

    lines = [
        f"Janus Benchmark — v{version} ({_git_commit()}) — {time.strftime('%Y-%m-%d')}",
        "─" * 66,
        f"{'Lab':<28}{'Solved':<8}{'TP':<4}{'FN':<4}{'FP':<4}{'Rec':<7}{'Prec':<7}{'Score'}",
    ]
    for s in scores:
        lines.append(
            f"{s.lab_id:<28}{'✓' if s.solved else '✗':<8}{s.tp:<4}{s.fn:<4}{s.fp:<4}"
            f"{s.recall*100:>4.0f}%  {s.precision*100:>4.0f}%  {s.points:>5.0f}")
    lines += [
        "─" * 66,
        f"SOLVED: {solved} / {total} labs   |   Overall F1: {f1:.2f}   |   Points: {points:.0f}",
    ]
    return "\n".join(lines)


def append_ledger(scores: list[Score], version: str = "0.1.0") -> None:
    solved = sum(1 for s in scores if s.solved)
    total = len(scores)
    f1 = sum(s.f1 for s in scores) / total if total else 0.0
    entry = {
        "version": version, "commit": _git_commit(), "date": time.strftime("%Y-%m-%d"),
        "solved": solved, "total": total, "f1": round(f1, 3),
        "points": round(sum(s.points for s in scores), 1),
    }
    with open(LEDGER, "a") as f:
        f.write(json.dumps(entry) + "\n")
