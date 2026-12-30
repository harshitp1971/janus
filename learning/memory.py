"""Attempt memory — the agent's long-term 'what I tried and whether it worked'.

This is how Janus 'learns': it accumulates outcomes across runs so it can
reuse what worked and avoid what didn't. Stored as append-only JSONL under
learning/ so it persists between runs. (Not model weights — a knowledge store.)
"""
from __future__ import annotations

import json
import os
import time
from collections import Counter
from dataclasses import dataclass, asdict, field
from typing import Optional

MEM_PATH = os.path.join(os.path.dirname(__file__), "memory.jsonl")


@dataclass
class Attempt:
    category: str                 # vuln class / technique attempted
    method: str                   # concrete method/payload family tried
    target_sig: str               # a signature of the target (tech/flow), not PII
    outcome: str                  # "found" | "not_found" | "blocked" | "error"
    confidence: int = 0
    detail: str = ""
    ts: float = field(default_factory=time.time)


class Memory:
    def __init__(self, path: str = MEM_PATH):
        self.path = path

    def record(self, attempt: Attempt) -> None:
        with open(self.path, "a") as f:
            f.write(json.dumps(asdict(attempt)) + "\n")

    def all(self) -> list[dict]:
        if not os.path.exists(self.path):
            return []
        with open(self.path) as f:
            return [json.loads(l) for l in f if l.strip()]

    def methods_for(self, category: str, target_sig: str = "") -> list[tuple[str, float]]:
        """Return methods ranked by past success rate for a category/target."""
        wins, tries = Counter(), Counter()
        for a in self.all():
            if a["category"] != category:
                continue
            if target_sig and a.get("target_sig") not in ("", target_sig):
                continue
            tries[a["method"]] += 1
            if a["outcome"] == "found":
                wins[a["method"]] += 1
        ranked = []
        for m, t in tries.items():
            ranked.append((m, wins[m] / t if t else 0.0))
        ranked.sort(key=lambda x: x[1], reverse=True)
        return ranked

    def untried_methods(self, category: str, candidate_methods: list[str],
                        target_sig: str = "") -> list[str]:
        tried = {m for m, _ in self.methods_for(category, target_sig)}
        return [m for m in candidate_methods if m not in tried]
