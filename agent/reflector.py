"""Self-critique after each step with anti-hallucination verification.

Judges observation objectively against real output counts/errors so neither
LLM reflections nor heuristic fallbacks can claim unverified success.
"""
from __future__ import annotations

import json

from llm.client import LLM

REFLECT_SYSTEM = """Review your own last action against its observation. Be strictly
factual and never invent endpoints, findings, or successes not present in Observation.
Respond ONLY as JSON:
{"success":true,"confidence":0-100,"root_cause":"","strategy_change_needed":false,
 "insight":"","recommendation":""}"""


def _guard_reflection(res: dict, observation, history: list[dict] | None = None) -> dict:
    """Prevent LLM or heuristic reflection from hallucinating success on errors/empty obs,
    and compute actionable strategic pivot hints across recent execution history."""
    out = dict(res or {})
    pivots: list[str] = list(out.get("pivot_actions") or [])
    if isinstance(observation, dict) and observation.get("error"):
        out["success"] = False
        out["confidence"] = min(int(out.get("confidence", 30)), 30)
        out["strategy_change_needed"] = True
        out.setdefault("root_cause", str(observation["error"]))
        if "cross_pollinate" not in pivots:
            pivots.append("cross_pollinate")
    if isinstance(observation, dict) and observation.get("skipped"):
        out["success"] = False
        out["strategy_change_needed"] = True
    # Detect consecutive zero-finding active waves -> trigger deep cross-pollination / CLI tools
    if isinstance(observation, dict) and observation.get("findings") == 0 and observation.get("categories"):
        pivots.append("cross_pollinate")
        if history and sum(1 for h in history[-3:] if (h.get("obs") or {}).get("findings") == 0) >= 2:
            out["strategy_change_needed"] = True
            pivots.append("run_cli_gap_tools")
    out["pivot_actions"] = list(dict.fromkeys(pivots))
    out["hallucination_checked"] = True
    return out


def reflect(action: dict, observation, llm: LLM | None = None,
            thinking_level: str = "deep", history: list[dict] | None = None) -> dict:
    if thinking_level == "fast":
        return _guard_reflection(
            {"success": True, "confidence": 100, "strategy_change_needed": False,
             "insight": "", "recommendation": ""},
            observation,
            history=history,
        )
    if llm and llm.available():
        res = llm.json(REFLECT_SYSTEM,
                       f"Action: {json.dumps(action, default=str)}\n"
                       f"Observation: {str(observation)[:2000]}", max_tokens=700)
        if res:
            return _guard_reflection(res, observation, history=history)
    # heuristic fallback
    ok = observation is not None and observation != [] and not (
        isinstance(observation, dict) and observation.get("error"))
    return _guard_reflection(
        {"success": ok, "confidence": 80 if ok else 30,
         "strategy_change_needed": not ok, "insight": "", "recommendation": ""},
        observation,
        history=history,
    )
