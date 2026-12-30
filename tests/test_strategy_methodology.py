"""Test that Strategy.next_methods() merges methodology-derived rules into the
built-in METHOD_LADDER, which is the wire-up between the RAG layer and the
'thinking' loop."""
from __future__ import annotations

import os

from agent.strategy import Strategy, METHOD_LADDER
from learning.memory import Memory


def test_strategy_pulls_methodology_slugs_into_ladder(tmp_path, monkeypatch):
    # fresh memory so previous attempts don't pre-rank anything
    mem = Memory(path=str(tmp_path / "mem.jsonl"))
    s = Strategy(memory=mem, llm=None)
    d = s.next_methods("xss", target_sig="", attempt_round=0)
    # methodology rules add method slugs; expect at least one real slug from the
    # xss playbook (e.g., spray_a_unique_canary)
    assert d.methods, "strategy returned no methods for xss"
    assert any("canary" in m or "reflection" in m or "csp" in m for m in d.methods), \
        f"expected methodology-derived slugs in {d.methods}"


def test_strategy_still_returns_seed_ladder_for_known_class(tmp_path):
    mem = Memory(path=str(tmp_path / "mem.jsonl"))
    s = Strategy(memory=mem, llm=None)
    d = s.next_methods("jwt", target_sig="", attempt_round=0)
    assert d.methods
    # 'alg_none' is in the seed METHOD_LADDER for jwt
    assert "alg_none" in d.methods


def test_strategy_handles_class_with_no_playbook(tmp_path):
    mem = Memory(path=str(tmp_path / "mem.jsonl"))
    s = Strategy(memory=mem, llm=None)
    # 'oauth-redirect' is in METHOD_LADDER but has no exact-match .md file
    d = s.next_methods("oauth-redirect", target_sig="", attempt_round=0)
    assert "subdomain_suffix" in d.methods


def test_strategy_methodology_merge_does_not_duplicate(tmp_path):
    mem = Memory(path=str(tmp_path / "mem.jsonl"))
    s = Strategy(memory=mem, llm=None)
    d = s.next_methods("xss", target_sig="", attempt_round=0)
    assert len(d.methods) == len(set(d.methods)), "duplicate methods in strategy output"
