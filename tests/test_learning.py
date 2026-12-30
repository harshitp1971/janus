import os


def test_memory_ranks_proven_first(tmp_path):
    from learning.memory import Memory, Attempt
    from agent.strategy import Strategy
    from llm.client import LLM
    mem = Memory(str(tmp_path / "mem.jsonl"))
    strat = Strategy(mem, LLM())
    strat.record_result("jwt", "alg_none", "jwt:RS256", "not_found")
    strat.record_result("jwt", "rs_to_hs_confusion", "jwt:RS256", "found", confidence=90)
    dec = strat.next_methods("jwt", "jwt:RS256", attempt_round=0)
    assert dec.methods[0] == "rs_to_hs_confusion"


def test_strategy_escalates_to_novel(tmp_path):
    from learning.memory import Memory
    from agent.strategy import Strategy
    from llm.client import LLM
    strat = Strategy(Memory(str(tmp_path / "m.jsonl")), LLM())
    dec = strat.next_methods("unknown-class", "generic", attempt_round=3)
    assert dec.thinking_level == "novel"


def test_candidate_not_auto_loaded(tmp_path):
    from learning import promote
    path = promote.propose_signature(title="auto test detector", category="test-class",
                                     severity="low", detector="x")
    try:
        from checks.runner import load_signatures
        active_ids = [s["id"] for s in load_signatures()]
        assert not any("test" in i for i in active_ids)   # candidates stay inactive
    finally:
        if os.path.exists(path):
            os.remove(path)
