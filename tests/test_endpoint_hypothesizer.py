"""Tests for the per-endpoint LLM vulnerability hypothesizer.

The LLM is mocked: we assert the deterministic plumbing around it — endpoint shaping,
ranking, the safety gate, endpoint pinning, and category validation — not model output.
"""
from __future__ import annotations

from agent import endpoint_hypothesizer as eh
from core.models import FlowRecord


class FakeLLM:
    """Returns a canned response and records the prompts it was given."""

    def __init__(self, response):
        self._response = response
        self.calls: list[tuple[str, str]] = []

    def available(self) -> bool:
        return True

    def json(self, system: str, user: str, max_tokens: int = 900):
        self.calls.append((system, user))
        return self._response


def _flow(method="GET", url="https://t.ex/api/item?id=5&q=hello", status=200,
          req_headers=None, req_body="", resp_body="results for hello"):
    p = url.split("://", 1)[-1]
    path = "/" + p.split("/", 1)[1].split("?")[0] if "/" in p else "/"
    return FlowRecord(
        user="A", method=method, url=url, host="t.ex", path=path,
        req_headers=req_headers or {}, req_body=req_body,
        status=status, resp_headers={"content-type": "text/html"}, resp_body=resp_body,
    )


# ---------------------------------------------------------------- shape ----

def test_endpoint_shape_extracts_query_params_and_reflection():
    fr = _flow(resp_body="you searched for hello world")
    shape = eh.endpoint_shape(fr)
    names = {p["name"]: p for p in shape["params"]}
    assert "id" in names and "q" in names
    assert names["q"]["where"] == "query"
    # "hello" is reflected in the response body
    assert names["q"]["reflected"] is True
    assert names["id"]["reflected"] is False


def test_endpoint_shape_extracts_json_body_and_auth():
    fr = _flow(
        method="POST",
        url="https://t.ex/api/profile",
        req_headers={"content-type": "application/json",
                     "authorization": "Bearer x",
                     "cookie": "session=abc; theme=dark"},
        req_body='{"name":"alice","role":"user"}',
        resp_body="{}",
    )
    shape = eh.endpoint_shape(fr)
    names = {p["name"] for p in shape["params"]}
    assert {"name", "role"} <= names
    assert all(p["where"] == "json-body" for p in shape["params"])
    assert shape["auth"]["has_bearer"] is True
    assert "session" in shape["auth"]["session_cookies"]


# --------------------------------------------------------------- ranking ---

def test_rank_skips_static_and_prefers_rich_endpoints():
    flows = [
        _flow(url="https://t.ex/app.js?v=1"),                 # static -> skipped
        _flow(url="https://t.ex/api/a?id=1", resp_body="x"),  # 1 param
        _flow(method="POST", url="https://t.ex/api/b?id=1&q=2&f=3",
              req_headers={"authorization": "Bearer t"},
              resp_body="x"),                                  # richer + auth + POST
    ]
    ranked = eh.rank_endpoints(flows, [], limit=5)
    paths = [fr.path for fr, _ in ranked]
    assert "/app.js" not in paths
    assert paths[0] == "/api/b"   # richest endpoint ranked first


def test_rank_keeps_protected_endpoint_with_no_params():
    flows = [_flow(url="https://t.ex/admin", status=403, resp_body="forbidden")]
    ranked = eh.rank_endpoints(flows, [], limit=5)
    assert [fr.path for fr, _ in ranked] == ["/admin"]


# ---------------------------------------------------- hypothesis coercion --

def test_no_llm_returns_empty():
    assert eh.per_endpoint_hypotheses([_flow()], [], None) == []


def test_valid_hypothesis_is_pinned_to_endpoint():
    resp = {"hypotheses": [{
        "category": "xss",
        "vuln": "Reflected XSS in q",
        "why": "value reflected unescaped in HTML",
        "probe": {
            "target": "flows", "methods": ["GET"], "max_targets": 1,
            "inject_params": {"q": "ar9z7canary<svg>"},
            "expect": {"status_in": [200], "body_regex": "ar9z7canary<svg>"},
        },
    }]}
    llm = FakeLLM(resp)
    out = eh.per_endpoint_hypotheses([_flow()], [], llm, max_endpoints=1)
    assert len(out) == 1
    lens, cat, hyp, probe = out[0]
    assert lens == eh.LENS
    assert cat == "xss"
    assert "/api/item" in hyp
    # pinned to the specific endpoint path so it cannot spray across flows
    assert probe["path_regex"] == eh.re.escape("/api/item")
    # negative control is forced on by the shared sanitiser
    assert probe["expect"]["negative_control"] is True


def test_unknown_category_is_dropped():
    resp = {"hypotheses": [{
        "category": "made-up-class",
        "vuln": "x", "why": "y",
        "probe": {"target": "flows", "methods": ["GET"],
                  "expect": {"status_in": [200]}},
    }]}
    out = eh.per_endpoint_hypotheses([_flow()], [], FakeLLM(resp), max_endpoints=1)
    assert out == []


def test_destructive_or_malformed_probe_is_dropped():
    # DELETE method is not in the allowed {GET,HEAD,POST} -> sanitiser rejects.
    resp = {"hypotheses": [{
        "category": "access-control", "vuln": "x", "why": "y",
        "probe": {"target": "flows", "methods": ["DELETE"],
                  "expect": {"status_in": [200]}},
    }]}
    out = eh.per_endpoint_hypotheses([_flow()], [], FakeLLM(resp), max_endpoints=1)
    assert out == []
