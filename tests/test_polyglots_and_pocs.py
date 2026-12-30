"""Regression tests for HackTricks PoCs & Polyglots methodology upgrades."""
from __future__ import annotations

import json
from types import SimpleNamespace
from urllib.parse import parse_qs, unquote, urlparse

from checks.base import CheckInput
from core.models import FlowRecord
from parser.identity import learn
from parser.oauth_flow import parse as parse_oauth
from tests.conftest import BASE, FakeStore


def _ci(ctx, store, sig=None):
    oa = parse_oauth(store, "A")
    ob = parse_oauth(store, "B")
    ids = learn(store)
    return CheckInput(ctx, store, oa, ob, ids, [], sig or {}, BASE)


def _resp(status=200, text="", headers=None):
    return SimpleNamespace(status_code=status, text=text, headers=headers or {})


def test_ssti_square_bracket_arith_polyglot_and_header_ssti(ctx, monkeypatch):
    from checks.detectors import ssti
    import checks.detectors.ssti as mod

    class SstiClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            p = urlparse(url)
            qs = parse_qs(p.query)
            hdrs = {k.lower(): v for k, v in (kw.get("headers") or {}).items()}
            if p.path == "/calc":
                val = (qs.get("expr") or [""])[0]
                if "[1337*3]" in val:
                    return _resp(200, "Result: ar74011z")
                return _resp(200, f"Result: {val}")

            if p.path == "/hybrid":
                val = (qs.get("tpl") or [""])[0]
                # Reject single probes; evaluate ONLY combined polyglot delimiter
                if "{{1337*3}}${1337*3}" in val:
                    return _resp(200, "Out: ar74011${1337*3}<%= 1337*3 %>#{1337*3}[1337*3]z")
                return _resp(200, "Out: filtered")

            if p.path == "/hdr":
                ref = hdrs.get("referer", "")
                if "{{1337*3}}${1337*3}" in ref:
                    return _resp(200, "Welcome visitor ar74011z")
                return _resp(200, "Welcome visitor")

            return _resp(200, "ok")

        def close(self):
            pass

    monkeypatch.setattr(mod, "SafeClient", SstiClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/calc?expr=1", "127.0.0.1", "/calc?expr=1", status=200, resp_body="Result: 1"),
            FlowRecord("A", "GET", f"{BASE}/hybrid?tpl=a", "127.0.0.1", "/hybrid?tpl=a", status=200, resp_body="Out: a"),
            FlowRecord("A", "GET", f"{BASE}/hdr", "127.0.0.1", "/hdr", status=200, resp_body="Welcome visitor"),
        ],
        "B": [],
    })
    out = ssti.run(_ci(ctx, store, {"detector_fn": "active"}))
    assert any(f.id == "ssti_confirmed" and f.endpoint == "/calc" and f.evidence.get("engine_hint") == "square_bracket_expr" for f in out)
    assert any(f.id == "ssti_confirmed" and f.endpoint == "/hybrid" and f.evidence.get("methodology") == "active_benign_multi_delimiter_polyglot" for f in out)
    assert any(f.id == "ssti_header_confirmed" and f.endpoint == "/hdr" and f.evidence.get("header") == "Referer" for f in out)


def test_crlf_query_prefix_and_response_splitting_escalation(ctx, monkeypatch):
    from checks.detectors import crlf
    import checks.detectors.crlf as mod

    class CrlfClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            raw_q = urlparse(url).query
            # Simulate filter requiring `?` (%3f) prefix OR splitting double-CRLF into body
            if "%3f%0d%0aX-Janus-CRLF:%20ar7k9z_crlf" in raw_q:
                return _resp(302, "redirecting", {"Location": "/home", "X-Janus-CRLF": "ar7k9z_crlf"})
            if "%0d%0a%0d%0aar7k9z_split_body" in raw_q:
                return _resp(200, "split:\r\nar7k9z_split_body", {"X-Janus-CRLF": "ar7k9z_crlf"})
            return _resp(302, "redirecting", {"Location": "/home"})

        def close(self):
            pass

    monkeypatch.setattr(mod, "SafeClient", CrlfClient)
    store = FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/redir?next=/home", "127.0.0.1", "/redir?next=/home", status=302)],
        "B": [],
    })
    out = crlf.run(_ci(ctx, store, {"detector_fn": "active"}))
    ids = {f.id for f in out}
    assert "crlf_header_injection_confirmed" in ids
    assert "crlf_response_splitting_confirmed" in ids


def test_path_traversal_deep_file_scheme_hosts_post_json_and_fp_control(ctx, monkeypatch):
    from checks.detectors import path_traversal
    import checks.detectors.path_traversal as mod

    class TravClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            p = urlparse(url)
            val = unquote((parse_qs(p.query).get("file") or [""])[0])
            if p.path == "/view" and val == "file:///etc/passwd":
                return _resp(200, "root:x:0:0:root:/root:/bin/bash\n")
            if p.path == "/hosts" and "../../../../../../etc/hosts" in val:
                return _resp(200, "127.0.0.1 localhost\n::1 localhost\n")
            if p.path == "/fp-echo":
                # Always outputs 127.0.0.1 localhost even on bogus negative control!
                return _resp(200, "127.0.0.1 localhost\n::1 localhost\n")
            return _resp(404, "not found")

        def post(self, url, **kw):
            data = json.loads((kw.get("content") or b"{}").decode())
            if data.get("template") == "../../../../../../etc/passwd":
                return _resp(200, "root:x:0:0:root:/root:/bin/bash\n")
            return _resp(400, "bad template")

        def close(self):
            pass

    monkeypatch.setattr(mod, "SafeClient", TravClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/view?file=readme.txt", "127.0.0.1", "/view?file=readme.txt", status=200),
            FlowRecord("A", "GET", f"{BASE}/hosts?file=a", "127.0.0.1", "/hosts?file=a", status=200),
            FlowRecord("A", "GET", f"{BASE}/fp-echo?file=a", "127.0.0.1", "/fp-echo?file=a", status=200),
            FlowRecord("A", "POST", f"{BASE}/render", "127.0.0.1", "/render",
                       req_headers={"Content-Type": "application/json"},
                       req_body='{"template":"invoice.html"}', status=200),
        ],
        "B": [],
    })
    out = path_traversal.run(_ci(ctx, store, {"detector_fn": "active"}))
    eps = {f.endpoint for f in out if f.id == "path_traversal_confirmed"}
    assert "/view" in eps
    assert "/hosts" in eps
    assert "/render" in eps
    assert "/fp-echo" not in eps


def test_open_redirect_sqli_multi_quote_xss_html_markup_and_agent_polyglots(ctx, monkeypatch):
    from agent import cli_expert, deep_thinker, strategy
    from checks.detectors import open_redirect, sqli, xss
    import checks.detectors.open_redirect as rmod
    import checks.detectors.sqli as smod
    import checks.detectors.xss as xmod

    # 1) Open redirect triple-slash / no-slash scheme
    class RedirClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            nxt = (parse_qs(urlparse(url).query).get("next") or [""])[0]
            if nxt.startswith("https:evil.example"):
                return _resp(302, "", {"Location": nxt})
            return _resp(302, "", {"Location": "/home"})

        def close(self):
            pass

    monkeypatch.setattr(rmod, "SafeClient", RedirClient)
    r_out = open_redirect.run(_ci(ctx, FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/go?next=/home", "127.0.0.1", "/go?next=/home", status=302, resp_headers={"Location": "/home"})],
        "B": [],
    })))
    assert any(f.id == "open_redirect" for f in r_out)

    # 2) SQLi paren-quote `')` context breakout
    class SqliClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            q = (parse_qs(urlparse(url).query).get("q") or [""])[0]
            if q.endswith("')"):
                return _resp(500, "sqlite3.OperationalError: unrecognized token")
            return _resp(200, "ok")

        def close(self):
            pass

    monkeypatch.setattr(smod, "SafeClient", SqliClient)
    s_out = sqli.run(_ci(ctx, FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/search?q=abc", "127.0.0.1", "/search?q=abc", status=200, resp_body="ok")],
        "B": [],
    }), {"detector_fn": "active"}))
    assert any(f.id == "sqli_error_based" and f.evidence.get("methodology") == "active_paren_single_quote_dbms_error" for f in s_out)

    # 3) XSS strips <ar-probe> while allowing <b><h1> HTML formatting markup
    class XssClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            q = (parse_qs(urlparse(url).query).get("q") or [""])[0]
            cleaned = q.replace("<ar-probe", "&lt;ar-probe")
            return _resp(200, f"<div>{cleaned}</div>", {"Content-Type": "text/html"})

        def close(self):
            pass

    monkeypatch.setattr(xmod, "SafeClient", XssClient)
    x_out = xss.run(_ci(ctx, FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/greet?q=hi", "127.0.0.1", "/greet?q=hi", status=200, resp_headers={"Content-Type": "text/html"}, resp_body="<div>hi</div>")],
        "B": [],
    }), {"detector_fn": "active"}))
    assert any(f.evidence.get("html_markup_survived") is True for f in x_out)

    # 4) Agent Strategy + CLI Expert + DeepThinker polyglot checks
    pcmds = cli_expert.build_polyglot_commands("https://target.example/search")
    assert "curl_multi_context_canary" in pcmds and "curl_crlf_query_split" in pcmds
    assert "multi_context_shotgun_polyglot" in strategy.METHOD_PROBE_MAP
    specs = deep_thinker._compile_lens_hypotheses(
        [FlowRecord("A", "GET", f"{BASE}/search?q=hi", "127.0.0.1", "/search?q=hi", status=200)],
        set(),
    )
    assert any(lens == "polyglot_shotgun" and cat == "ssti" for lens, cat, _h, _s in specs)

