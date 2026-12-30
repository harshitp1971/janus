"""Regression tests for the multi-surface XSS discovery engine."""
from __future__ import annotations

import json
import os
from types import SimpleNamespace

import pytest

from core.models import FlowRecord
from core.scope import ScopeError
from parser.identity import learn
from parser.oauth_flow import parse as parse_oauth
from checks.base import CheckInput
from tests.conftest import BASE, FakeStore


def _ci(ctx, store, sig=None):
    oa = parse_oauth(store, "A")
    ob = parse_oauth(store, "B")
    ids = learn(store)
    return CheckInput(ctx, store, oa, ob, ids, [], sig or {}, BASE)


def _resp(status=200, text="", headers=None):
    return SimpleNamespace(status_code=status, text=text, headers=headers or {})


# ----- 1. Context parser, char survival, CSP/Trusted Types & FP suppression --

@pytest.mark.parametrize("html_tpl,marker,expected_ctx", [
    ("<div>HELLO</div>", "HELLO", "html_body"),
    ("<!-- HELLO -->", "HELLO", "html_comment"),
    ("<textarea>HELLO</textarea>", "HELLO", "html_raw_text"),
    ('<input value="HELLO">', "HELLO", "html_attribute_double"),
    ("<input value='HELLO'>", "HELLO", "html_attribute_single"),
    ("<input value=HELLO>", "HELLO", "html_attribute_unquoted"),
    ('<a href="HELLO/path">x</a>', "HELLO", "url_attribute"),
    ('<div onclick="fn(\'HELLO\')">x</div>', "HELLO", "event_handler_attribute"),
    ('<iframe srcdoc="HELLO"></iframe>', "HELLO", "srcdoc_attribute"),
    ("<script>var a='HELLO';</script>", "HELLO", "script_string_single"),
    ('<script>var a="HELLO";</script>', "HELLO", "script_string_double"),
    ("<script>var a=`hi ${HELLO}`;</script>", "HELLO", "script_template_literal"),
    ("<script>var a = HELLO;</script>", "HELLO", "script_code"),
    ("<style>body{color:HELLO}</style>", "HELLO", "style_block"),
    ("<svg><text>HELLO</text></svg>", "HELLO", "svg_xml"),
])
def test_context_parser_distinguishes_all_contexts(html_tpl, marker, expected_ctx):
    from checks.detectors.xss_context import analyze_reflection

    rctx = analyze_reflection(html_tpl, marker, content_type="text/html")
    assert rctx.context == expected_ctx


def test_false_positive_suppression_in_quoted_attribute_and_json():
    from checks.detectors.xss_context import (
        analyze_reflection,
        analyze_xss_defenses,
        assess_breakout,
        classify_char_survival,
    )

    # Double quote encoded as &quot;, even though <> survived inside attribute value
    body = '<input name="q" value="ar7k9z\'&quot;<>">'
    rctx = analyze_reflection(body, "ar7k9z", content_type="text/html")
    surv = classify_char_survival(body, "ar7k9z", "ar7k9z'\"<>", rctx=rctx)
    defense = analyze_xss_defenses({"Content-Type": "text/html"}, body)
    brk = assess_breakout(rctx, surv, defense)

    assert rctx.context == "html_attribute_double"
    assert not brk.breakout_possible
    assert brk.classification == "potential_reflection"

    # Bounded canary suffix isolates encoded &lt;&gt; inside <div>...</div>
    div_body = "<div>ar7k9z'&quot;&lt;&gt;z9k7</div>"
    div_ctx = analyze_reflection(div_body, "ar7k9z", content_type="text/html")
    div_surv = classify_char_survival(div_body, "ar7k9z", "ar7k9z'\"<>", suffix="z9k7", rctx=div_ctx)
    assert div_surv.surviving_chars == ["'"]
    assert not assess_breakout(div_ctx, div_surv, defense).breakout_possible

    # Non-HTML JSON must not be flagged as XSS reflection
    json_rctx = analyze_reflection('{"q":"ar7k9z<>"}', "ar7k9z", content_type="application/json")
    assert json_rctx.context == "non_html_mime"


def test_csp_and_trusted_types_evaluation():
    from checks.detectors.xss_context import analyze_xss_defenses

    strict = analyze_xss_defenses({
        "Content-Type": "text/html",
        "Content-Security-Policy": "default-src 'self'; script-src 'nonce-xyz'; base-uri 'self'; object-src 'none'; require-trusted-types-for 'script'",
        "X-Content-Type-Options": "nosniff",
        "Set-Cookie": "sid=123; HttpOnly; Secure",
    })
    assert strict.mitigated_inline_script is True
    assert strict.trusted_types_enforced is True
    assert strict.nosniff is True
    assert strict.non_httponly_cookies == []

    weak = analyze_xss_defenses({
        "Content-Type": "text/html",
        "Content-Security-Policy": "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net",
        "Set-Cookie": "sid=123; Path=/",
    })
    assert weak.mitigated_inline_script is False
    assert weak.unsafe_inline is True
    assert "cdn.jsdelivr.net" in weak.cdn_gadget_hosts
    assert "sid" in weak.non_httponly_cookies


# ----- 2. Passive multi-surface, stored A->B, MIME sniff & CSTI ---------------

def test_passive_multi_surface_stored_ab_mime_and_csti(ctx):
    from checks.detectors import xss

    store = FakeStore({
        "A": [
            FlowRecord("A", "POST", f"{BASE}/profile", "127.0.0.1", "/profile",
                       req_headers={"Content-Type": "application/json"},
                       req_body=json.dumps({"bio": "<b>AliceTag</b>", "website": "AliceSiteRef"}),
                       status=200, resp_headers={"Content-Type": "application/json"},
                       resp_body='{"ok":true}'),
            FlowRecord("A", "GET", f"{BASE}/echo", "127.0.0.1", "/echo",
                       req_headers={"Referer": "https://ref.test/<img1>"},
                       status=200, resp_headers={"Content-Type": "text/html"},
                       resp_body="<html>From: https://ref.test/<img1></html>"),
            FlowRecord("A", "GET", f"{BASE}/plain?x=%3Cb%3Etest%3C/b%3E", "127.0.0.1", "/plain",
                       status=200, resp_headers={"Content-Type": "text/plain"},
                       resp_body="raw <b>test</b>"),
            FlowRecord("A", "GET", f"{BASE}/ng?msg=%7B%7B7*7%7D%7D", "127.0.0.1", "/ng",
                       status=200, resp_headers={"Content-Type": "text/html"},
                       resp_body='<html ng-app><body>{{7*7}}</body></html>'),
        ],
        "B": [
            FlowRecord("B", "GET", f"{BASE}/directory", "127.0.0.1", "/directory",
                       status=200, resp_headers={"Content-Type": "text/html"},
                       resp_body='<html><div><b>AliceTag</b></div><a href="AliceSiteRef">site</a></html>'),
        ],
    })

    findings = xss.run(_ci(ctx, store, {"detector_fn": "passive"}))
    fids = {f.id for f in findings}
    assert "xss_reflected_passive" in fids
    assert "xss_stored_passive" in fids
    assert "xss_stored_surface_passive" in fids
    assert "xss_mime_sniff_passive" in fids
    assert "xss_csti_passive" in fids

    stored = next(f for f in findings if f.id == "xss_stored_passive")
    assert stored.evidence["cross_user"] is True
    assert stored.evidence["context"] == "html_body"


# ----- 3. Active benign canaries, follow-up probes, CSTI, POST, Blind OOB ----

def test_active_context_probes_csti_post_stored_and_oob(ctx, monkeypatch):
    from checks.detectors import xss
    import checks.detectors.xss as xmod

    class ProClient:
        def __init__(self, _ctx):
            self.stored_comment = ""

        def get(self, url, **kw):
            hdrs = kw.get("headers") or {}
            if "ar7k9z" in hdrs.get("Referer", ""):
                return _resp(200, f"<html>Ref: {hdrs['Referer']}</html>", {"content-type": "text/html"})
            if "/search" in url:
                if "ar7{{7*7}}z" in url or "ar7%7B%7B7%2A7%7D%7Dz" in url:
                    return _resp(200, "<html ng-app>ar749z</html>", {"content-type": "text/html"})
                if "ar-probe" in url:
                    return _resp(200, '<html>ar7k9z<ar-probe data-ar="1"></html>', {"content-type": "text/html"})
                if "ar7k9z" in url:
                    return _resp(200, '<html ng-app>ar7k9z\'"<></html>', {"content-type": "text/html"})
            if "/link" in url:
                if "ar7k9z:probe" in url or "ar7k9z%3Aprobe" in url:
                    return _resp(200, '<html><a href="ar7k9z:probe">go</a></html>', {"content-type": "text/html"})
                return _resp(200, """<html><a href="ar7k9z'"<>">go</a></html>""", {"content-type": "text/html"})
            if "/attr_safe" in url:
                return _resp(200, '<html><input value="ar7k9z\'&quot;<>"></html>', {"content-type": "text/html"})
            if "/feed" in url:
                return _resp(200, f"<html>{self.stored_comment}</html>", {"content-type": "text/html"})
            return _resp(200, "<html>ok</html>", {"content-type": "text/html"})

        def post(self, url, **kw):
            body = (kw.get("content") or b"").decode()
            if "/comment" in url and "ar7k9z" in body:
                self.stored_comment = "<div>ar7k9z'\"<></div>"
                return _resp(302, "", {"location": f"{BASE}/feed"})
            return _resp(200, "ok", {"content-type": "application/json"})

        def close(self):
            pass

    monkeypatch.setattr(xmod, "SafeClient", ProClient)
    ctx.oob.bind_in_process_base("http://127.0.0.1:5999")
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/search?q=hi", "127.0.0.1", "/search",
                       status=200, resp_headers={"content-type": "text/html"}, resp_body="<html ng-app>hi</html>"),
            FlowRecord("A", "GET", f"{BASE}/link?u=https://a", "127.0.0.1", "/link",
                       status=200, resp_headers={"content-type": "text/html"}, resp_body="<html></html>"),
            FlowRecord("A", "GET", f"{BASE}/attr_safe?s=abc", "127.0.0.1", "/attr_safe",
                       status=200, resp_headers={"content-type": "text/html"}, resp_body="<html></html>"),
            FlowRecord("A", "POST", f"{BASE}/comment", "127.0.0.1", "/comment",
                       req_headers={"Content-Type": "application/x-www-form-urlencoded"},
                       req_body="comment=hello", status=302),
        ],
        "B": [],
    })
    findings = xss.run(_ci(ctx, store, {"detector_fn": "active"}))

    by_id = {f.id: f for f in findings}
    search_f = next(f for f in findings if f.endpoint == "/search" and f.id == "xss_reflected")
    assert search_f.evidence["structural_tag_survived"] is True
    assert "xss_csti_confirmed" in by_id
    assert "xss_header_reflected" in by_id
    assert "xss_stored_active" in by_id
    assert "xss_blind_surface_oob" in by_id
    # attr_safe had &quot; encoding, so it must NOT emit a reflected XSS finding
    assert not any(f.endpoint == "/attr_safe" and f.id == "xss_reflected" for f in findings)
    # link URL attribute follow-up should verify custom scheme survival
    link_f = next(f for f in findings if f.endpoint == "/link" and f.id == "xss_reflected")
    assert link_f.evidence["context"] == "url_attribute"
    assert link_f.evidence.get("custom_scheme_survived") is True


# ----- 4. Static JS analysis, dom_static detector & Bridge DOM analyzer ------

def test_static_js_analyzer_and_dom_static_detector(ctx):
    from recon.js_analyze import analyze_js_text
    from checks.detectors import xss

    sample_js = """
    const cfg = window.appConfig || { src: "/default.js" };
    const q = new URLSearchParams(location.search).get("msg");
    document.getElementById("out").innerHTML = q;
    window.addEventListener("message", function(ev) {
      eval(ev.data);
    });
    function Preview({html}) { return <div dangerouslySetInnerHTML={{__html: html}} />; }
    """
    res = analyze_js_text(sample_js, url=f"{BASE}/app.js")
    assert "react" in res["frameworks"]
    assert res["dom_sinks"]
    assert res["postmessage_issues"]
    assert res["dom_clobbering_hints"]

    with open(os.path.join(ctx.run_dir, "js_analysis.json"), "w") as fh:
        json.dump(res, fh)

    findings = xss.run(_ci(ctx, FakeStore({"A": [], "B": []}), {"detector_fn": "dom_static"}))
    fids = {f.id for f in findings}
    assert {"xss_dom_sink_js", "xss_postmessage_js", "xss_dom_clobbering_surface"} <= fids


def test_bridge_analyzer_expanded_dom_checks():
    from bridge.analyzer import analyze

    findings = analyze({
        "url": f"{BASE}/dashboard#{{7*7}}",
        "fragment": "#{{7*7}}",
        "inline_scripts": (
            "const s = window.APP_CFG || {}; "
            "window.addEventListener('message', e => { el.innerHTML = location.hash + e.data; });"
        ),
        "dom_sample": '<div ng-app><a href="javascript:void(0)">x</a></div>',
        "unsafe_links": [{"tag": "a", "attr": "href", "value": "javascript:void(0)"}],
        "trusted_types": False,
    })
    fids = {f.id for f in findings}
    assert {"dom_xss_postmessage", "dom_xss_sink", "dom_xss_unsafe_link", "dom_xss_clobbering", "dom_xss_csti"} <= fids


# ----- 5. Playwright BrowserVerify DOM verification & Adaptive Strategy ------

def test_browser_verify_dom_xss_and_scope(ctx, monkeypatch):
    from agent import browser as bmod

    class FakePage:
        url = f"{BASE}/dom?x=ar7k9z"

        def add_init_script(self, _s):
            pass

        def on(self, _ev, _cb):
            pass

        def remove_listener(self, _ev, _cb):
            pass

        def goto(self, _u, **_kw):
            pass

        def evaluate(self, _js, _prefix):
            return {
                "inert_tag_parsed": True,
                "canary_in_dom": True,
                "mutated_nodes": 2,
                "mutated_attrs": 1,
                "trusted_types_active": False,
            }

    bv = bmod.BrowserVerify(ctx)
    monkeypatch.setattr(bmod, "_HAVE", True)
    bv._page = FakePage()
    res = bv.verify_dom_xss(f"{BASE}/dom?x=ar7k9z")
    assert res["inert_tag_parsed"] is True
    assert res["classification"] == "confirmed_unsafe_flow"

    with pytest.raises(ScopeError):
        bv.verify_dom_xss("https://out-of-scope.example/dom")


def test_strategy_selects_context_aware_xss_methods(tmp_path):
    from agent.strategy import Strategy, select_xss_strategies
    from learning.memory import Memory

    methods = select_xss_strategies({"frameworks": ["angularjs"], "has_dom_sinks": True, "has_ab_users": True})
    assert methods.index("xss_csti_probe") < methods.index("xss_mime_sniff_check")
    assert "js_static_dom_sinks" in methods
    assert "xss_stored_ab_correlation" in methods

    s = Strategy(memory=Memory(path=str(tmp_path / "m.jsonl")), llm=None)
    dec = s.next_methods("xss", target_sig="angularjs,spa,dom", attempt_round=0)
    assert dec.methods[0] in ("xss_canary_probe", "xss_csti_probe")
    assert len(dec.methods) == len(set(dec.methods))


# ----- 6. FlowStore caching & Runner filtering -------------------------------

def test_flow_store_caches_by_file_stat(tmp_path):
    from capture.flow_store import FlowStore
    from capture.synthetic import FlowRecorder

    run_dir = str(tmp_path / "run")
    rec = FlowRecorder(run_dir)
    rec.record("A", "GET", f"{BASE}/one", status=200, resp_body="one")

    store = FlowStore(run_dir)
    first = list(store.iter_flows("A"))
    assert len(first) == 1

    # Subsequent read uses cache (same object list / avoids re-reading)
    second = list(store.iter_flows("A"))
    assert len(second) == 1

    # Appending to file changes size/mtime -> cache invalidates automatically
    rec.record("A", "GET", f"{BASE}/two", status=200, resp_body="two")
    third = list(store.iter_flows("A"))
    assert len(third) == 2


def test_runner_category_filter_and_applies_when(ctx, tmp_path):
    from capture.synthetic import FlowRecorder
    from checks import runner as checks_runner

    rec = FlowRecorder(ctx.run_dir)
    rec.record("A", "GET", f"{BASE}/search?q=%3Cimg%3E", status=200,
               resp_headers={"Content-Type": "text/html"}, resp_body="<html><img></html>")

    xss_only = checks_runner.run(ctx, BASE, passive=True, categories={"xss"})
    assert xss_only
    assert all(f.category == "xss" for f in xss_only)


# ----- 7. Multi-occurrence, CSP nonce reuse, cookie, upload, mining, mXSS ----

def test_multi_occurrence_picks_riskiest_unencoded_context():
    from checks.detectors.xss_context import analyze_xss_defenses, evaluate_best_reflection

    # 1st occurrence in <title> is encoded; 2nd occurrence in <script> is raw!
    body = '<title>ar7k9z\'&quot;&lt;&gt;</title><script>var q="ar7k9z\'"<>";</script>'
    defense = analyze_xss_defenses({"Content-Type": "text/html"}, body)
    rctx, surv, brk, meta = evaluate_best_reflection(
        body, "ar7k9z", "ar7k9z'\"<>", defense, content_type="text/html",
    )
    assert meta["reflection_count"] == 2
    assert "html_raw_text" in meta["all_contexts"]
    assert rctx.context == "script_string_double"
    assert surv.raw_present is True
    assert brk.breakout_possible is True


def test_passive_cookie_filename_and_static_csp_nonce(ctx):
    from checks.detectors import xss

    store = FakeStore({
        "A": [
            FlowRecord(
                "A", "GET", f"{BASE}/page1", "127.0.0.1", "/page1",
                req_headers={"Cookie": "prefs=<svg/x>"},
                status=200,
                resp_headers={
                    "Content-Type": "text/html",
                    "Content-Security-Policy": "script-src 'nonce-staticNonce123'",
                },
                resp_body="<html>Pref: <svg/x></html>",
            ),
            FlowRecord(
                "A", "POST", f"{BASE}/upload", "127.0.0.1", "/upload",
                req_headers={"Content-Type": "multipart/form-data; boundary=---b"},
                req_body='-----b\r\nContent-Disposition: form-data; name="f"; filename="<b>up</b>.txt"\r\n\r\nhi',
                status=200,
                resp_headers={
                    "Content-Type": "text/html",
                    "Content-Security-Policy": "script-src 'nonce-staticNonce123'",
                },
                resp_body="<html>Uploaded: <b>up</b>.txt</html>",
            ),
        ],
        "B": [],
    })
    findings = xss.run(_ci(ctx, store, {"detector_fn": "passive"}))
    fids = {f.id for f in findings}
    assert "xss_cookie_reflected_passive" in fids
    assert "xss_filename_reflected_passive" in fids
    assert "xss_csp_static_nonce" in fids


def test_active_mining_cross_page_stored_cookie_upload_nonce_and_mxss(ctx, monkeypatch):
    from checks.detectors import xss
    import checks.detectors.xss as xmod

    # Seed js_analysis.json with a discovered JS param (`secret_debug`)
    with open(os.path.join(ctx.run_dir, "js_analysis.json"), "w") as fh:
        json.dump({"params": ["secret_debug"]}, fh)

    class FullProClient:
        def __init__(self, _ctx):
            self.cross_page_stored = ""

        def get(self, url, **kw):
            hdrs = kw.get("headers") or {}
            ck = hdrs.get("Cookie", "")
            if "ar7k9z" in ck and "/home" in url:
                return _resp(200, f"<html>Cookie: {ck}</html>", {"content-type": "text/html"})
            if "/home" in url:
                if "secret_debug=" in url:
                    if "ar7k9z_m" in url:
                        val = [v for k, v in __import__("urllib.parse").parse.parse_qsl(__import__("urllib.parse").parse.urlparse(url).query) if k == "secret_debug"][0]
                        return _resp(200, f"<html>Debug: {val}</html>", {"content-type": "text/html"})
                    return _resp(200, '<html>Debug: ar7k9z\'"<></html>', {"content-type": "text/html"})
                return _resp(
                    200, "<html>home</html>",
                    {"content-type": "text/html", "content-security-policy": "script-src 'nonce-FIXED12345'"},
                )
            if "/comments" in url:
                return _resp(200, f"<html>{self.cross_page_stored}</html>", {"content-type": "text/html"})
            if "/sanitized" in url:
                if "<svg><style>" in url or "%3Csvg%3E%3Cstyle%3E" in url:
                    # Simulates mXSS re-serialization where </style> leaked <ar-probe> outside <style>
                    return _resp(200, '<html>ar7k9z<style></style><ar-probe data-ar="1">z9k7</html>', {"content-type": "text/html"})
                if "ar-probe" in url:
                    return _resp(200, "<html>ar7k9z&lt;ar-probe&gt;</html>", {"content-type": "text/html"})
                return _resp(200, "<html>ar7k9z'\"<></html>", {"content-type": "text/html"})
            return _resp(200, "<html>ok</html>", {"content-type": "text/html"})

        def post(self, url, **kw):
            body = (kw.get("content") or b"").decode()
            if "/api/comments" in url and "ar7k9z" in body:
                self.cross_page_stored = "<p>ar7k9z'\"<></p>"
                return _resp(200, '{"saved":true}', {"content-type": "application/json"})
            if "/upload" in url and "ar7k9z" in body:
                return _resp(200, "<html>Saved file: ar7k9z'\"<>.txt</html>", {"content-type": "text/html"})
            return _resp(200, "ok", {"content-type": "application/json"})

        def close(self):
            pass

    monkeypatch.setattr(xmod, "SafeClient", FullProClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/home", "127.0.0.1", "/home",
                       req_headers={"Cookie": "sid=abc; theme=light"}, status=200,
                       resp_headers={"content-type": "text/html"}, resp_body="<html>home</html>"),
            FlowRecord("A", "GET", f"{BASE}/comments", "127.0.0.1", "/comments",
                       status=200, resp_headers={"content-type": "text/html"}, resp_body="<html>comments</html>"),
            FlowRecord("A", "GET", f"{BASE}/sanitized?html=hi", "127.0.0.1", "/sanitized",
                       status=200, resp_headers={"content-type": "text/html"}, resp_body="<html>hi</html>"),
            FlowRecord("A", "POST", f"{BASE}/api/comments", "127.0.0.1", "/api/comments",
                       req_headers={"Content-Type": "application/json"},
                       req_body='{"text":"hello"}', status=200),
            FlowRecord("A", "POST", f"{BASE}/upload", "127.0.0.1", "/upload",
                       req_headers={"Content-Type": "multipart/form-data; boundary=---b"},
                       req_body='-----b\r\nContent-Disposition: form-data; name="file"; filename="a.txt"\r\n\r\nhi',
                       status=200),
        ],
        "B": [],
    })
    findings = xss.run(_ci(ctx, store, {"detector_fn": "active"}))
    fids = {f.id for f in findings}
    assert "xss_reflected" in fids
    assert any(f.id == "xss_reflected" and f.evidence.get("surface") == "mining" and f.evidence.get("param") == "secret_debug" for f in findings)
    assert "xss_cookie_reflected" in fids
    assert "xss_filename_reflected" in fids
    assert "xss_stored_active" in fids
    assert "xss_csp_static_nonce" in fids
    assert "xss_sanitizer_differential" in fids


def test_active_pure_dom_fragment_and_postmessage_via_browser_verify(ctx, monkeypatch):
    from checks.detectors import xss
    import checks.detectors.xss as xmod
    from agent import browser as bmod

    class NoReflectClient:
        def __init__(self, _ctx):
            pass
        def get(self, url, **kw):
            return _resp(200, "<html><div id='out'></div></html>", {"content-type": "text/html"})
        def close(self):
            pass

    class FakeDomPage:
        def __init__(self):
            self.url = f"{BASE}/spa"
            self.eval_calls = 0

        def add_init_script(self, _s):
            pass

        def on(self, _ev, _cb):
            pass

        def remove_listener(self, _ev, _cb):
            pass

        def goto(self, u, **_kw):
            self.url = u

        def evaluate(self, js, _arg):
            self.eval_calls += 1
            if "window.postMessage" in js:
                return None
            return {
                "inert_tag_parsed": True,
                "canary_in_dom": True,
                "mutated_nodes": 1,
                "mutated_attrs": 1,
                "trusted_types_active": False,
            }

    monkeypatch.setattr(xmod, "SafeClient", NoReflectClient)
    monkeypatch.setattr(bmod, "_HAVE", True)
    fake_page = FakeDomPage()
    orig_init = bmod.BrowserVerify.__init__

    def _fake_init(self, _ctx, proxy_port=None):
        orig_init(self, _ctx, proxy_port=proxy_port)
        self._page = fake_page

    monkeypatch.setattr(bmod.BrowserVerify, "__init__", _fake_init)

    store = FakeStore({
        "A": [FlowRecord("A", "GET", f"{BASE}/spa", "127.0.0.1", "/spa",
                         status=200, resp_headers={"content-type": "text/html"}, resp_body="<html>spa</html>")],
        "B": [],
    })
    findings = xss.run(_ci(ctx, store, {"detector_fn": "active", "surfaces": ["dom_active"], "verify_browser": True}))
    fids = {f.id for f in findings}
    assert "xss_dom_fragment_confirmed" in fids
    assert "xss_dom_postmessage_confirmed" in fids


def test_cli_only_flag_and_agent_profile_xss_wiring(ctx):
    import main as cli_main
    from capture.synthetic import FlowRecorder
    from agent.core import PentestAgent
    from agent.planner import build_target_profile

    rec = FlowRecorder(ctx.run_dir)
    rec.record("A", "POST", f"{BASE}/search?q=%3Cimg%3E", req_body="q=hi", status=200,
               resp_headers={"Content-Type": "text/html"}, resp_body="<html ng-app><img></html>")
    with open(os.path.join(ctx.run_dir, "js_analysis.json"), "w") as fh:
        json.dump({"frameworks": ["angularjs"], "dom_sinks": [{"sink": ".innerHTML="}]}, fh)

    prof = build_target_profile(ctx)
    assert prof["has_html"] is True
    assert prof["has_post_flows"] is True
    assert prof["has_dom_sinks"] is True
    assert "angularjs" in prof["frameworks"]

    ag = PentestAgent(ctx, base_url=BASE, interactive=False, self_improve=False)
    sig = ag._target_sig()
    assert "html" in sig and "dom" in sig and "angularjs" in sig

    assert cli_main._parse_only(SimpleNamespace(only="xss, cors")) == {"xss", "cors"}
    assert cli_main._parse_only(SimpleNamespace(only=None)) is None


# ----- 8. 2024-2026 Research Vectors: SSR Hydration, Charset, Base-URI, Dangling Markup, Gadgets -----

def test_ssr_hydration_context_and_escaped_unicode_suppression():
    from checks.detectors.xss_context import analyze_xss_defenses, evaluate_best_reflection

    # JSON.stringify escapes quotes but leaves <> unescaped -> </script> breakout risk
    unsafe_next = '<html><script id="__NEXT_DATA__" type="application/json">{"q":"ar7k9z\'\\"<>"}</script></html>'
    d = analyze_xss_defenses({"Content-Type": "text/html; charset=utf-8"}, unsafe_next)
    rctx, _surv, brk, _ = evaluate_best_reflection(unsafe_next, "ar7k9z", "ar7k9z'\"<>", d, content_type="text/html")
    assert rctx.context == "ssr_json_script"
    assert brk.breakout_possible is True

    # Properly escaped \u003c / \u003e suppresses false positive
    safe_next = '<html><script id="__NEXT_DATA__" type="application/json">{"q":"ar7k9z\'\\"\\u003c\\u003e"}</script></html>'
    rctx2, _surv2, brk2, _ = evaluate_best_reflection(safe_next, "ar7k9z", "ar7k9z'\"<>", d, content_type="text/html")
    assert rctx2.context == "ssr_json_script"
    assert brk2.breakout_possible is False


def test_active_ssr_charset_base_uri_and_dangling_markup(ctx, monkeypatch):
    from checks.detectors import xss
    import checks.detectors.xss as xmod

    class ResearchClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            if "/next" in url:
                return _resp(
                    200,
                    '<html><script id="__NEXT_DATA__" type="application/json">{"q":"ar7k9z\'\\"<>"}</script></html>',
                    {"content-type": "text/html; charset=utf-8"},
                )
            if "/nocharset" in url:
                return _resp(
                    200,
                    "<html><body>ar7k9z&#39;&quot;&lt;&gt;</body></html>",
                    {"content-type": "text/html"},
                )
            if "/utf8" in url:
                return _resp(
                    200,
                    "<html><head><meta charset='utf-8'></head><body>ar7k9z&#39;&quot;&lt;&gt;</body></html>",
                    {"content-type": "text/html"},
                )
            if "/basehijack" in url:
                return _resp(
                    200,
                    '<html><head><script src="/app.js"></script></head><body>ar7k9z\'"<></body></html>',
                    {
                        "content-type": "text/html; charset=utf-8",
                        "content-security-policy": "script-src 'nonce-rand123456'",
                    },
                )
            if "/dangle" in url:
                return _resp(
                    200,
                    '<html><body><p>Hi ar7k9z<</p><form><input name="csrf" value="s3cr3t"></form></body></html>',
                    {"content-type": "text/html; charset=utf-8"},
                )
            return _resp(200, "<html>ok</html>", {"content-type": "text/html; charset=utf-8"})

        def close(self):
            pass

    monkeypatch.setattr(xmod, "SafeClient", ResearchClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/next?q=hi", "127.0.0.1", "/next", status=200),
            FlowRecord("A", "GET", f"{BASE}/nocharset?q=hi", "127.0.0.1", "/nocharset", status=200),
            FlowRecord("A", "GET", f"{BASE}/utf8?q=hi", "127.0.0.1", "/utf8", status=200),
            FlowRecord("A", "GET", f"{BASE}/basehijack?q=hi", "127.0.0.1", "/basehijack", status=200),
            FlowRecord("A", "GET", f"{BASE}/dangle?q=hi", "127.0.0.1", "/dangle", status=200),
        ],
        "B": [],
    })
    findings = xss.run(_ci(ctx, store, {"detector_fn": "active", "surfaces": ["query"], "follow_up_probes": False}))
    ep_ids = {(f.endpoint, f.id) for f in findings}
    assert ("/next", "xss_ssr_hydration") in ep_ids
    assert ("/nocharset", "xss_missing_charset_risk") in ep_ids
    assert not any(ep == "/utf8" for ep, _ in ep_ids)
    assert ("/basehijack", "xss_csp_base_uri_hijack") in ep_ids
    assert ("/basehijack", "xss_csp_static_nonce") in ep_ids
    assert ("/dangle", "xss_dangling_markup") in ep_ids


def test_websocket_sse_script_gadgets_bridge_and_rag_training(ctx):
    from recon.js_analyze import analyze_js_text
    from checks.detectors import xss
    from bridge.analyzer import analyze as bridge_analyze
    from learning import methodology_rag as mr
    from agent.strategy import Strategy
    from learning.memory import Memory

    js = """
    const sse = new EventSource('/stream');
    sse.onmessage = (e) => { document.getElementById('feed').innerHTML = e.data; };
    const el = document.getElementById('card');
    document.getElementById('out').innerHTML = el.dataset.tpl;
    const clean = DOMPurify.sanitize(el.innerHTML, { ADD_TAGS: ['iframe'] });
    """
    res = analyze_js_text(js, url=f"{BASE}/stream.js")
    assert any("EventSource" in s.get("sources", []) for s in res["dom_sinks"])
    assert len(res["script_gadgets"]) >= 2

    with open(os.path.join(ctx.run_dir, "js_analysis.json"), "w") as fh:
        json.dump(res, fh)
    dom_findings = xss.run(_ci(ctx, FakeStore({"A": [], "B": []}), {"detector_fn": "dom_static"}))
    fids = {f.id for f in dom_findings}
    assert {"xss_dom_sink_js", "xss_script_gadget_js"} <= fids

    snap_findings = bridge_analyze({
        "url": f"{BASE}/app",
        "meta_csp": ["script-src 'self'"],
        "inline_scripts": "const x = node.dataset.raw; box.innerHTML = x;",
        "dom_sample": '<html><script src="/bundle.js"></script><script id="__NEXT_DATA__" type="application/json">{"a":"<img"}</script></html>',
    })
    snap_ids = {f.id for f in snap_findings}
    assert {"dom_xss_script_gadget", "dom_xss_base_uri_risk", "dom_xss_ssr_hydration"} <= snap_ids

    rules = mr.rules_for("xss")
    assert len(rules) >= 6
    strat = Strategy(memory=Memory(path=os.path.join(ctx.run_dir, "mem.jsonl")), llm=None)
    dec = strat.next_methods("xss", target_sig="react,js,dom", attempt_round=0)
    assert "ssr_hydration_json_breakout" in dec.methods
    assert "websocket_sse_markdown_sink_audit" in dec.methods
    assert len(dec.methods) == len(set(dec.methods))
