"""Regression tests for HackTricks 0d 0a CRLF Injection upgrades & cross-layer wiring."""
from __future__ import annotations

from types import SimpleNamespace
from urllib.parse import urlparse

from checks.base import CheckInput
from core.models import Finding, FlowRecord, Severity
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


def test_crlf_unicode_bypass_sinks_path_split_and_fp_control(ctx, monkeypatch):
    from checks.detectors import crlf

    class DeepCrlfClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            u = url.lower()
            p = urlparse(url)
            q = p.query.lower()

            # Endpoint 1: Unicode %E5%98%8D%E5%98%8A bypass -> custom header + Set-Cookie + Location
            if p.path == "/u_redir":
                if "%e5%98%8d%e5%98%8ax-janus-crlf" in q:
                    return _resp(302, "ok", {"Location": "/home", "X-Janus-CRLF": "ar7k9z_crlf"})
                if "%e5%98%8d%e5%98%8aset-cookie" in q:
                    return _resp(302, "ok", {"Location": "/home", "Set-Cookie": "ar7k9z_ck=1; Path=/"})
                if "%e5%98%8d%e5%98%8alocation" in q:
                    return _resp(302, "ok", {"Location": "https://evil.ar7k9z.example/crlf"})
                return _resp(302, "ok", {"Location": "/home"})

            # Endpoint 2: Fragment `%23%0d%0a` filter bypass -> Location hijack
            if p.path == "/frag":
                if "%23%0d%0ax-janus-crlf" in q:
                    return _resp(200, "ok", {"X-Janus-CRLF": "ar7k9z_crlf"})
                if "%23%0d%0alocation" in q:
                    return _resp(302, "ok", {"Location": "https://evil.ar7k9z.example/crlf"})
                return _resp(200, "ok")

            # Endpoint 3: Allowlisted header name (X-Janus-CRLF dropped, direct Set-Cookie works!)
            if p.path == "/cookie_only":
                if "%0d%0aset-cookie" in q:
                    return _resp(200, "ok", {"Set-Cookie": "ar7k9z_ck=1; Path=/"})
                return _resp(200, "ok")

            # Endpoint 4: Path-level CRLF + double-CRLF path response splitting
            if "/path_split" in p.path.lower():
                if "%0d%0a%0d%0aar7k9z_split_body" in u:
                    return _resp(200, "HTTP body\r\nar7k9z_split_body", {"X-Janus-CRLF": "ar7k9z_crlf"})
                if "%e5%98%8ax-janus-crlf" in u or "%0d%0ax-janus-crlf" in u:
                    return _resp(200, "ok", {"X-Janus-CRLF": "ar7k9z_crlf"})
                return _resp(200, "ok")

            # Endpoint 5: Negative control FP trap — hardcoded Set-Cookie & X-Janus-CRLF on clean req
            if p.path == "/static_all":
                return _resp(200, "ar7k9z_split_body", {
                    "X-Janus-CRLF": "ar7k9z_crlf",
                    "Set-Cookie": "ar7k9z_ck=1; Path=/",
                    "Location": "https://evil.ar7k9z.example/crlf",
                })
            return _resp(200, "ok")

        def close(self):
            pass

    monkeypatch.setattr(crlf, "SafeClient", DeepCrlfClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/u_redir?next=/home", "127.0.0.1", "/u_redir", status=302),
            FlowRecord("A", "GET", f"{BASE}/frag?lang=en", "127.0.0.1", "/frag", status=200),
            FlowRecord("A", "GET", f"{BASE}/cookie_only?lang=en", "127.0.0.1", "/cookie_only", status=200),
            FlowRecord("A", "GET", f"{BASE}/path_split", "127.0.0.1", "/path_split", status=200),
            FlowRecord("A", "GET", f"{BASE}/static_all?next=1", "127.0.0.1", "/static_all", status=200),
        ],
        "B": [],
    })
    out = crlf.run(_ci(ctx, store, {"detector_fn": "active", "active": True}))
    by_ep = {(f.endpoint, f.id): f for f in out}

    assert ("/u_redir", "crlf_header_injection_confirmed") in by_ep
    assert by_ep[("/u_redir", "crlf_header_injection_confirmed")].evidence["variant"] == "unicode_crlf_ordered"
    assert ("/u_redir", "crlf_set_cookie_injection") in by_ep
    assert by_ep[("/u_redir", "crlf_set_cookie_injection")].severity == Severity.CRITICAL.value
    assert ("/u_redir", "crlf_location_injection") in by_ep
    assert ("/frag", "crlf_location_injection") in by_ep
    assert ("/cookie_only", "crlf_set_cookie_injection") in by_ep
    assert ("/path_split", "crlf_path_header_injection") in by_ep
    assert ("/path_split", "crlf_response_splitting_confirmed") in by_ep
    assert not any(f.endpoint == "/static_all" for f in out)


def test_crlf_post_form_safe_and_request_header_injection(ctx, monkeypatch):
    from checks.detectors import crlf

    called_urls: list[str] = []

    class FormHeaderClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            called_urls.append(url)
            hdrs = {k.lower(): v for k, v in (kw.get("headers") or {}).items()}
            ref = hdrs.get("referer", "").lower()
            if "%0d%0ax-janus-crlf" in ref and "/hdr_ep" in url:
                return _resp(302, "", {"X-Janus-CRLF": "ar7k9z_crlf"})
            if "%0d%0alocation" in ref and "/hdr_ep" in url:
                return _resp(302, "", {"Location": "https://evil.ar7k9z.example/crlf"})
            return _resp(200, "ok")

        def post(self, url, **kw):
            called_urls.append(url)
            body = str(kw.get("data") or "").lower()
            if "/submit" in url and "%0d%0ax-janus-crlf" in body:
                return _resp(200, "ok", {"X-Janus-CRLF": "ar7k9z_crlf"})
            if "/submit" in url and "%0d%0aset-cookie" in body:
                return _resp(200, "ok", {"Set-Cookie": "ar7k9z_ck=1; Path=/"})
            return _resp(200, "ok")

        def close(self):
            pass

    monkeypatch.setattr(crlf, "SafeClient", FormHeaderClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/hdr_ep", "127.0.0.1", "/hdr_ep", status=302),
            FlowRecord(
                "A", "POST", f"{BASE}/submit", "127.0.0.1", "/submit",
                req_headers={"Content-Type": "application/x-www-form-urlencoded"},
                req_body="theme=dark&next=/app",
                status=200,
            ),
            FlowRecord(
                "A", "POST", f"{BASE}/account/delete", "127.0.0.1", "/account/delete",
                req_headers={"Content-Type": "application/x-www-form-urlencoded"},
                req_body="confirm=yes",
                status=200,
            ),
        ],
        "B": [],
    })
    out = crlf.run(_ci(ctx, store, {"detector_fn": "active", "active": True}))
    by_ep = {(f.endpoint, f.id): f for f in out}

    assert ("/hdr_ep", "crlf_header_injection_confirmed") in by_ep
    assert by_ep[("/hdr_ep", "crlf_header_injection_confirmed")].evidence["surface"] == "header"
    assert ("/hdr_ep", "crlf_location_injection") in by_ep
    assert ("/submit", "crlf_header_injection_confirmed") in by_ep
    assert by_ep[("/submit", "crlf_header_injection_confirmed")].evidence["surface"] == "form"
    assert ("/submit", "crlf_set_cookie_injection") in by_ep
    assert not any("/account/delete" in u for u in called_urls)


def test_crlf_passive_reflection_multiline_and_cross_wiring(ctx):
    from checks.detectors import crlf
    from checks.correlator import correlate_findings
    from checks.postprocess import postprocess_findings
    from agent.strategy import Strategy, METHOD_LADDER, METHOD_PROBE_MAP
    from agent.deep_thinker import _compile_lens_hypotheses, cross_pollinate_hypotheses
    from agent.cli_expert import build_crlf_commands

    store = FakeStore({
        "A": [
            FlowRecord(
                "A", "GET",
                f"{BASE}/go?url=/ok%0d%0aX-Inj-Passive:%20ar_pass_77",
                "127.0.0.1", "/go?url=/ok%0d%0aX-Inj-Passive:%20ar_pass_77",
                status=302,
                resp_headers={"Location": "/ok", "X-Inj-Passive": "ar_pass_77"},
            ),
            FlowRecord(
                "A", "GET", f"{BASE}/multi", "127.0.0.1", "/multi",
                status=200,
                resp_headers={"X-Custom": "safe\r\nX-Injected: evil"},
            ),
            FlowRecord(
                "A", "GET", f"{BASE}/err", "127.0.0.1", "/err",
                status=500,
                resp_body="TypeError: Invalid character in header content",
            ),
        ],
        "B": [],
    })
    passive = crlf.run(_ci(ctx, store, {"detector_fn": "passive"}))
    pids = {f.id for f in passive}
    assert {"crlf_passive_header_reflection", "crlf_passive_multiline_header", "crlf_header_error_leak"} <= pids

    # Postprocess verdict & sink-specific PoC steps
    f_ck = Finding(
        id="crlf_set_cookie_injection",
        title="CRLF Set-Cookie",
        category="crlf-injection",
        severity="critical",
        confidence="high",
        endpoint="/redir",
        evidence={"injected_header": "Set-Cookie", "probe_url": f"{BASE}/redir?next=1%0d%0aSet-Cookie:%20ar7k9z_ck=1"},
    )
    f_ssrf = Finding(
        id="ssrf_oob_confirmed",
        title="SSRF OOB",
        category="ssrf",
        severity="high",
        confidence="high",
        endpoint="/fetch",
        evidence={"oob_url": "http://127.0.0.1/cb", "hits": 1},
    )
    processed = postprocess_findings([f_ck, f_ssrf], correlate=True)
    proc_ids = {f.id for f in processed}
    assert "chain_crlf_session_cache_escalation" in proc_ids
    assert "chain_ssrf_crlf_protocol_smuggling" in proc_ids
    ck_proc = next(f for f in processed if f.id == "crlf_set_cookie_injection")
    assert ck_proc.evidence["verdict"] == "confirmed"
    assert any("Set-Cookie: ar7k9z_ck=1" in step for step in (ck_proc.evidence.get("repro_steps_curl") or []))

    # Strategy + DeepThinker + CLI Expert wiring
    assert "crlf_set_cookie_session_fixation" in METHOD_LADDER["crlf-injection"]
    assert "crlf_set_cookie_session_fixation" in METHOD_PROBE_MAP
    assert any(c == "crlf-injection" for c, _ in Strategy().generate_mixed_methods({"ssrf"}))

    flows = [FlowRecord("A", "GET", f"{BASE}/redir?next=/home", "127.0.0.1", "/redir", status=302)]
    lenses = _compile_lens_hypotheses(flows, already_found_cats=set())
    mixes = cross_pollinate_hypotheses(flows, existing_findings=[f_ck])
    assert any(cat == "crlf-injection" for _lens, cat, _hyp, _spec in lenses)
    assert any(name.startswith("cross_mix:crlf_") for name, _cat, _hyp, _spec in mixes)

    cmds = build_crlf_commands(f"{BASE}/redir", param="next")
    assert {"curl_crlf_unicode_downcast", "curl_crlf_set_cookie", "curl_crlf_location", "curl_crlf_response_split"} <= set(cmds)

