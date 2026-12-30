"""Deep Host Header Attack methodology tests: forwarding matrix, RFC 7239 chained,
dangling markup breakout, cache-keyed confirmation, internal vhost override + negative control,
passive mode, and live TCP socket duplicate-Host / absolute-URI / keep-alive connection-state probes.
"""
from __future__ import annotations

import socketserver
import threading
from types import SimpleNamespace

from checks.base import CheckInput
from core.models import FlowRecord
from tests.conftest import BASE, FakeStore


def _resp(status: int, text: str = "", headers: dict | None = None):
    return SimpleNamespace(status_code=status, text=text, headers=headers or {})


def _ci(ctx, store, sig=None, base_url=BASE):
    from parser.identity import learn
    from parser.oauth_flow import parse as parse_oauth
    return CheckInput(
        ctx=ctx, store=store,
        oauth_a=parse_oauth(store, "A"), oauth_b=parse_oauth(store, "B"),
        identities=learn(store), endpoints=[], signature=sig or {}, base_url=base_url,
    )


def test_host_header_passive_forwarding_and_dangling_markup_cache_poison(ctx, monkeypatch):
    from checks.detectors import host_header as hhmod

    # 1) Passive check catches True-Client-Host reflected in response body
    store_pass = FakeStore({
        "A": [FlowRecord(
            "A", "GET", f"{BASE}/home", "127.0.0.1", "/home",
            req_headers={"True-Client-Host": "evil.captured.example"},
            status=200,
            resp_body='<link rel="canonical" href="https://evil.captured.example/home">',
        )],
        "B": [],
    })
    pass_hits = hhmod.run(_ci(ctx, store_pass, {"id": "host_header_passive", "detector_fn": "passive"}))
    assert any(h.id == "host_header_reflection" and h.evidence["header"] == "true-client-host" for h in pass_hits)

    # 2) Active dangling markup breakout + cacheable persistence confirmation
    poisoned_cache: dict[str, str] = {}

    class FakeDMClient:
        def __init__(self, _c):
            pass

        def get(self, url, **kw):
            hdrs = kw.get("headers") or {}
            t_host = hdrs.get("True-Client-Host") or hdrs.get("X-Forwarded-Host") or ""
            if "ar_hcb=77" in url:
                if t_host:
                    poisoned_cache["body"] = f'<a href="https://{t_host}/x">'
                return _resp(200, poisoned_cache.get("body", '<a href="https://127.0.0.1/x">'), {"Cache-Control": "public, max-age=60"})
            if t_host:
                return _resp(200, f'<a href="https://{t_host}/x">', {"Cache-Control": "public, max-age=60"})
            return _resp(200, '<a href="https://127.0.0.1/x">', {"Cache-Control": "public, max-age=60"})

        def close(self):
            pass

    monkeypatch.setattr(hhmod, "SafeClient", FakeDMClient)
    store_act = FakeStore({"A": [FlowRecord("A", "GET", f"{BASE}/home", "127.0.0.1", "/home", status=200)], "B": []})
    act_hits = hhmod.run(_ci(ctx, store_act, {"id": "host_header"}))
    refl = next(h for h in act_hits if h.id == "host_header_reflection")
    assert refl.evidence["cached_poison_confirmed"] is True
    assert any(h.id == "host_header_dangling_markup_xss" for h in act_hits)


def test_host_header_internal_vhost_routing_and_control_suppression(ctx, monkeypatch):
    from checks.detectors import host_header as hhmod

    # 1) Server grants access ONLY when Host == localhost (and blocks bogus vhost control)
    monkeypatch.setattr(hhmod, "SafeClient", lambda _c: SimpleNamespace(
        get=lambda u, **kw: _resp(200, "Internal Admin Console " + ("X" * 120))
        if (kw.get("headers") or {}).get("Host") == "localhost"
        else _resp(403, "Forbidden"),
        close=lambda: None,
    ))
    store = FakeStore({"A": [FlowRecord("A", "GET", f"{BASE}/panel", "127.0.0.1", "/panel", status=403)], "B": []})
    hits = hhmod.run(_ci(ctx, store, {"id": "host_header"}))
    assert any(h.id == "host_header_internal_vhost_bypass" and h.evidence["vhost"] == "localhost" for h in hits)

    # 2) Catch-all vhost returns identical 200 even on bogus vhost -> NO false positive!
    monkeypatch.setattr(hhmod, "SafeClient", lambda _c: SimpleNamespace(
        get=lambda u, **kw: _resp(200, "Default Catch-All Page " + ("Y" * 120)),
        close=lambda: None,
    ))
    hits_fp = hhmod.run(_ci(ctx, store, {"id": "host_header"}))
    assert not any(h.id == "host_header_internal_vhost_bypass" for h in hits_fp)


def test_raw_http1_ambiguous_host_duplicate_abs_and_connection_state(monkeypatch):
    import socket
    from checks.detectors import host_header as hhmod
    from agent import cli_expert
    from learning.methodology_rag import PlaybookLibrary

    def _handle_pair_conn(srv_sock: socket.socket):
        rfile = srv_sock.makefile("rb")
        wfile = srv_sock.makefile("wb")
        req_idx = 0
        try:
            while True:
                first_line = rfile.readline(4096)
                if not first_line:
                    break
                req_line = first_line.decode("ascii", "replace").strip()
                hosts: list[str] = []
                conn = "close"
                while True:
                    line = rfile.readline(4096)
                    if not line or line in (b"\r\n", b"\n"):
                        break
                    s = line.decode("ascii", "replace").strip()
                    if s.lower().startswith("host:"):
                        hosts.append(s.split(":", 1)[1].strip())
                    elif s.lower().startswith("connection:"):
                        conn = s.split(":", 1)[1].strip().lower()

                req_idx += 1
                chosen = hosts[-1] if hosts else "unknown"
                if "://" in req_line:
                    parts = req_line.split(" ")
                    if len(parts) >= 2:
                        chosen = parts[1].split("://", 1)[1].split("/", 1)[0]
                elif req_idx == 1 and conn == "keep-alive":
                    chosen = hosts[0]

                body = f"resolved_host={chosen}".encode()
                resp = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/plain\r\n"
                    + f"Content-Length: {len(body)}\r\n\r\n".encode()
                    + body
                )
                wfile.write(resp)
                wfile.flush()
                if conn == "close":
                    break
        except Exception:
            pass
        finally:
            for obj in (rfile, wfile, srv_sock):
                try:
                    obj.close()
                except Exception:
                    pass

    threads: list[threading.Thread] = []

    def _fake_create_conn(addr, timeout=None):
        c_sock, s_sock = socket.socketpair()
        t = threading.Thread(target=_handle_pair_conn, args=(s_sock,), daemon=True)
        t.start()
        threads.append(t)
        return c_sock

    monkeypatch.setattr(hhmod.socket, "create_connection", _fake_create_conn)
    wire_hits = hhmod.probe_ambiguous_raw_host("http://127.0.0.1:5000/portal")
    for t in threads:
        t.join(timeout=1.0)

    techs = {h["technique"] for h in wire_hits}
    assert {"duplicate_host_second", "absolute_url_request_line", "connection_state_keepalive_desync"}.issubset(techs)

    cmds = cli_expert.build_host_header_commands(f"{BASE}/forgot")
    assert {"curl_dup_host", "curl_abs_url_line", "curl_internal_vhost", "curl_forwarded_rfc7239"}.issubset(set(cmds.keys()))
    assert "host-header-injection" in PlaybookLibrary().classes()
