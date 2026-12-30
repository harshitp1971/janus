"""Tests for non-destructive HTTP/2 SETTINGS posture inspection, h2c passive audit, and playbook sync."""
from __future__ import annotations

import struct
from types import SimpleNamespace

from checks.base import CheckInput
from core.models import FlowRecord
from parser.identity import learn
from parser.oauth_flow import parse as parse_oauth
from tests.conftest import BASE, FakeStore


def _ci(ctx, store, sig=None):
    return CheckInput(
        ctx=ctx,
        store=store,
        oauth_a=parse_oauth(store, "A"),
        oauth_b=parse_oauth(store, "B"),
        identities=learn(store),
        endpoints=[],
        signature=sig or {},
        base_url="https://app.example.test/",
    )


def _encode_settings_frame(entries: list[tuple[int, int]], flags: int = 0) -> bytes:
    payload = b"".join(struct.pack("!HI", sid, sval) for sid, sval in entries)
    header = len(payload).to_bytes(3, "big") + bytes([0x04, flags]) + b"\x00\x00\x00\x00"
    return header + payload


def test_parse_http2_settings_frame_skips_ack_and_decodes_rfc9113():
    from checks.detectors.request_smuggling import parse_http2_settings_frame

    ack_frame = _encode_settings_frame([], flags=0x01)
    srv_settings = _encode_settings_frame([
        (1, 4096),    # HEADER_TABLE_SIZE
        (3, 128),     # MAX_CONCURRENT_STREAMS
        (4, 65535),   # INITIAL_WINDOW_SIZE
        (6, 16384),   # MAX_HEADER_LIST_SIZE
    ])
    parsed = parse_http2_settings_frame(ack_frame + srv_settings)
    assert parsed == {
        "header_table_size": 4096,
        "max_concurrent_streams": 128,
        "initial_window_size": 65535,
        "max_header_list_size": 16384,
    }


def test_http2_passive_h2c_and_active_settings_posture_hardening(ctx, monkeypatch):
    from agent import cli_expert, strategy
    from checks.detectors import request_smuggling as rsmod

    # 1) Passive h2c upgrade detection
    store_p = FakeStore({
        "A": [FlowRecord(
            "A", "GET", f"{BASE}/ws-h2c", "127.0.0.1", "/ws-h2c",
            req_headers={"Connection": "Upgrade, HTTP2-Settings", "Upgrade": "h2c"},
            status=101,
            resp_headers={"Upgrade": "h2c"},
        )],
        "B": [],
    })
    passive_hits = rsmod.run(_ci(ctx, store_p, {"detector_fn": "passive"}))
    assert any(f.id == "http2_h2c_upgrade_surface" for f in passive_hits)

    # 2) Active unbounded SETTINGS posture check (without real network/floods)
    ctx.scope = SimpleNamespace(allowed=lambda _u: True)
    monkeypatch.setattr(rsmod.socket, "create_connection", lambda *_a, **_k: SimpleNamespace(close=lambda: None))
    monkeypatch.setattr(rsmod, "probe_cl_te_differential", lambda *_a, **_k: None)
    monkeypatch.setattr(
        rsmod,
        "inspect_http2_settings_posture",
        lambda *_a, **_k: {"alpn": "h2", "settings": {"max_concurrent_streams": 5000}},
    )
    active_unbounded = rsmod.run(_ci(ctx, FakeStore({"A": [], "B": []}), {"detector_fn": "active"}))
    ids_unbounded = {f.id for f in active_unbounded}
    assert "http2_unbounded_concurrent_streams" in ids_unbounded
    assert "http2_unbounded_header_list_size" in ids_unbounded

    # 3) Properly bounded server SETTINGS emits zero false positives
    monkeypatch.setattr(
        rsmod,
        "inspect_http2_settings_posture",
        lambda *_a, **_k: {
            "alpn": "h2",
            "settings": {"max_concurrent_streams": 100, "max_header_list_size": 16384},
        },
    )
    active_bounded = rsmod.run(_ci(ctx, FakeStore({"A": [], "B": []}), {"detector_fn": "active"}))
    assert "http2_unbounded_concurrent_streams" not in {f.id for f in active_bounded}
    assert "http2_unbounded_header_list_size" not in {f.id for f in active_bounded}

    # 4) CLI Expert read-only commands & Strategy ladder sync
    h2_cmds = cli_expert.build_http2_posture_commands("https://target.example/")
    assert {"curl_http2_headers", "curl_h2c_upgrade_check", "openssl_alpn_h2"} <= set(h2_cmds.keys())
    assert "http2_settings_and_alpn_posture_audit" in strategy.METHOD_LADDER["http-smuggling"]

