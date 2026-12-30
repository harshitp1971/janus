#!/usr/bin/env python3
"""Seed capture traffic for labs/grandmaster_lab without mitmproxy."""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from capture.synthetic import FlowRecorder
from core.config import build_context
from core.http import SafeClient


def seed(run_dir: str, base_url: str = "http://127.0.0.1:5002", fast: bool = False) -> None:
    from core.ratelimit import RateLimiter
    ctx = build_context(run_dir=run_dir)
    if fast:
        ctx.ratelimit = RateLimiter(rps=500.0, max_retries=0, backoff=0.0)
    rec = FlowRecorder(ctx.run_dir)
    client = SafeClient(ctx)
    hdr_bearer = {"Authorization": "Bearer static-session-ref"}

    try:
        for method, path, headers, body in (
            ("GET", "/items?id=1", hdr_bearer, ""),
            ("GET", "/render?tpl=hello", hdr_bearer, ""),
            ("GET", "/download?file=readme.txt", hdr_bearer, ""),
            ("POST", "/api/xml", {"Content-Type": "application/xml", **hdr_bearer}, "<ping>ok</ping>"),
            ("GET", "/ws", {"Upgrade": "websocket", "Connection": "Upgrade"}, ""),
            ("POST", "/api/prefs", {"Content-Type": "application/json", **hdr_bearer}, '{"theme":"light"}'),
            ("POST", "/api/checkout", {"Content-Type": "application/json", **hdr_bearer}, '{"item":"pro","quantity":2}'),
            ("GET", "/state?data=rO0ABXNyAApTdGF0ZURlbW8=", hdr_bearer, ""),
            ("POST", "/auth/login", {"Content-Type": "application/json"}, json.dumps({"email": "alice@example.com", "password": "alice123"})),
            ("POST", "/forgot", {"Content-Type": "application/json"}, json.dumps({"email": "alice@example.com"})),
        ):
            r = client.request(method, f"{base_url}{path}", headers=headers, content=body.encode() if body else None, reason=f"seed:{path}")
            if r is not None:
                rec.record_response("A", method, f"{base_url}{path}", headers, body, r)
    finally:
        client.close()

