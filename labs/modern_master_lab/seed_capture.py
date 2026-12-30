#!/usr/bin/env python3
"""Seed capture traffic for labs/modern_master_lab without mitmproxy."""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from capture.synthetic import FlowRecorder
from core.config import build_context
from core.http import SafeClient


def seed(run_dir: str, base_url: str = "http://127.0.0.1:5003", fast: bool = False) -> None:
    from core.ratelimit import RateLimiter
    ctx = build_context(run_dir=run_dir)
    if fast:
        ctx.ratelimit = RateLimiter(rps=500.0, max_retries=0, backoff=0.0)
    rec = FlowRecorder(ctx.run_dir)
    client = SafeClient(ctx)
    hdr_a = {"Authorization": "Bearer tok_a"}
    hdr_b = {"Authorization": "Bearer tok_b"}

    try:
        for method, path, headers, body in (
            ("GET", "/spa?id=101", hdr_a, ""),
            ("GET", "/api/v1/token", {"X-Auth-Token": "tok_alice_secret"}, ""),
            ("GET", "/redir?next=/home", hdr_a, ""),
            ("GET", "/diag?host=localhost", hdr_a, ""),
            ("POST", "/api/submit", {"Content-Type": "application/json", **hdr_a}, '{"item":"widget"}'),
            ("POST", "/cart/checkout", {"Content-Type": "application/json", **hdr_a}, '{"amount":10}'),
            ("PATCH", "/api/profile", {"Content-Type": "application/json", **hdr_a}, '{"name":"alice"}'),
            ("GET", "/admin/audit", hdr_a, ""),
            ("POST", "/app/dashboard", {"Content-Type": "application/json", "Next-Action": "act_123", **hdr_a}, '{"view":"all"}'),
            ("POST", "/api/chat", {"Content-Type": "application/json", **hdr_a}, '{"prompt":"hello"}'),
            ("POST", "/graphql", {"Content-Type": "application/json", **hdr_a}, '{"query":"{__typename}"}'),
        ):
            r = client.request(method, f"{base_url}{path}", headers=headers, content=body.encode() if body else None, reason=f"seed:{path}")
            if r is not None:
                rec.record_response("A", method, f"{base_url}{path}", headers, body, r)

        # User B baseline traffic for A/B identity learning
        r_b = client.request("GET", f"{base_url}/admin/audit", headers=hdr_b, reason="seed_b:/admin/audit")
        if r_b is not None:
            rec.record_response("B", "GET", f"{base_url}/admin/audit", hdr_b, "", r_b)
    finally:
        client.close()

