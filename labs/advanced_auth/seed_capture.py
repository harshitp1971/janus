#!/usr/bin/env python3
"""Seed a full-flow capture for labs/advanced_auth without mitmproxy."""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from capture.synthetic import FlowRecorder
from core.config import build_context
from core.http import SafeClient
from labs.advanced_auth.app import make_hs256


def seed(run_dir: str, base_url: str = "http://127.0.0.1:5001", fast: bool = False) -> None:
    from core.ratelimit import RateLimiter
    ctx = build_context(run_dir=run_dir)
    if fast:
        ctx.ratelimit = RateLimiter(rps=500.0, max_retries=0, backoff=0.0)
    rec = FlowRecorder(ctx.run_dir)
    client = SafeClient(ctx)
    tok_a = make_hs256("1", "alice@example.com")
    tok_b = make_hs256("2", "bob@example.com")
    try:
        for user, uname, pw, tok, ck in (
            ("A", "alice", "alice123", tok_a, "sid=sessA"),
            ("B", "bob", "bob123", tok_b, "sid=sessB"),
        ):
            hdr_auth = {"Authorization": f"Bearer {tok}"}
            # 1) Login POST (JSON)
            login_body = json.dumps({"username": uname, "password": pw})
            r = client.post(f"{base_url}/api/login", headers={"Content-Type": "application/json"},
                            content=login_body.encode(), reason="seed login")
            if r is not None:
                rec.record_response(user, "POST", f"{base_url}/api/login",
                                    {"Content-Type": "application/json"}, login_body, r)
            # 2) JWT endpoint
            r = client.get(f"{base_url}/api/me", headers=hdr_auth, reason="seed me")
            if r is not None:
                rec.record_response(user, "GET", f"{base_url}/api/me", hdr_auth, "", r)
            # 3) Profile (CORS + BOPLA)
            r = client.get(f"{base_url}/api/profile", headers=hdr_auth, reason="seed profile")
            if r is not None:
                rec.record_response(user, "GET", f"{base_url}/api/profile", hdr_auth, "", r)
            # 4) 403 admin route
            r = client.get(f"{base_url}/admin", headers=hdr_auth, reason="seed admin")
            if r is not None:
                rec.record_response(user, "GET", f"{base_url}/admin", hdr_auth, "", r)
            # 5) Open redirect
            r = client.get(f"{base_url}/redirect?next=/dashboard", headers=hdr_auth, reason="seed redirect")
            if r is not None:
                rec.record_response(user, "GET", f"{base_url}/redirect?next=/dashboard", hdr_auth, "", r)
            # 6) Search (XSS)
            r = client.get(f"{base_url}/search?q=hello", headers=hdr_auth, reason="seed search")
            if r is not None:
                rec.record_response(user, "GET", f"{base_url}/search?q=hello", hdr_auth, "", r)
            # 7) Cookie POST settings (CSRF)
            r = client.post(f"{base_url}/api/settings", headers={"Cookie": ck},
                            content=b'{"theme":"dark"}', reason="seed settings")
            if r is not None:
                rec.record_response(user, "POST", f"{base_url}/api/settings",
                                    {"Cookie": ck}, '{"theme":"dark"}', r)
            # 8) Cached endpoint (XFH cache poison)
            r = client.get(f"{base_url}/api/cached", reason="seed cached")
            if r is not None:
                rec.record_response(user, "GET", f"{base_url}/api/cached", {}, "", r)
    finally:
        client.close()


if __name__ == "__main__":
    seed(sys.argv[1] if len(sys.argv) > 1 else "runs/advanced")

