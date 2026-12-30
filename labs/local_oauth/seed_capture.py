#!/usr/bin/env python3
"""Seed a full-flow capture for the bundled local vulnerable lab — WITHOUT mitmproxy.

Drives the live local lab as User A (alice) and User B (bob) using the scope-gated
client, recording complete flows so the whole pipeline (checks -> report -> bench)
can run offline.

Usage:
    python labs/local_oauth/app.py            # terminal 1 (lab running)
    python labs/local_oauth/seed_capture.py runs/local   # terminal 2
    python main.py bench runs/local --lab local-oauth-01
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from core.config import build_context
from capture.synthetic import FlowRecorder
from core.http import SafeClient

BASE = "http://127.0.0.1:5000"
USERS = {"A": {"id": "1", "token": "tok-alice"}, "B": {"id": "2", "token": "tok-bob"}}


def seed(run_dir: str) -> None:
    ctx = build_context(run_dir=run_dir)
    rec = FlowRecorder(ctx.run_dir)
    client = SafeClient(ctx)
    try:
        for user, info in USERS.items():
            hdr = {"Authorization": f"Bearer {info['token']}"}
            # OAuth authorize + token (captures redirect_uri, no state/pkce, weak JWT)
            au = (f"{BASE}/authorize?client_id=x&response_type=code"
                  f"&redirect_uri={BASE}/callback")
            r = client.get(au, reason="seed authorize")
            if r is not None:
                rec.record_response(user, "GET", au, {}, "", r)
            r = client.get(f"{BASE}/token", reason="seed token")
            if r is not None:
                rec.record_response(user, "GET", f"{BASE}/token", {}, "", r)
            # the user's OWN resource (carries their identity markers)
            own = f"{BASE}/api/user/{info['id']}"
            r = client.get(own, headers=hdr, reason="seed resource")
            if r is not None:
                rec.record_response(user, "GET", own, hdr, "", r)
    finally:
        client.close()
    print(f"[seed] full-flow capture written to {ctx.run_dir}")
    print(f"[seed] now run: python main.py bench {ctx.run_dir} --lab local-oauth-01")


if __name__ == "__main__":
    seed(sys.argv[1] if len(sys.argv) > 1 else "runs/local")
