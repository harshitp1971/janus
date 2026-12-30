"""Full-flow recorder — a capture backend that does NOT need mitmproxy.

Writes complete FlowRecords (headers + body) to <run_dir>/flows_<user>.jsonl,
which FlowStore reads with full fidelity. Two uses:
  * offline testing / CI (seed a run from a local lab without a proxy)
  * programmatic capture when a proxy isn't available

For real browser-driven capture against live targets, prefer the mitmproxy
addon (capture/mitm_addon.py) — it captures exactly what the browser sends.
"""
from __future__ import annotations

import json
import os
from urllib.parse import urlparse

from core.models import FlowRecord


class FlowRecorder:
    def __init__(self, run_dir: str):
        self.run_dir = run_dir
        os.makedirs(run_dir, exist_ok=True)

    def record(self, user: str, method: str, url: str, *,
               req_headers: dict | None = None, req_body: str = "",
               status: int = 0, resp_headers: dict | None = None,
               resp_body: str = "") -> None:
        p = urlparse(url)
        fr = FlowRecord(
            user=user, method=method, url=url,
            host=p.hostname or "", path=p.path or "/",
            req_headers=req_headers or {}, req_body=req_body,
            status=status, resp_headers=resp_headers or {}, resp_body=resp_body)
        path = os.path.join(self.run_dir, f"flows_{user}.jsonl")
        with open(path, "a") as f:
            f.write(json.dumps(fr.to_dict()) + "\n")

    def record_response(self, user: str, method: str, url: str,
                        req_headers: dict, req_body: str, resp) -> None:
        """Record from an httpx Response object."""
        self.record(user, method, url, req_headers=req_headers, req_body=req_body,
                    status=resp.status_code, resp_headers=dict(resp.headers),
                    resp_body=resp.text)
