"""mitmproxy addon — raw-faithful capture with A/B separation by listen port.

Run two instances (one per user) so A/B never mix:
    mitmdump -s capture/mitm_addon.py -p 8080 --set user_label=A --set run_dir=runs/<ts>
    mitmdump -s capture/mitm_addon.py -p 8081 --set user_label=B --set run_dir=runs/<ts>

Writes:
    <run_dir>/flows_<label>.mitm     native mitmproxy flows (byte-faithful replay source)
    <run_dir>/index_<label>.jsonl    one JSON line per flow (for fast search/analysis)
    <run_dir>/ws_<label>.jsonl       captured WebSocket frames (client/server messages)
"""
from __future__ import annotations

import json
import os
import time

from mitmproxy import http, ctx
from mitmproxy.io import FlowWriter


class JanusCapture:
    def __init__(self):
        self.label = "?"
        self.run_dir = "."
        self._writer = None
        self._raw = None
        self._index = None
        self._ws = None

    def load(self, loader):
        loader.add_option("user_label", str, "?", "Which user profile (A/B) this proxy serves")
        loader.add_option("run_dir", str, ".", "Run output directory")

    def running(self):
        self.label = ctx.options.user_label
        self.run_dir = ctx.options.run_dir
        os.makedirs(self.run_dir, exist_ok=True)
        raw_path = os.path.join(self.run_dir, f"flows_{self.label}.mitm")
        idx_path = os.path.join(self.run_dir, f"index_{self.label}.jsonl")
        ws_path = os.path.join(self.run_dir, f"ws_{self.label}.jsonl")
        self._raw = open(raw_path, "ab")
        self._writer = FlowWriter(self._raw)
        self._index = open(idx_path, "a")
        self._ws = open(ws_path, "a")
        ctx.log.info(f"[Janus] capturing user {self.label} -> {raw_path}")

    def response(self, flow: http.HTTPFlow):
        # Persist the raw flow (faithful replay) ...
        try:
            self._writer.add(flow)
            self._raw.flush()
        except Exception as e:
            ctx.log.warn(f"[Janus] raw write failed: {e}")
        # ... and an indexed summary for analysis.
        entry = {
            "user": self.label,
            "method": flow.request.method,
            "url": flow.request.pretty_url,
            "host": flow.request.pretty_host,
            "path": flow.request.path,
            "status": flow.response.status_code if flow.response else 0,
            "req_ct": flow.request.headers.get("content-type", ""),
            "resp_ct": flow.response.headers.get("content-type", "") if flow.response else "",
            "http_version": getattr(flow.request, "http_version", ""),
            "has_auth": bool(flow.request.headers.get("authorization")),
            "set_cookie": bool(flow.response and flow.response.headers.get("set-cookie")),
        }
        try:
            self._index.write(json.dumps(entry) + "\n")
            self._index.flush()
        except Exception:
            pass

    def websocket_message(self, flow: http.HTTPFlow):
        """Capture live WebSocket client/server frames for replay & IDOR analysis."""
        ws_data = getattr(flow, "websocket", None)
        if not ws_data or not getattr(ws_data, "messages", None):
            return
        msg = ws_data.messages[-1]
        raw_content = getattr(msg, "content", b"")
        if isinstance(raw_content, bytes):
            txt = raw_content[:8192].decode("utf-8", "replace")
        else:
            txt = str(raw_content)[:8192]
        entry = {
            "user": self.label,
            "url": flow.request.pretty_url,
            "host": flow.request.pretty_host,
            "path": flow.request.path,
            "from_client": bool(getattr(msg, "from_client", False)),
            "is_text": bool(getattr(msg, "is_text", True)),
            "content": txt,
            "timestamp": float(getattr(msg, "timestamp", 0.0) or time.time()),
        }
        try:
            if self._ws is None:
                os.makedirs(self.run_dir, exist_ok=True)
                self._ws = open(os.path.join(self.run_dir, f"ws_{self.label}.jsonl"), "a")
            self._ws.write(json.dumps(entry) + "\n")
            self._ws.flush()
        except Exception:
            pass

    def done(self):
        for fh in (self._raw, self._index, self._ws):
            try:
                if fh:
                    fh.close()
            except Exception:
                pass


addons = [JanusCapture()]
