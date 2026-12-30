"""Local bridge — receives DOM/storage snapshots from the Firefox extension.

Localhost-only. Scope-gated (out-of-scope hosts are rejected, never stored).
Writes each snapshot to the run dir and prints/stores any findings immediately.
The extension posts to http://127.0.0.1:<port>/ingest.
"""
from __future__ import annotations

import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from core.config import build_context
from bridge.analyzer import analyze

_CORS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
}


def make_handler(ctx):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body):
            data = json.dumps(body).encode()
            self.send_response(code)
            for k, v in _CORS.items():
                self.send_header(k, v)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_OPTIONS(self):
            self.send_response(204)
            for k, v in _CORS.items():
                self.send_header(k, v)
            self.end_headers()

        def do_GET(self):
            self._send(200, {"ok": True, "service": "janus-bridge"})

        def do_POST(self):
            if self.path != "/ingest":
                self._send(404, {"error": "not found"})
                return
            try:
                length = int(self.headers.get("Content-Length", 0))
                snap = json.loads(self.rfile.read(length) or b"{}")
            except Exception as e:
                self._send(400, {"error": str(e)})
                return

            host = urlparse(snap.get("url", "")).hostname or ""
            if not ctx.scope.allowed(host):
                ctx.audit.record("bridge_scope_drop", host, reason="out of scope")
                self._send(200, {"accepted": False, "reason": "out of scope"})
                return

            ts = time.strftime("%H%M%S")
            safe_host = host.replace(":", "_")
            path = os.path.join(ctx.run_dir, f"dom_{safe_host}_{ts}.json")
            with open(path, "w") as f:
                json.dump(snap, f, indent=2)
            ctx.audit.record("bridge_ingest", host, reason="extension snapshot", file=path)

            findings = analyze(snap)
            if findings:
                fpath = os.path.join(ctx.run_dir, "dom_findings.jsonl")
                with open(fpath, "a") as f:
                    for fd in findings:
                        f.write(json.dumps(fd.to_dict()) + "\n")
                print(f"[bridge] {host}: {len(findings)} finding(s)")
                for fd in findings:
                    print(f"         [{fd.severity.upper()}] {fd.category}: {fd.title}")
            else:
                print(f"[bridge] {host}: snapshot stored (no client-side findings)")

            self._send(200, {"accepted": True, "findings": len(findings),
                             "titles": [f.title for f in findings]})

    return Handler


def serve(port: int = 8099, run_dir: str | None = None):
    ctx = build_context(run_dir=run_dir)
    httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(ctx))
    print(f"[bridge] listening on http://127.0.0.1:{port}  (run dir: {ctx.run_dir})")
    print("[bridge] load the Firefox extension and click its button on an in-scope page.")
    print("[bridge] Ctrl-C to stop.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[bridge] stopped.")
