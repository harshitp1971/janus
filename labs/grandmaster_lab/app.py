#!/usr/bin/env python3
"""Grandmaster multi-engine localhost lab (covers SQLi, SSTI, Path Traversal, XXE,
WebSocket CSWSH, Server-Side Prototype Pollution, Business Logic, Deserialization,
AuthN Password Type Confusion, and Password-Reset Host Poisoning).
"""
from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

_SPACES = {"n": 0}


def dispatch_request(method: str, target: str, req_headers: dict[str, str], body: str) -> tuple[int, dict[str, str], str]:
    parsed = urlparse(target)
    path = parsed.path
    qs = parse_qs(parsed.query, keep_blank_values=True)
    hdrs = {k.lower(): v for k, v in (req_headers or {}).items()}
    json_hdr = {"Content-Type": "application/json"}

    # 1) SQLi (/items?id=...)
    if path == "/items" and method == "GET":
        val = (qs.get("id") or ["1"])[0]
        if "'" in val or "%27" in val or "UNION" in val.upper():
            return 500, json_hdr, "You have an error in your SQL syntax; check the manual near ''' at line 1"
        return 200, json_hdr, json.dumps({"id": val, "name": "widget"})

    # 2) SSTI (/render?tpl=...)
    if path == "/render" and method == "GET":
        tpl = (qs.get("tpl") or ["hello"])[0]
        rendered = tpl.replace("{{1337*3}}", "4011")
        return 200, {"Content-Type": "text/plain"}, f"Out: {rendered}"

    # 3) Path Traversal (/download?file=...)
    if path == "/download" and method == "GET":
        fn = (qs.get("file") or ["readme.txt"])[0]
        if "etc/passwd" in fn or "etc%2fpasswd" in fn.lower():
            return 200, {"Content-Type": "text/plain"}, "root:x:0:0:root:/root:/bin/bash\n"
        if "ctrl" in fn:
            return 404, {"Content-Type": "text/plain"}, "not found"
        return 200, {"Content-Type": "text/plain"}, "Welcome to Grandmaster Lab readme"

    # 4) XXE (/api/xml)
    if path == "/api/xml" and method == "POST":
        m = re.search(r'<!ENTITY\s+ar_e\s+"([^"]+)"\s*>', body or "")
        if m and "&ar_e;" in (body or ""):
            return 200, {"Content-Type": "application/xml"}, f"<res>{m.group(1)}</res>"
        return 200, {"Content-Type": "application/xml"}, "<res>ok</res>"

    # 5) WebSocket CSWSH (/ws)
    if path == "/ws" and method == "GET":
        if hdrs.get("upgrade", "").lower() == "websocket":
            return 101, {"Upgrade": "websocket", "Connection": "Upgrade"}, ""
        return 426, {"Content-Type": "text/plain"}, "Upgrade Required"

    # 6) Server-Side Prototype Pollution (/api/prefs)
    if path == "/api/prefs" and method == "POST":
        try:
            obj = json.loads(body or "{}")
        except Exception:
            obj = {}
        if isinstance(obj, dict) and "__proto__" in obj and isinstance(obj["__proto__"], dict):
            if "json spaces" in obj["__proto__"]:
                _SPACES["n"] = int(obj["__proto__"]["json spaces"])
        indent = _SPACES["n"] if _SPACES["n"] > 0 else None
        return 200, json_hdr, json.dumps({"ok": True, "prefs": "saved"}, indent=indent)

    # 7) Business Logic negative quantity (/api/checkout)
    if path == "/api/checkout" and method == "POST":
        try:
            obj = json.loads(body or "{}")
        except Exception:
            return 400, json_hdr, '{"error":"bad json"}'
        qty = obj.get("quantity", 1)
        return 200, json_hdr, json.dumps({"status": "ok", "quantity": qty, "total": qty * 50})

    # 8) Deserialization parser differential (/state?data=...)
    if path == "/state" and method == "GET":
        blob = (qs.get("data") or [""])[0]
        if "malformed" in blob.lower() or "ymvua" in blob.lower() or "benign" in blob.lower():
            return 500, {"Content-Type": "text/plain"}, "java.io.InvalidClassException: bad stream header"
        return 200, json_hdr, '{"state":"restored"}'

    # 9) AuthN password type confusion (/auth/login)
    if path == "/auth/login" and method == "POST":
        try:
            obj = json.loads(body or "{}")
        except Exception:
            return 400, json_hdr, '{"error":"bad"}'
        pw = obj.get("password")
        if pw is True or pw is None or (isinstance(pw, list)) or pw == "alice123":
            return 200, json_hdr, '{"token":"logged_in_alice","user":"alice@example.com"}'
        return 401, json_hdr, '{"error":"invalid credentials"}'

    # 10) Password reset host poisoning (/forgot)
    if path == "/forgot" and method == "POST":
        xfh = hdrs.get("x-forwarded-host") or hdrs.get("host", "127.0.0.1")
        return 200, json_hdr, json.dumps({"sent": True, "reset_link": f"https://{xfh}/reset?token=tok_demo"})

    return 404, {"Content-Type": "text/plain"}, "not found"


class LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _handle(self, method: str):
        n = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        code, hdrs, resp_body = dispatch_request(method, self.path, dict(self.headers), body)
        data = resp_body.encode("utf-8")
        self.send_response(code)
        for k, v in hdrs.items():
            self.send_header(k, v)
        self.end_headers()
        if data and method != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")


def make_in_process_transport():
    import httpx

    def _handler(request: httpx.Request) -> httpx.Response:
        target = request.url.raw_path.decode("ascii", "replace")
        body = request.content.decode("utf-8", "replace") if request.content else ""
        code, hdrs, resp_body = dispatch_request(request.method, target, dict(request.headers), body)
        return httpx.Response(code, headers=hdrs, text=resp_body, request=request)

    return httpx.MockTransport(_handler)


def start_background_server(port: int = 0) -> tuple[HTTPServer, str]:
    srv = HTTPServer(("127.0.0.1", port), LabHandler)
    actual_port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{actual_port}"

