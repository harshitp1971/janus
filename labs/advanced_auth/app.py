#!/usr/bin/env python3
"""Advanced multi-vuln localhost lab for Janus end-to-end verification.

Localhost only (127.0.0.1). Covers JWT alg:none, NoSQL $ne login, 403 path
normalization + X-Original-URL, CORS reflection, Open Redirect, Reflected XSS,
BOPLA excessive data exposure, missing anti-CSRF, and XFH cache poisoning.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

SECRET = "secret"
_CACHE: dict[str, tuple[int, str, dict[str, str]]] = {}


def make_hs256(sub: str, email: str) -> str:
    def b64(o):
        return base64.urlsafe_b64encode(json.dumps(o, separators=(",", ":")).encode()).rstrip(b"=").decode()
    si = f"{b64({'alg': 'HS256', 'typ': 'JWT'})}.{b64({'sub': sub, 'email': email, 'exp': 9999999999})}"
    sig = base64.urlsafe_b64encode(hmac.new(SECRET.encode(), si.encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    return f"{si}.{sig}"


def _verify_jwt(tok: str) -> dict | None:
    try:
        parts = tok.split(".")
        hdr = json.loads(base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4)))
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
        if str(hdr.get("alg", "")).lower() == "none":
            return claims
        expected = base64.urlsafe_b64encode(
            hmac.new(SECRET.encode(), f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest()
        ).rstrip(b"=").decode()
        if hmac.compare_digest(expected, parts[2]):
            return claims
    except Exception:
        pass
    return None


def dispatch_request(method: str, raw_target: str, headers: dict[str, str],
                     body: str = "") -> tuple[int, dict[str, str], str]:
    """Pure HTTP handler shared by the TCP HTTPServer and in-process tests."""
    hl = {k.lower(): v for k, v in headers.items()}
    u = urlparse(raw_target)
    q = parse_qs(u.query)
    raw_path = u.path
    orig_url = hl.get("x-original-url", "")
    origin = hl.get("origin", "")

    if method.upper() == "GET":
        if raw_path == "/admin" and orig_url != "/admin":
            return 403, {"Content-Type": "application/json"}, json.dumps({"error": "forbidden"})
        if raw_path == "/public/../admin" or (raw_path == "/" and orig_url == "/admin"):
            return 200, {"Content-Type": "application/json"}, json.dumps({"admin_panel": True, "secret_mode": "ok"})

        if raw_path == "/api/me":
            auth = hl.get("authorization", "")
            tok = auth.split(" ", 1)[1].strip() if auth.lower().startswith("bearer ") else ""
            claims = _verify_jwt(tok)
            if claims:
                return 200, {"Content-Type": "application/json"}, json.dumps({"sub": claims.get("sub"), "email": claims.get("email")})
            return 401, {"Content-Type": "application/json"}, json.dumps({"error": "unauthorized"})

        if raw_path == "/api/profile":
            hdrs = {"Content-Type": "application/json"}
            if origin:
                hdrs["Access-Control-Allow-Origin"] = origin
                hdrs["Access-Control-Allow-Credentials"] = "true"
            return 200, hdrs, json.dumps({
                "id": "1", "email": "alice@example.com",
                "password_hash": "$2b$12$demo_hash_exposed",
            })

        if raw_path == "/redirect":
            dest = q.get("next", ["/"])[0]
            return 302, {"Location": dest}, ""

        if raw_path == "/search":
            term = q.get("q", [""])[0]
            return 200, {"Content-Type": "text/html"}, f"<html><body>Results for: {term}</body></html>"

        if raw_path == "/api/cached":
            if raw_target in _CACHE:
                st, b, h = _CACHE[raw_target]
                return st, {"Content-Type": "application/json", **h, "X-Cache": "HIT"}, b
            xfh = hl.get("x-forwarded-host", "127.0.0.1")
            b = json.dumps({"asset": f"https://{xfh}/bundle.js"})
            _CACHE[raw_target] = (200, b, {})
            return 200, {"Content-Type": "application/json", "X-Cache": "MISS"}, b

        if raw_path == "/":
            return 200, {"Content-Type": "text/plain"}, "Janus Advanced Lab"
        return 404, {"Content-Type": "application/json"}, json.dumps({"error": "not found"})

    if method.upper() == "POST":
        if u.path == "/api/login":
            try:
                data = json.loads(body or "{}")
            except Exception:
                data = {}
            user = data.get("username")
            pw = data.get("password")
            if (user == "alice" and pw == "alice123") or (isinstance(user, dict) and "$ne" in user) or (isinstance(pw, dict) and "$ne" in pw):
                return 200, {"Content-Type": "application/json"}, json.dumps({"access_token": make_hs256("1", "alice@example.com")})
            return 401, {"Content-Type": "application/json"}, json.dumps({"error": "invalid credentials"})

        if u.path == "/api/settings":
            if "sid=" in hl.get("cookie", ""):
                return 200, {"Content-Type": "application/json"}, json.dumps({"updated": True})
            return 401, {"Content-Type": "application/json"}, json.dumps({"error": "unauthorized"})

        return 404, {"Content-Type": "application/json"}, json.dumps({"error": "not found"})

    return 405, {"Content-Type": "application/json"}, json.dumps({"error": "method not allowed"})


class LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _handle(self, method: str):
        n = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        code, hdrs, body = dispatch_request(method, self.path, dict(self.headers), raw)
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        for k, v in hdrs.items():
            self.send_header(k, v)
        self.end_headers()
        if data and method != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_HEAD(self):
        self._handle("HEAD")


def make_in_process_transport():
    """Return an httpx.MockTransport wired directly to dispatch_request (no TCP socket)."""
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


if __name__ == "__main__":
    print("[advanced_auth] http://127.0.0.1:5001 (localhost only)")
    HTTPServer(("127.0.0.1", 5001), LabHandler).serve_forever()
