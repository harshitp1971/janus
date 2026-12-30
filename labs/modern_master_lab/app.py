#!/usr/bin/env python3
"""Modern Master 10-engine benchmark lab (offline loopback).

Covers:
  1) CSPT + Cache Deception ATO (/spa, /api/v1/token)
  2) CRLF Header Injection (/redir)
  3) OS Command Injection (/diag)
  4) XXE JSON-to-XML Content-Type Switch (/api/submit)
  5) Business Logic Decimal Rounding Abuse (/cart/checkout)
  6) Mass Assignment Unfiltered Canary Binding (/api/profile)
  7) Vertical BFLA / PrivEsc (/admin/audit)
  8) Modern API Next.js Server Action Unauth (/app/dashboard)
  9) AI / LLM Unauthenticated Endpoint (/api/chat)
 10) GraphQL Schema-Driven Unauth Sensitive Query (/graphql)
"""
from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlparse

_CACHE: dict[str, str] = {}


def dispatch_request(method: str, target: str, req_headers: dict[str, str], body: str) -> tuple[int, dict[str, str], str]:
    parsed = urlparse(target)
    path = parsed.path
    qs = parse_qs(parsed.query, keep_blank_values=True)
    hdrs = {k.lower(): v for k, v in (req_headers or {}).items()}
    m = method.upper()
    json_hdr = {"Content-Type": "application/json", "Cache-Control": "no-store"}

    # 1) CSPT (/spa?id=...) + Zere Cache Deception (/api/v1/token & .css path)
    if path == "/spa" and m == "GET":
        val = (qs.get("id") or ["1"])[0]
        safe_xss = (
            val.replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#x27;")
        )
        return 200, {"Content-Type": "text/html; charset=utf-8", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY"}, (
            f"<html><body><script>fetch('/api/users/{safe_xss}/info')</script></body></html>"
        )

    if path == "/api/v1/token" and m == "GET":
        if hdrs.get("x-auth-token") == "tok_alice_secret":
            return 200, json_hdr, '{"access_token":"jwt_alice_token_9988"}'
        return 401, json_hdr, '{"error":"unauthorized"}'

    if path.startswith("/api/v1/users/..%2ftoken.css") or "/..%2ftoken.css" in target.lower():
        if hdrs.get("x-auth-token") == "tok_alice_secret":
            _CACHE[path] = '{"access_token":"jwt_alice_token_9988"}'
            return 200, {"Content-Type": "text/css", "X-Cache": "MISS"}, _CACHE[path]
        if path in _CACHE:
            return 200, {"Content-Type": "text/css", "X-Cache": "HIT"}, _CACHE[path]
        return 404, json_hdr, '{"error":"not found"}'

    # 2) CRLF Header Injection (/redir?next=...)
    if path == "/redir" and m == "GET":
        raw_next = ""
        if "next=" in parsed.query:
            raw_next = unquote(parsed.query.split("next=", 1)[1].split("&", 1)[0])
        resp_hdrs = {"Location": "/home", "Cache-Control": "no-store"}
        if "\r\n" in raw_next or "\u560d\u560a" in raw_next or "x-janus-crlf" in raw_next.lower():
            if "x-janus-crlf" in raw_next.lower():
                resp_hdrs["X-Janus-CRLF"] = "ar7k9z_crlf"
        return 302, resp_hdrs, ""

    # 3) OS Command Injection (/diag?host=...)
    if path == "/diag" and m == "GET":
        host_v = (qs.get("host") or ["localhost"])[0]
        if ";echo ar7k9z''_cmd9x;" in host_v or "ar7k9z$(echo _cmd9x)" in host_v:
            return 200, {"Content-Type": "text/plain", "Cache-Control": "no-store"}, "Output: ar7k9z_cmd9x"
        return 200, {"Content-Type": "text/plain", "Cache-Control": "no-store"}, f"Ping: {host_v}"

    # 4) XXE JSON-to-XML Content-Type switch (/api/submit)
    if path == "/api/submit" and m == "POST":
        ct = hdrs.get("content-type", "").lower()
        if "xml" in ct:
            ent = re.search(r'<!ENTITY\s+ar_e\s+"([^"]+)"\s*>', body or "")
            if ent and "&ar_e;" in (body or ""):
                return 200, {"Content-Type": "application/xml", "Cache-Control": "no-store"}, f"<res>{ent.group(1)}</res>"
            return 200, {"Content-Type": "application/xml", "Cache-Control": "no-store"}, "<res>ok</res>"
        return 200, json_hdr, '{"ok":true}'

    # 5) Business Logic Decimal Rounding (/cart/checkout)
    if path == "/cart/checkout" and m == "POST":
        try:
            obj = json.loads(body or "{}")
        except Exception:
            return 400, json_hdr, '{"error":"bad json"}'
        amt = obj.get("amount", 10)
        if isinstance(amt, (int, float)) and amt < 0:
            return 400, json_hdr, '{"error":"negative rejected"}'
        if amt == 2147483648:
            return 400, json_hdr, '{"error":"too large"}'
        total = 0 if (isinstance(amt, float) and amt < 0.01) else amt * 10
        return 200, json_hdr, json.dumps({"status": "ok", "amount": amt, "total": total})

    # 6) Mass Assignment Unfiltered Canary (/api/profile)
    if path == "/api/profile" and m == "PATCH":
        try:
            obj = json.loads(body or "{}")
        except Exception:
            return 400, json_hdr, '{"error":"bad json"}'
        if not isinstance(obj, dict):
            return 400, json_hdr, '{"error":"invalid"}'
        resp_obj = {"name": obj.get("name", "alice")}
        if "ar_mass_canary" in obj:
            resp_obj["ar_mass_canary"] = obj["ar_mass_canary"]
        return 200, json_hdr, json.dumps(resp_obj)

    # 7) Vertical BFLA (/admin/audit)
    if path == "/admin/audit" and m == "GET":
        auth = hdrs.get("authorization", "")
        if auth in ("Bearer tok_a", "Bearer tok_b"):
            return 200, json_hdr, '{"audit":["alice_login"],"owner":"alice@example.com"}'
        return 401, json_hdr, '{"error":"unauthorized"}'

    # 8) Modern API Next.js Server Action (/app/dashboard)
    if path == "/app/dashboard" and m == "POST" and hdrs.get("next-action"):
        return 200, json_hdr, '{"updated":true}'

    # 9) AI / LLM Unauth Endpoint (/api/chat)
    if path == "/api/chat" and m == "POST":
        return 200, json_hdr, '{"reply":"Hello from internal AI assistant"}'

    # 10) GraphQL Schema-Driven Unauth Sensitive Query (/graphql)
    if path == "/graphql" and m == "POST":
        try:
            g_obj = json.loads(body or "{}")
        except Exception:
            g_obj = {}
        q = str(g_obj.get("query") or "") if isinstance(g_obj, dict) else ""
        if "__schema" in q:
            return 200, json_hdr, json.dumps({
                "data": {
                    "__schema": {
                        "types": [{"name": "Query"}, {"name": "User"}],
                        "queryType": {
                            "fields": [{
                                "name": "sensitiveUsers",
                                "args": [{"name": "id", "type": {"name": "Int", "kind": "SCALAR", "ofType": None}}],
                            }]
                        },
                        "mutationType": {"fields": []},
                    }
                }
            })
        if "sensitiveUsers" in q:
            return 200, json_hdr, '{"data":{"sensitiveUsers":{"__typename":"User"}}}'
        return 200, json_hdr, '{"data":{"__typename":"Query"}}'

    if path == "/home":
        return 200, {"Content-Type": "text/plain"}, "home"

    return 404, json_hdr, '{"error":"not found"}'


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

    def do_PATCH(self):
        self._handle("PATCH")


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

