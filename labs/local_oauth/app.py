#!/usr/bin/env python3
"""Mini INTENTIONALLY-VULNERABLE OAuth-ish app — Janus's offline test target.

Do NOT deploy. Localhost only. Seeded bugs (ground truth in
labs/expected/local-oauth-01.yaml):
  * IDOR            GET /api/user/<id>        (no ownership check)
  * missing state   GET /authorize           (no state param required)
  * open redirect   GET /authorize           (redirect_uri not validated)
  * weak JWT        id_token signed HS256 with a trivial secret / no aud check

Run:  python labs/local_oauth/app.py   (needs: pip install flask pyjwt)
"""
from __future__ import annotations

import base64
import json
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

SECRET = "secret"   # intentionally weak

USERS = {
    "1": {"id": "1", "email": "alice@example.com", "balance": 1000, "token": "tok-alice"},
    "2": {"id": "2", "email": "bob@example.com", "balance": 50, "token": "tok-bob"},
}
TOKEN_TO_USER = {u["token"]: uid for uid, u in USERS.items()}


def make_jwt(uid: str) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {"sub": uid, "email": USERS[uid]["email"], "email_verified": False,
               "iat": int(time.time())}   # note: no aud, email_verified false (nOAuth-ish)
    def b64(o): return base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b"=").decode()
    return f"{b64(header)}.{b64(payload)}.{SECRET}"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # quiet
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)

        # VULN: open redirect + missing state enforcement
        if u.path == "/authorize":
            redirect_uri = q.get("redirect_uri", ["/callback"])[0]
            code = "authcode123"
            self.send_response(302)
            self.send_header("Location", f"{redirect_uri}?code={code}")  # no validation
            self.end_headers()
            return

        # token endpoint
        if u.path == "/token":
            uid = "1"
            self._send(200, json.dumps({"access_token": USERS[uid]["token"],
                                        "id_token": make_jwt(uid), "token_type": "Bearer"}))
            return

        # VULN: IDOR — returns any user's data by id, ignoring the caller's token
        if u.path.startswith("/api/user/"):
            uid = u.path.rsplit("/", 1)[-1]
            if uid in USERS:
                self._send(200, json.dumps(USERS[uid]))
            else:
                self._send(404, json.dumps({"error": "not found"}))
            return

        if u.path == "/":
            self._send(200, "Janus local vuln OAuth lab", ct="text/plain")
            return
        self._send(404, json.dumps({"error": "not found"}))


def main(port: int = 5000):
    print(f"[local_oauth] http://127.0.0.1:{port}  (intentionally vulnerable — localhost only)")
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
