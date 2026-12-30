# WebSocket Security & CSWSH — deep

> Sources: PortSwigger WebSockets Academy, OWASP WSTG-CLNT-10, HackTricks. Tools: **httpx**, **nuclei**. Janus: `checks/detectors/websocket_auth.py`.

## What
WebSockets upgrade HTTP connections to full-duplex `ws://`/`wss://` channels reusing browser session cookies without built-in CORS protections.

## Where to look
- `/ws`, `/websocket`, `/socket.io`, `/realtime`, `ws://` / `wss://` strings in JS bundles and `attack_surface.json`.
- Query tokens passed in WS handshake URLs (`?token=`, `?auth=`, `?jwt=`).

## Methodology
1. Audit captured WS URLs for cleartext `ws://` on non-loopback hosts or session/JWT credentials placed in query URLs.
2. Replay the HTTP `Upgrade: websocket` handshake (`Sec-WebSocket-Version: 13`) with `Origin: https://evil-cswsh.example` and check if HTTP `101 Switching Protocols` is granted.
3. Inspect client message listeners (`socket.onmessage`) for unsanitized DOM sinks (`innerHTML`, `eval`).

## Signals
- HTTP `101 Switching Protocols` returned when an untrusted third-party `Origin` header is supplied.
- Cleartext `ws://` endpoints or credentials inside WS handshake query parameters.

## Fix
- Validate `Origin` strictly against an exact allowlist during handshake and authenticate WebSocket actions with short-lived per-session anti-CSRF capability tokens over `wss://`.

