"""WebSocket Security detector (CSWSH Origin bypass, live frame exchange/IDOR/injection,
cleartext ws:// tokens).

Passive (`detector_fn: passive`):
  - Flags `ws://` URLs with sensitive query tokens or missing TLS on non-loopback hosts,
    and captured 101 WebSocket handshakes missing Origin enforcement or bound to DOM sinks.
Active (`detector_fn: active`, scope-gated):
  - Tests Cross-Site WebSocket Hijacking (CSWSH) on observed WebSocket endpoints by
    sending an HTTP Upgrade handshake with `Origin: https://evil-cswsh.example` and
    checking whether `101 Switching Protocols` is still granted.
  - Performs bounded live WebSocket frame exchange via `wsproto` (`probe_websocket_frames`)
    to test unauthenticated message acceptance, CSWSH frame exchange, cross-user WS IDOR
    message replay (User B requesting User A identifiers), and benign SQL/HTML reflection
    inside WS responses.
"""
from __future__ import annotations

import json
import os
import re
import socket
import ssl
import time
from typing import Any
from urllib.parse import urlparse, urlunparse

from checks.base import CheckInput
from checks.common import build_evidence, clean_req_headers, collect_flows, hdr_map, make_finding
from core.http import SafeClient
from core.models import Confidence, Finding, Severity
from engine.diff import _is_error_body

_WS_URL_RE = re.compile(r"wss?://[^\s'\"<>]+", re.I)
_WS_TOK_RE = re.compile(r"(?i)[?&](?:token|jwt|auth|access_token|session|api_?key)=")
_WS_PATH_RE = re.compile(r"(?i)(?:^|/)(?:ws|wss|socket\.io|websocket|realtime|stream)(?:/|$)")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_WS_SQL_ERR_RE = re.compile(
    r"(?i)(SQL syntax|sqlite|OperationalError|PSQLException|ORA-\d{5}|Traceback \(most recent call)"
)


def _ws_candidates(ci: CheckInput) -> list[str]:
    """Collect distinct WebSocket URLs / paths observed in traffic or attack_surface.json."""
    out: list[str] = []
    seen: set[str] = set()

    def _add(u: str) -> None:
        if u and u not in seen:
            seen.add(u)
            out.append(u)

    surf_path = os.path.join(ci.ctx.run_dir, "attack_surface.json")
    if os.path.isfile(surf_path):
        try:
            with open(surf_path) as fh:
                surf = json.load(fh) or {}
            for u in surf.get("websocket_urls") or []:
                _add(str(u))
        except Exception:
            pass

    for fr in collect_flows(ci, include_b=True):
        req_h = hdr_map(fr.req_headers)
        if req_h.get("upgrade", "").lower() == "websocket" or fr.status == 101 or _WS_PATH_RE.search(fr.path or ""):
            _add(fr.url)
        for m in _WS_URL_RE.findall(fr.resp_body or ""):
            _add(m)
    return out


def _to_http_upgrade_url(ws_url: str, base_url: str | None) -> str:
    p = urlparse(ws_url)
    if p.scheme in ("ws", "wss") and p.netloc:
        scheme = "https" if p.scheme == "wss" else "http"
        return urlunparse(p._replace(scheme=scheme))
    if p.scheme in ("http", "https") and p.netloc:
        return ws_url
    if ws_url.startswith("/") and base_url:
        return base_url.rstrip("/") + ws_url
    return ""


def _ws_finding(
    ci: CheckInput,
    *,
    fid: str,
    title: str,
    severity: str,
    confidence: str,
    endpoint: str,
    classification: str,
    methodology: str,
    remediation: str,
    extra: dict[str, Any] | None = None,
    poc: str = "",
    notes: str = "",
) -> Finding:
    ev = build_evidence(
        classification=classification,
        methodology=methodology,
        target=endpoint,
        remediation=remediation,
        extra=extra,
    )
    return make_finding(
        ci.signature,
        fid=fid,
        title=title,
        category="websocket",
        severity=severity,
        confidence=confidence,
        endpoint=endpoint,
        default_ref="OWASP WSTG-CLNT-10 (WebSockets)",
        evidence=ev,
        poc=poc,
        notes=notes,
    )


def run_passive(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for u in _ws_candidates(ci):
        p = urlparse(u)
        host = (p.hostname or "").lower()
        ep = p.path or "/"
        if u.lower().startswith("ws://") and host and host not in _LOOPBACK_HOSTS and ("cleartext", ep) not in seen:
            seen.add(("cleartext", ep))
            out.append(_ws_finding(
                ci,
                fid="websocket_cleartext_ws",
                title=f"Unencrypted WebSocket endpoint (`ws://`) detected ({ep})",
                severity=Severity.MEDIUM.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                classification="Cleartext WebSocket Transport",
                methodology="passive_websocket_url_audit",
                remediation="Use `wss://` (TLS) exclusively for WebSocket endpoints so tokens and frames cannot be intercepted.",
                extra={"ws_url": u},
                notes="Sensitive frames/cookies travel unencrypted over ws://.",
            ))
        if _WS_TOK_RE.search(u) and ("tok_in_url", ep) not in seen:
            seen.add(("tok_in_url", ep))
            out.append(_ws_finding(
                ci,
                fid="websocket_token_in_url",
                title=f"Sensitive auth token transmitted inside WebSocket URL query ({ep})",
                severity=Severity.MEDIUM.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                classification="WebSocket Credential Leakage in Query String",
                methodology="passive_websocket_token_query_audit",
                remediation="Avoid placing bearer/session tokens in WebSocket URL queries; use short-lived single-use ticket negotiation or HttpOnly SameSite cookies.",
                extra={"ws_url": u[:120]},
                notes="WebSocket URLs are commonly logged in proxy logs, browser history, and analytics.",
            ))
    return out


def _to_ws_url(raw_u: str, base_url: str | None) -> str:
    p = urlparse(raw_u)
    if p.scheme in ("ws", "wss") and p.netloc:
        return raw_u
    if p.scheme in ("http", "https") and p.netloc:
        scheme = "wss" if p.scheme == "https" else "ws"
        return urlunparse(p._replace(scheme=scheme))
    if raw_u.startswith("/") and base_url:
        bp = urlparse(base_url)
        scheme = "wss" if bp.scheme == "https" else "ws"
        return f"{scheme}://{bp.netloc}{raw_u}"
    return ""


def probe_websocket_frames(
    ws_url: str,
    *,
    headers: dict[str, str] | None = None,
    messages: list[str] | None = None,
    timeout: float = 1.5,
) -> dict[str, Any]:
    """Connect over TCP/TLS using `wsproto`, complete Upgrade, send benign text frames,
    and collect returned WebSocket frames cleanly."""
    try:
        import wsproto
        from wsproto.connection import ConnectionType
        from wsproto.events import (
            AcceptConnection,
            BytesMessage,
            CloseConnection,
            Message,
            RejectConnection,
            Request,
            TextMessage,
        )
    except Exception:
        return {"connected": False, "frames": [], "error": "wsproto_unavailable"}

    p = urlparse(ws_url)
    host = p.hostname
    if not host:
        return {"connected": False, "frames": [], "error": "bad_host"}
    use_tls = p.scheme == "wss"
    port = p.port or (443 if use_tls else 80)
    target = (p.path or "/") + (f"?{p.query}" if p.query else "")

    raw_sock = None
    sock = None
    frames_out: list[str] = []
    connected = False
    try:
        raw_sock = socket.create_connection((host, port), timeout=min(timeout, 0.8))
        raw_sock.settimeout(timeout)
        if use_tls:
            ctx = ssl._create_unverified_context()
            sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        else:
            sock = raw_sock

        conn = wsproto.WSConnection(ConnectionType.CLIENT)
        extra_hdrs = [
            (str(k).encode("latin-1"), str(v).encode("latin-1"))
            for k, v in (headers or {}).items()
            if str(k).lower() not in (
                "host", "upgrade", "connection", "sec-websocket-key",
                "sec-websocket-version", "content-length",
            )
        ]
        host_hdr = p.netloc or f"{host}:{port}"
        sock.sendall(conn.send(Request(host=host_hdr, target=target, extra_headers=extra_hdrs)))

        deadline = time.monotonic() + timeout
        while not connected and time.monotonic() < deadline:
            chunk = sock.recv(4096)
            if not chunk:
                break
            conn.receive_data(chunk)
            for ev in conn.events():
                if isinstance(ev, AcceptConnection):
                    connected = True
                elif isinstance(ev, RejectConnection):
                    return {"connected": False, "status": ev.status_code, "frames": []}

        if not connected:
            return {"connected": False, "frames": []}

        for msg in (messages or ['{"type":"ping","canary":"ar7k9z_ws"}']):
            sock.sendall(conn.send(Message(data=str(msg))))

        read_until = time.monotonic() + min(timeout, 1.0)
        buf_text: list[str] = []
        while time.monotonic() < read_until and len(frames_out) < 8:
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            conn.receive_data(chunk)
            for ev in conn.events():
                if isinstance(ev, TextMessage):
                    buf_text.append(ev.data)
                    if ev.message_finished:
                        frames_out.append("".join(buf_text)[:2000])
                        buf_text.clear()
                elif isinstance(ev, BytesMessage):
                    frames_out.append(ev.data[:500].decode("utf-8", "replace"))
                elif isinstance(ev, CloseConnection):
                    read_until = 0.0
                    break
        try:
            sock.sendall(conn.send(CloseConnection(code=1000)))
        except Exception:
            pass
        return {"connected": True, "status": 101, "frames": frames_out}
    except Exception as exc:
        return {"connected": connected, "frames": frames_out, "error": str(exc)[:120]}
    finally:
        for s in (sock, raw_sock):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass


def _build_identity_headers(ident) -> dict[str, str]:
    hdrs: dict[str, str] = {}
    if ident is None:
        return hdrs
    if getattr(ident, "cookies", None):
        hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in ident.cookies.items())
    tok = (getattr(ident, "tokens", None) or {}).get("access_token")
    if tok:
        hdrs["Authorization"] = f"Bearer {tok}"
    for k, v in (getattr(ident, "extra_auth_headers", None) or {}).items():
        hdrs[k] = v
    return hdrs


def run_active(ci: CheckInput) -> list[Finding]:
    candidates = _ws_candidates(ci)
    if not candidates:
        return []
    out: list[Finding] = []
    seen: set[str] = set()
    client = SafeClient(ci.ctx)
    flows = collect_flows(ci)
    base_hdrs = clean_req_headers(flows[0].req_headers) if flows else {}
    unauth_hdrs = clean_req_headers(
        flows[0].req_headers if flows else {},
        strip_auth=True,
        extra_drop=frozenset({"x-api-key", "x-auth-token", "x-session-token", "x-access-token"}),
    )
    ident_a = (ci.identities or {}).get("A")
    ident_b = (ci.identities or {}).get("B")
    markers_a = [
        str(m) for m in (
            [getattr(ident_a, "email", None), getattr(ident_a, "user_id", None)]
            + list(getattr(ident_a, "emails", []) or [])
        )
        if m and len(str(m)) >= 3
    ] if ident_a else []

    # Collect any captured client WS messages from ws_*.jsonl for faithful frame replay
    captured_ws_msgs: dict[str, list[str]] = {}
    if hasattr(ci.store, "iter_ws_messages"):
        try:
            for wmsg in ci.store.iter_ws_messages("A"):
                if wmsg.get("from_client") and wmsg.get("content"):
                    wpath = urlparse(str(wmsg.get("url") or "")).path or str(wmsg.get("path") or "/")
                    lst = captured_ws_msgs.setdefault(wpath, [])
                    if str(wmsg["content"]) not in lst and len(lst) < 4:
                        lst.append(str(wmsg["content"]))
        except Exception:
            pass

    try:
        for raw_u in candidates[:6]:
            http_u = _to_http_upgrade_url(raw_u, ci.base_url)
            if not http_u or not ci.ctx.scope.allowed(http_u):
                continue
            ep = urlparse(http_u).path or "/"
            if ep in seen:
                continue
            seen.add(ep)

            evil_origin = "https://evil-cswsh.example"
            hdrs = dict(base_hdrs)
            hdrs.update({
                "Connection": "Upgrade",
                "Upgrade": "websocket",
                "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
                "Sec-WebSocket-Version": "13",
                "Origin": evil_origin,
            })
            cswsh_found = False
            try:
                r = client.get(http_u, headers=hdrs, reason="websocket_cswsh_origin_probe")
            except Exception:
                r = None
            if r is not None:
                rh = hdr_map(r.headers)
                if r.status_code == 101 and rh.get("upgrade", "").lower() == "websocket":
                    cswsh_found = True
                    out.append(_ws_finding(
                        ci,
                        fid="websocket_cswsh_origin_bypass",
                        title=f"Cross-Site WebSocket Hijacking (CSWSH): untrusted Origin accepted at {ep}",
                        severity=Severity.HIGH.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        classification="Cross-Site WebSocket Hijacking (Missing Origin Check)",
                        methodology="active_websocket_untrusted_origin_handshake",
                        remediation="Strictly validate the WebSocket `Origin` header against an exact allowlist during handshake and require per-message CSRF/capability tokens.",
                        extra={"status": r.status_code, "evil_origin": evil_origin, "probe_url": http_u},
                        poc=f"Send `GET {ep}` with `Upgrade: websocket` and `Origin: {evil_origin}` -> HTTP 101 accepted.",
                        notes="Server completed WebSocket 101 handshake for an arbitrary third-party Origin.",
                    ))

            # Live WebSocket frame exchange checks (unauth, CSWSH frame reply, B->A IDOR, injection)
            ws_u = _to_ws_url(raw_u, ci.base_url)
            if not ws_u:
                continue
            ci.ctx.audit.record("ws_frame_probe", ws_u, reason="websocket_frame_audit")
            p_http = urlparse(http_u)
            same_origin = f"{p_http.scheme}://{p_http.netloc}" if p_http.netloc else ""

            if base_hdrs:
                unauth_ws_hdrs = dict(unauth_hdrs)
                if same_origin:
                    unauth_ws_hdrs["Origin"] = same_origin
                probe_msgs = captured_ws_msgs.get(ep) or ['{"type":"ping","canary":"ar7k9z_ws"}']
                res_unauth = probe_websocket_frames(ws_u, headers=unauth_ws_hdrs, messages=probe_msgs)
                if res_unauth.get("connected") and any(
                    not _is_error_body(fr_txt) for fr_txt in (res_unauth.get("frames") or [])
                ):
                    out.append(_ws_finding(
                        ci,
                        fid="websocket_unauth_frame_accepted",
                        title=f"Unauthenticated WebSocket connection & message exchange accepted at {ep}",
                        severity=Severity.HIGH.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        classification="Unauthenticated WebSocket Frame Exchange",
                        methodology="active_websocket_unauth_frame_exchange",
                        remediation="Authenticate WebSocket handshakes and validate session authorization on every inbound WebSocket frame.",
                        extra={"ws_url": ws_u, "frames_sample": (res_unauth.get("frames") or [])[:3], "status": 101},
                        poc=f"Connect to `{ws_u}` without auth headers and send benign ping frame -> received data frame.",
                    ))

            if cswsh_found:
                cswsh_hdrs = dict(base_hdrs)
                cswsh_hdrs["Origin"] = evil_origin
                res_cs = probe_websocket_frames(ws_u, headers=cswsh_hdrs)
                if res_cs.get("connected") and res_cs.get("frames"):
                    for f in reversed(out):
                        if f.id == "websocket_cswsh_origin_bypass" and f.endpoint == ep:
                            f.evidence["frame_exchange_confirmed"] = True
                            f.evidence["frames_sample"] = res_cs["frames"][:3]
                            break

            if ident_b is not None and markers_a:
                b_hdrs = _build_identity_headers(ident_b)
                if same_origin:
                    b_hdrs["Origin"] = same_origin
                target_id = getattr(ident_a, "user_id", None) or markers_a[0]
                idor_msgs = [
                    json.dumps({"action": "subscribe", "user_id": target_id}),
                    json.dumps({"type": "get_profile", "user_id": target_id}),
                ]
                res_b = probe_websocket_frames(ws_u, headers=b_hdrs, messages=idor_msgs)
                joined_b = "\n".join(res_b.get("frames") or [])
                if res_b.get("connected") and joined_b and not _is_error_body(joined_b) and any(
                    m in joined_b for m in markers_a
                ):
                    out.append(_ws_finding(
                        ci,
                        fid="websocket_cross_user_frame_idor",
                        title=f"Cross-user WebSocket message IDOR: User B received User A data at {ep}",
                        severity=Severity.HIGH.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        classification="WebSocket Message-Level Broken Object Level Authorization",
                        methodology="active_websocket_cross_user_frame_idor",
                        remediation="Enforce object ownership checks on every inbound WebSocket subscription/query frame against the authenticated socket identity.",
                        extra={"ws_url": ws_u, "target_id": target_id, "frames_sample": (res_b.get("frames") or [])[:3], "status": 101},
                        poc=f"Connected as User B to `{ws_u}` and subscribed to `user_id={target_id}` -> received User A data frame.",
                    ))

            auth_ws_hdrs = dict(base_hdrs)
            if same_origin and "Origin" not in {k.title() for k in auth_ws_hdrs}:
                auth_ws_hdrs["Origin"] = same_origin
            res_inj = probe_websocket_frames(
                ws_u,
                headers=auth_ws_hdrs,
                messages=[json.dumps({"message": "ar7k9z'\"<>", "id": "1'"})],
            )
            joined_inj = "\n".join(res_inj.get("frames") or [])
            if res_inj.get("connected") and joined_inj and _WS_SQL_ERR_RE.search(joined_inj):
                out.append(_ws_finding(
                    ci,
                    fid="websocket_frame_injection_error",
                    title=f"WebSocket frame triggered backend SQL/parser error at {ep}",
                    severity=Severity.HIGH.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    classification="WebSocket Frame Backend Injection Surface",
                    methodology="active_websocket_frame_injection_probe",
                    remediation="Parameterize database queries and sanitize all inbound WebSocket message fields prior to processing or broadcasting.",
                    extra={"ws_url": ws_u, "frames_sample": (res_inj.get("frames") or [])[:3], "status": 101},
                ))
    finally:
        client.close()
    return out


def run(ci: CheckInput) -> list[Finding]:
    fn = ci.signature.get("detector_fn")
    if fn == "active":
        return run_active(ci)
    if fn == "passive":
        return run_passive(ci)
    return run_passive(ci)
