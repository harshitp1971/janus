"""HTTP Request Smuggling / Desync surface & safe CL.TE / TE.CL / TE.TE / H2 differential probes.

Passive (`detector_fn: passive`):
  - Flags explicit hop-by-hop / multi-proxy discrepancy signatures when conflicting proxy
    stacks appear alongside Transfer-Encoding / chunked anomalies.
Active (`detector_fn: active`, scope-gated, non-destructive):
  - Uses bounded raw TCP/TLS sockets (`probe_cl_te_differential`, `probe_te_cl_differential`,
    `probe_te_te_differential`) with baseline timing calibration to detect front-end/back-end
    desync only against directly reachable hosts.
  - Inspects HTTP/2 SETTINGS posture (`inspect_http2_settings_posture`) and tests safe
    HTTP/2 downgrade smuggling (`H2.CL`, `H2.TE`, and HTTP/2 CRLF-in-header framing) when `h2`
    is installed. Fails fast (<0.5s) cleanly when running against in-process/offline transports.
"""
from __future__ import annotations

import socket
import ssl
import struct
import time
from typing import Any
from urllib.parse import urlparse

from checks.base import CheckInput
from checks.common import build_evidence, collect_flows, hdr_map, make_finding
from core.models import Confidence, Finding, Severity

_H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
_H2_EMPTY_SETTINGS = b"\x00\x00\x00\x04\x00\x00\x00\x00\x00"
_H2_SETTING_NAMES = {
    1: "header_table_size",
    2: "enable_push",
    3: "max_concurrent_streams",
    4: "initial_window_size",
    5: "max_frame_size",
    6: "max_header_list_size",
}


def parse_http2_settings_frame(raw: bytes) -> dict[str, int] | None:
    """Parse server-advertised RFC 9113 HTTP/2 SETTINGS parameters from raw frame bytes."""
    idx = 0
    while idx + 9 <= len(raw):
        length = int.from_bytes(raw[idx: idx + 3], "big")
        ftype = raw[idx + 3]
        flags = raw[idx + 4]
        end = idx + 9 + length
        if end > len(raw):
            break
        payload = raw[idx + 9: end]
        # Type 0x04 = SETTINGS, flags & 0x01 = ACK (empty ack frame carries no parameters)
        if ftype == 0x04 and not (flags & 0x01) and length % 6 == 0:
            parsed: dict[str, int] = {}
            for off in range(0, length, 6):
                sid, sval = struct.unpack("!HI", payload[off: off + 6])
                parsed[_H2_SETTING_NAMES.get(sid, f"setting_{sid}")] = sval
            return parsed
        idx = end
    return None


def inspect_http2_settings_posture(host: str, port: int, use_tls: bool, timeout: float = 2.0) -> dict[str, Any] | None:
    """Perform ONE benign TLS/HTTP2 handshake to read initial server SETTINGS without sending floods."""
    raw_sock = None
    sock = None
    try:
        raw_sock = socket.create_connection((host, port), timeout=timeout)
        raw_sock.settimeout(timeout)
        alpn = ""
        if use_tls:
            ctx = ssl._create_unverified_context()
            if hasattr(ctx, "set_alpn_protocols"):
                ctx.set_alpn_protocols(["h2", "http/1.1"])
            sock = ctx.wrap_socket(raw_sock, server_hostname=host)
            alpn = (sock.selected_alpn_protocol() or "") if hasattr(sock, "selected_alpn_protocol") else ""
            if alpn and alpn != "h2":
                return None
        else:
            return None

        sock.sendall(_H2_PREFACE + _H2_EMPTY_SETTINGS)
        buf = b""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and len(buf) < 8192:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
            settings = parse_http2_settings_frame(buf)
            if settings is not None:
                return {"alpn": alpn or "h2", "settings": settings}
    except Exception:
        return None
    finally:
        for s in (sock, raw_sock):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
    return None


def _smuggle_finding(
    ci: CheckInput,
    *,
    fid: str,
    title: str,
    severity: str,
    confidence: str,
    endpoint: str,
    classification: str,
    methodology: str,
    extra: dict[str, Any] | None = None,
    poc: str = "",
) -> Finding:
    ev = build_evidence(
        classification=classification,
        methodology=methodology,
        target=endpoint,
        remediation="Enforce HTTP/2 end-to-end where possible, normalize `Content-Length` / `Transfer-Encoding` strictly at every proxy hop, and reject ambiguous requests containing both headers.",
        extra=extra,
    )
    return make_finding(
        ci.signature,
        fid=fid,
        title=title,
        category="http-smuggling",
        severity=severity,
        confidence=confidence,
        endpoint=endpoint,
        default_ref="PortSwigger HTTP Request Smuggling",
        evidence=ev,
        poc=poc,
    )


def _send_raw_http1(host: str, port: int, use_tls: bool, raw_req: bytes, timeout: float = 2.5) -> tuple[float, bytes]:
    t0 = time.monotonic()
    raw_sock = socket.create_connection((host, port), timeout=timeout)
    sock = raw_sock
    try:
        if hasattr(raw_sock, "settimeout"):
            raw_sock.settimeout(timeout)
        if use_tls:
            ctx = ssl._create_unverified_context()
            sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        sock.sendall(raw_req)
        chunks = []
        while True:
            try:
                data = sock.recv(4096)
            except socket.timeout:
                return (time.monotonic() - t0) * 1000, b"".join(chunks)
            if not data:
                break
            chunks.append(data)
            if b"\r\n\r\n" in b"".join(chunks):
                break
        return (time.monotonic() - t0) * 1000, b"".join(chunks)
    finally:
        for s in (sock, raw_sock):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass


def _confirm_timing_desync(
    host: str,
    port: int,
    use_tls: bool,
    path: str,
    probe_req: bytes,
    technique: str,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Send clean baseline then repeat ambiguous framing probe twice to reject transient drops."""
    clean_req = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: 4\r\n"
        f"Connection: close\r\n\r\n"
        f"a=1\n"
    ).encode()
    try:
        base_ms, _ = _send_raw_http1(host, port, use_tls, clean_req, timeout=2.0)
        probe_ms_1, raw1 = _send_raw_http1(host, port, use_tls, probe_req, timeout=2.5)
    except Exception:
        return None
    if probe_ms_1 > max(1800.0, base_ms * 4.0) and not raw1:
        try:
            probe_ms_2, raw2 = _send_raw_http1(host, port, use_tls, probe_req, timeout=2.5)
        except Exception:
            return None
        if probe_ms_2 > max(1800.0, base_ms * 4.0) and not raw2:
            res: dict[str, Any] = {
                "technique": technique,
                "baseline_ms": round(base_ms, 1),
                "probe_ms_1": round(probe_ms_1, 1),
                "probe_ms_2": round(probe_ms_2, 1),
            }
            if extra:
                res.update(extra)
            return res
    return None


def probe_cl_te_differential(host: str, port: int, use_tls: bool, path: str = "/") -> dict[str, Any] | None:
    """Safely measure baseline vs CL.TE ambiguous-body timing differential (PortSwigger method)."""
    # Benign truncated CL.TE check: CL=6 covers `3\r\na=1`, leaving backend expecting final `0\r\n\r\n` if FE passes TE
    cl_te_req = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"Content-Length: 6\r\n"
        f"Connection: keep-alive\r\n\r\n"
        f"3\r\n"
        f"a=1"
    ).encode()
    return _confirm_timing_desync(host, port, use_tls, path, cl_te_req, "CL.TE_timeout_differential")


def probe_te_cl_differential(host: str, port: int, use_tls: bool, path: str = "/") -> dict[str, Any] | None:
    """Safely measure baseline vs TE.CL timing differential: FE sends 5-byte `0\\r\\n\\r\\n`, BE waits for CL=6."""
    te_cl_req = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"Content-Length: 6\r\n"
        f"Connection: keep-alive\r\n\r\n"
        f"0\r\n\r\n"
    ).encode()
    return _confirm_timing_desync(host, port, use_tls, path, te_cl_req, "TE.CL_timeout_differential")


_TE_TE_OBFUSCATIONS: tuple[tuple[str, str], ...] = (
    ("te_dup_xchunked", "Transfer-Encoding: chunked\r\nTransfer-Encoding: xchunked"),
    ("te_dup_cow_first", "Transfer-Encoding: cow\r\nTransfer-Encoding: chunked"),
    ("te_space_before_colon", "Transfer-Encoding : chunked"),
    ("te_tab_value", "Transfer-Encoding:\tchunked"),
    ("te_obs_fold", "Transfer-Encoding:\r\n chunked"),
    ("te_case_mix", "TrAnSfEr-EnCoDiNg: chunked\r\nTransfer-Encoding: xchunked"),
)


def probe_te_te_differential(host: str, port: int, use_tls: bool, path: str = "/") -> dict[str, Any] | None:
    """Test obfuscated Transfer-Encoding variants (TE.TE) where FE/BE disagree on chunked parsing."""
    for variant, te_hdr in _TE_TE_OBFUSCATIONS:
        req = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"{te_hdr}\r\n"
            f"Content-Length: 6\r\n"
            f"Connection: keep-alive\r\n\r\n"
            f"3\r\n"
            f"a=1"
        ).encode()
        hit = _confirm_timing_desync(
            host, port, use_tls, path, req, "TE.TE_obfuscated_differential",
            extra={"obfuscation": variant},
        )
        if hit:
            return hit
    return None


def _open_h2_socket(host: str, port: int, use_tls: bool, timeout: float = 2.5):
    raw = socket.create_connection((host, port), timeout=timeout)
    if hasattr(raw, "settimeout"):
        raw.settimeout(timeout)
    if not use_tls:
        return None, raw
    ctx = ssl._create_unverified_context()
    if hasattr(ctx, "set_alpn_protocols"):
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    tls_sock = ctx.wrap_socket(raw, server_hostname=host)
    alpn = (tls_sock.selected_alpn_protocol() or "") if hasattr(tls_sock, "selected_alpn_protocol") else ""
    if alpn and alpn != "h2":
        tls_sock.close()
        return None, raw
    return tls_sock, raw


def _h2_exchange_single(
    host: str,
    port: int,
    use_tls: bool,
    headers: list[tuple[str, str]],
    body: bytes = b"",
    timeout: float = 2.5,
) -> dict[str, Any] | None:
    """Send one HTTP/2 stream with raw header tuples (validation disabled for downgrade testing)."""
    try:
        from h2.config import H2Configuration
        from h2.connection import H2Connection
        from h2.events import DataReceived, ResponseReceived, StreamEnded, StreamReset
    except Exception:
        return None

    sock = None
    raw_sock = None
    try:
        sock, raw_sock = _open_h2_socket(host, port, use_tls, timeout=timeout)
    except Exception:
        return None
    if sock is None:
        try:
            if raw_sock is not None:
                raw_sock.close()
        except Exception:
            pass
        return None

    t0 = time.monotonic()
    status = 0
    resp_headers: dict[str, str] = {}
    resp_body = b""
    reset_err = None
    timed_out = False
    try:
        cfg = H2Configuration(client_side=True, header_encoding="utf-8")
        if hasattr(cfg, "validate_outbound_headers"):
            cfg.validate_outbound_headers = False
        if hasattr(cfg, "normalize_outbound_headers"):
            cfg.normalize_outbound_headers = False
        conn = H2Connection(config=cfg)
        conn.initiate_connection()
        conn.send_headers(1, headers, end_stream=not bool(body))
        if body:
            conn.send_data(1, body, end_stream=True)
        sock.sendall(conn.data_to_send())

        deadline = time.monotonic() + timeout
        done = False
        while not done and time.monotonic() < deadline:
            try:
                data = sock.recv(4096)
            except socket.timeout:
                timed_out = True
                break
            if not data:
                break
            events = conn.receive_data(data)
            for ev in events:
                if isinstance(ev, ResponseReceived):
                    for k, v in ev.headers:
                        ks = k.decode("utf-8", "replace") if isinstance(k, bytes) else str(k)
                        vs = v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v)
                        if ks == ":status":
                            try:
                                status = int(vs)
                            except ValueError:
                                pass
                        else:
                            resp_headers[ks.lower()] = vs
                elif isinstance(ev, DataReceived):
                    resp_body += ev.data
                elif isinstance(ev, StreamReset):
                    reset_err = getattr(ev, "error_code", "reset")
                    done = True
                elif isinstance(ev, StreamEnded):
                    done = True
            pending = conn.data_to_send()
            if pending:
                sock.sendall(pending)
        return {
            "status": status,
            "headers": resp_headers,
            "body": resp_body[:1500].decode("utf-8", "replace"),
            "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
            "reset": reset_err,
            "timed_out": timed_out,
        }
    except Exception:
        return None
    finally:
        for s in (sock, raw_sock):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass


def probe_h2_downgrade_smuggling(host: str, port: int, use_tls: bool, path: str = "/") -> list[dict[str, Any]]:
    """Test H2.TE (forbidden Transfer-Encoding in HTTP/2) and CRLF-in-header-value downgrade smuggling."""
    if not use_tls:
        return []
    base_hdrs = [
        (":method", "POST"),
        (":path", path),
        (":authority", host),
        (":scheme", "https"),
        ("content-type", "application/x-www-form-urlencoded"),
    ]
    base = _h2_exchange_single(host, port, True, base_hdrs + [("content-length", "3")], b"a=1", timeout=2.0)
    if base is None or not base.get("status"):
        return []

    findings: list[dict[str, Any]] = []
    # 1) H2.TE: HTTP/2 RFC 9113 forbids Transfer-Encoding; forwarding it enables H2.TE desync
    te_res = _h2_exchange_single(
        host, port, True,
        base_hdrs + [("transfer-encoding", "chunked")],
        b"3\r\na=1",
        timeout=2.2,
    )
    if te_res and not te_res.get("reset"):
        te_st = int(te_res.get("status") or 0)
        if te_res.get("timed_out") or (te_st and te_st != 400 and (te_st in (200, 201, 202, 502, 504) or te_res["elapsed_ms"] > max(1500.0, base["elapsed_ms"] * 4.0))):
            findings.append({
                "kind": "h2_te",
                "status": te_st,
                "timed_out": bool(te_res.get("timed_out")),
                "baseline_ms": base["elapsed_ms"],
                "probe_ms": te_res["elapsed_ms"],
            })

    # 2) HTTP/2 CRLF inside header value injecting Transfer-Encoding or canary header
    crlf_res = _h2_exchange_single(
        host, port, True,
        base_hdrs + [("x-ar-h2-probe", "ok\r\nTransfer-Encoding: chunked")],
        b"3\r\na=1",
        timeout=2.2,
    )
    if crlf_res and not crlf_res.get("reset"):
        crlf_st = int(crlf_res.get("status") or 0)
        if crlf_res.get("timed_out") or (
            crlf_st in (400, 501, 502, 504) and crlf_st != base["status"]
            and any(tok in (crlf_res.get("body") or "").lower() for tok in ("chunk", "transfer-encoding", "malformed"))
        ):
            findings.append({
                "kind": "h2_header_crlf",
                "status": crlf_st,
                "timed_out": bool(crlf_res.get("timed_out")),
                "baseline_status": base["status"],
                "probe_ms": crlf_res["elapsed_ms"],
            })
    return findings


def run_passive(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for fr in collect_flows(ci):
        rh = hdr_map(fr.resp_headers)
        reqh = hdr_map(fr.req_headers)
        ep = (fr.path or "").split("?")[0]
        if "content-length" in reqh and "transfer-encoding" in reqh:
            if ("cl_te", ep) not in seen:
                seen.add(("cl_te", ep))
                out.append(_smuggle_finding(
                    ci,
                    fid="request_smuggling_cl_te_headers_seen",
                    title=f"Ambiguous Content-Length + Transfer-Encoding headers accepted at {ep}",
                    severity=Severity.HIGH.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    classification="Ambiguous CL+TE Request Framing Accepted",
                    methodology="passive_cl_te_framing_audit",
                    extra={"status": fr.status, "server": rh.get("server", ""), "via": rh.get("via", "")},
                ))
        upg = rh.get("upgrade", "").lower()
        req_upg = reqh.get("upgrade", "").lower()
        if ("h2c" in upg or "h2c" in req_upg) and ("h2c", ep) not in seen:
            seen.add(("h2c", ep))
            out.append(_smuggle_finding(
                ci,
                fid="http2_h2c_upgrade_surface",
                title=f"Cleartext HTTP/2 upgrade (`Upgrade: h2c`) surface observed at {ep}",
                severity=Severity.MEDIUM.value if (fr.status == 101 or "h2c" in upg) else Severity.LOW.value,
                confidence=Confidence.HIGH.value if fr.status == 101 else Confidence.MEDIUM.value,
                endpoint=ep,
                classification="HTTP/2 Cleartext Upgrade (h2c) Exposure",
                methodology="passive_h2c_upgrade_audit",
                extra={"status": fr.status, "upgrade_resp": rh.get("upgrade", ""), "via": rh.get("via", "")},
            ))
    return out


def run_active(ci: CheckInput) -> list[Finding]:
    target = ci.base_url or ""
    if not target:
        flows = collect_flows(ci)
        target = flows[0].url if flows else ""
    if not target or not ci.ctx.scope.allowed(target):
        return []
    p = urlparse(target)
    host = p.hostname
    if not host:
        return []
    use_tls = p.scheme == "https"
    port = p.port or (443 if use_tls else 80)

    # Fast pre-flight connectivity check (avoids blocking on in-process WSGI transports)
    try:
        probe_sock = socket.create_connection((host, port), timeout=0.5)
        probe_sock.close()
    except Exception:
        return []

    ci.ctx.audit.record("smuggling_probe", target, reason="cl_te_te_cl_te_te_differential")
    out: list[Finding] = []
    ep_path = p.path or "/"
    hit_cl_te = probe_cl_te_differential(host, port, use_tls, path=ep_path)
    if hit_cl_te:
        out.append(_smuggle_finding(
            ci,
            fid="request_smuggling_cl_te_confirmed",
            title=f"Potential HTTP Request Smuggling (CL.TE timeout differential) at {ep_path}",
            severity=Severity.HIGH.value,
            confidence=Confidence.MEDIUM.value,
            endpoint=ep_path,
            classification="HTTP/1.1 CL.TE Framing Timeout Differential",
            methodology="active_cl_te_socket_differential",
            extra=hit_cl_te,
            poc=f"Repeated benign CL+TE truncated chunk probe timed out ({hit_cl_te['probe_ms_1']}ms vs {hit_cl_te['baseline_ms']}ms baseline).",
        ))

    hit_te_cl = probe_te_cl_differential(host, port, use_tls, path=ep_path)
    if hit_te_cl:
        out.append(_smuggle_finding(
            ci,
            fid="request_smuggling_te_cl_confirmed",
            title=f"Potential HTTP Request Smuggling (TE.CL timeout differential) at {ep_path}",
            severity=Severity.HIGH.value,
            confidence=Confidence.MEDIUM.value,
            endpoint=ep_path,
            classification="HTTP/1.1 TE.CL Framing Timeout Differential",
            methodology="active_te_cl_socket_differential",
            extra=hit_te_cl,
            poc=f"Repeated benign TE.CL (`0\\r\\n\\r\\n` with `Content-Length: 6`) probe timed out ({hit_te_cl['probe_ms_1']}ms vs {hit_te_cl['baseline_ms']}ms baseline).",
        ))

    hit_te_te = probe_te_te_differential(host, port, use_tls, path=ep_path)
    if hit_te_te:
        out.append(_smuggle_finding(
            ci,
            fid="request_smuggling_te_te_confirmed",
            title=f"Potential HTTP Request Smuggling (TE.TE obfuscated `{hit_te_te.get('obfuscation')}`) at {ep_path}",
            severity=Severity.HIGH.value,
            confidence=Confidence.MEDIUM.value,
            endpoint=ep_path,
            classification="HTTP/1.1 TE.TE Obfuscated Transfer-Encoding Differential",
            methodology="active_te_te_socket_differential",
            extra=hit_te_te,
            poc=f"Obfuscated TE probe `{hit_te_te.get('obfuscation')}` triggered repeated timeout ({hit_te_te['probe_ms_1']}ms vs {hit_te_te['baseline_ms']}ms baseline).",
        ))

    # Strictly benign single-handshake HTTP/2 SETTINGS posture inspection (zero floods)
    h2_posture = inspect_http2_settings_posture(host, port, use_tls)
    if h2_posture and isinstance(h2_posture.get("settings"), dict):
        st = h2_posture["settings"]
        max_streams = st.get("max_concurrent_streams")
        if max_streams is None or max_streams > 1000:
            out.append(_smuggle_finding(
                ci,
                fid="http2_unbounded_concurrent_streams",
                title=f"HTTP/2 server advertises unbounded/high MAX_CONCURRENT_STREAMS ({max_streams or 'unlimited'})",
                severity=Severity.LOW.value,
                confidence=Confidence.HIGH.value,
                endpoint=p.path or "/",
                classification="HTTP/2 Protocol Stream-Concurrency Hardening Gap",
                methodology="active_single_handshake_http2_settings_audit",
                extra={"alpn": h2_posture.get("alpn"), "settings": st},
                poc=f"Single TLS ALPN h2 handshake on {host}:{port} reported SETTINGS={st}.",
            ))
        max_hdr_list = st.get("max_header_list_size")
        if max_hdr_list is None or max_hdr_list > 65536:
            out.append(_smuggle_finding(
                ci,
                fid="http2_unbounded_header_list_size",
                title=f"HTTP/2 server omits/permits large MAX_HEADER_LIST_SIZE ({max_hdr_list or 'unlimited'})",
                severity=Severity.LOW.value,
                confidence=Confidence.HIGH.value,
                endpoint=p.path or "/",
                classification="HTTP/2 Header-Block Memory & CONTINUATION Limit Gap",
                methodology="active_single_handshake_http2_settings_audit",
                extra={"alpn": h2_posture.get("alpn"), "settings": st},
                poc=f"Single TLS ALPN h2 handshake on {host}:{port} reported SETTINGS={st}.",
            ))

    # Optional HTTP/2 -> HTTP/1.1 H2.CL, H2.TE, and CRLF-in-header downgrade checks
    if use_tls:
        for h2_hit in probe_h2_downgrade_smuggling(host, port, True, path=ep_path):
            kind = h2_hit["kind"]
            if kind == "h2_te":
                out.append(_smuggle_finding(
                    ci,
                    fid="request_smuggling_h2_te_accepted",
                    title=f"HTTP/2 H2.TE smuggling surface: forbidden `Transfer-Encoding: chunked` forwarded at {ep_path}",
                    severity=Severity.HIGH.value,
                    confidence=Confidence.MEDIUM.value,
                    endpoint=ep_path,
                    classification="HTTP/2 H2.TE Protocol Downgrade Anomaly",
                    methodology="active_h2_te_downgrade_probe",
                    extra=h2_hit,
                    poc=f"HTTP/2 stream carrying forbidden `transfer-encoding: chunked` was not rejected ({h2_hit}).",
                ))
            elif kind == "h2_header_crlf":
                out.append(_smuggle_finding(
                    ci,
                    fid="request_smuggling_h2_header_crlf",
                    title=f"HTTP/2 header-value CRLF injection forwarded during downgrade at {ep_path}",
                    severity=Severity.HIGH.value,
                    confidence=Confidence.MEDIUM.value,
                    endpoint=ep_path,
                    classification="HTTP/2 Header CRLF Downgrade Smuggling",
                    methodology="active_h2_crlf_header_probe",
                    extra=h2_hit,
                    poc=f"HTTP/2 header containing CRLF triggered downstream framing differential ({h2_hit}).",
                ))
        try:
            import httpx
            with httpx.Client(http2=True, verify=False, timeout=4.0) as h2c:
                r_base = h2c.get(target)
                if getattr(r_base, "http_version", "") == "HTTP/2":
                    r_h2cl = h2c.post(target, headers={"content-length": "0"}, content=b"ar_h2cl=1")
                    if r_h2cl.status_code == 200 and r_h2cl.status_code != r_base.status_code:
                        out.append(_smuggle_finding(
                            ci,
                            fid="request_smuggling_h2_cl_anomaly",
                            title=f"HTTP/2 downgraded request with mismatched content-length accepted ({ep_path})",
                            severity=Severity.MEDIUM.value,
                            confidence=Confidence.LOW.value,
                            endpoint=ep_path,
                            classification="HTTP/2 H2.CL Framing Anomaly",
                            methodology="active_h2_cl_probe",
                            extra={"http_version": "HTTP/2", "status": r_h2cl.status_code},
                        ))
        except Exception:
            pass
    return out


def run(ci: CheckInput) -> list[Finding]:
    fn = ci.signature.get("detector_fn")
    if fn == "active":
        return run_active(ci)
    if fn == "passive":
        return run_passive(ci)
    return run_passive(ci)

