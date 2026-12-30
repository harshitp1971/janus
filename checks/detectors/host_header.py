"""Grandmaster Host Header & Routing Discrepancy Detector (active + passive).

Passive (`detector_fn: passive`):
  - Flags captured flows where `Host`, `X-Forwarded-Host`, `X-Host`, `X-Original-Host`,
    `True-Client-Host`, or RFC 7239 `Forwarded` values appear reflected in `Location`,
    `Refresh`, HTML attributes, or JSON responses.

Active (`detector_fn: active`, scope-gated via SafeClient + safe raw HTTP/1.1):
  1. Forwarding & Override Header Matrix (`X-Forwarded-Host`, `X-Host`,
     `X-Forwarded-Server`, `X-HTTP-Host-Override`, `X-Original-Host`, `True-Client-Host`,
     `Base-Url`, `X-Proxy-URL`, RFC 7239 `Forwarded` single/quoted/multi-hop).
  2. Host Header Parser Differentials (`Host` direct override, userinfo `netloc:@canary`,
     non-numeric port `host:canary`, prefix/suffix `host.canary` / `canary.host`,
     comma-separated dual-value `Host`, space/port `netloc:80@canary`).
  3. Ambiguous Raw HTTP/1.1 Wire Requests (when target TCP/TLS listener is reachable):
       - Duplicate `Host` headers (`Host: legit` + `Host: canary`, and reversed)
       - Request-line Absolute-Form URI vs `Host` discrepancy (`GET https://canary/...` + `Host: legit`,
         and `GET https://legit/...` + `Host: canary`)
       - Connection-State Keep-Alive Desync (req #1 benign `Host: legit`, req #2 `Host: canary`
         reusing the exact same persistent socket)
  4. Dangling Markup / Attribute Breakout Escalation:
       - ONLY when an injection endpoint already confirms HTML/attribute reflection, probes
         quote/bracket breakout (`" ar-hm='1`) to distinguish benign reflection vs XSS/exfil.
  5. Virtual Host Routing Bypass (`Host: localhost` / `Host: 127.0.0.1`) strictly verified
     against bogus vhost negative control (`ar-nonexistent-vhost-9x.invalid`).
  6. Unkeyed Cache Poisoning Confirmation (`?ar_hcb=` cache-busted follow-up) & OOB Routing SSRF.
"""
from __future__ import annotations

import re
import socket
import ssl
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from checks.base import CheckInput
from checks.common import (
    build_evidence,
    clean_req_headers,
    collect_flows,
    hdr_map,
    make_finding,
    responses_near_identical,
    synthetic_flows_from_endpoints,
)
from core.http import SafeClient
from core.models import Confidence, Finding, FlowRecord, Severity

_CANARY_DOMAIN = "evil.ar7k9z.example"
_BOGUS_VHOST = "ar-nonexistent-vhost-9x.invalid"
_DROP_HOST_HDRS = frozenset({
    "x-forwarded-host", "x-host", "x-forwarded-server",
    "x-http-host-override", "x-original-host", "true-client-host",
    "forwarded", "base-url", "x-proxy-url",
    "x-forwarded-port", "x-forwarded-scheme", "x-forwarded-proto", "x-forwarded-prefix",
})
_SENSITIVE_LINK_PATH_RE = re.compile(
    r"(?i)(forgot|reset|recover|invite|verify|activate|magic|oauth|authorize|login)"
)
_SAFE_POST_RE = re.compile(r"(?i)(forgot|reset|recover|invite|verify|magic)")
_LINK_CONTEXT_RE = re.compile(
    r'(?i)(?:href|action|src|content|url|reset_link|invite_link)\s*[:=]\s*["\']?[^"\'>\s]*evil\.ar7k9z\.example'
)
_NOISE_PATH_RE = re.compile(r"(?i)\.(?:css|js|png|jpe?g|gif|webp|woff2?|ico|map|svg)$")
_VHOST_CANDIDATES = ("localhost", "127.0.0.1", "internal", "admin.localhost")


def _classify_reflection(resp, ep: str, canary: str = _CANARY_DOMAIN) -> tuple[str, str]:
    """Return `(reflected_in, severity)` for an observed Host header canary reflection."""
    rh = hdr_map(dict(getattr(resp, "headers", {}) or {}))
    loc = rh.get("location", "")
    refresh = rh.get("refresh", "")
    body = getattr(resp, "text", "") or ""
    sensitive_ep = bool(_SENSITIVE_LINK_PATH_RE.search(ep))

    if canary in loc or canary in refresh:
        return "location", (Severity.HIGH.value if sensitive_ep else Severity.MEDIUM.value)
    if _LINK_CONTEXT_RE.search(body):
        return "link_attribute", (Severity.HIGH.value if sensitive_ep else Severity.MEDIUM.value)
    if canary in body:
        return "body", (Severity.HIGH.value if sensitive_ep else Severity.MEDIUM.value)
    return "", Severity.INFO.value


def _cache_profile(resp) -> dict[str, Any]:
    rh = hdr_map(dict(getattr(resp, "headers", {}) or {}))
    cc = rh.get("cache-control", "").lower()
    xcache = rh.get("x-cache", "")
    age = rh.get("age", "")
    cacheable = (
        bool(xcache or age or "public" in cc or "s-maxage" in cc or "max-age=" in cc)
        and "no-store" not in cc
        and "private" not in cc
    )
    return {
        "cache_control": cc or "missing",
        "x_cache": xcache,
        "vary": rh.get("vary", ""),
        "cache_poisoning_risk": cacheable,
    }


def _add_cache_buster(url: str, key: str = "ar_hcb", val: str = "1") -> str:
    p = urlparse(url)
    qs = parse_qsl(p.query, keep_blank_values=True)
    qs = [(k, v) for k, v in qs if k != key] + [(key, val)]
    return urlunparse(p._replace(query=urlencode(qs)))


def _host_probes(target_url: str, captured_host: str) -> list[tuple[str, dict[str, str], str, str]]:
    """Return `(label, inject_headers, fid, methodology)` ordered by signal strength."""
    p = urlparse(target_url)
    netloc = p.netloc or captured_host or "app.example"
    hostname = p.hostname or netloc.split(":")[0]
    return [
        ("X-Forwarded-Host", {"X-Forwarded-Host": _CANARY_DOMAIN}, "host_header_reflection", "active_forwarding_header_probe"),
        ("X-Host", {"X-Host": _CANARY_DOMAIN}, "host_header_reflection", "active_forwarding_header_probe"),
        ("X-Forwarded-Server", {"X-Forwarded-Server": _CANARY_DOMAIN}, "host_header_reflection", "active_forwarding_header_probe"),
        ("X-HTTP-Host-Override", {"X-HTTP-Host-Override": _CANARY_DOMAIN}, "host_header_reflection", "active_forwarding_header_probe"),
        ("X-Original-Host", {"X-Original-Host": _CANARY_DOMAIN}, "host_header_reflection", "active_forwarding_header_probe"),
        ("True-Client-Host", {"True-Client-Host": _CANARY_DOMAIN}, "host_header_reflection", "active_forwarding_header_probe"),
        ("Base-Url", {"Base-Url": f"https://{_CANARY_DOMAIN}"}, "host_header_reflection", "active_override_url_header_probe"),
        ("X-Proxy-URL", {"X-Proxy-URL": f"https://{_CANARY_DOMAIN}/"}, "host_header_reflection", "active_override_url_header_probe"),
        ("Forwarded", {"Forwarded": f"host={_CANARY_DOMAIN};proto=https"}, "host_header_reflection", "active_rfc7239_forwarded_probe"),
        ("Forwarded_chained", {"Forwarded": f'for=127.0.0.1;host="{hostname}", host={_CANARY_DOMAIN}'}, "host_header_reflection", "active_rfc7239_chained_probe"),
        ("X-Forwarded-Port_inject", {"X-Forwarded-Port": _CANARY_DOMAIN}, "host_header_parser_bypass", "active_host_parser_differential"),
        ("Host_direct", {"Host": _CANARY_DOMAIN}, "host_header_reflection", "active_direct_host_probe"),
        ("Host_userinfo", {"Host": f"{netloc}:@{_CANARY_DOMAIN}"}, "host_header_parser_bypass", "active_host_parser_differential"),
        ("Host_port_userinfo", {"Host": f"{netloc}:80@{_CANARY_DOMAIN}"}, "host_header_parser_bypass", "active_host_parser_differential"),
        ("Host_port_inject", {"Host": f"{hostname}:{_CANARY_DOMAIN}"}, "host_header_parser_bypass", "active_host_parser_differential"),
        ("Host_suffix", {"Host": f"{hostname}.{_CANARY_DOMAIN}"}, "host_header_parser_bypass", "active_host_parser_differential"),
        ("Host_comma_dual", {"Host": f"{netloc}, {_CANARY_DOMAIN}"}, "host_header_parser_bypass", "active_host_parser_differential"),
    ]


def _send(client: SafeClient, fr: FlowRecord, headers: dict[str, str], reason: str, override_url: str = ""):
    method = fr.method.upper()
    url = override_url or fr.url
    try:
        if method == "GET":
            return client.get(url, headers=headers, reason=reason)
        if hasattr(client, "request"):
            body = fr.req_body.encode() if fr.req_body else None
            return client.request(method, url, headers=headers, content=body, reason=reason)
    except Exception:
        return None
    return None


def _read_http1_response(sock: socket.socket) -> str:
    chunks: list[bytes] = []
    while True:
        try:
            data = sock.recv(4096)
        except socket.timeout:
            break
        if not data:
            break
        chunks.append(data)
        raw = b"".join(chunks)
        if b"\r\n\r\n" in raw:
            hdr_part, rest = raw.split(b"\r\n\r\n", 1)
            cl_m = re.search(rb"(?i)content-length:\s*(\d+)", hdr_part)
            if cl_m:
                need = int(cl_m.group(1))
                if len(rest) >= need:
                    break
            elif b"\r\n0\r\n\r\n" in rest:
                break
            elif len(rest) > 0:
                break
    return b"".join(chunks).decode("utf-8", "replace")


def probe_ambiguous_raw_host(target_url: str) -> list[dict[str, str]]:
    """Run raw HTTP/1.1 ambiguous Host tests against a live TCP/TLS listener:
      1) Duplicate Host headers (legit + canary, canary + legit)
      2) Request-line Absolute-Form URI discrepancy (`GET http://canary/...`)
      3) Connection-state keep-alive Host switch (req #1 legit, req #2 canary)
    Returns empty cleanly if target is offline or in-process mocked transport.
    """
    p = urlparse(target_url)
    host = p.hostname
    if not host:
        return []
    use_tls = p.scheme == "https"
    port = p.port or (443 if use_tls else 80)
    netloc = p.netloc or host
    req_path = p.path or "/"
    if p.query:
        req_path = f"{req_path}?{p.query}"

    # Fast pre-flight connectivity check (<0.4s)
    try:
        s = socket.create_connection((host, port), timeout=0.4)
        s.close()
    except Exception:
        return []

    hits: list[dict[str, str]] = []

    def _connect():
        raw = socket.create_connection((host, port), timeout=2.0)
        raw.settimeout(2.0)
        if use_tls:
            raw = ssl._create_unverified_context().wrap_socket(raw, server_hostname=host)
        return raw

    wire_cases = (
        (
            "duplicate_host_second",
            f"GET {req_path} HTTP/1.1\r\nHost: {netloc}\r\nHost: {_CANARY_DOMAIN}\r\nConnection: close\r\n\r\n",
        ),
        (
            "duplicate_host_first",
            f"GET {req_path} HTTP/1.1\r\nHost: {_CANARY_DOMAIN}\r\nHost: {netloc}\r\nConnection: close\r\n\r\n",
        ),
        (
            "absolute_url_request_line",
            f"GET {p.scheme}://{_CANARY_DOMAIN}{req_path} HTTP/1.1\r\nHost: {netloc}\r\nConnection: close\r\n\r\n",
        ),
    )
    for tech, wire in wire_cases:
        sock = None
        try:
            sock = _connect()
            sock.sendall(wire.encode())
            raw_resp = _read_http1_response(sock)
            status_line = raw_resp.split("\r\n", 1)[0]
            if (
                any(f" {code}" in status_line for code in ("200", "201", "301", "302", "303", "307", "308"))
                and _CANARY_DOMAIN in raw_resp
            ):
                hits.append({"technique": tech, "status_line": status_line, "evidence": raw_resp[:240]})
        except Exception:
            pass
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

    # Connection-state keep-alive test: establish benign Host on req #1, override on req #2
    sock = None
    try:
        sock = _connect()
        req1 = f"GET {req_path} HTTP/1.1\r\nHost: {netloc}\r\nConnection: keep-alive\r\n\r\n"
        req2 = f"GET {req_path} HTTP/1.1\r\nHost: {_CANARY_DOMAIN}\r\nConnection: close\r\n\r\n"
        sock.sendall(req1.encode())
        raw_resp1 = _read_http1_response(sock)
        sock.sendall(req2.encode())
        raw_resp2 = _read_http1_response(sock)
        st2 = raw_resp2.split("\r\n", 1)[0]
        if (
            any(f" {code}" in st2 for code in ("200", "201", "301", "302", "303", "307", "308"))
            and _CANARY_DOMAIN in raw_resp2
            and _CANARY_DOMAIN not in raw_resp1
        ):
            hits.append({"technique": "connection_state_keepalive_desync", "status_line": st2, "evidence": raw_resp2[:240]})
    except Exception:
        pass
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass

    return hits


def run_passive(ci: CheckInput) -> list[Finding]:
    """Flag captured flows where forwarding host headers appear reflected in links/Location."""
    out: list[Finding] = []
    seen: set[str] = set()
    for fr in collect_flows(ci):
        ep = (fr.path or "").split("?")[0]
        if ep in seen:
            continue
        reqh = hdr_map(fr.req_headers)
        for hdr in ("x-forwarded-host", "x-host", "x-original-host", "true-client-host", "forwarded"):
            val = reqh.get(hdr, "")
            if not val:
                continue
            host_val = val.split("host=")[-1].split(";")[0].strip().strip('"') if hdr == "forwarded" else val.strip()
            if host_val and host_val != (fr.host or "") and (
                host_val in hdr_map(fr.resp_headers).get("location", "")
                or host_val in (fr.resp_body or "")
            ):
                seen.add(ep)
                ev = build_evidence(
                    classification="Passive Host Forwarding Reflection",
                    methodology="passive_flow_header_reflection",
                    target=ep,
                    param=hdr,
                    extra={"header": hdr, "injected_value": host_val},
                )
                out.append(make_finding(
                    ci.signature,
                    fid="host_header_reflection",
                    title=f"Forwarded host '{host_val}' reflected in captured response ({ep})",
                    category="host-header-injection",
                    severity=Severity.MEDIUM.value,
                    confidence=Confidence.MEDIUM.value,
                    endpoint=ep,
                    default_ref="OWASP WSTG-CONF",
                    evidence=ev,
                ))
                break
    return out


def _check_dangling_markup(client: SafeClient, fr: FlowRecord, base_hdrs: dict[str, str], hdr_name: str, ep: str, ci: CheckInput) -> Finding | None:
    """When Host/forwarding value reflects inside HTML/attributes, test benign quote breakout."""
    h = dict(base_hdrs)
    h[hdr_name] = f'{_CANARY_DOMAIN}" ar-dm="1'
    r = _send(client, fr, h, reason=f"host_header:dangling_markup:{hdr_name}")
    if r is None:
        return None
    body = getattr(r, "text", "") or ""
    if f'{_CANARY_DOMAIN}" ar-dm="1' in body:
        ev = build_evidence(
            classification="Host Header Unescaped Attribute Breakout (Dangling Markup / XSS)",
            methodology="active_host_dangling_markup_probe",
            target=ep,
            param=hdr_name,
            remediation="Strictly validate Host/forwarding headers with an allowlisted hostname grammar (`[A-Za-z0-9.-]+`) and HTML-encode all URL/attribute outputs.",
            extra={"header": hdr_name, "unescaped_marker": f'{_CANARY_DOMAIN}" ar-dm="1', "status": r.status_code},
        )
        return make_finding(
            ci.signature,
            fid="host_header_dangling_markup_xss",
            title=f"Unescaped Host header ({hdr_name}) permits HTML attribute breakout / dangling markup at {ep}",
            category="host-header-injection",
            severity=Severity.HIGH.value,
            confidence=Confidence.HIGH.value,
            endpoint=ep,
            default_ref="PortSwigger Dangling Markup + Host Header",
            evidence=ev,
            poc=f"Send `{hdr_name}: {_CANARY_DOMAIN}\" ar-dm=\"1` to `{ep}` -> unescaped attribute injected.",
        )
    return None


def _check_internal_vhost(client: SafeClient, fr: FlowRecord, base_hdrs: dict[str, str], ep: str, ci: CheckInput) -> Finding | None:
    """Detect internal/localhost virtual host routing exposed via Host override, verified against a bogus-vhost control."""
    if not hasattr(client, "get") and not hasattr(client, "request"):
        return None
    h_ctrl = dict(base_hdrs)
    h_ctrl["Host"] = _BOGUS_VHOST
    r_ctrl = _send(client, fr, h_ctrl, reason="host_header:vhost_ctrl")
    if r_ctrl is None:
        return None

    h_orig = dict(base_hdrs)
    r_orig = _send(client, fr, h_orig, reason="host_header:vhost_baseline")

    for vh in _VHOST_CANDIDATES:
        h_vh = dict(base_hdrs)
        h_vh["Host"] = vh
        r_vh = _send(client, fr, h_vh, reason=f"host_header:vhost:{vh}")
        if r_vh is None or r_vh.status_code != 200:
            continue
        if responses_near_identical(r_vh, r_ctrl):
            continue
        if r_orig is not None and responses_near_identical(r_vh, r_orig) and r_orig.status_code == 200:
            continue
        # Require meaningfully distinct internal/admin content vs control/original
        if r_orig is None or r_orig.status_code in (401, 403, 404) or abs(len(r_vh.text or "") - len(r_ctrl.text or "")) > 80:
            ev = build_evidence(
                classification="Internal Virtual Host Routing via Host Override",
                methodology="active_internal_vhost_routing_differential",
                target=ep,
                param="Host",
                remediation="Do not expose internal/localhost virtual hosts on external listeners; enforce strict default-deny vhost blocks.",
                extra={
                    "vhost": vh,
                    "vhost_status": r_vh.status_code,
                    "ctrl_status": r_ctrl.status_code,
                    "vhost_len": len(r_vh.text or ""),
                    "ctrl_len": len(r_ctrl.text or ""),
                },
            )
            return make_finding(
                ci.signature,
                fid="host_header_internal_vhost_bypass",
                title=f"Internal virtual host `{vh}` accessible via `Host:` header override at {ep}",
                category="host-header-injection",
                severity=Severity.HIGH.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                default_ref="PortSwigger Virtual Host Ambiguity",
                evidence=ev,
                poc=f"Replay `{ep}` with `Host: {vh}` (diverged cleanly from `{_BOGUS_VHOST}` control).",
            )
    return None


def run_active(ci: CheckInput) -> list[Finding]:
    """Run active Host/forwarding reflection, parser differentials, dangling markup,
    internal vhost ambiguity, ambiguous raw HTTP/1.1 wire tests, and OOB SSRF checks."""
    out: list[Finding] = []
    seen: set[str] = set()
    client = SafeClient(ci.ctx)

    flows = list(collect_flows(ci))
    # Augment with recon reset/invite/login routes if not yet captured
    flows += synthetic_flows_from_endpoints(ci, tag="auth", limit=3)
    flows += synthetic_flows_from_endpoints(ci, tag="redirect", limit=2)

    try:
        for fr in flows:
            method = fr.method.upper()
            ep = urlparse(fr.url).path or (fr.path or "").split("?")[0]
            if _NOISE_PATH_RE.search(ep):
                continue
            if method == "GET":
                if fr.status not in (0, 200, 301, 302, 303, 307, 401, 403, 404):
                    continue
            elif method == "POST" and _SAFE_POST_RE.search(ep) and hasattr(client, "request"):
                if fr.status not in (0, 200, 201, 202, 204, 302):
                    continue
            else:
                continue

            if ep in seen:
                continue
            if _CANARY_DOMAIN in (fr.resp_body or "") or _CANARY_DOMAIN in (fr.url or ""):
                continue
            seen.add(ep)

            base_hdrs = clean_req_headers(fr.req_headers, extra_drop=_DROP_HOST_HDRS)

            for label, inj, fid, methodology in _host_probes(fr.url, fr.host):
                h = dict(base_hdrs)
                h.update(inj)
                r = _send(client, fr, h, reason=f"host_header:{label}")
                if r is None:
                    continue
                reflected_in, sev = _classify_reflection(r, ep)
                if reflected_in:
                    c_prof = _cache_profile(r)
                    hdr_name, hdr_val = next(iter(inj.items()))
                    cached_poison_confirmed = False
                    if method == "GET" and c_prof.get("cache_poisoning_risk"):
                        cb_url = _add_cache_buster(fr.url, "ar_hcb", "77")
                        h_poison = dict(base_hdrs)
                        h_poison.update(inj)
                        _send(client, fr, h_poison, reason="host_header:cache_poison_seed", override_url=cb_url)
                        r_follow = _send(client, fr, dict(base_hdrs), reason="host_header:cache_poison_verify", override_url=cb_url)
                        if r_follow is not None and _classify_reflection(r_follow, ep)[0]:
                            cached_poison_confirmed = True
                            sev = Severity.HIGH.value

                    ev = build_evidence(
                        classification="Host / Routing Header Injection",
                        methodology=methodology,
                        target=ep,
                        param=hdr_name,
                        defense_profile=c_prof,
                        false_positive_assessment=f"Canary domain {_CANARY_DOMAIN} absent from baseline flow and reflected in {reflected_in}.",
                        reproduction_steps=f"Replay {method} {ep} with {hdr_name}: {hdr_val} and inspect {reflected_in}.",
                        remediation="Do not derive URLs or routing from Host/X-Forwarded-* headers; enforce a strict server-side Host allowlist.",
                        extra={
                            "header": hdr_name,
                            "injected_value": hdr_val,
                            "reflected_in": reflected_in,
                            "cached_poison_confirmed": cached_poison_confirmed,
                            "status": r.status_code,
                        },
                    )
                    out.append(make_finding(
                        ci.signature,
                        fid=fid,
                        title=f"Host Header Injection ({label}) reflected in {reflected_in} at {ep}"
                              + (" [cached poison confirmed]" if cached_poison_confirmed else ""),
                        category="host-header-injection",
                        severity=sev,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        default_ref="OWASP WSTG-CONF / PortSwigger Host Header",
                        evidence=ev,
                        poc=f"Verify {method} {fr.url} with header {hdr_name}: {hdr_val}",
                        notes="Server trusts attacker-controlled Host/forwarding headers when constructing URLs or redirects.",
                    ))
                    # Escalate check: test dangling markup / HTML attribute breakout once reflection is verified in HTML/attr
                    if reflected_in in ("link_attribute", "body"):
                        dm_hit = _check_dangling_markup(client, fr, base_hdrs, hdr_name, ep, ci)
                        if dm_hit:
                            out.append(dm_hit)
                    break

            # Virtual-host routing differential check (`localhost` / `127.0.0.1` vs bogus vhost)
            if len(seen) <= 4:
                vh_hit = _check_internal_vhost(client, fr, base_hdrs, ep, ci)
                if vh_hit:
                    out.append(vh_hit)

            # Out-of-Band routing SSRF via X-Forwarded-Host / Host
            oob = getattr(ci.ctx, "oob", None)
            if oob and oob.active:
                for oob_hdr in ("X-Forwarded-Host", "Host"):
                    oob_url, oob_tok = oob.generate_url("host_hdr")
                    if hasattr(oob, "register_token"):
                        oob.register_token(oob_tok, "host-header-injection", ep, detail=oob_hdr)
                    oob_host = urlparse(oob_url).netloc
                    h = dict(base_hdrs)
                    h[oob_hdr] = oob_host
                    _send(client, fr, h, reason=f"host_header:oob:{oob_hdr}")
                    hits = oob.poll_token(oob_tok)
                    if hits:
                        ev = build_evidence(
                            classification="Routing-Based Host Header SSRF (OOB)",
                            methodology="active_oob_host_routing_probe",
                            target=ep,
                            param=oob_hdr,
                            remediation="Bind virtual host routing and backend proxy resolution to an explicit allowlist.",
                            extra={"header": oob_hdr, "oob_host": oob_host, "hits": len(hits)},
                        )
                        out.append(make_finding(
                            ci.signature,
                            fid="host_header_oob",
                            title=f"Blind Host Header SSRF via {oob_hdr} at {ep}",
                            category="host-header-injection",
                            severity=Severity.HIGH.value,
                            confidence=Confidence.HIGH.value,
                            endpoint=ep,
                            default_ref="OWASP WSTG-CONF",
                            evidence=ev,
                            notes=f"Server initiated an outbound connection to the {oob_hdr} target.",
                        ))
                        break

            if len(seen) >= 12:
                break

        # Raw HTTP/1.1 ambiguous Host probe (duplicate Host, absolute-URL line, keep-alive connection state)
        raw_seed = ci.base_url or (flows[0].url if flows else "")
        if raw_seed and ci.ctx.scope.allowed(raw_seed):
            for wire_hit in probe_ambiguous_raw_host(raw_seed):
                tech = wire_hit["technique"]
                out.append(make_finding(
                    ci.signature,
                    fid=f"host_header_{tech}",
                    title=f"Ambiguous Host Header accepted via `{tech}` ({urlparse(raw_seed).path or '/'})",
                    category="host-header-injection",
                    severity=Severity.HIGH.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=urlparse(raw_seed).path or "/",
                    default_ref="PortSwigger Ambiguous Host Header",
                    evidence=build_evidence(
                        classification="HTTP/1.1 Ambiguous Host Header / Connection-State Desync",
                        methodology=f"active_raw_http1_{tech}",
                        target=urlparse(raw_seed).path or "/",
                        param="Host",
                        remediation="Reject duplicate Host headers, normalize absolute-form request URIs strictly against Host, and isolate connection pools per validated virtual host.",
                        extra=wire_hit,
                    ),
                ))
    finally:
        client.close()
    return out


def run(ci: CheckInput) -> list[Finding]:
    if ci.signature.get("detector_fn") == "passive":
        return run_passive(ci)
    return run_active(ci)
