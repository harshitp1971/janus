"""Webhook & Async Job Security detector (passive + non-destructive active).

Passive (`detector_fn: passive`):
  - Identifies webhook receivers, signed delivery headers (`X-Hub-Signature-256`,
    `Stripe-Signature`, `Svix-Signature`, `X-Signature`), missing signature or
    timestamp replay headers, leaked webhook signing secrets, and async job/task
    polling endpoints.
Active (`detector_fn: active`, scope-gated via SafeClient):
  - Tests webhook receiver HMAC verification bypass (missing signature + invalid
    tampered HMAC signature against baseline).
  - Tests stale timestamp replay acceptance (`X-Webhook-Timestamp` / `Svix-Timestamp` /
    `Stripe-Signature` `t=`).
  - Tests webhook registration URL OOB SSRF via `ctx.oob` (when active) or safe
    RFC 2606 `.invalid` diagnostic (never touches cloud metadata IPs).
  - Tests unauthenticated access to async job status endpoints.
"""
from __future__ import annotations

import json
import re
import time
from typing import Any
from urllib.parse import urlparse

from checks.base import CheckInput
from checks.common import (
    build_evidence,
    clean_req_headers,
    collect_flows,
    flatten_json_strings,
    hdr_map,
    make_finding,
    responses_near_identical,
)
from core.http import SafeClient
from core.models import Confidence, Finding, Severity
from engine.diff import _is_error_body

_WEBHOOK_PATH_RE = re.compile(
    r"(?i)(?:/webhooks?(?:/|$)|/hooks?(?:/|$)|/callbacks?(?:/|$)|/events?(?:/|$)|/stripe/hook|/github/hook)"
)
_ASYNC_JOB_PATH_RE = re.compile(
    r"(?i)(?:/jobs?/[^/?]+|/tasks?/[^/?]+|/async/[^/?]+|/operations?/[^/?]+|/webhook[-_]?logs?)"
)
_SIG_HEADERS = (
    "x-hub-signature-256",
    "x-hub-signature",
    "stripe-signature",
    "svix-signature",
    "x-signature",
    "x-webhook-signature",
    "x-slack-signature",
)
_TS_HEADERS = ("x-webhook-timestamp", "svix-timestamp", "x-slack-request-timestamp", "x-request-timestamp")
_WEBHOOK_SECRET_RE = re.compile(r"(?i)\b(whsec_[A-Za-z0-9]{12,}|(?:webhook|signing)_secret[\"']?\s*[:=]\s*[\"'][A-Za-z0-9_\-]{10,})")
_WEBHOOK_URL_KEYS = frozenset({"url", "webhook_url", "callback_url", "target_url", "endpoint_url", "destination_url"})
_RFC2606_HOOK_URL = "https://ar7k9z-webhook.invalid/hook"
_OUTBOUND_ERR_RE = re.compile(
    r"(?i)(getaddrinfo\s+(?:ENOTFOUND|EAI_AGAIN)|ECONNREFUSED|Could not resolve host|NXDOMAIN|NameResolutionError|httpx\.ConnectError)"
)


def _wh_finding(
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
        category="webhook-security",
        severity=severity,
        confidence=confidence,
        endpoint=endpoint,
        default_ref="OWASP API Security / Webhook HMAC Hardening",
        evidence=ev,
        poc=poc,
    )


def _find_sig_headers(req_headers: dict[str, str] | None) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for k, v in (req_headers or {}).items():
        if str(k).lower() in _SIG_HEADERS:
            found.append((str(k), str(v)))
    return found


def _find_ts_headers(req_headers: dict[str, str] | None) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for k, v in (req_headers or {}).items():
        if str(k).lower() in _TS_HEADERS:
            found.append((str(k), str(v)))
    return found


def run_passive(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    for fr in collect_flows(ci):
        ep = (fr.path or "").split("?")[0]
        reqh = hdr_map(fr.req_headers)
        sig_hdrs = _find_sig_headers(fr.req_headers)
        ts_hdrs = _find_ts_headers(fr.req_headers)
        body = fr.resp_body or ""

        if (_WEBHOOK_PATH_RE.search(ep) or sig_hdrs) and ("surface", ep) not in seen:
            seen.add(("surface", ep))
            if fr.method.upper() == "POST" and not sig_hdrs:
                out.append(_wh_finding(
                    ci,
                    fid="webhook_missing_signature_header",
                    title=f"Webhook receiver POST lacks HMAC signature header ({ep})",
                    severity=Severity.MEDIUM.value,
                    confidence=Confidence.MEDIUM.value,
                    endpoint=ep,
                    classification="Unauthenticated / Unsigned Webhook Surface",
                    methodology="passive_webhook_header_audit",
                    remediation="Require constant-time HMAC-SHA256 signature verification (`X-Hub-Signature-256` / `Stripe-Signature`) and timestamp freshness checks on all webhook endpoints.",
                    extra={"method": fr.method, "status": fr.status},
                ))
            elif sig_hdrs and not ts_hdrs and "t=" not in sig_hdrs[0][1].lower():
                out.append(_wh_finding(
                    ci,
                    fid="webhook_missing_timestamp_replay_guard",
                    title=f"Signed webhook lacks replay-window timestamp header ({ep})",
                    severity=Severity.LOW.value,
                    confidence=Confidence.MEDIUM.value,
                    endpoint=ep,
                    classification="Webhook Missing Timestamp Replay Protection",
                    methodology="passive_webhook_timestamp_audit",
                    remediation="Include a signed timestamp header (`X-Webhook-Timestamp`) in the HMAC payload and reject deliveries older than 5 minutes.",
                    extra={"signature_header": sig_hdrs[0][0]},
                ))

        m_sec = _WEBHOOK_SECRET_RE.search(body)
        if m_sec and ("secret", ep) not in seen:
            seen.add(("secret", ep))
            out.append(_wh_finding(
                ci,
                fid="webhook_signing_secret_exposed",
                title=f"Webhook signing secret disclosed in response ({ep})",
                severity=Severity.HIGH.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                classification="Webhook Signing Secret Disclosure",
                methodology="passive_webhook_secret_scan",
                remediation="Only display webhook signing secrets once upon creation and never return them in GET list/detail API responses.",
                extra={"match_prefix": m_sec.group(0)[:18]},
            ))

        if _ASYNC_JOB_PATH_RE.search(ep) and fr.method.upper() == "GET" and ("job", ep) not in seen:
            seen.add(("job", ep))
            if not (reqh.get("authorization") or reqh.get("cookie")):
                out.append(_wh_finding(
                    ci,
                    fid="webhook_async_job_surface",
                    title=f"Unauthenticated async job status endpoint observed ({ep})",
                    severity=Severity.LOW.value,
                    confidence=Confidence.MEDIUM.value,
                    endpoint=ep,
                    classification="Unauthenticated Async Job Status Surface",
                    methodology="passive_async_job_audit",
                    remediation="Enforce caller authentication and object ownership checks on async job/task status routes and use high-entropy UUIDv4 job IDs.",
                    extra={"status": fr.status},
                ))
    return out


def _set_nested_json(obj: Any, dotted_path: str, val: str) -> Any:
    parts = dotted_path.split(".")
    if not parts or not isinstance(obj, dict) or parts[0] not in obj:
        return obj
    cloned = dict(obj)
    if len(parts) == 1:
        cloned[parts[0]] = val
    else:
        cloned[parts[0]] = _set_nested_json(cloned[parts[0]], ".".join(parts[1:]), val)
    return cloned


def _tamper_sig_value(orig_val: str) -> str:
    low = orig_val.lower()
    if "v1=" in low:
        return re.sub(r"v1=[0-9a-fA-F]+", "v1=" + ("0" * 64), orig_val)
    if low.startswith("sha256="):
        return "sha256=" + ("0" * 64)
    return "0" * 64


def run_active(ci: CheckInput) -> list[Finding]:
    flows = collect_flows(ci)
    if not flows:
        return []
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    client = SafeClient(ci.ctx)

    try:
        for fr in flows:
            ep = (fr.path or "").split("?")[0]
            method = (fr.method or "").upper()
            hdrs = clean_req_headers(fr.req_headers)
            sig_hdrs = _find_sig_headers(fr.req_headers)
            ts_hdrs = _find_ts_headers(fr.req_headers)
            body_bytes = (fr.req_body or "").encode("utf-8") if fr.req_body else None

            # 1) Signed Webhook HMAC Verification Bypass (missing signature + tampered HMAC)
            if method == "POST" and (sig_hdrs or _WEBHOOK_PATH_RE.search(ep)) and ("hmac", ep) not in seen:
                seen.add(("hmac", ep))
                sig_names_low = {k.lower() for k, _ in sig_hdrs}
                no_sig_hdrs = {k: v for k, v in hdrs.items() if k.lower() not in sig_names_low and k.lower() not in _SIG_HEADERS}
                try:
                    r_nosig = client.request("POST", fr.url, headers=no_sig_hdrs, content=body_bytes, reason="webhook:missing_sig")
                except Exception:
                    r_nosig = None

                r_bad = None
                if sig_hdrs:
                    bad_hdrs = dict(hdrs)
                    for sk, sv in sig_hdrs:
                        bad_hdrs[sk] = _tamper_sig_value(sv)
                    try:
                        r_bad = client.request("POST", fr.url, headers=bad_hdrs, content=body_bytes, reason="webhook:bad_hmac")
                    except Exception:
                        r_bad = None

                if r_bad is not None and r_bad.status_code in (200, 201, 202, 204) and not _is_error_body(r_bad.text or ""):
                    out.append(_wh_finding(
                        ci,
                        fid="webhook_hmac_signature_bypass",
                        title=f"Webhook accepted tampered/invalid HMAC signature at {ep}",
                        severity=Severity.HIGH.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        classification="Broken Webhook HMAC Signature Verification",
                        methodology="active_webhook_tampered_hmac_probe",
                        remediation="Compute expected HMAC-SHA256 over the raw request body (and timestamp) and verify using `hmac.compare_digest` before processing events.",
                        extra={"status": r_bad.status_code, "header": sig_hdrs[0][0], "probe_url": fr.url},
                        poc=f"POST {fr.url} with invalid `{sig_hdrs[0][0]}: {_tamper_sig_value(sig_hdrs[0][1])}` returned HTTP {r_bad.status_code}.",
                    ))
                elif r_nosig is not None and r_nosig.status_code in (200, 201, 202, 204) and not _is_error_body(r_nosig.text or ""):
                    out.append(_wh_finding(
                        ci,
                        fid="webhook_hmac_missing_signature",
                        title=f"Webhook receiver processed unsigned POST request at {ep}",
                        severity=Severity.HIGH.value if sig_hdrs else Severity.MEDIUM.value,
                        confidence=Confidence.HIGH.value if sig_hdrs else Confidence.MEDIUM.value,
                        endpoint=ep,
                        classification="Missing Webhook HMAC Signature Verification",
                        methodology="active_webhook_missing_sig_probe",
                        remediation="Reject any webhook request missing a valid HMAC signature header with HTTP 401/403.",
                        extra={"status": r_nosig.status_code, "probe_url": fr.url},
                        poc=f"POST {fr.url} without signature header returned HTTP {r_nosig.status_code}.",
                    ))

            # 2) Stale Timestamp Replay Check
            if method == "POST" and (ts_hdrs or any("t=" in sv.lower() for _, sv in sig_hdrs)) and ("ts_replay", ep) not in seen:
                seen.add(("ts_replay", ep))
                stale_ts = str(int(time.time()) - 86400)
                ts_mut_hdrs = dict(hdrs)
                if ts_hdrs:
                    for tk, _ in ts_hdrs:
                        ts_mut_hdrs[tk] = stale_ts
                else:
                    for sk, sv in sig_hdrs:
                        if "t=" in sv.lower():
                            ts_mut_hdrs[sk] = re.sub(r"t=\d+", f"t={stale_ts}", sv)
                try:
                    r_stale = client.request("POST", fr.url, headers=ts_mut_hdrs, content=body_bytes, reason="webhook:stale_timestamp")
                except Exception:
                    r_stale = None
                if r_stale is not None and r_stale.status_code in (200, 201, 202, 204) and not _is_error_body(r_stale.text or ""):
                    out.append(_wh_finding(
                        ci,
                        fid="webhook_stale_timestamp_replay",
                        title=f"Webhook accepted 24h stale timestamp replay at {ep}",
                        severity=Severity.MEDIUM.value,
                        confidence=Confidence.MEDIUM.value,
                        endpoint=ep,
                        classification="Webhook Timestamp Replay Acceptance",
                        methodology="active_webhook_stale_timestamp_probe",
                        remediation="Enforce a strict +/- 300 second timestamp freshness window and deduplicate event IDs in an idempotency store.",
                        extra={"status": r_stale.status_code, "stale_timestamp": stale_ts, "probe_url": fr.url},
                        poc=f"POST {fr.url} with stale timestamp `{stale_ts}` returned HTTP {r_stale.status_code}.",
                    ))

            # 3) Webhook Registration / Delivery URL OOB SSRF (strictly OOB or .invalid diagnostic)
            if method in ("POST", "PUT", "PATCH") and (fr.req_body or "").lstrip().startswith("{") and ("ssrf", ep) not in seen:
                try:
                    obj = json.loads(fr.req_body)
                except Exception:
                    obj = None
                if isinstance(obj, dict):
                    url_fields = [
                        (dk, val)
                        for dk, val in flatten_json_strings(obj)
                        if dk.rsplit(".", 1)[-1].split("[", 1)[0].lower() in _WEBHOOK_URL_KEYS
                        and str(val).startswith(("http://", "https://"))
                    ]
                    if url_fields:
                        seen.add(("ssrf", ep))
                        dk, _orig_u = url_fields[0]
                        if ci.ctx.oob.active:
                            cb_url, tok = ci.ctx.oob.generate_url("webhook_ssrf", category="webhook-security", endpoint=ep)
                            mut_obj = _set_nested_json(obj, dk, cb_url)
                            hdr_j = dict(hdrs)
                            hdr_j.setdefault("Content-Type", "application/json")
                            try:
                                r_oob = client.request(method, fr.url, headers=hdr_j, content=json.dumps(mut_obj).encode(), reason="webhook:oob_ssrf")
                            except Exception:
                                r_oob = None
                            if r_oob is not None and ci.ctx.oob.verify_hit(tok):
                                out.append(_wh_finding(
                                    ci,
                                    fid="webhook_delivery_ssrf_oob",
                                    title=f"Webhook delivery SSRF verified via OOB callback (`{dk}`) at {ep}",
                                    severity=Severity.HIGH.value,
                                    confidence=Confidence.HIGH.value,
                                    endpoint=ep,
                                    classification="Webhook Delivery Outbound SSRF",
                                    methodology="active_webhook_oob_ssrf",
                                    remediation="Validate webhook destination URLs against HTTPS-only public host allowlists, resolve DNS once with private/link-local IP blocking, and disable redirects.",
                                    extra={"param": dk, "oob_url": cb_url, "oob_token": tok, "status": r_oob.status_code},
                                    poc=f"{method} {fr.url} with `{dk}={cb_url}` triggered an outbound OOB HTTP callback.",
                                ))
                        else:
                            mut_obj = _set_nested_json(obj, dk, _RFC2606_HOOK_URL)
                            hdr_j = dict(hdrs)
                            hdr_j.setdefault("Content-Type", "application/json")
                            try:
                                r_diag = client.request(method, fr.url, headers=hdr_j, content=json.dumps(mut_obj).encode(), reason="webhook:invalid_ssrf_diag")
                            except Exception:
                                r_diag = None
                            if r_diag is not None:
                                m_err = _OUTBOUND_ERR_RE.search(r_diag.text or "")
                                if m_err:
                                    out.append(_wh_finding(
                                        ci,
                                        fid="webhook_delivery_outbound_fetch_confirmed",
                                        title=f"Webhook endpoint performs unallowlisted synchronous outbound fetch (`{dk}`) at {ep}",
                                        severity=Severity.MEDIUM.value,
                                        confidence=Confidence.HIGH.value,
                                        endpoint=ep,
                                        classification="Unfiltered Outbound Webhook Fetch Surface",
                                        methodology="active_rfc2606_webhook_diag",
                                        remediation="Enforce strict outbound webhook URL allowlists and suppress internal DNS/network error details.",
                                        extra={"param": dk, "match": m_err.group(0), "status": r_diag.status_code},
                                        poc=f"{method} {fr.url} with `{dk}={_RFC2606_HOOK_URL}` leaked outbound resolver trace `{m_err.group(0)}`.",
                                    ))

            # 4) Async Job Status Unauthenticated Access
            if method == "GET" and fr.status == 200 and _ASYNC_JOB_PATH_RE.search(ep) and ("job_unauth", ep) not in seen:
                reqh = hdr_map(fr.req_headers)
                if reqh.get("authorization") or reqh.get("cookie"):
                    seen.add(("job_unauth", ep))
                    unauth_hdrs = clean_req_headers(fr.req_headers, strip_auth=True)
                    try:
                        r_u = client.get(fr.url, headers=unauth_hdrs, reason="webhook:async_job_unauth")
                    except Exception:
                        r_u = None
                    if r_u is not None and r_u.status_code == 200 and not _is_error_body(r_u.text or ""):
                        p_ctrl = urlparse(fr.url)
                        ctrl_url = p_ctrl._replace(path="/__ar_nonexistent_job_9x__").geturl()
                        try:
                            r_c = client.get(ctrl_url, headers=unauth_hdrs, reason="webhook:async_job_ctrl")
                        except Exception:
                            r_c = None
                        if r_c is None or not responses_near_identical(r_u, r_c):
                            out.append(_wh_finding(
                                ci,
                                fid="webhook_async_job_unauth",
                                title=f"Async job status endpoint accessible without authentication ({ep})",
                                severity=Severity.HIGH.value,
                                confidence=Confidence.HIGH.value,
                                endpoint=ep,
                                classification="Unauthenticated Async Job Status Disclosure",
                                methodology="active_async_job_unauth_replay",
                                remediation="Require session/token authentication and caller ownership verification on all async job polling endpoints.",
                                extra={"status": r_u.status_code, "probe_url": fr.url},
                                poc=f"GET {fr.url} without auth headers returned HTTP 200.",
                            ))
    finally:
        client.close()
    return out


def run(ci: CheckInput) -> list[Finding]:
    if ci.signature.get("detector_fn") == "active":
        return run_active(ci)
    return run_passive(ci)

