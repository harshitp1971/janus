"""Insecure Deserialization detector (passive object-magic + safe active parser differential).

Zero RCE gadget chains:
  - Passive (`detector_fn: passive`): scans headers, cookies, URL/form/JSON params, and bodies
    for serialized object magic markers (`rO0AB`, `aced0005` Java, PHP `O:<len>:"..."`,
    Python pickle `gASV`, unsigned `__VIEWSTATE`, or explicit deserialization exceptions).
  - Active (`detector_fn: active`, scope-gated via SafeClient): ONLY runs when an observed flow
    already carries a serialized payload, probing a benign malformed serialized token to verify
    whether the server actively feeds it to an unsafe deserializer (`InvalidClassException`,
    `unserialize()`, `pickle.UnpicklingError`).
"""
from __future__ import annotations

import base64
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from checks.base import CheckInput
from checks.common import build_evidence, clean_req_headers, collect_flows, extract_flow_inputs, make_finding
from core.http import SafeClient
from core.models import Confidence, Finding, Severity

_JAVA_MAGIC_RE = re.compile(r"\b(?:rO0AB[A-Za-z0-9+/=]{6,}|aced0005[0-9a-f]{6,})\b")
_PHP_SERIAL_RE = re.compile(r'(?:^|[&="\s])(?:O:\d+:"[^"]{1,40}":\d+:\{|a:\d+:\{[^}]{2,}\})')
_PICKLE_MAGIC_RE = re.compile(r"\bgASV[A-Za-z0-9+/=_-]{8,}\b")
_VIEWSTATE_NAME_RE = re.compile(r"(?i)__viewstate\b")
_DESER_ERR_RE = re.compile(
    r"(?i)(InvalidClassException|ObjectInputStream|ClassNotFoundException|"
    r"unserialize\(\):\s*Error|pickle\.UnpicklingError|yaml\.constructor\.ConstructorError|"
    r"BinaryFormatter|ObjectStateFormatter)"
)


def _deser_finding(
    ci: CheckInput,
    *,
    fid: str,
    title: str,
    severity: str,
    confidence: str,
    endpoint: str,
    param: str = "",
    classification: str,
    methodology: str,
    extra: dict[str, Any] | None = None,
    poc: str = "",
) -> Finding:
    ev = build_evidence(
        classification=classification,
        methodology=methodology,
        target=endpoint,
        param=param,
        remediation="Avoid native binary/object deserialization for untrusted input; use strict allowlisted JSON schemas, enable ViewState MAC + encryption, and apply deserialization type filters.",
        extra=extra,
    )
    return make_finding(
        ci.signature,
        fid=fid,
        title=title,
        category="deserialization",
        severity=severity,
        confidence=confidence,
        endpoint=endpoint,
        default_ref="OWASP Deserialization Cheat Sheet",
        evidence=ev,
        poc=poc,
    )


def _detect_blob_kind(val: str) -> str:
    s = str(val or "")
    if _JAVA_MAGIC_RE.search(s):
        return "java_object_stream"
    if _PHP_SERIAL_RE.search(s):
        return "php_serialize"
    if _PICKLE_MAGIC_RE.search(s):
        return "python_pickle"
    return ""


def run_passive(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for fr in collect_flows(ci):
        ep = (fr.path or "").split("?")[0]
        # 1) Server deserialization error stack trace
        err_m = _DESER_ERR_RE.search(fr.resp_body or "")
        if err_m and ("err", ep) not in seen:
            seen.add(("err", ep))
            out.append(_deser_finding(
                ci,
                fid="deserialization_error_trace",
                title=f"Deserialization parser exception leaked (`{err_m.group(1)}`) at {ep}",
                severity=Severity.HIGH.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                classification="Deserialization Stack Trace Disclosure",
                methodology="passive_deserialization_error_audit",
                extra={"pattern": err_m.group(1), "status": fr.status},
            ))

        # 2) Serialized magic signatures in client-controllable inputs
        for surface, name, val in extract_flow_inputs(fr):
            kind = _detect_blob_kind(val)
            if kind and (kind, ep) not in seen:
                seen.add((kind, ep))
                out.append(_deser_finding(
                    ci,
                    fid=f"deserialization_{kind}_surface",
                    title=f"Serialized object ({kind}) accepted in `{surface}:{name}` at {ep}",
                    severity=Severity.HIGH.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    param=f"{surface}:{name}",
                    classification="Client-Controlled Serialized Object Transport",
                    methodology="passive_serialized_magic_signature",
                    extra={"kind": kind, "surface": surface, "sample_prefix": str(val)[:24]},
                ))
            elif _VIEWSTATE_NAME_RE.match(name) and len(str(val)) > 16 and ("viewstate", ep) not in seen:
                seen.add(("viewstate", ep))
                # ASP.NET signed ViewState carries HMAC suffix; short decoded strings often lack MAC
                try:
                    raw_len = len(base64.b64decode(val + "=="))
                except Exception:
                    raw_len = 0
                if raw_len and raw_len < 40:
                    out.append(_deser_finding(
                        ci,
                        fid="deserialization_viewstate_short_or_unsigned",
                        title=f"Potentially unsigned/short ASP.NET `__VIEWSTATE` detected at {ep}",
                        severity=Severity.HIGH.value,
                        confidence=Confidence.MEDIUM.value,
                        endpoint=ep,
                        param=name,
                        classification="ASP.NET ViewState Validation Audit",
                        methodology="passive_viewstate_length_audit",
                        extra={"decoded_bytes": raw_len},
                    ))
    return out


def run_active(ci: CheckInput) -> list[Finding]:
    flows = collect_flows(ci)
    if not flows:
        return []
    out: list[Finding] = []
    seen: set[str] = set()
    client = SafeClient(ci.ctx)

    try:
        for fr in flows:
            ep = (fr.path or "").split("?")[0]
            if ep in seen:
                continue
            for surface, name, val in extract_flow_inputs(fr):
                kind = _detect_blob_kind(val)
                if not kind:
                    continue
                seen.add(ep)
                hdrs = clean_req_headers(fr.req_headers)
                # Send strictly benign corrupted serialization header (ZERO RCE gadgets)
                corrupt = "rO0ABXNyAB1hcnJfYmVuaWduX21hbGZvcm1lZF9jaGVjaw==" if kind == "java_object_stream" else 'O:18:"ArBenignMalformed":0:{'
                r = None
                if surface == "query":
                    p = urlparse(fr.url)
                    qs = [(k, corrupt if k == name else v) for k, v in parse_qsl(p.query, keep_blank_values=True)]
                    try:
                        r = client.get(urlunparse(p._replace(query=urlencode(qs))), headers=hdrs, reason=f"deser_malformed:{kind}")
                    except Exception:
                        r = None
                elif surface == "cookie":
                    mut_h = dict(hdrs)
                    mut_h["Cookie"] = f"{name}={corrupt}"
                    try:
                        r = client.request(fr.method.upper(), fr.url, headers=mut_h, reason=f"deser_malformed:{kind}")
                    except Exception:
                        r = None
                if r is not None and _DESER_ERR_RE.search(r.text or ""):
                    out.append(_deser_finding(
                        ci,
                        fid="deserialization_active_parser_confirmed",
                        title=f"Active deserialization sink confirmed via malformed {kind} differential at {ep}",
                        severity=Severity.CRITICAL.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        param=name,
                        classification="Confirmed Untrusted Deserialization Parser Execution",
                        methodology="active_malformed_serialized_error_differential",
                        extra={"kind": kind, "status": r.status_code, "probe_url": fr.url},
                    ))
                    break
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

