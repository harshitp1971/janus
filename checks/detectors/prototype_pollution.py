"""Prototype Pollution detector (passive JS/error sink + non-destructive SSPP & browser DOM probes).

Passive (`detector_fn: passive`):
  - Identifies explicit recursive merge / prototype gadgets alongside user input or server
    errors mentioning `__proto__` / `constructor.prototype` / `Prototype pollution`.
Active (`detector_fn: active`, scope-gated via SafeClient):
  - Non-destructive Server-Side Prototype Pollution:
      1) PortSwigger `json spaces` formatting gadget check with cleanup (`0`).
      2) Node/Express `exposedHeaders` CORS gadget check with cleanup (`[]`).
      3) Node/Express `status` / `statusCode` malformed-JSON error status override (`400 -> 510`) with cleanup (`null`).
  - Client-side query reflection check for `__proto__[ar_pp]=ar7k9z_pp` + optional Playwright
    runtime `Object.prototype` verification (`BrowserVerify.verify_client_prototype_pollution`).
"""
from __future__ import annotations

import copy
import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from checks.base import CheckInput
from checks.common import build_evidence, clean_req_headers, collect_flows, hdr_map, make_finding
from core.http import SafeClient
from core.models import Confidence, Finding, Severity

_PASSIVE_SINK_RE = re.compile(
    r"(?i)(deepMerge|mergeDeep|_\.merge\(|lodash\.merge|jQuery\.extend\(\s*true|"
    r"constructor\.prototype|__proto__.*(?:TypeError|cannot assign|pollut))"
)
_DESTRUCTIVE_RE = re.compile(r"(?i)/(?:delete|remove|destroy|drop|logout|signout|pay|transfer)")
_SEVEN_SPACES_RE = re.compile(r"\n {7}\"")


def _pp_finding(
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
        category="prototype-pollution",
        severity=severity,
        confidence=confidence,
        endpoint=endpoint,
        default_ref="PortSwigger Prototype Pollution",
        evidence=ev,
        poc=poc,
        notes=notes,
    )


def run_passive(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    seen: set[str] = set()
    for fr in collect_flows(ci):
        body = fr.resp_body or ""
        if not body or "__proto__" not in body and "merge" not in body and "prototype" not in body:
            continue
        m = _PASSIVE_SINK_RE.search(body)
        if not m:
            continue
        ep = (fr.path or "").split("?")[0]
        if ep in seen:
            continue
        seen.add(ep)
        out.append(_pp_finding(
            ci,
            fid="prototype_pollution_passive_sink",
            title=f"Prototype pollution sink/error pattern `{m.group(1)}` at {ep}",
            severity=Severity.LOW.value,
            confidence=Confidence.MEDIUM.value,
            endpoint=ep,
            classification="Prototype Pollution Sink / Exception Trace",
            methodology="passive_prototype_sink_audit",
            remediation="Freeze `Object.prototype`, use `Object.create(null)` for lookup maps, and block `__proto__`, `constructor`, and `prototype` keys during JSON/query parsing.",
            extra={"pattern": m.group(1), "status": fr.status},
        ))
    return out


def _inject_proto(orig_json: dict[str, Any], vector: str, gadget: dict[str, Any]) -> dict[str, Any]:
    mut = copy.deepcopy(orig_json)
    if vector == "__proto__":
        mut["__proto__"] = gadget
    else:
        mut["constructor"] = {"prototype": gadget}
    return mut


def _test_sspp_gadgets(client: SafeClient, ci: CheckInput, fr) -> Finding | None:
    if fr.method.upper() not in ("POST", "PUT", "PATCH") or not (fr.req_body or "").lstrip().startswith("{"):
        return None
    ep = (fr.path or "").split("?")[0]
    if _DESTRUCTIVE_RE.search(ep):
        return None
    try:
        orig_json = json.loads(fr.req_body)
    except Exception:
        return None
    if not isinstance(orig_json, dict):
        return None

    hdrs = clean_req_headers(fr.req_headers)
    hdrs.setdefault("Content-Type", "application/json")
    try:
        base_r = client.request(fr.method, fr.url, headers=hdrs, content=json.dumps(orig_json).encode(), reason="sspp_baseline")
    except Exception:
        return None
    if base_r is None:
        return None

    # 1) PortSwigger `json spaces: 7` formatting shift (when baseline is compact JSON)
    if (base_r.text or "").lstrip().startswith("{") and not _SEVEN_SPACES_RE.search(base_r.text or ""):
        for vector_name, payload_key in (("proto", "__proto__"), ("ctor", "constructor")):
            mut = _inject_proto(orig_json, payload_key, {"json spaces": 7})
            try:
                r_probe = client.request(fr.method, fr.url, headers=hdrs, content=json.dumps(mut).encode(), reason=f"sspp_{vector_name}_probe")
                r_follow = client.request(fr.method, fr.url, headers=hdrs, content=json.dumps(orig_json).encode(), reason="sspp_post_check")
            except Exception:
                continue
            for label, resp_check in (("direct_probe", r_probe), ("subsequent_request", r_follow)):
                if resp_check is not None and _SEVEN_SPACES_RE.search(resp_check.text or ""):
                    reset_mut = _inject_proto(orig_json, payload_key, {"json spaces": 0})
                    try:
                        client.request(fr.method, fr.url, headers=hdrs, content=json.dumps(reset_mut).encode(), reason="sspp_cleanup")
                    except Exception:
                        pass
                    return _pp_finding(
                        ci,
                        fid="server_side_prototype_pollution",
                        title=f"Server-Side Prototype Pollution confirmed via `{payload_key}` (`json spaces`) at {ep}",
                        severity=Severity.HIGH.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        classification="Confirmed Server-Side Prototype Pollution",
                        methodology=f"active_sspp_json_spaces_{vector_name}_{label}",
                        remediation="Reject `__proto__`, `constructor`, and `prototype` keys in schema validation and run Node.js with `--disable-proto=delete`.",
                        extra={"vector": payload_key, "observed_on": label, "status": resp_check.status_code, "probe_url": fr.url},
                        poc=f"POST `{ep}` with `{{\"__proto__\": {{\"json spaces\": 7}}}}` caused subsequent JSON formatting shift.",
                    )

    # 2) Node/Express `cors` middleware `exposedHeaders` gadget check
    cors_hdrs = dict(hdrs)
    cors_hdrs["Origin"] = "https://127.0.0.1"
    try:
        base_opt = client.request("OPTIONS", fr.url, headers=cors_hdrs, reason="sspp_exposed_hdrs_base")
    except Exception:
        base_opt = None
    base_exp = hdr_map(getattr(base_opt, "headers", None)).get("access-control-expose-headers", "").lower()
    if "ar7k9z-pp-hdr" not in base_exp:
        for payload_key in ("__proto__", "constructor"):
            mut_exp = _inject_proto(orig_json, payload_key, {"exposedHeaders": ["ar7k9z-pp-hdr"]})
            try:
                client.request(fr.method, fr.url, headers=hdrs, content=json.dumps(mut_exp).encode(), reason="sspp_exposed_hdrs_probe")
                r_opt = client.request("OPTIONS", fr.url, headers=cors_hdrs, reason="sspp_exposed_hdrs_check")
            except Exception:
                continue
            exp_val = hdr_map(getattr(r_opt, "headers", None)).get("access-control-expose-headers", "").lower()
            if "ar7k9z-pp-hdr" in exp_val:
                try:
                    client.request(fr.method, fr.url, headers=hdrs, content=json.dumps(_inject_proto(orig_json, payload_key, {"exposedHeaders": []})).encode(), reason="sspp_exposed_hdrs_cleanup")
                except Exception:
                    pass
                return _pp_finding(
                    ci,
                    fid="server_side_prototype_pollution_exposed_headers",
                    title=f"Server-Side Prototype Pollution confirmed via `{payload_key}` (`exposedHeaders`) at {ep}",
                    severity=Severity.HIGH.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    classification="Confirmed Server-Side Prototype Pollution (CORS exposedHeaders)",
                    methodology="active_sspp_exposed_headers",
                    remediation="Reject `__proto__`, `constructor`, and `prototype` keys in JSON validation and freeze `Object.prototype`.",
                    extra={"vector": payload_key, "gadget": "exposedHeaders", "status": getattr(r_opt, "status_code", 200), "probe_url": fr.url},
                    poc=f"POST `{ep}` with `{{\"__proto__\": {{\"exposedHeaders\": [\"ar7k9z-pp-hdr\"]}}}}` injected `Access-Control-Expose-Headers`.",
                )

    # 3) Node/Express `status` / `statusCode` error status override (only when malformed JSON cleanly returns 400 first)
    try:
        base_mal = client.request(fr.method, fr.url, headers=hdrs, content=b"{", reason="sspp_status_base_malformed")
    except Exception:
        base_mal = None
    if base_mal is not None and base_mal.status_code == 400:
        for payload_key in ("__proto__", "constructor"):
            for st_key in ("status", "statusCode"):
                mut_st = _inject_proto(orig_json, payload_key, {st_key: 510})
                try:
                    client.request(fr.method, fr.url, headers=hdrs, content=json.dumps(mut_st).encode(), reason=f"sspp_status_probe:{st_key}")
                    r_mal = client.request(fr.method, fr.url, headers=hdrs, content=b"{", reason=f"sspp_status_check:{st_key}")
                except Exception:
                    continue
                if r_mal is not None and r_mal.status_code == 510:
                    try:
                        client.request(fr.method, fr.url, headers=hdrs, content=json.dumps(_inject_proto(orig_json, payload_key, {st_key: None})).encode(), reason="sspp_status_cleanup")
                    except Exception:
                        pass
                    return _pp_finding(
                        ci,
                        fid="server_side_prototype_pollution_status_override",
                        title=f"Server-Side Prototype Pollution confirmed via `{payload_key}` (`{st_key}=510`) at {ep}",
                        severity=Severity.HIGH.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        classification="Confirmed Server-Side Prototype Pollution (Status Override)",
                        methodology=f"active_sspp_status_override_{st_key}",
                        remediation="Sanitize `__proto__`/`constructor` keys before object merges and run Node.js with `--disable-proto=delete`.",
                        extra={"vector": payload_key, "gadget": st_key, "ctrl_status": 400, "status": 510, "probe_url": fr.url},
                        poc=f"POST `{ep}` with `{{\"__proto__\": {{\"{st_key}\": 510}}}}` shifted malformed-JSON error status from 400 to 510.",
                    )
    return None


def _test_client_query_pp(client: SafeClient, ci: CheckInput, fr) -> Finding | None:
    if fr.method.upper() != "GET":
        return None
    p = urlparse(fr.url)
    ep = p.path or "/"
    qs = parse_qsl(p.query, keep_blank_values=True)
    probe_url = urlunparse(p._replace(query=urlencode(qs + [("__proto__[ar_pp_prop]", "ar7k9z_pp")])))
    ctrl_url = urlunparse(p._replace(query=urlencode(qs + [("ar_ctrl_prop", "ar7k9z_ctrl")])))
    try:
        r_probe = client.get(probe_url, reason="client_pp_query_probe")
        r_ctrl = client.get(ctrl_url, reason="client_pp_ctrl_probe")
    except Exception:
        return None
    if r_probe is None or r_probe.status_code != 200:
        return None
    txt = r_probe.text or ""
    if "ar7k9z_pp" in txt and '"ar_pp_prop"' in txt and (r_ctrl is None or '"ar_ctrl_prop"' not in (r_ctrl.text or "")):
        return _pp_finding(
            ci,
            fid="prototype_pollution_query_script_reflection",
            title=f"Query `__proto__` nested property reflected into JSON/script config at {ep}",
            severity=Severity.MEDIUM.value,
            confidence=Confidence.MEDIUM.value,
            endpoint=ep,
            classification="Client/Server Query Prototype Key Handling",
            methodology="active_query_proto_differential",
            remediation="Strip `__proto__` and `constructor` during querystring parsing (e.g. `qs` allowlist / depth & proto guards).",
            extra={"probe_url": probe_url, "status": r_probe.status_code},
        )
    return None


def run_active(ci: CheckInput) -> list[Finding]:
    flows = collect_flows(ci)
    if not flows:
        return []
    out: list[Finding] = []
    seen_eps: set[str] = set()
    client = SafeClient(ci.ctx)
    try:
        for fr in flows:
            ep = (fr.path or "").split("?")[0]
            if ep in seen_eps:
                continue
            hit = _test_sspp_gadgets(client, ci, fr)
            if hit:
                seen_eps.add(ep)
                out.append(hit)
                continue
            hit_q = _test_client_query_pp(client, ci, fr)
            if hit_q:
                seen_eps.add(ep)
                out.append(hit_q)
            if len(out) >= 6:
                break

        verify_browser = bool(
            ci.signature.get("verify_browser")
            or ci.ctx.settings.get("agent", {}).get("browser_verify", False)
        )
        if verify_browser:
            try:
                from agent.browser import BrowserVerify

                bv = BrowserVerify(ci.ctx)
                if bv.available():
                    try:
                        checked_bv: set[str] = set()
                        for fr in flows:
                            if fr.method.upper() != "GET" or fr.status != 200:
                                continue
                            ct = hdr_map(fr.resp_headers).get("content-type", "").lower()
                            if ct and "html" not in ct:
                                continue
                            ep = (fr.path or "").split("?")[0]
                            if ep in checked_bv or ep in seen_eps:
                                continue
                            checked_bv.add(ep)
                            res = bv.verify_client_prototype_pollution(fr.url)
                            if res.get("polluted"):
                                seen_eps.add(ep)
                                out.append(_pp_finding(
                                    ci,
                                    fid="client_prototype_pollution_confirmed",
                                    title=f"Client-Side Prototype Pollution confirmed in browser DOM (`{res.get('vector')}`) at {ep}",
                                    severity=Severity.HIGH.value,
                                    confidence=Confidence.HIGH.value,
                                    endpoint=ep,
                                    classification="Runtime Browser-Confirmed Client-Side Prototype Pollution",
                                    methodology=f"active_playwright_client_pp_{res.get('vector', 'query')}",
                                    remediation="Sanitize URL query/hash parsing against `__proto__`, `constructor`, and `prototype` keys and freeze `Object.prototype`.",
                                    extra={
                                        "probe_url": res.get("probe_url", fr.url),
                                        "vector": res.get("vector"),
                                        "browser_confirmed": True,
                                        "browser_verification": res.get("classification"),
                                        "status": 200,
                                    },
                                    poc=str(res.get("probe_url", fr.url)),
                                ))
                            if len(checked_bv) >= 3:
                                break
                    finally:
                        bv.close()
            except Exception:
                pass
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

