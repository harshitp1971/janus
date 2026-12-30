"""Declarative YAML probe runner.

Allows knowledge signatures (and agent-discovered / learned methodologies) to
declare safe, scope-gated HTTP mutations and response assertions without
writing a new Python detector every time.

Uses `checks.common.responses_near_identical` for negative-control body
comparison and `checks.common.build_evidence` for structured evidence output.
Supports timing-based blind detection via `expect.timing_threshold_ms`.
"""
from __future__ import annotations

import json
import re
import time
from typing import Any, Optional
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from checks.common import build_evidence, responses_near_identical
from core.http import SafeClient
from core.models import Confidence, Finding, FlowRecord, Identity, Severity
from engine.diff import _is_error_body


def _replace_query_param(url: str, key: str, value: str) -> str:
    p = urlparse(url)
    qs = dict(parse_qsl(p.query, keep_blank_values=True))
    qs[key] = value
    return urlunparse(p._replace(query=urlencode(qs)))


def _apply_auth(headers: dict[str, str], swap_auth: str,
                identities: dict[str, Identity]) -> tuple[dict[str, str], Optional[dict[str, str]]]:
    clean = {k: v for k, v in (headers or {}).items()
             if k.lower() not in ("content-length", "host", "connection", "accept-encoding")}
    cookies = None
    if swap_auth == "none":
        clean.pop("authorization", None)
        clean.pop("Authorization", None)
        clean.pop("cookie", None)
        clean.pop("Cookie", None)
        return clean, None
    if swap_auth in ("A", "B") and swap_auth in identities:
        ident = identities[swap_auth]
        if ident.cookies:
            cookies = ident.cookies
            clean.pop("cookie", None)
            clean.pop("Cookie", None)
        if getattr(ident, "extra_auth_headers", None):
            clean.update(ident.extra_auth_headers)
        btoks = getattr(ident, "bearer_tokens", None) or []
        tok = ident.tokens.get("access_token") or (btoks[0] if btoks else None)
        if tok:
            clean["Authorization"] = f"Bearer {tok}"
    return clean, cookies


def _matches_expect(resp, expect: dict[str, Any], baseline_len: int = 0,
                    elapsed_ms: float = 0) -> tuple[bool, str]:
    if resp is None:
        return False, "no response"
    status_in = expect.get("status_in")
    if status_in and resp.status_code not in status_in:
        return False, f"status {resp.status_code} not in {status_in}"
    status_not_in = expect.get("status_not_in")
    if status_not_in and resp.status_code in status_not_in:
        return False, f"status {resp.status_code} excluded"

    body = resp.text or ""
    if expect.get("reject_error_body", True) and _is_error_body(body):
        return False, "error body matched"

    br = expect.get("body_regex")
    if br and not re.search(br, body, re.I):
        return False, "body_regex did not match"
    bnr = expect.get("body_not_regex")
    if bnr and re.search(bnr, body, re.I):
        return False, "body_not_regex matched"

    hdr_req = expect.get("header_contains") or {}
    lower_hdrs = {k.lower(): v for k, v in resp.headers.items()}
    for hk, hv in hdr_req.items():
        if hv.lower() not in lower_hdrs.get(hk.lower(), "").lower():
            return False, f"header {hk} missing {hv}"

    if expect.get("min_length") and len(body) < int(expect["min_length"]):
        return False, "body too short"
    if expect.get("length_similar_to_baseline") and baseline_len > 0:
        if abs(len(body) - baseline_len) > max(40, int(0.15 * baseline_len)):
            return False, "length diverged from baseline"

    timing_ms = expect.get("timing_threshold_ms")
    if timing_ms and elapsed_ms < float(timing_ms):
        return False, f"response too fast ({elapsed_ms:.0f}ms < {timing_ms}ms threshold)"

    return True, f"status={resp.status_code} len={len(body)}"


def _select_targets(spec: dict[str, Any], flows: list[FlowRecord],
                    base_url: Optional[str]) -> list[FlowRecord]:
    target_kind = spec.get("target", "flows")
    path_re = spec.get("path_regex")
    methods = [m.upper() for m in (spec.get("methods") or ["GET", "HEAD"])]
    out: list[FlowRecord] = []
    seen: set[tuple[str, str]] = set()

    for fr in flows:
        if fr.method.upper() not in methods:
            continue
        if path_re and not re.search(path_re, fr.path or "", re.I):
            continue
        if target_kind == "authorize" and "authorize" not in (fr.url or "").lower():
            continue
        if target_kind == "token" and "/token" not in (fr.url or "").lower():
            continue
        if target_kind == "graphql" and "graphql" not in (fr.path or "").lower():
            continue
        key = (fr.method.upper(), (fr.path or "").split("?")[0])
        if key in seen:
            continue
        seen.add(key)
        out.append(fr)
        if len(out) >= int(spec.get("max_targets", 8)):
            break

    if not out and spec.get("fallback_paths") and base_url:
        for p in spec["fallback_paths"][:8]:
            u = base_url.rstrip("/") + p
            host = urlparse(u).hostname or ""
            out.append(FlowRecord(user="A", method=methods[0], url=u, host=host, path=p))
    return out


def _is_soft_404_control(client, label: str, m_verb: str, fr: FlowRecord,
                         swap_auth: str, identities: dict[str, Identity],
                         matched_resp, expect: dict[str, Any]) -> bool:
    """Send a bogus negative-control request to filter out catch-all / soft-404
    pages or servers that ignore the injected header/param completely.
    Returns True if the control behaves identically to the supposed hit.
    """
    if not expect.get("negative_control", True):
        return False
    hdrs, cookies = _apply_auth(fr.req_headers, swap_auth, identities)
    p = urlparse(fr.url)
    if label.startswith("path_variant:"):
        ctrl_url = urlunparse(p._replace(path="/__ar_nonexistent_ctrl_9x__"))
    elif label.startswith("header:"):
        hdrs["X-AR-Bogus-Ctrl"] = "/__ar_nonexistent_ctrl_9x__"
        if "'connection'" in label.lower():
            hdrs["Connection"] = "close, X-AR-Bogus-Ctrl-9x"
        ctrl_url = fr.url
    elif label.startswith("param:"):
        qs = dict(parse_qsl(p.query, keep_blank_values=True))
        qs["__ar_bogus_ctrl__"] = "__ar_ctrl_val__"
        ctrl_url = urlunparse(p._replace(query=urlencode(qs)))
    else:
        return False

    try:
        ctrl_resp = client.request(
            m_verb, ctrl_url, headers=hdrs, cookies=cookies,
            content=fr.req_body.encode() if fr.req_body else None,
            reason=f"yaml_probe:neg_ctrl:{label}",
        )
    except Exception:
        return False
    if ctrl_resp is None:
        return False
    if ctrl_resp.status_code != matched_resp.status_code:
        return False
    hdr_req = expect.get("header_contains") or {}
    if hdr_req:
        lower_ch = {k.lower(): v for k, v in ctrl_resp.headers.items()}
        if all(hv.lower() in lower_ch.get(hk.lower(), "").lower() for hk, hv in hdr_req.items()):
            return True
    return responses_near_identical(matched_resp, ctrl_resp)


def _extract_vars(resp, extract_spec: dict[str, Any], variables: dict[str, str]) -> None:
    if resp is None or not isinstance(extract_spec, dict):
        return
    txt = getattr(resp, "text", "") or ""
    hdrs = {str(k).lower(): str(v) for k, v in (getattr(resp, "headers", None) or {}).items()}
    parsed_json = None
    if "{" in txt or "[" in txt:
        try:
            parsed_json = json.loads(txt)
        except Exception:
            parsed_json = None

    for var_name, rule in extract_spec.items():
        if not isinstance(rule, dict):
            continue
        if rule.get("json") and parsed_json is not None:
            cur = parsed_json
            for part in str(rule["json"]).split("."):
                if isinstance(cur, dict) and part in cur:
                    cur = cur[part]
                elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
                    cur = cur[int(part)]
                else:
                    cur = None
                    break
            if cur is not None:
                variables[str(var_name)] = str(cur)
        elif rule.get("regex"):
            m = re.search(str(rule["regex"]), txt, re.I)
            if m:
                variables[str(var_name)] = m.group(1) if m.groups() else m.group(0)
        elif rule.get("header"):
            val = hdrs.get(str(rule["header"]).lower())
            if val:
                variables[str(var_name)] = val


def _subst_vars(raw: Any, variables: dict[str, str]) -> Any:
    if isinstance(raw, str):
        out = raw
        for k, v in variables.items():
            out = out.replace("{" + k + "}", str(v))
        return out
    if isinstance(raw, dict):
        return {k: _subst_vars(v, variables) for k, v in raw.items()}
    if isinstance(raw, list):
        return [_subst_vars(x, variables) for x in raw]
    return raw


def execute_chain_probe(ctx, sig: dict[str, Any], flows: list[FlowRecord],
                        identities: dict[str, Identity],
                        base_url: Optional[str] = None) -> list[Finding]:
    """Execute a stateful multi-step probe workflow (`spec.steps`), propagating
    extracted variables (IDs, CSRF tokens, headers) between HTTP steps."""
    spec = sig.get("probe") or {}
    steps = spec.get("steps") or []
    if not isinstance(steps, list) or not steps:
        return []

    root = (base_url or "").rstrip("/")
    if not root and flows:
        p0 = urlparse(flows[0].url)
        if p0.scheme and p0.netloc:
            root = f"{p0.scheme}://{p0.netloc}"
    if not root:
        return []

    variables: dict[str, str] = {}
    if "A" in (identities or {}):
        if identities["A"].user_id:
            variables["user_a_id"] = str(identities["A"].user_id)
        if identities["A"].email:
            variables["user_a_email"] = str(identities["A"].email)
    if "B" in (identities or {}):
        if identities["B"].user_id:
            variables["user_b_id"] = str(identities["B"].user_id)
        if identities["B"].email:
            variables["user_b_email"] = str(identities["B"].email)

    client = SafeClient(ctx)
    step_trace: list[dict[str, Any]] = []
    last_resp = None
    last_url = root
    last_method = "GET"
    try:
        for idx, st in enumerate(steps, 1):
            if not isinstance(st, dict):
                return []
            method = str(st.get("method") or "GET").upper()
            raw_path = str(_subst_vars(st.get("path") or st.get("url") or "/", variables))
            target_url = raw_path if raw_path.startswith(("http://", "https://")) else urljoin(root + "/", raw_path.lstrip("/"))
            swap_auth = str(st.get("swap_auth") or "A")
            base_hdrs = dict(flows[0].req_headers) if flows else {}
            hdrs, cookies = _apply_auth(base_hdrs, swap_auth, identities)
            if isinstance(st.get("headers"), dict):
                hdrs.update(_subst_vars(st["headers"], variables))

            body_bytes: Optional[bytes] = None
            if st.get("json") is not None:
                hdrs.setdefault("Content-Type", "application/json")
                body_bytes = json.dumps(_subst_vars(st["json"], variables)).encode("utf-8")
            elif st.get("body") is not None:
                bval = _subst_vars(st["body"], variables)
                body_bytes = bval.encode("utf-8") if isinstance(bval, str) else bval

            t0 = time.monotonic()
            try:
                resp = client.request(
                    method, target_url, headers=hdrs, cookies=cookies,
                    content=body_bytes, reason=f"chain_probe:{sig.get('id', 'chain')}:step{idx}",
                )
            except Exception:
                return []
            elapsed_ms = (time.monotonic() - t0) * 1000
            if resp is None:
                return []

            step_expect = _subst_vars(st.get("expect") or {}, variables)
            if step_expect:
                ok, detail = _matches_expect(resp, step_expect, elapsed_ms=elapsed_ms)
                if not ok:
                    return []
            elif resp.status_code >= 500:
                return []

            _extract_vars(resp, st.get("extract") or {}, variables)
            step_trace.append({
                "step": idx, "method": method, "url": target_url,
                "status": resp.status_code, "elapsed_ms": round(elapsed_ms, 1),
            })
            last_resp, last_url, last_method = resp, target_url, method

        ev = build_evidence(
            classification=sig.get("category", "api"),
            methodology=f"stateful_chain_probe:{len(steps)}_steps",
            target=last_url,
            extra={
                "steps": step_trace,
                "extracted_vars": sorted(variables.keys()),
                "status": getattr(last_resp, "status_code", 200),
            },
        )
        return [Finding(
            id=sig.get("id", "yaml_chain_probe"),
            title=sig.get("title", "Stateful multi-step chain finding"),
            category=sig.get("category", "api"),
            severity=sig.get("severity", Severity.HIGH.value),
            confidence=sig.get("confidence", Confidence.HIGH.value),
            endpoint=urlparse(last_url).path or "/",
            rfc9700_ref=sig.get("rfc9700_ref", ""),
            cve_examples=sig.get("cve_examples", []),
            evidence=ev,
            poc="\n".join(f"Step {s['step']}: {s['method']} {s['url']} -> {s['status']}" for s in step_trace),
            notes=sig.get("notes", f"Verified via {len(steps)}-step stateful chain."),
        )]
    finally:
        client.close()


def execute_probe(ctx, sig: dict[str, Any], flows: list[FlowRecord],
                  identities: dict[str, Identity],
                  base_url: Optional[str] = None) -> list[Finding]:
    """Run a YAML signature's `probe` specification safely via SafeClient."""
    spec = sig.get("probe") or {}
    if not spec:
        return []
    if spec.get("steps"):
        return execute_chain_probe(ctx, sig, flows, identities, base_url)
    targets = _select_targets(spec, flows, base_url)
    if not targets:
        return []

    expect = spec.get("expect") or {"status_in": [200]}
    swap_auth = spec.get("swap_auth", "keep")
    findings: list[Finding] = []
    client = SafeClient(ctx)
    try:
        for fr in targets:
            mutations: list[tuple[str, str, str, dict[str, str], Optional[str]]] = []
            method = (spec.get("method") or fr.method).upper()

            for pvar in spec.get("path_variants") or []:
                p = urlparse(fr.url)
                new_path = pvar.replace("{path}", p.path).replace("{trimmed}", p.path.lstrip("/"))
                new_url = urlunparse(p._replace(path=new_path))
                mutations.append((f"path_variant:{pvar}", method, new_url, {}, fr.req_body or None))

            for hmap in spec.get("inject_headers") or []:
                hdrs = {k: str(v).replace("{path}", urlparse(fr.url).path) for k, v in hmap.items()}
                mutations.append((f"header:{list(hdrs.keys())}", method, fr.url, hdrs, fr.req_body or None))

            for pmap in spec.get("inject_params") or []:
                new_url = fr.url
                for k, v in pmap.items():
                    new_url = _replace_query_param(new_url, k, str(v))
                mutations.append((f"param:{list(pmap.keys())}", method, new_url, {}, fr.req_body or None))

            if spec.get("raw_body") is not None:
                mutations.append(("raw_body", method, fr.url, {}, spec["raw_body"]))

            if not mutations:
                mutations.append(("direct", method, fr.url, {}, fr.req_body or None))

            for label, m_verb, m_url, extra_h, m_body in mutations:
                hdrs, cookies = _apply_auth(fr.req_headers, swap_auth, identities)
                hdrs.update(extra_h)
                try:
                    t0 = time.monotonic()
                    resp = client.request(
                        m_verb, m_url, headers=hdrs, cookies=cookies,
                        content=m_body.encode() if isinstance(m_body, str) else m_body,
                        reason=f"yaml_probe:{sig.get('id', 'probe')}:{label}",
                    )
                    elapsed_ms = (time.monotonic() - t0) * 1000
                except Exception:
                    continue
                ok, detail = _matches_expect(resp, expect, len(fr.resp_body or ""),
                                             elapsed_ms=elapsed_ms)
                if ok and _is_soft_404_control(client, label, m_verb, fr, swap_auth, identities, resp, expect):
                    continue
                if ok:
                    ev = build_evidence(
                        classification=sig.get("category", "api"),
                        methodology=f"yaml_probe:{label}",
                        target=m_url,
                        extra={
                            "mutation": label,
                            "detail": detail,
                            "status": resp.status_code,
                            "elapsed_ms": round(elapsed_ms, 1),
                            "negative_control_checked": True,
                        },
                    )
                    findings.append(Finding(
                        id=sig.get("id", "yaml_probe"),
                        title=sig.get("title", "YAML probe finding"),
                        category=sig.get("category", "api"),
                        severity=sig.get("severity", Severity.MEDIUM.value),
                        confidence=sig.get("confidence", Confidence.MEDIUM.value),
                        endpoint=urlparse(m_url).path,
                        rfc9700_ref=sig.get("rfc9700_ref", ""),
                        cve_examples=sig.get("cve_examples", []),
                        evidence=ev,
                        poc=f"{m_verb} {m_url}  # headers={extra_h}",
                        notes=sig.get("notes", "Detected via declarative YAML probe."),
                    ))
                    break
    finally:
        client.close()
    return findings


def execute_mined_workflows(
    ctx,
    flows: list[FlowRecord],
    identities: dict[str, Identity],
    base_url: Optional[str] = None,
    *,
    kind: Optional[str] = None,
) -> list[Finding]:
    """Mine multi-step workflows and second-order IDOR chains from `flows` and execute them."""
    from engine.workflow_miner import mine_workflows

    mined = mine_workflows(flows, identities=identities)
    findings: list[Finding] = []
    for item in mined:
        if kind and item.get("kind") != kind:
            continue
        sig = item.get("probe_sig")
        if not isinstance(sig, dict):
            continue
        hits = execute_chain_probe(ctx, sig, flows, identities, base_url=base_url)
        for h in hits:
            h.evidence["mined_kind"] = item.get("kind", "")
            if item.get("observed_sequence"):
                h.evidence["observed_sequence"] = item["observed_sequence"]
            if item.get("skipped_step"):
                h.evidence["skipped_step"] = item["skipped_step"]
        findings.extend(hits)
    return findings

