"""AI / LLM & RAG Application Security detector (passive + non-destructive active).

Passive (`detector_fn: passive`):
  - Identifies AI/LLM chat, completion, agent, MCP, and RAG endpoints alongside
    leaked system prompts, internal tool schemas, or provider keys.
Active (`detector_fn: active`, scope-gated via SafeClient):
  - Tests unauthenticated invocation of authenticated AI/completion endpoints.
  - Tests cross-tenant RAG / conversation history IDOR (`User B` reading `User A`
    thread/conversation endpoints via `compare_three_way`).
  - Tests AI Tool/Document URL fetch OOB SSRF when `ctx.oob.active` and payloads carry
    URL/document inputs.
"""
from __future__ import annotations

import copy
import json
import re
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
)
from core.http import SafeClient
from core.models import Confidence, Finding, Severity
from engine.diff import _is_error_body, compare_three_way
from engine.replay import replay

_AI_PATH_RE = re.compile(
    r"(?i)(?:/v\d+/chat/completions|/v\d+/completions|/api/chat|/api/ask|/api/ai\b|"
    r"/api/agent|/api/copilot|/api/rag|/mcp\b|/threads?/|/conversations?/|/assistants?)"
)
_THREAD_READ_RE = re.compile(r"(?i)(?:/threads?/|/conversations?/|/chats?/|/history)")
_SYSTEM_LEAK_RE = re.compile(
    r"(?i)(?:you are (?:a|an) (?:helpful |internal )?assistant|system_prompt|<\|im_start\|>system|"
    r"sk-[A-Za-z0-9]{24,}|anthropic_api_key|openai_api_key)"
)
_AI_URL_KEYS = frozenset({"url", "document_url", "source_url", "fetch_url", "tool_url", "webpage_url", "uri"})


def _ai_finding(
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
        category="ai-security",
        severity=severity,
        confidence=confidence,
        endpoint=endpoint,
        default_ref="OWASP Top 10 for LLM Applications",
        evidence=ev,
        poc=poc,
    )


def run_passive(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for fr in collect_flows(ci):
        ep = (fr.path or "").split("?")[0]
        if _AI_PATH_RE.search(ep) and ("surface", ep) not in seen:
            seen.add(("surface", ep))
            out.append(_ai_finding(
                ci,
                fid="ai_endpoint_surface",
                title=f"AI/LLM endpoint observed ({ep})",
                severity=Severity.INFO.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                classification="AI / LLM / RAG Endpoint Surface",
                methodology="passive_ai_endpoint_discovery",
                remediation="Enforce strict per-tenant authentication, tool-URL egress allowlists, and prompt/output guardrails on LLM routes.",
                extra={"method": fr.method, "status": fr.status},
            ))
        m_leak = _SYSTEM_LEAK_RE.search(fr.resp_body or "")
        if m_leak and ("leak", ep) not in seen:
            seen.add(("leak", ep))
            out.append(_ai_finding(
                ci,
                fid="ai_system_prompt_or_key_leak",
                title=f"AI response discloses system prompt or provider key pattern at {ep}",
                severity=Severity.MEDIUM.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                classification="LLM System Prompt / Credential Disclosure",
                methodology="passive_ai_response_audit",
                remediation="Never return raw system prompts or upstream LLM provider keys in client-facing responses.",
                extra={"pattern": m_leak.group(0)[:40], "status": fr.status},
            ))
    return out


def _set_json_field(obj: Any, dotted: str, value: str) -> Any:
    cloned = copy.deepcopy(obj)
    parts = dotted.split(".")
    cur = cloned
    for part in parts[:-1]:
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return cloned
    if isinstance(cur, dict) and parts[-1] in cur:
        cur[parts[-1]] = value
    return cloned


def run_active(ci: CheckInput) -> list[Finding]:
    flows = collect_flows(ci)
    if not flows:
        return []
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    client = SafeClient(ci.ctx)
    ident_a = (ci.identities or {}).get("A")
    ident_b = (ci.identities or {}).get("B")
    markers_a = [
        str(m) for m in (
            [getattr(ident_a, "email", None), getattr(ident_a, "user_id", None)]
            + list(getattr(ident_a, "emails", []) or [])
        )
        if m and len(str(m)) >= 4
    ] if ident_a else []

    try:
        for fr in flows:
            ep = (fr.path or "").split("?")[0]
            if not _AI_PATH_RE.search(ep):
                continue
            hdrs = clean_req_headers(fr.req_headers)
            has_auth = bool(hdr_map(fr.req_headers).get("authorization") or hdr_map(fr.req_headers).get("cookie"))

            # 1) Unauthenticated access on captured authenticated AI endpoints
            if has_auth and fr.status == 200 and ("unauth", ep) not in seen:
                seen.add(("unauth", ep))
                unauth_h = clean_req_headers(fr.req_headers, strip_auth=True)
                try:
                    ru = client.request(
                        fr.method.upper(),
                        fr.url,
                        headers=unauth_h,
                        content=(fr.req_body or "").encode() if fr.req_body else None,
                        reason="ai_sec:unauth_probe",
                    )
                except Exception:
                    ru = None
                if ru is not None and ru.status_code in (200, 201) and not _is_error_body(ru.text or "") and (ru.text or "").strip():
                    out.append(_ai_finding(
                        ci,
                        fid="ai_unauth_endpoint_accessible",
                        title=f"AI/LLM endpoint accessible without authentication at {ep}",
                        severity=Severity.HIGH.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        classification="Unauthenticated AI / LLM Endpoint",
                        methodology="active_ai_unauth_replay",
                        remediation="Require authenticated user sessions and per-tenant quota checks on all LLM/RAG endpoints.",
                        extra={"probe_url": fr.url, "status": ru.status_code},
                        poc=f"{fr.method.upper()} `{ep}` without Cookie/Authorization returned HTTP {ru.status_code}.",
                    ))

            # 2) Cross-tenant AI thread / RAG context IDOR (User B reading User A thread)
            if ident_b is not None and markers_a and (_THREAD_READ_RE.search(ep) or fr.method.upper() == "GET") and ("idor", ep) not in seen:
                seen.add(("idor", ep))
                a_own = replay(ci.ctx, fr, as_identity=ident_a, reason="ai_sec:thread_a")
                b_as_a = replay(ci.ctx, fr, as_identity=ident_b, reason="ai_sec:thread_b")
                d = compare_three_way(a_own, None, b_as_a, markers_a, [])
                if d.verdict == "match":
                    out.append(_ai_finding(
                        ci,
                        fid="ai_cross_tenant_context_leak",
                        title=f"Cross-tenant AI/RAG context leak: User B accessed User A thread at {ep}",
                        severity=Severity.CRITICAL.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        classification="Cross-Tenant AI Thread / RAG Context Leakage",
                        methodology="active_ai_three_way_thread_replay",
                        remediation="Scope vector store queries, conversation threads, and RAG document retrieval strictly by authenticated tenant/user ID.",
                        extra={"probe_url": fr.url, "shared_markers": d.shared_markers, "status": getattr(b_as_a, "status_code", 200)},
                    ))

            # 3) AI Tool / Document URL Fetch OOB SSRF
            oob = getattr(ci.ctx, "oob", None)
            if oob and oob.active and fr.method.upper() in ("POST", "PUT") and (fr.req_body or "").lstrip().startswith("{") and ("ssrf", ep) not in seen:
                try:
                    obj = json.loads(fr.req_body)
                except Exception:
                    obj = None
                if isinstance(obj, dict):
                    for dk, dv in flatten_json_strings(obj):
                        leaf = dk.rsplit(".", 1)[-1].split("[", 1)[0].lower()
                        if leaf in _AI_URL_KEYS or str(dv).startswith(("http://", "https://")):
                            seen.add(("ssrf", ep))
                            cb_url, tok = oob.generate_url("ai_tool_ssrf", category="ai-security", endpoint=ep, detail=dk)
                            mut_obj = _set_json_field(obj, dk, cb_url)
                            hdrs_j = dict(hdrs)
                            hdrs_j.setdefault("Content-Type", "application/json")
                            try:
                                client.request(fr.method.upper(), fr.url, headers=hdrs_j, content=json.dumps(mut_obj).encode(), reason=f"ai_sec:tool_ssrf:{dk}")
                            except Exception:
                                pass
                            if oob.poll_token(tok):
                                out.append(_ai_finding(
                                    ci,
                                    fid="ai_tool_ssrf_oob",
                                    title=f"AI tool/document fetcher triggered Out-of-Band SSRF on `{dk}` at {ep}",
                                    severity=Severity.HIGH.value,
                                    confidence=Confidence.HIGH.value,
                                    endpoint=ep,
                                    classification="AI Agent / RAG Tool Outbound SSRF",
                                    methodology="active_ai_tool_oob_ssrf",
                                    remediation="Enforce strict domain allowlists and block private/metadata CIDRs inside all AI tool URL fetchers.",
                                    extra={"field": dk, "oob_token": tok, "oob_callback": cb_url, "probe_url": fr.url},
                                ))
                            break
    finally:
        client.close()
    return out


def run(ci: CheckInput) -> list[Finding]:
    if (ci.signature.get("detector_fn") or "").lower() == "active":
        return run_active(ci)
    return run_passive(ci)
