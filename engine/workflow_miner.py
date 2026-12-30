"""Capture-to-Workflow State-Machine Miner.

Mines stateful multi-step workflows and Create->Read/Modify resource flows from
captured HTTP traffic (`FlowRecord`s), generating declarative `yaml_probe` chain
specs for:
  1) Business workflow step-skipping (e.g. cart -> coupon -> checkout -> confirm)
  2) Second-order cross-user IDOR (User A creates entity -> extracts new ID ->
     User B accesses/reads the newly created resource)
"""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlparse

from core.models import FlowRecord, Identity

_COMMERCE_WORKFLOW_RE = re.compile(
    r"(?i)(?:/cart|/bag|/basket|/coupon|/promo|/discount|/shipping|/address|"
    r"/payment|/checkout|/verify|/review|/confirm|/complete|/finalize|/submit|"
    r"/step[_-]?\d|/stage[_-]?\d|/order)"
)
_PREREQ_STEP_RE = re.compile(
    r"(?i)(?:/payment|/pay\b|/verify|/otp|/mfa|/2fa|/approve|/coupon|/shipping|/step[_-]?[12])"
)
_TERMINAL_STEP_RE = re.compile(
    r"(?i)(?:/confirm|/complete|/finalize|/submit|/checkout|/place[-_]?order|/order/place|/step[_-]?[3-9])"
)
_WORKFLOW_EXCLUDE_RE = re.compile(r"(?i)(?:/batch|/search|/query|/list|/lookup)")
_CREATE_PATH_RE = re.compile(
    r"(?i)(?:/items?|/orders?|/invoices?|/tickets?|/notes?|/projects?|/docs?|/documents?|"
    r"/posts?|/comments?|/workspaces?|/orgs?|/accounts?|/reports?|/tasks?)(?:/create|/new)?$"
)
_AUTH_EXCLUDE_RE = re.compile(r"(?i)(?:/login|/signin|/logout|/signout|/oauth|/token|/refresh)")
_ID_FIELDS = ("id", "item_id", "order_id", "invoice_id", "ticket_id", "doc_id", "project_id", "note_id", "uuid")


def _extract_json_id_field(body: str) -> tuple[str, str] | None:
    """Return `(dotted_json_path, sample_value)` if JSON response includes a created entity ID."""
    txt = (body or "").strip()
    if not txt.startswith("{"):
        return None
    try:
        obj = json.loads(txt)
    except Exception:
        return None
    if not isinstance(obj, dict):
        return None
    for k in _ID_FIELDS:
        v = obj.get(k)
        if v not in (None, "", True, False):
            return k, str(v)
    for nest in ("data", "item", "result", "order", "resource"):
        sub = obj.get(nest)
        if isinstance(sub, dict):
            for k in _ID_FIELDS:
                v = sub.get(k)
                if v not in (None, "", True, False):
                    return f"{nest}.{k}", str(v)
    return None


def _base_path(fr: FlowRecord) -> str:
    return (urlparse(fr.url or "").path or fr.path or "/").split("?", 1)[0]


def mine_business_workflows(flows: list[FlowRecord]) -> list[dict[str, Any]]:
    """Infer multi-step business workflow chains and step-skip probe definitions."""
    ordered = sorted(flows, key=lambda f: float(getattr(f, "timestamp", 0.0) or 0.0))
    by_host: dict[str, list[FlowRecord]] = {}
    for fr in ordered:
        m = (fr.method or "").upper()
        ep = _base_path(fr)
        if m not in ("POST", "PUT", "PATCH"):
            continue
        if _AUTH_EXCLUDE_RE.search(ep) or _WORKFLOW_EXCLUDE_RE.search(ep) or not _COMMERCE_WORKFLOW_RE.search(ep):
            continue
        by_host.setdefault(fr.host or urlparse(fr.url).hostname or "", []).append(fr)

    workflows: list[dict[str, Any]] = []
    seen_targets: set[str] = set()
    for host, seq in by_host.items():
        if len(seq) < 2:
            continue
        # Deduplicate preserving sequential order of distinct workflow endpoints
        steps_flows: list[FlowRecord] = []
        seen_ep: set[str] = set()
        for fr in seq:
            ep = _base_path(fr)
            if ep not in seen_ep:
                seen_ep.add(ep)
                steps_flows.append(fr)
        if len(steps_flows) < 2:
            continue

        terminal = next((fr for fr in reversed(steps_flows) if _TERMINAL_STEP_RE.search(_base_path(fr))), steps_flows[-1])
        term_ep = _base_path(terminal)
        if term_ep in seen_targets:
            continue
        seen_targets.add(term_ep)

        prereqs = [fr for fr in steps_flows if _base_path(fr) != term_ep and _PREREQ_STEP_RE.search(_base_path(fr))]
        skipped_step = prereqs[-1] if prereqs else steps_flows[-2]

        # Build step-skipping probe: execute initial setup step (if 3+ steps), omit prereq, invoke terminal
        chain_steps: list[dict[str, Any]] = []
        if len(steps_flows) >= 3 and _base_path(steps_flows[0]) != _base_path(skipped_step):
            first = steps_flows[0]
            s0: dict[str, Any] = {
                "method": first.method.upper(),
                "path": _base_path(first),
                "swap_auth": "A",
            }
            if first.req_body and first.req_body.lstrip().startswith("{"):
                try:
                    s0["json"] = json.loads(first.req_body)
                except Exception:
                    s0["body"] = first.req_body
            chain_steps.append(s0)

        term_step: dict[str, Any] = {
            "method": terminal.method.upper(),
            "path": term_ep,
            "swap_auth": "A",
            "expect": {"status_in": [200, 201]},
        }
        if terminal.req_body and terminal.req_body.lstrip().startswith("{"):
            try:
                term_step["json"] = json.loads(terminal.req_body)
            except Exception:
                term_step["body"] = terminal.req_body
        elif terminal.req_body:
            term_step["body"] = terminal.req_body
        chain_steps.append(term_step)

        workflows.append({
            "kind": "business_step_skip",
            "host": host,
            "observed_sequence": [_base_path(f) for f in steps_flows],
            "skipped_step": _base_path(skipped_step),
            "target_endpoint": term_ep,
            "terminal_flow": terminal,
            "probe_sig": {
                "id": f"mined_workflow_step_skip_{len(workflows) + 1}",
                "title": f"Mined workflow step-skip: `{term_ep}` accessible without `{_base_path(skipped_step)}`",
                "category": "business-logic",
                "severity": "high",
                "confidence": "medium",
                "probe": {"steps": chain_steps},
            },
        })
    return workflows


def mine_second_order_idor_chains(
    flows: list[FlowRecord],
    identities: dict[str, Identity] | None = None,
) -> list[dict[str, Any]]:
    """Infer Create (POST) -> Read (GET/PATCH) second-order cross-user IDOR chains."""
    if identities is not None and ("A" not in identities or "B" not in identities):
        return []

    creates: list[tuple[FlowRecord, str, str]] = []
    reads: list[FlowRecord] = []
    for fr in flows:
        m = (fr.method or "").upper()
        ep = _base_path(fr)
        if _AUTH_EXCLUDE_RE.search(ep):
            continue
        if m == "POST" and fr.status in (200, 201):
            id_info = _extract_json_id_field(fr.resp_body or "")
            if id_info and (_CREATE_PATH_RE.search(ep) or "/api/" in ep):
                creates.append((fr, id_info[0], id_info[1]))
        elif m == "GET" and fr.status == 200:
            reads.append(fr)

    chains: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for c_fr, json_id_path, sample_id in creates:
        c_ep = _base_path(c_fr).rstrip("/")
        # Pair with GET /resource/{sample_id} or /resource?id={sample_id}
        target_read_tmpl = ""
        for r_fr in reads:
            r_ep = _base_path(r_fr)
            if sample_id in r_ep:
                target_read_tmpl = r_ep.replace(sample_id, "{created_id}", 1)
                break
            if r_fr.url and f"={sample_id}" in r_fr.url:
                parsed_r = urlparse(r_fr.url)
                q_tmpl = parsed_r.query.replace(f"={sample_id}", "={created_id}", 1)
                target_read_tmpl = f"{r_ep}?{q_tmpl}"
                break
        if not target_read_tmpl:
            # Synthesize canonical REST detail route `/items/{created_id}` from `/items`
            base_res = re.sub(r"/(?:create|new)$", "", c_ep, flags=re.I)
            target_read_tmpl = f"{base_res}/{{created_id}}"

        key = (c_ep, target_read_tmpl)
        if key in seen:
            continue
        seen.add(key)

        step1: dict[str, Any] = {
            "method": "POST",
            "path": c_ep,
            "swap_auth": "A",
            "expect": {"status_in": [200, 201]},
            "extract": {"created_id": {"json": json_id_path}},
        }
        if c_fr.req_body and c_fr.req_body.lstrip().startswith("{"):
            try:
                step1["json"] = json.loads(c_fr.req_body)
            except Exception:
                step1["body"] = c_fr.req_body
        elif c_fr.req_body:
            step1["body"] = c_fr.req_body

        step2: dict[str, Any] = {
            "method": "GET",
            "path": target_read_tmpl,
            "swap_auth": "B",
            "expect": {"status_in": [200], "body_regex": "{created_id}", "min_length": 2},
        }
        chains.append({
            "kind": "second_order_cross_user_idor",
            "create_endpoint": c_ep,
            "read_template": target_read_tmpl,
            "id_json_path": json_id_path,
            "probe_sig": {
                "id": "idor_second_order_chain",
                "title": f"Second-order cross-user IDOR: B read A's newly created entity ({c_ep} -> {target_read_tmpl})",
                "category": "access-control",
                "severity": "high",
                "confidence": "high",
                "probe": {"steps": [step1, step2]},
            },
        })
        if len(chains) >= 6:
            break
    return chains


def mine_workflows(
    flows: list[FlowRecord],
    identities: dict[str, Identity] | None = None,
) -> list[dict[str, Any]]:
    """Return all mined stateful workflow & second-order IDOR probe specs."""
    return mine_business_workflows(flows) + mine_second_order_idor_chains(flows, identities=identities)
