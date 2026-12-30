"""Race condition detector (concurrent replay on single-use & limit-overrun flows).

Connects to checks/common.py and recon attack_surface endpoints while keeping
parallel concurrency bounded (max 5 requests per candidate endpoint) and
filtering idempotent "already used" responses safely.
"""
from __future__ import annotations

import json
import re
from typing import Any

from checks.base import CheckInput
from checks.common import build_evidence, collect_flows, hdr_map, make_finding
from core.models import Confidence, Finding, Severity
from engine.diff import _is_error_body
from engine.replay import race_burst, race_burst_multi

_SINGLE_USE_PATH_RE = re.compile(
    r"(?i)(/token|/otp|/2fa|/mfa|/verify|/redeem|/claim|/invite|/promo|/coupon|/voucher|/giftcard|"
    r"/password/reset|/email/change|/api-key)"
)
_LIMIT_CREATE_PATH_RE = re.compile(
    r"(?i)(/apply|/vote|/like|/follow|/bonus|/trial|/reward|/refer|/subscribe|"
    r"/transfer|/withdraw|/payout|/checkout|/wallet|/refund|/cart|/credit|/balance|/order)"
)
_PASSIVE_IDEM_PATH_RE = re.compile(
    r"(?i)(/token|/otp|/2fa|/mfa|/verify|/redeem|/claim|/invite|/promo|/coupon|/voucher|/giftcard|"
    r"/apply|/vote|/like|/follow|/bonus|/trial|/reward|/refer|/subscribe|/transfer|/withdraw|/payout|/refund)"
)
_RACE_PARAM_HINT_RE = re.compile(
    r"(?i)(code|otp|token|coupon|invite|promo|voucher|gift|ticket|reward|pin|item_id|"
    r"amount|balance|qty|quantity|wallet|credit|email|recipient)"
)
_FIN_RACE_PATH_RE = re.compile(
    r"(?i)(/transfer|/withdraw|/payout|/checkout|/wallet|/refund|/credit|/apply|/order)"
)
_IDEMPOTENCY_HDRS = frozenset({"idempotency-key", "x-idempotency-key", "x-request-id"})
_ALREADY_USED_RE = re.compile(
    r"(?i)\b(already\s+(?:used|redeemed|applied|claimed|verified)|duplicate\s+request|idempotent)\b"
)


def _extract_created_ids(responses: list[Any]) -> set[str]:
    """Collect distinct identifier fields across JSON success responses."""
    ids: set[str] = set()
    for r in responses:
        txt = (getattr(r, "text", "") or "").strip()
        if not txt.startswith("{"):
            continue
        try:
            obj = json.loads(txt)
        except Exception:
            continue
        if isinstance(obj, dict):
            for k in ("id", "order_id", "tx_id", "transaction_id", "transfer_id", "payment_id", "payout_id", "redemption_id", "claim_id", "invite_id", "code"):
                v = obj.get(k)
                if v not in (None, ""):
                    ids.add(f"{k}:{v}")
    return ids


def _race_defense_profile(fr) -> dict[str, Any]:
    reqh = hdr_map(fr.req_headers)
    has_idem = any(h in reqh for h in _IDEMPOTENCY_HDRS)
    return {
        "has_idempotency_key": has_idem,
        "content_type": reqh.get("content-type", ""),
    }


def _race_finding(
    ci: CheckInput,
    *,
    fid: str,
    title: str,
    severity: str,
    confidence: str,
    endpoint: str,
    classification: str,
    methodology: str,
    profile: dict[str, Any],
    extra: dict[str, Any] | None = None,
    poc: str = "",
    notes: str = "",
) -> Finding:
    ev = build_evidence(
        classification=classification,
        methodology=methodology,
        target=endpoint,
        defense_profile=profile,
        remediation=(
            "Enforce atomic DB locks (`SELECT ... FOR UPDATE`), unique DB constraints, or serialized idempotency keys across check-then-act transitions."
        ),
        extra=extra,
    )
    return make_finding(
        ci.signature,
        fid=fid,
        title=title,
        category="race-conditions",
        severity=severity,
        confidence=confidence,
        endpoint=endpoint,
        default_ref="PortSwigger Race Conditions",
        evidence=ev,
        poc=poc,
        notes=notes,
    )


def run_passive(ci: CheckInput) -> list[Finding]:
    """Identify single-use, financial, or limit-bound POST/PUT/PATCH flows lacking idempotency keys."""
    out: list[Finding] = []
    seen: set[str] = set()
    for fr in collect_flows(ci, include_recon=True):
        ep = (fr.path or "").split("?")[0]
        if fr.method.upper() not in ("POST", "PUT", "PATCH") or ep in seen:
            continue
        if not _PASSIVE_IDEM_PATH_RE.search(ep):
            continue
        seen.add(ep)
        profile = _race_defense_profile(fr)
        if not profile["has_idempotency_key"]:
            out.append(_race_finding(
                ci,
                fid="race_missing_idempotency_surface",
                title=f"Single-use/limit endpoint lacks Idempotency-Key header ({ep})",
                severity=Severity.INFO.value,
                confidence=Confidence.LOW.value,
                endpoint=ep,
                classification="Missing Idempotency Protection Surface",
                methodology="passive_race_surface_audit",
                profile=profile,
                extra={"endpoint": ep, "method": fr.method.upper()},
                notes="Verify atomic locking via bounded concurrent replay during active audit.",
            ))
    return out


def run_active(ci: CheckInput) -> list[Finding]:
    """Execute bounded synchronized single-endpoint and multi-endpoint concurrent replays."""
    out: list[Finding] = []
    seen: set[str] = set()
    fin_candidates: list[Any] = []

    for fr in collect_flows(ci, include_recon=True):
        ep = (fr.path or "").split("?")[0]
        if fr.method.upper() not in ("POST", "PUT", "PATCH") or ep in seen:
            continue
        is_single_use = bool(_SINGLE_USE_PATH_RE.search(ep))
        is_limit = bool(_LIMIT_CREATE_PATH_RE.search(ep))
        if not (is_single_use or is_limit):
            continue

        body_and_url = f"{fr.url or ''} {fr.req_body or ''}".lower()
        if is_single_use and not _RACE_PARAM_HINT_RE.search(body_and_url):
            continue

        seen.add(ep)
        if _FIN_RACE_PATH_RE.search(ep):
            fin_candidates.append(fr)
        profile = _race_defense_profile(fr)
        resps = race_burst(ci.ctx, fr, n=5, reason="race_conditions:concurrent_burst")
        successes = [
            r for r in resps
            if r is not None
            and r.status_code in (200, 201, 204)
            and not _is_error_body(r.text or "")
            and not _ALREADY_USED_RE.search(r.text or "")
        ]
        if len(successes) >= 2:
            distinct_bodies = {((r.text or "").strip()[:200]) for r in successes}
            created_ids = _extract_created_ids(successes)
            is_critical_fin = bool(_FIN_RACE_PATH_RE.search(ep))
            if len(created_ids) >= 2:
                out.append(_race_finding(
                    ci,
                    fid="race_condition_duplicate_creation",
                    title=f"Race condition: {len(successes)}/5 parallel requests created distinct records ({ep})",
                    severity=Severity.CRITICAL.value if is_critical_fin else Severity.HIGH.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    classification="Duplicate Resource Creation / Financial Limit Overrun Race",
                    methodology="active_concurrent_burst_distinct_ids",
                    profile=profile,
                    extra={
                        "concurrent_sent": 5,
                        "succeeded": len(successes),
                        "distinct_ids": sorted(created_ids)[:5],
                        "endpoint": ep,
                        "method": fr.method.upper(),
                    },
                    poc=f"Replay 5 concurrent {fr.method.upper()} requests to {ep}; observed distinct object IDs.",
                    notes="Parallel requests bypassed per-user/one-time uniqueness enforcement.",
                ))
            elif is_single_use or len(distinct_bodies) >= 2:
                out.append(_race_finding(
                    ci,
                    fid="race_condition_single_use",
                    title=f"Race condition: {len(successes)}/5 concurrent replays succeeded on {ep}",
                    severity=Severity.HIGH.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    classification="Check-Then-Act Limit Overrun Race",
                    methodology="active_concurrent_burst_replay",
                    profile=profile,
                    extra={
                        "concurrent_sent": 5,
                        "succeeded": len(successes),
                        "distinct_responses": len(distinct_bodies),
                        "endpoint": ep,
                        "method": fr.method.upper(),
                    },
                    poc=f"Send 5 concurrent {fr.method.upper()} requests to {ep} to verify non-atomic lock handling.",
                    notes="Single-use/limit endpoint accepted multiple concurrent transitions without atomic lock.",
                ))
        if len(seen) >= 8:
            break

    # Multi-endpoint synchronized state-transition race (e.g. apply + checkout / transfer + withdraw)
    if len(fin_candidates) >= 2:
        pair = fin_candidates[:2]
        m_resps = race_burst_multi(ci.ctx, pair, reason="race_conditions:multi_endpoint")
        m_ok = [
            r for r in m_resps
            if r is not None
            and r.status_code in (200, 201, 204)
            and not _is_error_body(r.text or "")
            and not _ALREADY_USED_RE.search(r.text or "")
        ]
        if len(m_ok) >= 2:
            eps = [(f.path or "").split("?")[0] for f in pair]
            if not any(f.endpoint in eps for f in out):
                out.append(_race_finding(
                    ci,
                    fid="race_condition_multi_endpoint",
                    title=f"Multi-endpoint concurrent state race succeeded across {' + '.join(eps)}",
                    severity=Severity.HIGH.value,
                    confidence=Confidence.MEDIUM.value,
                    endpoint=eps[0],
                    classification="Multi-Endpoint Concurrent State-Transition Race",
                    methodology="active_synchronized_multi_endpoint_race",
                    profile=_race_defense_profile(pair[0]),
                    extra={"endpoints": eps, "succeeded": len(m_ok)},
                    notes="Simultaneous requests across coupled commerce/wallet endpoints both succeeded without locking conflict.",
                ))
    return out


def run(ci: CheckInput) -> list[Finding]:
    if ci.signature.get("detector_fn") == "passive":
        return run_passive(ci)
    return run_active(ci)
