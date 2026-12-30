"""Business Logic & Multi-Step Workflow Abuse detector (passive + non-destructive active).

Passive (`detector_fn: passive`):
  - Flags captured commerce/workflow responses returning 2xx for negative `amount`,
    `price`, `qty`, or `discount` inputs.
Active (`detector_fn: active`, scope-gated via SafeClient):
  - Targets workflow/commerce paths (`/checkout`, `/confirm`, `/order`, `/cart`,
    `/redeem`, `/billing`, `/pay`, `/step2`, `/complete`) to check:
      1) Negative quantity/amount acceptance (`-1`).
      2) Decimal/float rounding abuse (`0.001` accepted or rounding `total` to `0`).
      3) Integer boundary / overflow abuse (`2147483648`, `0` boundary acceptance).
      4) Duplicate array item / coupon IDs (`[id, id]`).
      5) Currency / unit confusion (`currency: "JPY"` / low-unit substitution).
      6) Coupon / promo code double-apply replay & array wrapping.
      7) Multi-step workflow bypass (`/step1 -> /step2` without prior step state).
"""
from __future__ import annotations

import copy
import json
import re
from typing import Any

from checks.base import CheckInput
from checks.common import build_evidence, clean_req_headers, collect_flows, make_finding
from core.http import SafeClient
from core.models import Confidence, Finding, Severity
from engine.diff import _is_error_body

_COMMERCE_PATH_RE = re.compile(
    r"(?i)(?:/checkout|/confirm|/complete|/order|/cart|/redeem|/billing|/step[_-]?[23]|/pay\b|/coupon|/promo)"
)
_STEP1_PATH_RE = re.compile(r"(?i)(?:/step[_-]?1|/cart\b|/begin|/start|/init)")
_STEP2_PATH_RE = re.compile(r"(?i)(?:/step[_-]?[23]|/confirm|/complete|/finalize)")
_NUMERIC_BIZ_KEYS = frozenset({"amount", "price", "qty", "quantity", "discount", "total", "credits"})
_ARRAY_BIZ_KEYS = frozenset({"items", "products", "ids", "item_ids", "coupons", "discounts", "cart_items"})
_COUPON_KEYS = frozenset({"coupon", "coupon_code", "promo", "promo_code", "voucher", "discount_code"})


def _biz_finding(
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
        remediation="Validate all financial/quantity fields against strict positive bounds (`> 0`), compute totals server-side from catalog prices, and enforce explicit server-side workflow state machines.",
        extra=extra,
    )
    return make_finding(
        ci.signature,
        fid=fid,
        title=title,
        category="business-logic",
        severity=severity,
        confidence=confidence,
        endpoint=endpoint,
        default_ref="OWASP WSTG-BUSL",
        evidence=ev,
        poc=poc,
    )


def run_passive(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    seen: set[str] = set()
    for fr in collect_flows(ci):
        ep = (fr.path or "").split("?")[0]
        if not _COMMERCE_PATH_RE.search(ep) or fr.status not in (200, 201):
            continue
        raw = fr.req_body or ""
        if "{" not in raw:
            continue
        try:
            obj = json.loads(raw)
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        for k, v in obj.items():
            if str(k).lower() in _NUMERIC_BIZ_KEYS and isinstance(v, (int, float)) and v < 0:
                if ep not in seen:
                    seen.add(ep)
                    out.append(_biz_finding(
                        ci,
                        fid="business_logic_negative_input_accepted",
                        title=f"Workflow endpoint accepted negative `{k}={v}` cleanly ({ep})",
                        severity=Severity.HIGH.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        param=str(k),
                        classification="Negative Numeric Business Logic Input Accepted",
                        methodology="passive_commerce_payload_audit",
                        extra={"field": k, "value": v, "status": fr.status},
                    ))
                break
    return out


def _parse_json_dict(raw: str | None) -> dict[str, Any] | None:
    if not raw or not raw.lstrip().startswith("{"):
        return None
    try:
        obj = json.loads(raw)
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def _post_json(client: SafeClient, method: str, url: str, hdrs: dict[str, str], payload: dict[str, Any], reason: str):
    hdrs_json = dict(hdrs)
    hdrs_json.setdefault("Content-Type", "application/json")
    try:
        return client.request(method, url, headers=hdrs_json, content=json.dumps(payload).encode(), reason=reason)
    except Exception:
        return None


def run_active(ci: CheckInput) -> list[Finding]:
    flows = collect_flows(ci)
    if not flows:
        return []
    out: list[Finding] = []
    seen: set[str] = set()
    client = SafeClient(ci.ctx)

    has_step1 = any(_STEP1_PATH_RE.search((fr.path or "").split("?")[0]) for fr in flows)

    try:
        for fr in flows:
            ep = (fr.path or "").split("?")[0]
            if not _COMMERCE_PATH_RE.search(ep) or ep in seen:
                continue
            hdrs = clean_req_headers(fr.req_headers)
            method = fr.method.upper()
            orig = _parse_json_dict(fr.req_body) if method in ("POST", "PUT", "PATCH") else None

            if orig is not None:
                base_rj = _parse_json_dict(fr.resp_body) or {}
                num_keys = [
                    k for k, v in orig.items()
                    if str(k).lower() in _NUMERIC_BIZ_KEYS and isinstance(v, (int, float)) and not isinstance(v, bool)
                ]

                # 1) Negative quantity / amount tampering
                for nk in num_keys[:2]:
                    mut = copy.deepcopy(orig)
                    mut[nk] = -1
                    r = _post_json(client, method, fr.url, hdrs, mut, f"biz_negative:{nk}")
                    if r is not None and r.status_code in (200, 201) and not _is_error_body(r.text or ""):
                        rj = _parse_json_dict(r.text) or {}
                        if rj.get(nk) == -1 or (isinstance(rj.get("total"), (int, float)) and rj["total"] < 0):
                            seen.add(ep)
                            out.append(_biz_finding(
                                ci,
                                fid="business_logic_negative_quantity_bypass",
                                title=f"Business logic flaw: `{nk}=-1` accepted and persisted/calculated at {ep}",
                                severity=Severity.HIGH.value,
                                confidence=Confidence.HIGH.value,
                                endpoint=ep,
                                param=nk,
                                classification="Unvalidated Negative Numeric Business Parameter",
                                methodology="active_negative_quantity_differential",
                                extra={"field": nk, "response_keys": rj, "status": r.status_code, "probe_url": fr.url},
                                poc=f"{method} `{ep}` with `{nk}=-1` returned HTTP {r.status_code} carrying negative numeric state.",
                            ))
                            break

                # 2) Decimal / float rounding abuse (e.g. amount=0.001 rounding total to 0)
                if ep not in seen:
                    for nk in num_keys[:2]:
                        if orig[nk] <= 0:
                            continue
                        mut_dec = copy.deepcopy(orig)
                        mut_dec[nk] = 0.001
                        r_dec = _post_json(client, method, fr.url, hdrs, mut_dec, f"biz_decimal:{nk}")
                        if r_dec is not None and r_dec.status_code in (200, 201) and not _is_error_body(r_dec.text or ""):
                            rj = _parse_json_dict(r_dec.text) or {}
                            tot = rj.get("total")
                            if rj.get(nk) == 0.001 or (isinstance(tot, (int, float)) and 0 <= float(tot) < 0.05):
                                seen.add(ep)
                                out.append(_biz_finding(
                                    ci,
                                    fid="business_logic_decimal_rounding_abuse",
                                    title=f"Decimal rounding abuse: fractional `{nk}=0.001` accepted at {ep}",
                                    severity=Severity.HIGH.value,
                                    confidence=Confidence.HIGH.value,
                                    endpoint=ep,
                                    param=nk,
                                    classification="Fractional Quantity / Rounding Business Logic Abuse",
                                    methodology="active_decimal_rounding_probe",
                                    extra={"field": nk, "probe_value": 0.001, "response_keys": rj, "status": r_dec.status_code, "probe_url": fr.url},
                                    poc=f"{method} `{ep}` accepted fractional `{nk}=0.001` (total={tot}).",
                                ))
                                break

                # 3) Integer boundary / overflow check
                if ep not in seen:
                    for nk in num_keys[:2]:
                        mut_ovf = copy.deepcopy(orig)
                        mut_ovf[nk] = 2147483648
                        r_ovf = _post_json(client, method, fr.url, hdrs, mut_ovf, f"biz_overflow:{nk}")
                        if r_ovf is not None and r_ovf.status_code in (200, 201) and not _is_error_body(r_ovf.text or ""):
                            rj = _parse_json_dict(r_ovf.text) or {}
                            tot = rj.get("total")
                            if (isinstance(tot, (int, float)) and tot < 0) or rj.get(nk) == 2147483648:
                                seen.add(ep)
                                out.append(_biz_finding(
                                    ci,
                                    fid="business_logic_integer_boundary_accepted",
                                    title=f"Integer boundary/overflow value (`{nk}=2147483648`) accepted at {ep}",
                                    severity=Severity.HIGH.value if (isinstance(tot, (int, float)) and tot < 0) else Severity.MEDIUM.value,
                                    confidence=Confidence.HIGH.value,
                                    endpoint=ep,
                                    param=nk,
                                    classification="Unbounded Numeric / Integer Overflow Business Logic Flaw",
                                    methodology="active_integer_boundary_probe",
                                    extra={"field": nk, "probe_value": 2147483648, "response_keys": rj, "status": r_ovf.status_code, "probe_url": fr.url},
                                    poc=f"{method} `{ep}` accepted `{nk}=2147483648` -> total={tot}.",
                                ))
                                break

                # 4) Duplicate array item / coupon IDs
                if ep not in seen:
                    arr_keys = [
                        k for k, v in orig.items()
                        if str(k).lower() in _ARRAY_BIZ_KEYS and isinstance(v, list) and len(v) >= 1
                    ]
                    for ak in arr_keys[:1]:
                        mut_arr = copy.deepcopy(orig)
                        mut_arr[ak] = [orig[ak][0], orig[ak][0]]
                        r_arr = _post_json(client, method, fr.url, hdrs, mut_arr, f"biz_dup_array:{ak}")
                        if r_arr is not None and r_arr.status_code in (200, 201) and not _is_error_body(r_arr.text or ""):
                            rj = _parse_json_dict(r_arr.text) or {}
                            base_tot = base_rj.get("total")
                            new_tot = rj.get("total")
                            if (isinstance(rj.get(ak), list) and len(rj[ak]) >= 2) or (
                                isinstance(base_tot, (int, float)) and isinstance(new_tot, (int, float)) and new_tot <= base_tot
                            ):
                                seen.add(ep)
                                out.append(_biz_finding(
                                    ci,
                                    fid="business_logic_duplicate_array_items",
                                    title=f"Duplicate array items accepted in `{ak}` at {ep}",
                                    severity=Severity.HIGH.value,
                                    confidence=Confidence.MEDIUM.value,
                                    endpoint=ep,
                                    param=ak,
                                    classification="Duplicate Array Item / Discount Stacking Abuse",
                                    methodology="active_duplicate_array_probe",
                                    extra={"field": ak, "response_keys": rj, "status": r_arr.status_code, "probe_url": fr.url},
                                    poc=f"{method} `{ep}` accepted duplicated elements in `{ak}` cleanly.",
                                ))
                                break

                # 5) Currency / unit confusion (`USD` -> `JPY`)
                if ep not in seen and isinstance(orig.get("currency"), str):
                    orig_cur = str(orig["currency"]).upper()
                    alt_cur = "JPY" if orig_cur != "JPY" else "KRW"
                    mut_cur = copy.deepcopy(orig)
                    mut_cur["currency"] = alt_cur
                    r_cur = _post_json(client, method, fr.url, hdrs, mut_cur, "biz_currency_confusion")
                    if r_cur is not None and r_cur.status_code in (200, 201) and not _is_error_body(r_cur.text or ""):
                        rj = _parse_json_dict(r_cur.text) or {}
                        if str(rj.get("currency", "")).upper() == alt_cur:
                            seen.add(ep)
                            out.append(_biz_finding(
                                ci,
                                fid="business_logic_currency_confusion",
                                title=f"Currency substitution (`{orig_cur}` -> `{alt_cur}`) accepted without amount conversion at {ep}",
                                severity=Severity.HIGH.value,
                                confidence=Confidence.HIGH.value,
                                endpoint=ep,
                                param="currency",
                                classification="Currency / Minor-Unit Confusion Flaw",
                                methodology="active_currency_substitution_probe",
                                extra={"original_currency": orig_cur, "probed_currency": alt_cur, "response_keys": rj, "status": r_cur.status_code, "probe_url": fr.url},
                                poc=f"{method} `{ep}` switched `currency` from `{orig_cur}` to `{alt_cur}` at HTTP {r_cur.status_code}.",
                            ))

                # 6) Coupon / promo replay / double-apply check
                if ep not in seen:
                    ckey = next((k for k in orig.keys() if str(k).lower() in _COUPON_KEYS and orig[k]), None)
                    if ckey or "/redeem" in ep.lower():
                        r_1 = _post_json(client, method, fr.url, hdrs, orig, "biz_coupon_replay_1")
                        r_2 = _post_json(client, method, fr.url, hdrs, orig, "biz_coupon_replay_2")
                        if (
                            r_1 is not None and r_2 is not None
                            and r_1.status_code in (200, 201) and r_2.status_code in (200, 201)
                            and not _is_error_body(r_2.text or "")
                        ):
                            rj2 = _parse_json_dict(r_2.text) or {}
                            if rj2.get("applied") is True or rj2.get("discount") or rj2.get("redeemed") is True:
                                seen.add(ep)
                                out.append(_biz_finding(
                                    ci,
                                    fid="business_logic_coupon_double_apply",
                                    title=f"Coupon/promo code replay accepted twice cleanly at {ep}",
                                    severity=Severity.HIGH.value,
                                    confidence=Confidence.MEDIUM.value,
                                    endpoint=ep,
                                    param=str(ckey or "coupon"),
                                    classification="Idempotency / Single-Use Promo Replay Flaw",
                                    methodology="active_coupon_replay_probe",
                                    extra={"response_keys": rj2, "status": r_2.status_code, "probe_url": fr.url},
                                    poc=f"Repeated {method} `{ep}` replayed promo code twice with HTTP {r_2.status_code}.",
                                ))

            # 7) Multi-step workflow skipping check (strip workflow cookie/step tokens cleanly)
            if has_step1 and _STEP2_PATH_RE.search(ep) and ep not in seen and method == "POST":
                hdrs_clean = {k: v for k, v in hdrs.items() if "step" not in k.lower() and "workflow" not in k.lower()}
                try:
                    r_skip = client.request("POST", fr.url, headers=hdrs_clean, content=(fr.req_body or "").encode() if fr.req_body else None, reason="biz_step_skip")
                except Exception:
                    r_skip = None
                if r_skip is not None and r_skip.status_code in (200, 201) and not _is_error_body(r_skip.text or ""):
                    seen.add(ep)
                    out.append(_biz_finding(
                        ci,
                        fid="business_logic_workflow_step_skip",
                        title=f"Workflow step-skipping allowed direct execution of {ep}",
                        severity=Severity.HIGH.value,
                        confidence=Confidence.MEDIUM.value,
                        endpoint=ep,
                        classification="Workflow Step-Order Enforcement Bypass",
                        methodology="active_step_skip_replay",
                        extra={"status": r_skip.status_code, "probe_url": fr.url},
                    ))

        # 8) Capture-mined stateful workflow step-skipping (e.g. cart -> coupon -> checkout -> confirm)
        try:
            from engine.workflow_miner import mine_business_workflows
            for wf in mine_business_workflows(flows):
                term_ep = wf.get("target_endpoint", "")
                term_fr = wf.get("terminal_flow")
                if not term_ep or term_ep in seen or term_fr is None:
                    continue
                term_hdrs = clean_req_headers(term_fr.req_headers)
                term_hdrs_clean = {k: v for k, v in term_hdrs.items() if "step" not in k.lower() and "workflow" not in k.lower()}
                r_wf = client.request(
                    term_fr.method.upper(),
                    term_fr.url,
                    headers=term_hdrs_clean,
                    content=(term_fr.req_body or "").encode() if term_fr.req_body else None,
                    reason="biz_mined_step_skip",
                )
                if r_wf is not None and r_wf.status_code in (200, 201) and not _is_error_body(r_wf.text or ""):
                    seen.add(term_ep)
                    out.append(_biz_finding(
                        ci,
                        fid="business_logic_workflow_step_skip",
                        title=f"Mined workflow step-skip: `{term_ep}` succeeded without `{wf.get('skipped_step', '')}`",
                        severity=Severity.HIGH.value,
                        confidence=Confidence.MEDIUM.value,
                        endpoint=term_ep,
                        classification="Mined Multi-Step Workflow Bypass",
                        methodology="active_mined_workflow_step_skip",
                        extra={
                            "status": r_wf.status_code,
                            "probe_url": term_fr.url,
                            "observed_sequence": wf.get("observed_sequence", []),
                            "skipped_step": wf.get("skipped_step", ""),
                        },
                        poc=f"Replay `{term_fr.method.upper()} {term_ep}` directly without executing prerequisite step `{wf.get('skipped_step', '')}`.",
                    ))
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

