"""Mass-assignment detector (passive + recon/GET-schema correlation + safe active, OWASP API6:2023).

Never auto-mutates live privilege attributes (`role="admin"` / `is_admin=true`):
  - Passive (`detector_fn: passive`): correlates update/create endpoints from captured flows
    and recon OpenAPI specs against observed GET response schemas and privileged fields.
  - Active (`detector_fn: active`, scope-gated via SafeClient): sends harmless extra canary
    property (`{"ar_mass_canary": "ar7k9z_ma"}`) and non-boolean type-mismatch probe
    (`{"is_admin": ["ar7k9z_invalid_type"]}`) to verify unfiltered model binding safely.
"""
from __future__ import annotations

import copy
import json
import re
from typing import Any

from checks.base import CheckInput
from checks.common import build_evidence, clean_req_headers, collect_flows, make_finding
from core.http import SafeClient
from core.models import Confidence, Severity

UPDATE_PATH = re.compile(
    r"(?i)(profile|account|settings|user|member|update|edit|register|signup|checkout|billing|order|me\b)"
)
_DESTRUCTIVE_PATH_RE = re.compile(
    r"(?i)/(?:delete|remove|destroy|logout|signout|pay|transfer|reset-password|disable)"
)
PRIV_FIELDS = [
    "role", "is_admin", "isAdmin", "admin", "user_id", "userId", "owner_id",
    "tenant_id", "email", "email_verified", "verified", "permissions",
    "group", "plan", "tier", "balance", "credits", "discount",
]
_PRIV_FIELD_SET = {f.lower() for f in PRIV_FIELDS}


def _collect_model_priv_fields(flows, endpoints) -> dict[str, set[str]]:
    """Collect privileged field names observed in GET responses per normalized prefix."""
    model_fields: dict[str, set[str]] = {}
    for fr in flows:
        if fr.method.upper() != "GET" or fr.status != 200 or "{" not in (fr.resp_body or ""):
            continue
        try:
            obj = json.loads(fr.resp_body or "{}")
        except Exception:
            continue
        if isinstance(obj, dict):
            hits = {str(k) for k in obj.keys() if str(k).lower() in _PRIV_FIELD_SET}
            if hits:
                ep = (fr.path or "").split("?")[0]
                model_fields.setdefault(ep, set()).update(hits)
    for ep_obj in endpoints or []:
        tmpl = ep_obj.get("url_template", "") if isinstance(ep_obj, dict) else getattr(ep_obj, "url_template", "")
        bp = ep_obj.get("body_params", []) if isinstance(ep_obj, dict) else getattr(ep_obj, "body_params", [])
        hits = {str(k) for k in (bp or []) if str(k).lower() in _PRIV_FIELD_SET}
        if tmpl and hits:
            model_fields.setdefault(tmpl, set()).update(hits)
    return model_fields


def run_passive(ci: CheckInput) -> list:
    out = []
    seen: set[tuple[str, str]] = set()
    flows = collect_flows(ci)
    model_priv = _collect_model_priv_fields(flows, getattr(ci, "endpoints", None))

    for fr in flows:
        if fr.method.upper() not in ("POST", "PUT", "PATCH"):
            continue
        ep = (fr.path or "").split("?")[0]
        if not UPDATE_PATH.search(ep):
            continue
        key = (fr.method.upper(), ep)
        if key in seen:
            continue
        seen.add(key)

        raw_body = fr.req_body or ""
        body_low = raw_body.lower()
        sent_priv: list[str] = []
        if "{" in raw_body:
            try:
                j = json.loads(raw_body)
                if isinstance(j, dict):
                    def _collect_nested_keys(d, prefix=""):
                        for kk, vv in d.items():
                            kl = str(kk).lower()
                            leaf = kl.rsplit(".", 1)[-1]
                            if kl in _PRIV_FIELD_SET or leaf in _PRIV_FIELD_SET:
                                sent_priv.append(f"{prefix}{kk}")
                            if isinstance(vv, dict):
                                _collect_nested_keys(vv, f"{prefix}{kk}.")
                    _collect_nested_keys(j)
            except Exception:
                pass
        if not sent_priv:
            sent_priv = [f for f in PRIV_FIELDS if f.lower() in body_low]

        # Correlate GET/OpenAPI response model privileged keys on matching or parent prefix
        correlated_model: set[str] = set(model_priv.get(ep, set()))
        for mpath, mf in model_priv.items():
            if mpath and (ep.startswith(mpath) or mpath.startswith(ep.rsplit("/", 1)[0])):
                correlated_model.update(mf)

        candidates = [f for f in PRIV_FIELDS if f.lower() not in body_low]
        already_accepted_priv = [
            f for f in sent_priv
            if f.lower().rsplit(".", 1)[-1] in {"role", "is_admin", "isadmin", "admin", "email_verified", "verified", "permissions", "plan", "tier", "balance", "owner_id", "tenant_id"}
        ]
        if already_accepted_priv and fr.status in (200, 201, 204):
            ev = build_evidence(
                classification="Mass Assignment — Privileged Field Sent in Mutation",
                methodology="passive_request_schema_priv_audit",
                target=ep,
                remediation="Bind input explicitly via strict allowlisted DTO/schemas and never map role/admin/balance fields from user requests.",
                extra={"method": fr.method, "privileged_fields_sent": already_accepted_priv, "status": fr.status},
            )
            out.append(make_finding(
                ci.signature,
                fid="mass_assignment_privileged_field_accepted",
                title=f"Mutation sends privileged model fields ({', '.join(already_accepted_priv[:3])}) at {ep}",
                category="mass-assignment",
                severity=Severity.HIGH.value,
                confidence=Confidence.HIGH.value,
                endpoint=fr.path,
                default_ref="OWASP API6:2023 (Mass Assignment)",
                evidence=ev,
                poc=f"Review `{fr.method} {ep}` handler binding of: {already_accepted_priv}",
                notes="Update request carried high-privilege fields directly and succeeded.",
            ))
            continue

        ev = build_evidence(
            classification="Mass Assignment Surface",
            methodology="passive_update_surface_and_model_correlation",
            target=ep,
            remediation="Enforce explicit input field allowlists (DTO/schema allowlisting) on all update/create endpoints.",
            extra={
                "method": fr.method,
                "inject_candidates": candidates[:8],
                "observed_model_fields": sorted(correlated_model)[:8],
            },
        )
        out.append(make_finding(
            ci.signature,
            fid=ci.signature.get("id", "mass_assignment"),
            title=f"Mass-assignment surface: {fr.method} {ep}",
            category="mass-assignment",
            severity=Severity.MEDIUM.value,
            confidence=Confidence.MEDIUM.value if correlated_model else Confidence.LOW.value,
            endpoint=fr.path,
            default_ref="OWASP API6:2023 (Mass Assignment)",
            evidence=ev,
            poc=f"Verify `{fr.method} {ep}` rejects extra privileged fields (e.g. role, is_admin, plan).",
            notes="Update endpoint may bind extra request fields to the model (mass assignment). Test safely — do not auto-inject on live targets.",
        ))
        if len(out) >= 15:
            break

    # Include uncaptured recon-discovered mutation endpoints matching UPDATE_PATH (e.g., from OpenAPI)
    for ep_obj in getattr(ci, "endpoints", None) or []:
        if len(out) >= 18:
            break
        m = (ep_obj.get("method", "GET") if isinstance(ep_obj, dict) else getattr(ep_obj, "method", "GET")).upper()
        tmpl = ep_obj.get("url_template", "") if isinstance(ep_obj, dict) else getattr(ep_obj, "url_template", "")
        bp = ep_obj.get("body_params", []) if isinstance(ep_obj, dict) else getattr(ep_obj, "body_params", [])
        if m not in ("POST", "PUT", "PATCH") or not UPDATE_PATH.search(tmpl):
            continue
        key = (m, tmpl)
        if key in seen:
            continue
        seen.add(key)
        priv_in_spec = [str(k) for k in (bp or []) if str(k).lower() in _PRIV_FIELD_SET]
        ev = build_evidence(
            classification="Recon-Discovered Mass Assignment Surface",
            methodology="passive_recon_spec_update_surface",
            target=tmpl,
            remediation="Restrict model binding strictly to non-privileged DTO fields.",
            extra={"method": m, "spec_body_params": list(bp or [])[:10], "privileged_in_spec": priv_in_spec},
        )
        out.append(make_finding(
            ci.signature,
            fid=ci.signature.get("id", "mass_assignment"),
            title=f"Recon mass-assignment surface: {m} {tmpl}",
            category="mass-assignment",
            severity=Severity.MEDIUM.value,
            confidence=Confidence.MEDIUM.value if priv_in_spec else Confidence.LOW.value,
            endpoint=tmpl,
            default_ref="OWASP API6:2023 (Mass Assignment)",
            evidence=ev,
            poc=f"Verify schema validation on `{m} {tmpl}`.",
            notes="Mutation route discovered during recon/OpenAPI inspection accepts structured body parameters.",
        ))
    return out


def run_active(ci: CheckInput) -> list:
    flows = collect_flows(ci)
    if not flows:
        return []
    out = []
    seen: set[tuple[str, str]] = set()
    client = SafeClient(ci.ctx)
    _TYPE_ERR_RE = re.compile(r"(?i)(?:is_admin|role).*(?:boolean|bool|string|type|cast|invalid|cannot|expected|forbidden|readonly)")

    try:
        for fr in flows:
            method = fr.method.upper()
            ep = (fr.path or "").split("?")[0]
            if method not in ("POST", "PUT", "PATCH") or not UPDATE_PATH.search(ep) or _DESTRUCTIVE_PATH_RE.search(ep):
                continue
            if not (fr.req_body or "").lstrip().startswith("{"):
                continue
            key = (method, ep)
            if key in seen:
                continue
            try:
                orig = json.loads(fr.req_body)
            except Exception:
                continue
            if not isinstance(orig, dict):
                continue
            seen.add(key)

            hdrs = clean_req_headers(fr.req_headers)
            hdrs.setdefault("Content-Type", "application/json")
            try:
                r_base = client.request(method, fr.url, headers=hdrs, content=json.dumps(orig).encode(), reason="mass_assign_base")
            except Exception:
                continue
            if r_base is None or r_base.status_code not in (200, 201, 204):
                continue
            base_txt = r_base.text or ""
            if "ar_mass_canary" in base_txt:
                continue

            # 1) Harmless non-privileged canary field echo check
            mut_canary = copy.deepcopy(orig)
            mut_canary["ar_mass_canary"] = "ar7k9z_ma"
            try:
                r_can = client.request(method, fr.url, headers=hdrs, content=json.dumps(mut_canary).encode(), reason="mass_assign_canary")
            except Exception:
                r_can = None
            if r_can is not None and r_can.status_code in (200, 201) and '"ar_mass_canary"' in (r_can.text or "") and "ar7k9z_ma" in (r_can.text or ""):
                ev = build_evidence(
                    classification="Mass Assignment — Unfiltered Extra Field Bound/Echoed",
                    methodology="active_mass_assignment_benign_canary",
                    target=ep,
                    param="ar_mass_canary",
                    remediation="Bind request bodies through explicit DTO/schema allowlists rejecting or stripping unknown model attributes.",
                    extra={"method": method, "status": r_can.status_code, "ctrl_status": r_base.status_code, "probe_url": fr.url},
                )
                out.append(make_finding(
                    ci.signature,
                    fid="mass_assignment_unfiltered_canary_bound",
                    title=f"Mass Assignment: arbitrary extra field `ar_mass_canary` bound/echoed at {method} {ep}",
                    category="mass-assignment",
                    severity=Severity.HIGH.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    default_ref="OWASP API6:2023 (Mass Assignment)",
                    evidence=ev,
                    poc=f"{method} `{ep}` with extra key `\"ar_mass_canary\":\"ar7k9z_ma\"` echoed it back cleanly.",
                ))
                continue

            # 2) Harmless invalid-type privilege field binding probe (cannot flip boolean to true)
            mut_type = copy.deepcopy(orig)
            mut_type["is_admin"] = ["ar7k9z_invalid_type"]
            try:
                r_type = client.request(method, fr.url, headers=hdrs, content=json.dumps(mut_type).encode(), reason="mass_assign_type_probe")
            except Exception:
                r_type = None
            if (
                r_type is not None
                and r_type.status_code in (400, 422, 500)
                and (r_can is None or r_can.status_code in (200, 201, 204))
                and _TYPE_ERR_RE.search(r_type.text or "")
            ):
                ev = build_evidence(
                    classification="Mass Assignment — Privileged Attribute Attempted Model Binding",
                    methodology="active_mass_assignment_type_error_differential",
                    target=ep,
                    param="is_admin",
                    remediation="Strip or reject privileged attributes (`is_admin`, `role`) via strict DTO allowlisting prior to ORM binding.",
                    extra={"method": method, "status": r_type.status_code, "ctrl_status": getattr(r_can, "status_code", r_base.status_code), "probe_url": fr.url},
                )
                out.append(make_finding(
                    ci.signature,
                    fid="mass_assignment_priv_field_binding_leak",
                    title=f"Mass Assignment surface: model binding attempted on `is_admin` at {method} {ep}",
                    category="mass-assignment",
                    severity=Severity.MEDIUM.value,
                    confidence=Confidence.MEDIUM.value,
                    endpoint=ep,
                    default_ref="OWASP API6:2023 (Mass Assignment)",
                    evidence=ev,
                    poc=f"{method} `{ep}` ignored `ar_mass_canary` ({getattr(r_can, 'status_code', '?')}) but triggered type/cast error on `is_admin` ({r_type.status_code}).",
                ))
            if len(out) >= 6:
                break
    finally:
        client.close()
    return out


def run(ci: CheckInput) -> list:
    if (ci.signature.get("detector_fn") or "").lower() == "active":
        return run_active(ci)
    return run_passive(ci)
