"""BOPLA / Excessive Data Exposure detector (OWASP API3:2023, passive + safe active).

Passive (`detector_fn: passive`):
  - Inspects captured API JSON responses for leaked internal/credential fields and
    multi-user PII/role leakage in collection responses.
Active (`detector_fn: active`, scope-gated via SafeClient):
  - Tests safe non-destructive sparse-fieldset / projection query probes
    (`?fields=...`, `?include=...`) against baseline and negative control
    (`?fields=ar7k9z_nonexistent_field`) to verify whether hidden sensitive/privileged
    attributes can be explicitly projected.
"""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from checks.base import CheckInput
from checks.common import build_evidence, clean_req_headers, collect_flows, make_finding
from core.http import SafeClient
from core.models import Confidence, Severity

SENSITIVE_KEYS = frozenset({
    "password", "password_hash", "hashed_password", "password_digest", "passwd", "pwd_hash", "pw_hash",
    "salt", "secret", "client_secret", "api_key", "apikey", "private_key", "encryption_key", "signing_key",
    "jwt_secret", "webhook_secret", "stripe_secret", "aws_secret_access_key",
    "totp_secret", "mfa_secret", "otp_secret", "two_factor_secret",
    "reset_token", "recovery_codes", "backup_codes",
    "ssn", "tax_id", "credit_card", "card_number", "cvv", "iban", "routing_number",
    "refresh_token", "session_token", "pin_hash",
})
PRIV_KEYS = frozenset({"is_admin", "isadmin", "role", "roles", "permissions", "admin", "tier", "plan", "verified", "email_verified"})
_TOKEN_ISSUANCE_PATH_RE = re.compile(r"(?i)(/login|/signin|/token|/refresh|/oauth|/callback|/auth)")
_MASKED_VAL_RE = re.compile(r"(?i)(?:^\*{3,}|\*{4,}|^x{4,}|^(?:redacted|masked|hidden)$)")
_KEY_RE = re.compile(r'"(' + "|".join(sorted(SENSITIVE_KEYS)) + r')"\s*:\s*"?([^",}\]]+)', re.I)
_HARDCODED_SECRET_VAL_RE = re.compile(
    r"(?:sk_(?:live|test)_[0-9a-zA-Z]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|"
    r"xox[baprs]-[0-9a-zA-Z-]{16,}|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----)"
)


def _redact_preview(val: Any) -> str:
    s = str(val or "")
    if len(s) <= 8:
        return "***"
    return f"{s[:3]}...{s[-2:]}"


def _walk_keys(obj: Any, found_sens: list[str], found_priv: list[str], found_vals: list[str], *, allow_token_fields: bool) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in SENSITIVE_KEYS and v not in (None, "", False):
                if isinstance(v, str) and _MASKED_VAL_RE.match(v.strip()):
                    continue
                if allow_token_fields and kl in ("refresh_token", "session_token"):
                    continue
                found_sens.append(k)
            elif kl in PRIV_KEYS:
                found_priv.append(k)
            if isinstance(v, str) and _HARDCODED_SECRET_VAL_RE.search(v):
                found_vals.append(f"{k}:{_redact_preview(v)}")
            _walk_keys(v, found_sens, found_priv, found_vals, allow_token_fields=allow_token_fields)
    elif isinstance(obj, list):
        for item in obj[:10]:
            _walk_keys(item, found_sens, found_priv, found_vals, allow_token_fields=allow_token_fields)


def _find_collection_pii_leak(parsed: Any) -> tuple[int, list[str]] | None:
    """Detect list/collection endpoints exposing multiple distinct user records with sensitive PII/roles."""
    rows = None
    if isinstance(parsed, list):
        rows = parsed
    elif isinstance(parsed, dict):
        # Support nested GraphQL `data.<collection>` as well as top-level wrappers
        src = parsed.get("data") if isinstance(parsed.get("data"), dict) else parsed
        for k in ("items", "users", "accounts", "results", "data", "records", "members", "edges"):
            if isinstance(src.get(k), list):
                rows = src[k]
                break
    if not rows or len(rows) < 2:
        return None
    emails: set[str] = set()
    pii_keys: set[str] = set()
    for item in rows[:15]:
        if not isinstance(item, dict):
            continue
        for k, v in item.items():
            kl = str(k).lower()
            if kl == "email" and isinstance(v, str) and "@" in v:
                emails.add(v.lower())
            if kl in (PRIV_KEYS | {"phone", "address", "dob", "birth_date", "salary", "balance", "ssn"}):
                if v not in (None, ""):
                    pii_keys.add(k)
    if len(emails) >= 2 and pii_keys:
        return len(emails), sorted(pii_keys)
    return None


def _collect_all_keys(obj: Any, out: set[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.add(str(k).lower())
            _collect_all_keys(v, out)
    elif isinstance(obj, list):
        for item in obj[:10]:
            _collect_all_keys(item, out)


def run_passive(ci: CheckInput) -> list:
    out = []
    seen: set[tuple[str, str]] = set()
    for fr in collect_flows(ci):
        body = fr.resp_body or ""
        if not body or ("{" not in body and "[" not in body):
            continue
        base_path = (fr.path or "").split("?")[0]
        allow_toks = bool(_TOKEN_ISSUANCE_PATH_RE.search(base_path))
        sens: list[str] = []
        priv: list[str] = []
        secret_vals: list[str] = []
        parsed = None
        try:
            parsed = json.loads(body)
            _walk_keys(parsed, sens, priv, secret_vals, allow_token_fields=allow_toks)
        except Exception:
            for m in _KEY_RE.finditer(body):
                if not _MASKED_VAL_RE.match(m.group(2).strip()):
                    if not (allow_toks and m.group(1).lower() in ("refresh_token", "session_token")):
                        sens.append(m.group(1))
            for sm in _HARDCODED_SECRET_VAL_RE.finditer(body):
                secret_vals.append(_redact_preview(sm.group(0)))

        if (sens or secret_vals) and ("sens", base_path) not in seen:
            seen.add(("sens", base_path))
            ev = build_evidence(
                classification="BOPLA / Excessive Credential & Secret Exposure",
                methodology="passive_json_response_key_audit",
                target=base_path,
                remediation="Use strict response DTO allowlists; strip password hashes, MFA secrets, and internal tokens prior to serialization.",
                extra={
                    "exposed_fields": sorted(set(sens))[:12],
                    "priv_fields": sorted(set(priv))[:8],
                    "secret_patterns": secret_vals[:5],
                },
            )
            out.append(make_finding(
                ci.signature,
                fid="bopla_excessive_data_exposure",
                title=f"BOPLA: Sensitive fields exposed in API response ({base_path})",
                category="mass-assignment",
                severity=Severity.HIGH.value,
                confidence=Confidence.HIGH.value,
                endpoint=base_path,
                default_ref="OWASP API3:2023 (BOPLA)",
                evidence=ev,
                poc=f"Inspect response of `{fr.method} {base_path}` for attributes: {sorted(set(sens))[:5]}",
                notes="API leaks internal credential/secret fields in JSON response (Excessive Data Exposure).",
            ))

        if parsed is not None and fr.method.upper() == "GET" and ("coll", base_path) not in seen:
            coll_hit = _find_collection_pii_leak(parsed)
            if coll_hit:
                rec_cnt, pkeys = coll_hit
                seen.add(("coll", base_path))
                ev = build_evidence(
                    classification="BOPLA / Cross-User Collection Field Exposure",
                    methodology="passive_collection_pii_audit",
                    target=base_path,
                    remediation="Filter collection responses to public attributes and require elevated authorization before returning role/PII fields.",
                    extra={"distinct_emails": rec_cnt, "exposed_attributes": pkeys[:8]},
                )
                out.append(make_finding(
                    ci.signature,
                    fid="bopla_collection_pii_exposure",
                    title=f"BOPLA: Collection endpoint exposes multi-user PII/role fields ({base_path})",
                    category="mass-assignment",
                    severity=Severity.MEDIUM.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=base_path,
                    default_ref="OWASP API3:2023 (BOPLA)",
                    evidence=ev,
                    poc=f"Inspect list items returned by `GET {base_path}`.",
                    notes="Listing response returns multi-account emails paired with role/PII fields.",
                ))

        if len(out) >= 18:
            break
    return out


def run_active(ci: CheckInput) -> list:
    flows = collect_flows(ci)
    if not flows:
        return []
    out = []
    seen_eps: set[str] = set()
    client = SafeClient(ci.ctx)
    proj_params = (
        ("fields", "password,password_hash,secret,totp_secret,api_key,role,is_admin,permissions"),
        ("include", "role,permissions,secret,api_key"),
    )
    try:
        for fr in flows:
            if fr.method.upper() != "GET" or fr.status != 200:
                continue
            body = fr.resp_body or ""
            if "{" not in body and "[" not in body:
                continue
            p = urlparse(fr.url)
            ep = p.path or "/"
            if ep in seen_eps:
                continue
            try:
                base_obj = json.loads(body)
            except Exception:
                continue
            base_keys: set[str] = set()
            _collect_all_keys(base_obj, base_keys)
            seen_eps.add(ep)
            hdrs = clean_req_headers(fr.req_headers)
            qs = parse_qsl(p.query, keep_blank_values=True)
            allow_toks = bool(_TOKEN_ISSUANCE_PATH_RE.search(ep))

            for pname, pval in proj_params:
                ctrl_url = urlunparse(p._replace(query=urlencode(qs + [(pname, "ar7k9z_nonexistent_field")])))
                probe_url = urlunparse(p._replace(query=urlencode(qs + [(pname, pval)])))
                try:
                    r_ctrl = client.get(ctrl_url, headers=hdrs, reason=f"bopla_ctrl:{pname}")
                    r_probe = client.get(probe_url, headers=hdrs, reason=f"bopla_proj:{pname}")
                except Exception:
                    continue
                if r_probe is None or r_probe.status_code != 200 or "{" not in (r_probe.text or ""):
                    continue
                try:
                    probe_obj = json.loads(r_probe.text)
                except Exception:
                    continue
                ctrl_keys: set[str] = set()
                if r_ctrl is not None and "{" in (r_ctrl.text or ""):
                    try:
                        _collect_all_keys(json.loads(r_ctrl.text), ctrl_keys)
                    except Exception:
                        pass
                sens: list[str] = []
                priv: list[str] = []
                svals: list[str] = []
                _walk_keys(probe_obj, sens, priv, svals, allow_token_fields=allow_toks)
                new_sens = [k for k in sorted(set(sens)) if k.lower() not in base_keys and k.lower() not in ctrl_keys]
                new_priv = [k for k in sorted(set(priv)) if k.lower() not in base_keys and k.lower() not in ctrl_keys]
                if new_sens or new_priv:
                    ev = build_evidence(
                        classification="BOPLA — Active Field Projection / Sparse Fieldset Exposure",
                        methodology=f"active_bopla_projection_{pname}",
                        target=ep,
                        param=pname,
                        remediation="Enforce strict field projection allowlists; never allow clients to select internal/credential or privilege attributes dynamically.",
                        extra={
                            "probe_url": probe_url,
                            "ctrl_status": getattr(r_ctrl, "status_code", None),
                            "status": r_probe.status_code,
                            "newly_exposed_sensitive": new_sens[:10],
                            "newly_exposed_privilege": new_priv[:10],
                        },
                    )
                    out.append(make_finding(
                        ci.signature,
                        fid="bopla_active_field_projection_leak",
                        title=f"BOPLA: `{pname}` projection exposed hidden fields ({', '.join((new_sens + new_priv)[:3])}) at {ep}",
                        category="mass-assignment",
                        severity=Severity.HIGH.value if new_sens else Severity.MEDIUM.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        default_ref="OWASP API3:2023 (BOPLA)",
                        evidence=ev,
                        poc=probe_url,
                    ))
                    break
            if len(out) >= 6:
                break
    finally:
        client.close()
    return out


def run(ci: CheckInput) -> list:
    if (ci.signature.get("detector_fn") or "").lower() == "active":
        return run_active(ci)
    return run_passive(ci)
