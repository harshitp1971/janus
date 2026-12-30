"""Core two-account BOLA/IDOR detector with 3-way semantic diffing, structural and
Relay/UUIDv1/ObjectId analysis, recon surface correlation, safe read/query POST & GraphQL
checks, and comprehensive 401/403 BOLA filter bypass probes.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import json
import re
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlparse, urlunparse

from checks.base import CheckInput
from checks.common import (
    build_evidence,
    clean_req_headers,
    collect_flows,
    flatten_json_strings,
    make_finding,
    responses_near_identical,
    synthetic_flows_from_endpoints,
)
from core.http import SafeClient, batch_requests
from core.models import Confidence, Finding, FlowRecord, Severity
from engine.diff import _is_error_body, compare_three_way
from engine.replay import replay

_NUM_ID_RE = re.compile(r"^\d{1,12}$")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_UUID_V1_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-1[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
    re.I,
)
_OBJECT_ID_RE = re.compile(r"^[0-9a-f]{24}$", re.I)
_HEX_ID_RE = re.compile(r"^[0-9a-f]{16,32}$", re.I)
_PREFIXED_ID_RE = re.compile(r"^[a-z]{2,5}_[A-Za-z0-9]{4,}$")
_B64_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/_-]{6,}={0,2}$")
_RELAY_INNER_RE = re.compile(r"^(?:gid://[^/]+/)?([A-Za-z][A-Za-z0-9_.-]{1,32})[:/|]([A-Za-z0-9_.-]{1,64})$")
_VERSION_SEG_RE = re.compile(r"/v([2-9]\d*)(/|$)")
_IDOR_QPARAM_RE = re.compile(
    r"(?i)^(id|ids|.*_id|.*Ids|uid|uuid|account|order|invoice|doc|document|file|booking|"
    r"tenant|org|customer|project|record|node|item_id)(\[\])?$"
)
_PUBLIC_SKIP_PATH_RE = re.compile(
    r"(?i)^/(catalog|public|static|assets|favicon|health|status|metrics|docs|openapi|swagger)(/|$)"
)
_AUTH_STATE_PATH_RE = re.compile(
    r"(?i)/(login|signin|logout|signout|register|signup|token|oauth|callback|reset|forgot|"
    r"password|delete|remove|destroy|pay|checkout|transfer|upload|webhook)(/|$)"
)
_READ_POST_PATH_RE = re.compile(
    r"(?i)(search|query|lookup|fetch|get|detail|details|info|profile|list|read|export|"
    r"report|graphql|gql|order|invoice|account|user|doc|view|show)"
)
_PATH_TMPL_ID_RE = re.compile(r"\{([^}]*(?:id|uid|uuid|account|order|invoice|doc|node)[^}]*)\}", re.I)
_IDENTITY_OVERRIDE_HEADERS = (
    "X-User-ID",
    "X-Account-ID",
    "X-Customer-ID",
    "X-Tenant-ID",
    "X-Forwarded-User",
    "X-Original-User",
    "X-User",
)
_MULTI_TENANT_HEADERS = (
    "X-Tenant-ID",
    "X-Workspace-ID",
    "X-Org-ID",
    "X-Organization-ID",
    "X-Team-ID",
    "X-Project-ID",
    "X-Account-ID",
)
_BATCH_ARRAY_KEYS = ("ids", "item_ids", "user_ids", "account_ids", "order_ids", "doc_ids")
_FORMAT_SUFFIXES = (
    ("suffix_json", ".json"),
    ("suffix_xml", ".xml"),
    ("suffix_matrix_json", ";.json"),
    ("suffix_trailing_slash", "/"),
)


def _victim_markers(identity) -> list[str]:
    m: list[str] = []
    for val in [identity.email, identity.user_id, identity.account_id]:
        if val and str(val) not in m:
            m.append(str(val))
    for e in getattr(identity, "emails", []) or []:
        if e not in m:
            m.append(e)
    for uid in getattr(identity, "user_ids", []) or []:
        if str(uid) not in m:
            m.append(str(uid))
    return m


def _all_id_markers(identity) -> list[str]:
    m = _victim_markers(identity)
    for rid in getattr(identity, "resource_ids", []) or []:
        if str(rid) not in m:
            m.append(str(rid))
    return m


def _is_valid_object_id_hex(val: str) -> bool:
    v = (val or "").strip()
    if not _OBJECT_ID_RE.match(v):
        return False
    try:
        ts = int(v[:8], 16)
    except ValueError:
        return False
    return 1_200_000_000 <= ts <= 2_150_000_000


def _decode_relay_global_id(val: str) -> tuple[str, str, str] | None:
    """Decode Base64/Base64url Relay/GraphQL global IDs (`User:1001`, `gid://app/User/101`, JSON)."""
    v = (val or "").strip()
    if not _B64_TOKEN_RE.match(v) or _NUM_ID_RE.match(v) or _HEX_ID_RE.match(v):
        return None
    norm = v.replace("-", "+").replace("_", "/")
    pad = (-len(norm)) % 4
    try:
        raw = base64.b64decode(norm + ("=" * pad), validate=True)
    except Exception:
        return None
    if not raw or any(b < 0x20 or b > 0x7E for b in raw):
        return None
    decoded = raw.decode("ascii", errors="strict").strip()
    m = _RELAY_INNER_RE.match(decoded)
    if m:
        return decoded, m.group(1), m.group(2)
    if decoded.startswith("{") and decoded.endswith("}"):
        try:
            obj = json.loads(decoded)
        except Exception:
            return None
        if isinstance(obj, dict):
            for k, ov in obj.items():
                if _IDOR_QPARAM_RE.match(str(k)) and ov is not None:
                    typ = str(obj.get("type") or obj.get("__typename") or "Object")
                    return decoded, typ, str(ov)
    return None


def _encode_relay_id(raw_str: str, *, urlsafe: bool = False, strip_pad: bool = False) -> str:
    b = raw_str.encode("utf-8")
    enc = (base64.urlsafe_b64encode(b) if urlsafe else base64.b64encode(b)).decode("ascii")
    return enc.rstrip("=") if strip_pad else enc


def _looks_like_object_id(val: str) -> bool:
    v = (val or "").strip()
    return bool(
        _NUM_ID_RE.match(v)
        or _UUID_RE.match(v)
        or _HEX_ID_RE.match(v)
        or _PREFIXED_ID_RE.match(v)
        or _decode_relay_global_id(v) is not None
    )


def _classify_id_predictability(val: str) -> dict[str, Any] | None:
    """Identify opaque-looking object IDs that leak timestamp/counter structure."""
    v = (val or "").strip()
    if _UUID_V1_RE.match(v):
        return {"id_type": "uuid_v1", "value": v, "reason": "UUIDv1 embeds 60-bit Gregorian timestamp and node bits"}
    if _is_valid_object_id_hex(v):
        ts = int(v[:8], 16)
        iso = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
        return {
            "id_type": "mongodb_objectid",
            "value": v,
            "timestamp_epoch": ts,
            "timestamp_utc": iso,
            "reason": "24-hex ObjectId exposes creation second (first 4 bytes) and machine/counter window",
        }
    relay = _decode_relay_global_id(v)
    if relay is not None:
        decoded, typ, inner_id = relay
        return {
            "id_type": "relay_global_id",
            "value": v,
            "decoded": decoded,
            "entity_type": typ,
            "inner_id": inner_id,
            "reason": "Base64-encoded Relay/GraphQL global ID is trivially decodable and forgeable",
        }
    return None


def _is_safe_read_flow(fr: FlowRecord) -> bool:
    """Allow GET/HEAD and non-destructive read/query/GraphQL POST flows."""
    method = (fr.method or "").upper()
    path = (fr.path or "").split("?", 1)[0]
    if method in ("GET", "HEAD"):
        return True
    if method != "POST" or _AUTH_STATE_PATH_RE.search(path):
        return False
    body = (fr.req_body or "").strip()
    if not body:
        return False
    if body.startswith("{"):
        try:
            data = json.loads(body)
        except Exception:
            data = None
        if isinstance(data, dict):
            q = str(data.get("query") or "")
            if q and not re.search(r"(?i)\bmutation\b", q):
                return True
            if _READ_POST_PATH_RE.search(path):
                return True
    return False


def _structural_id_values(fr: FlowRecord) -> list[tuple[str, str]]:
    """Return `[(location, value)]` for structural IDs in path segments, query params, or read JSON bodies."""
    p = urlparse(fr.url or "")
    hits: list[tuple[str, str]] = []
    for seg in (p.path or "").split("/"):
        if seg and _looks_like_object_id(seg):
            hits.append(("path", seg))
    for k, v in parse_qsl(p.query, keep_blank_values=True):
        if _IDOR_QPARAM_RE.match(k) and v:
            hits.append((f"query:{k}", v))
            if "," in v:
                for part in v.split(","):
                    part = part.strip()
                    if part and _looks_like_object_id(part):
                        hits.append((f"query_csv:{k}", part))
    body = (fr.req_body or "").strip()
    if body.startswith("{") and (fr.method or "").upper() in ("POST", "PUT", "PATCH"):
        try:
            obj = json.loads(body)
        except Exception:
            obj = None
        if obj is not None:
            for jkey, jval in flatten_json_strings(obj):
                leaf = jkey.rsplit(".", 1)[-1].split("[", 1)[0]
                if (_IDOR_QPARAM_RE.match(leaf) or _decode_relay_global_id(jval) is not None) and jval:
                    hits.append((f"json:{jkey}", jval))
            # Also inspect primitive integer/bool JSON IDs
            if isinstance(obj, dict):
                for dk, dv in obj.items():
                    if isinstance(dv, int) and not isinstance(dv, bool) and _IDOR_QPARAM_RE.match(str(dk)):
                        hits.append((f"json:{dk}", str(dv)))
                    elif isinstance(dv, dict) and str(dk) == "variables":
                        for vk, vv in dv.items():
                            if isinstance(vv, int) and not isinstance(vv, bool) and _IDOR_QPARAM_RE.match(str(vk)):
                                hits.append((f"json:variables.{vk}", str(vv)))
    return hits


def _expanded_req_tokens(fr: FlowRecord, struct_ids: list[tuple[str, str]]) -> str:
    """Combine raw request URL/body plus decoded Relay inner IDs for victim matching."""
    parts = [fr.url or "", fr.req_body or ""]
    for _, val in struct_ids:
        relay = _decode_relay_global_id(val)
        if relay:
            parts.append(relay[0])
            parts.append(relay[2])
    return " ".join(parts).lower()


def _find_b_equivalent(ci: CheckInput, method: str, path_prefix: str):
    """Find a matching User B flow to serve as the B-own baseline in 3-way diffing."""
    a_seg = path_prefix.split("/")[1:3]
    for fb in ci.store.iter_flows("B"):
        if fb.method.upper() != method.upper():
            continue
        b_path = (fb.path or "").split("?")[0]
        if b_path == path_prefix or (a_seg and b_path.split("/")[1:3] == a_seg):
            return fb
    return None


def _build_identity_headers(fr: FlowRecord, identity) -> dict[str, str]:
    hdrs = clean_req_headers(fr.req_headers, strip_auth=True)
    if getattr(identity, "cookies", None):
        hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in identity.cookies.items())
    tok = (getattr(identity, "tokens", None) or {}).get("access_token")
    if tok:
        hdrs["Authorization"] = f"Bearer {tok}"
    return hdrs


def _safe_send(
    client,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    data: str | bytes | None = None,
    json_body: Any = None,
    reason: str = "",
):
    """Invoke SafeClient or test-double clients without breaking single-method mocks."""
    m = method.upper()
    try:
        if m == "GET":
            return client.get(url, headers=headers, reason=reason)
        if hasattr(client, "request"):
            kw: dict[str, Any] = {"headers": headers, "reason": reason}
            if json_body is not None:
                kw["json"] = json_body
            elif data is not None:
                kw["data"] = data
            return client.request(m, url, **kw)
        if m == "POST" and hasattr(client, "post"):
            kw = {"headers": headers, "reason": reason}
            if json_body is not None:
                kw["json"] = json_body
            elif data is not None:
                kw["data"] = data
            return client.post(url, **kw)
    except Exception:
        return None
    return None


def _hits_victim_markers(resp, victim_markers: list[str], b_own=None) -> list[str]:
    """Verify 200 OK non-error body contains victim markers not explained by B's own response."""
    if resp is None or resp.status_code != 200:
        return []
    text = resp.text or ""
    if _is_error_body(text):
        return []
    text_l = text.lower()
    hits = [mk for mk in victim_markers if mk.lower() in text_l]
    if not hits:
        return []
    if b_own is not None and responses_near_identical(resp, b_own, len_tol=8):
        b_l = (b_own.text or "").lower()
        if all(mk.lower() in b_l for mk in hits):
            return []
    return hits


def _emit_idor(
    ci: CheckInput,
    *,
    fid: str,
    title: str,
    severity: str,
    confidence: str,
    endpoint: str,
    classification: str,
    methodology: str,
    extra: dict[str, Any],
    poc: str,
    notes: str,
) -> Finding:
    ev = build_evidence(
        classification=classification,
        methodology=methodology,
        target=endpoint,
        remediation=(
            "Enforce explicit server-side object ownership checks (`resource.owner_id == current_user.id`) on every "
            "REST, JSON, and GraphQL resolver; reject duplicate HPP or array-wrapped IDs, disallow untrusted identity "
            "headers, normalize paths across API versions/suffixes, and return uniform 404/403 status on unauthorized IDs."
        ),
        extra=extra,
    )
    return make_finding(
        ci.signature,
        fid=fid,
        title=title,
        category="access-control",
        severity=severity,
        confidence=confidence,
        endpoint=endpoint,
        default_ref="OWASP API1:2023 (BOLA)",
        evidence=ev,
        poc=poc,
        notes=notes,
    )


def _probe_hpp_and_arrays(
    ci: CheckInput, client, fr: FlowRecord, b_hdrs: dict[str, str],
    attacker_fallback: str, victim_markers: list[str], b_own,
) -> Finding | None:
    p = urlparse(fr.url)
    base_path = (fr.path or "").split("?")[0]
    q_pairs = parse_qsl(p.query, keep_blank_values=True)
    for k, v in q_pairs:
        if not (_IDOR_QPARAM_RE.match(k) and v):
            continue
        variants: list[tuple[str, list[tuple[str, str]]]] = [
            ("hpp_b_then_a", [(pk, attacker_fallback if pk == k else pv) for pk, pv in q_pairs] + [(k, v)]),
            ("hpp_a_then_b", list(q_pairs) + [(k, attacker_fallback)]),
            ("hpp_bracket_array", [(pk, pv) for pk, pv in q_pairs if pk != k] + [(f"{k}[]", attacker_fallback), (f"{k}[]", v)]),
            ("hpp_uppercase_key", [(k.upper() if pk == k else pk, pv) for pk, pv in q_pairs]),
            ("hpp_csv_list", [(pk, f"{attacker_fallback},{v}" if pk == k else pv) for pk, pv in q_pairs]),
        ]
        for label, pairs in variants:
            hpp_url = urlunparse(p._replace(query=urlencode(pairs)))
            r = _safe_send(client, "GET", hpp_url, headers=b_hdrs, reason=f"idor:{label}")
            hits = _hits_victim_markers(r, victim_markers, b_own)
            if hits:
                return _emit_idor(
                    ci,
                    fid="idor_hpp_bypass",
                    title=f"IDOR via HTTP Parameter Pollution ({label}) on `{k}` at {base_path}",
                    severity=Severity.HIGH.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=fr.path,
                    classification="HPP Broken Object-Level Authorization",
                    methodology=f"active_{label}_bola",
                    extra={"param": k, "variant": label, "shared_markers": hits, "status": r.status_code, "url": hpp_url},
                    poc=f"GET {hpp_url} with User B credentials.",
                    notes="Authorization inspected one parameter form/position while backend resolved the victim's object ID.",
                )
    return None


def _probe_version_suffix_and_norm(
    ci: CheckInput, client, fr: FlowRecord, b_hdrs: dict[str, str],
    struct_ids: list[tuple[str, str]], victim_markers: list[str], b_own,
) -> Finding | None:
    p = urlparse(fr.url)
    base_path = (fr.path or "").split("?")[0]
    alt_urls: list[tuple[str, str]] = []
    m_ver = _VERSION_SEG_RE.search(p.path or "")
    if m_ver:
        ver_num = int(m_ver.group(1))
        if "/v2/" in p.path:
            alt_urls.append(("version_downgrade_v1", urlunparse(p._replace(path=p.path.replace("/v2/", "/v1/")))))
        elif ver_num > 1:
            alt_urls.append((f"version_downgrade_v{ver_num - 1}", urlunparse(p._replace(path=_VERSION_SEG_RE.sub(f"/v{ver_num - 1}\\2", p.path, count=1)))))
        alt_urls.append(("version_strip_api", urlunparse(p._replace(path=_VERSION_SEG_RE.sub("/", p.path, count=1)))))
    if p.path.startswith("/api/") and "/internal/" not in p.path:
        alt_urls.append(("internal_api_prefix", urlunparse(p._replace(path="/api/internal/" + p.path[len("/api/"):].lstrip("/")))))

    for label, sfx in _FORMAT_SUFFIXES:
        if sfx == "/" and p.path.endswith("/"):
            continue
        if sfx != "/" and p.path.endswith(sfx):
            continue
        alt_urls.append((label, urlunparse(p._replace(path=(p.path.rstrip("/") + sfx) if sfx != "/" else (p.path + "/")))))

    # Path dot-segment normalization & Relay Base64 casing/unpadded variants
    segs = [s for s in (p.path or "").split("/") if s]
    if len(segs) >= 2 and _looks_like_object_id(segs[-1]):
        prefix = "/" + "/".join(segs[:-1])
        obj = segs[-1]
        alt_urls.append(("path_dot_segment", urlunparse(p._replace(path=f"{prefix}/./{obj}"))))
        alt_urls.append(("path_encoded_slash", urlunparse(p._replace(path=f"{prefix}%2f{obj}"))))
    for loc, val in struct_ids:
        relay = _decode_relay_global_id(val)
        if relay is None:
            continue
        decoded, typ, inner_id = relay
        for rlabel, rtok in (
            ("relay_unpadded", _encode_relay_id(decoded, urlsafe=True, strip_pad=True)),
            ("relay_lower_type", _encode_relay_id(f"{typ.lower()}:{inner_id}")),
        ):
            if rtok == val:
                continue
            if loc == "path":
                alt_urls.append((rlabel, urlunparse(p._replace(path=p.path.replace(val, rtok, 1)))))
            elif loc.startswith("query:"):
                qname = loc.split(":", 1)[1]
                nq = [(qk, rtok if qk == qname and qv == val else qv) for qk, qv in parse_qsl(p.query, keep_blank_values=True)]
                alt_urls.append((rlabel, urlunparse(p._replace(query=urlencode(nq)))))

    seen_urls: list[str] = []
    seen_url_set: set[str] = set()
    alt_items: list[tuple[str, str]] = []
    for label, alt_url in alt_urls:
        if alt_url == fr.url or alt_url in seen_url_set:
            continue
        seen_url_set.add(alt_url)
        seen_urls.append(alt_url)
        alt_items.append((label, alt_url))

    if alt_items:
        reqs = [
            (
                fr.method,
                alt_url,
                {
                    "headers": b_hdrs,
                    "data": fr.req_body if fr.method.upper() == "POST" and fr.req_body else None,
                    "reason": f"idor:{label}",
                },
            )
            for label, alt_url in alt_items
        ]
        resps = batch_requests(ci.ctx, reqs, client=client)
        for (label, alt_url), r in zip(alt_items, resps):
            hits = _hits_victim_markers(r, victim_markers, b_own)
            if hits:
                return _emit_idor(
                    ci,
                    fid="idor_version_or_suffix_bypass",
                    title=f"IDOR via {label} bypass at {base_path}",
                    severity=Severity.HIGH.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=fr.path,
                    classification=f"BOLA Bypass via {label}",
                    methodology=f"active_{label}_bola_probe",
                    extra={"variant": label, "shared_markers": hits, "status": r.status_code, "url": alt_url},
                    poc=f"{fr.method.upper()} {alt_url} with User B credentials.",
                    notes="Authorization middleware bypassed via API version fallback, format suffix, path normalization, or encoding variant.",
                )
    return None


def _extract_victim_tenant_candidates(victim, flow: FlowRecord) -> list[str]:
    """Collect candidate tenant/workspace/org identifiers belonging to Victim (User A)."""
    vals: list[str] = []
    for hk, hv in (flow.req_headers or {}).items():
        if hk.lower() in {h.lower() for h in _MULTI_TENANT_HEADERS} and hv and str(hv) not in vals:
            vals.append(str(hv))
    claims = getattr(victim, "jwt_claims", None) or {}
    for ck in ("tenant_id", "org_id", "workspace_id", "team_id", "project_id", "tid", "org"):
        if claims.get(ck) and str(claims[ck]) not in vals:
            vals.append(str(claims[ck]))
    for cand in (victim.account_id, victim.user_id):
        if cand and str(cand) not in vals:
            vals.append(str(cand))
    return vals[:4]


def _probe_identity_headers(
    ci: CheckInput, client, fr: FlowRecord, b_hdrs: dict[str, str],
    victim, victim_markers: list[str], b_own,
) -> Finding | None:
    base_path = (fr.path or "").split("?")[0]
    victim_id_hdr_val = str(victim.user_id or victim.account_id or "")
    reqs: list[tuple[str, str, dict[str, Any]]] = []
    meta: list[tuple[str, str, bool]] = []
    body_arg = fr.req_body if fr.method.upper() == "POST" and fr.req_body else None

    if victim_id_hdr_val:
        for hdr_name in _IDENTITY_OVERRIDE_HEADERS:
            h2 = dict(b_hdrs)
            h2[hdr_name] = victim_id_hdr_val
            reqs.append((fr.method, fr.url, {"headers": h2, "data": body_arg, "reason": f"idor:hdr:{hdr_name}"}))
            meta.append((hdr_name, victim_id_hdr_val, False))

    for tval in _extract_victim_tenant_candidates(victim, fr):
        for hdr_name in _MULTI_TENANT_HEADERS:
            if hdr_name in _IDENTITY_OVERRIDE_HEADERS and tval == victim_id_hdr_val:
                continue
            h2 = dict(b_hdrs)
            h2[hdr_name] = tval
            reqs.append((fr.method, fr.url, {"headers": h2, "data": body_arg, "reason": f"idor:tenant_hdr:{hdr_name}"}))
            meta.append((hdr_name, tval, True))

    if not reqs:
        return None
    resps = batch_requests(ci.ctx, reqs, client=client)
    for (hdr_name, hdr_val, is_tenant), r in zip(meta, resps):
        hits = _hits_victim_markers(r, victim_markers, b_own)
        if hits:
            return _emit_idor(
                ci,
                fid="idor_multi_tenant_header_switch" if is_tenant else "idor_identity_header_bypass",
                title=(
                    f"Multi-tenant workspace switch IDOR via `{hdr_name}` at {base_path}"
                    if is_tenant else f"IDOR via {hdr_name} header override at {base_path}"
                ),
                severity=Severity.HIGH.value,
                confidence=Confidence.HIGH.value,
                endpoint=fr.path,
                classification="Multi-Tenant Header Switch BOLA" if is_tenant else "Trusted Client Identity Header BOLA",
                methodology="active_multi_tenant_header_switch" if is_tenant else "active_identity_header_override",
                extra={"header": hdr_name, "tenant_or_id": hdr_val, "shared_markers": hits, "status": r.status_code},
                poc=f"{fr.method.upper()} {fr.url} with User B session and `{hdr_name}: {hdr_val}`.",
                notes="Backend honored client-supplied tenant/workspace or identity header without verifying membership.",
            )
    return None


def _probe_json_and_graphql(
    ci: CheckInput, client, fr: FlowRecord, b_hdrs: dict[str, str],
    attacker_fallback: str, victim_markers: list[str], b_own,
) -> Finding | None:
    """Test JSON array-wrapping (`[B, A]`), Content-Type swap, read method override, and GraphQL batch/alias."""
    base_path = (fr.path or "").split("?")[0]
    method = (fr.method or "").upper()
    body = (fr.req_body or "").strip()

    if method == "POST" and body.startswith("{"):
        try:
            obj = json.loads(body)
        except Exception:
            obj = None
        if isinstance(obj, dict):
            # 1) Content-Type switch (`text/plain` with raw JSON body) to evade JSON ACL filters
            ct_hdrs = dict(b_hdrs)
            ct_hdrs["Content-Type"] = "text/plain"
            r_ct = _safe_send(client, "POST", fr.url, headers=ct_hdrs, data=body, reason="idor:ct_text_plain")
            hits = _hits_victim_markers(r_ct, victim_markers, b_own)
            if hits:
                return _emit_idor(
                    ci,
                    fid="idor_json_wrap_or_type_bypass",
                    title=f"IDOR via Content-Type downgrade (`text/plain`) at {base_path}",
                    severity=Severity.HIGH.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=fr.path,
                    classification="Content-Type Parser Differential BOLA",
                    methodology="active_content_type_differential",
                    extra={"content_type": "text/plain", "shared_markers": hits, "status": r_ct.status_code},
                    poc=f"POST {fr.url} with User B session and Content-Type: text/plain.",
                    notes="JSON authorization middleware only inspected `application/json`, while handler still parsed the JSON body.",
                )

            # 2) GraphQL JSON batch array (`[{"query": ..., "variables": ...}]`)
            if "query" in obj and ("graphql" in base_path.lower() or "gql" in base_path.lower()):
                batch_payload = [{"query": obj["query"], "variables": obj.get("variables", {})}]
                r_gql = _safe_send(client, "POST", fr.url, headers=b_hdrs, json_body=batch_payload, reason="idor:graphql_batch")
                hits = _hits_victim_markers(r_gql, victim_markers, b_own)
                if hits:
                    return _emit_idor(
                        ci,
                        fid="idor_graphql_batch_bypass",
                        title=f"GraphQL Batch Array BOLA Bypass at {base_path}",
                        severity=Severity.HIGH.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=fr.path,
                        classification="GraphQL Batching Broken Object-Level Authorization",
                        methodology="active_graphql_batch_array_bola",
                        extra={"shared_markers": hits, "status": r_gql.status_code},
                        poc=f"POST {fr.url} with JSON batch array `[{{\"query\": ...}}]` using User B credentials.",
                        notes="Single-object authorization gate only validated dict GraphQL payloads and skipped array-batched queries.",
                    )

            # 3) JSON Array Wrapping & Nested Object Type Confusion (`{"id": [B, A]}`)
            targets = [
                (k, v) for k, v in obj.items()
                if _IDOR_QPARAM_RE.match(str(k)) and isinstance(v, (str, int)) and not isinstance(v, bool)
            ]
            if not targets and isinstance(obj.get("variables"), dict):
                vdict = obj["variables"]
                for vk, vv in vdict.items():
                    if _IDOR_QPARAM_RE.match(str(vk)) and isinstance(vv, (str, int)) and not isinstance(vv, bool):
                        wrapped_vars = dict(vdict)
                        wrapped_vars[vk] = [attacker_fallback, vv]
                        wrapped = dict(obj)
                        wrapped["variables"] = wrapped_vars
                        r_wrap = _safe_send(client, "POST", fr.url, headers=b_hdrs, json_body=wrapped, reason=f"idor:json_var_wrap:{vk}")
                        hits = _hits_victim_markers(r_wrap, victim_markers, b_own)
                        if hits:
                            return _emit_idor(
                                ci,
                                fid="idor_json_wrap_or_type_bypass",
                                title=f"IDOR via JSON Variable Array Wrap (`{vk}: [B, A]`) at {base_path}",
                                severity=Severity.HIGH.value,
                                confidence=Confidence.HIGH.value,
                                endpoint=fr.path,
                                classification="JSON Array-Wrap Broken Object-Level Authorization",
                                methodology="active_json_array_wrap_bola",
                                extra={"param": f"variables.{vk}", "shared_markers": hits, "status": r_wrap.status_code},
                                poc=f"POST {fr.url} with User B session and wrapped variable `\"{vk}\": [B, A]`.",
                                notes="Authorization gate checked first element/scalar while resolver consumed the wrapped victim ID.",
                            )
            for k, v in targets:
                for label, alt_val in (
                    ("json_array_b_a", [attacker_fallback, v]),
                    ("json_array_single", [v]),
                    ("json_nested_id", {"id": v}),
                ):
                    wrapped = dict(obj)
                    wrapped[k] = alt_val
                    r_wrap = _safe_send(client, "POST", fr.url, headers=b_hdrs, json_body=wrapped, reason=f"idor:{label}:{k}")
                    hits = _hits_victim_markers(r_wrap, victim_markers, b_own)
                    if hits:
                        return _emit_idor(
                            ci,
                            fid="idor_json_wrap_or_type_bypass",
                            title=f"IDOR via {label} (`{k}`) at {base_path}",
                            severity=Severity.HIGH.value,
                            confidence=Confidence.HIGH.value,
                            endpoint=fr.path,
                            classification="JSON Body Type-Confusion / Array-Wrap BOLA",
                            methodology=f"active_{label}_bola",
                            extra={"param": k, "variant": label, "shared_markers": hits, "status": r_wrap.status_code},
                            poc=f"POST {fr.url} with User B credentials and `{k}: {json.dumps(alt_val)}`.",
                            notes="Authorization check accepted non-scalar JSON value that resolver dereferenced to victim's object.",
                        )
                # Batch/Array IDOR key substitution: `{"ids": [attacker_id, victim_id]}`
                atk_typed = int(attacker_fallback) if isinstance(v, int) and str(attacker_fallback).isdigit() else attacker_fallback
                for bkey in ("ids", "item_ids"):
                    if bkey not in obj:
                        batch_obj = dict(obj)
                        batch_obj[bkey] = [atk_typed, v]
                        r_b = _safe_send(client, "POST", fr.url, headers=b_hdrs, json_body=batch_obj, reason=f"idor:batch_key:{bkey}")
                        bhits = _hits_victim_markers(r_b, victim_markers, b_own)
                        if bhits:
                            return _emit_idor(
                                ci,
                                fid="idor_batch_array_bypass",
                                title=f"Batch/Array IDOR (`{bkey}: [B, A]`) at {base_path}",
                                severity=Severity.HIGH.value,
                                confidence=Confidence.HIGH.value,
                                endpoint=fr.path,
                                classification="Batch / Array Broken Object-Level Authorization",
                                methodology="active_batch_array_idor",
                                extra={"param": bkey, "shared_markers": bhits, "status": r_b.status_code},
                                poc=f"POST {fr.url} with User B credentials and `{json.dumps(batch_obj)}`.",
                                notes="Batch/array endpoint validated only the caller's first ID while returning victim records for subsequent array items.",
                            )

            # Existing array-key batch IDOR (e.g. POST /batch with {"ids": [101]} -> {"ids": [102, 101]})
            for ak in _BATCH_ARRAY_KEYS:
                arr_val = obj.get(ak)
                if isinstance(arr_val, list) and arr_val:
                    atk_elem = int(attacker_fallback) if isinstance(arr_val[0], int) and not isinstance(arr_val[0], bool) and str(attacker_fallback).isdigit() else attacker_fallback
                    batch_obj = dict(obj)
                    batch_obj[ak] = [atk_elem, arr_val[0]]
                    r_ba = _safe_send(client, "POST", fr.url, headers=b_hdrs, json_body=batch_obj, reason=f"idor:batch_existing:{ak}")
                    bhits = _hits_victim_markers(r_ba, victim_markers, b_own)
                    if bhits:
                        return _emit_idor(
                            ci,
                            fid="idor_batch_array_bypass",
                            title=f"Batch/Array IDOR (`{ak}: [B, A]`) at {base_path}",
                            severity=Severity.HIGH.value,
                            confidence=Confidence.HIGH.value,
                            endpoint=fr.path,
                            classification="Batch / Array Broken Object-Level Authorization",
                            methodology="active_batch_array_idor",
                            extra={"param": ak, "shared_markers": bhits, "status": r_ba.status_code},
                            poc=f"POST {fr.url} with User B credentials and `{ak}: [{atk_elem}, {arr_val[0]}]`.",
                            notes="Batch array endpoint returned victim records when attacker's own ID was prepended.",
                        )

    # 4) Safe read-only GET -> POST / override probe for verb-scoped authz
    if method == "GET":
        h_ovr = dict(b_hdrs)
        h_ovr["X-HTTP-Method-Override"] = "POST"
        r_ovr = _safe_send(client, "GET", fr.url, headers=h_ovr, reason="idor:method_override_post")
        hits = _hits_victim_markers(r_ovr, victim_markers, b_own)
        if hits:
            return _emit_idor(
                ci,
                fid="idor_json_wrap_or_type_bypass",
                title=f"IDOR via `X-HTTP-Method-Override: POST` at {base_path}",
                severity=Severity.HIGH.value,
                confidence=Confidence.HIGH.value,
                endpoint=fr.path,
                classification="HTTP Method-Override BOLA Bypass",
                methodology="active_method_override_read_bola",
                extra={"header": "X-HTTP-Method-Override", "shared_markers": hits, "status": r_ovr.status_code},
                poc=f"GET {fr.url} with User B session and `X-HTTP-Method-Override: POST`.",
                notes="GET authz policy was skipped when `X-HTTP-Method-Override: POST` routed request differently.",
            )
    return None


def _probe_existence_oracle(
    ci: CheckInput, client, fr: FlowRecord, b_hdrs: dict[str, str],
    struct_ids: list[tuple[str, str]], blocked_status: int,
) -> Finding | None:
    """Detect `403` (exists, unauthorized) vs `404` (nonexistent) status oracle on protected object IDs."""
    if blocked_status != 403 or (fr.method or "").upper() != "GET" or not struct_ids:
        return None
    p = urlparse(fr.url)
    base_path = (fr.path or "").split("?")[0]
    loc, val = struct_ids[0]
    if _UUID_RE.match(val):
        fake = "00000000-0000-4000-8000-000000000000"
    elif _OBJECT_ID_RE.match(val):
        fake = "000000000000000000000000"
    elif _NUM_ID_RE.match(val):
        fake = "999999999999"
    else:
        relay = _decode_relay_global_id(val)
        fake = _encode_relay_id(f"{relay[1]}:99999999999") if relay else "ar-nonexistent-999999"
    if fake == val:
        return None
    if loc == "path":
        missing_url = urlunparse(p._replace(path=p.path.replace(val, fake, 1)))
    elif loc.startswith("query:"):
        qk = loc.split(":", 1)[1]
        nq = [(k, fake if k == qk and v == val else v) for k, v in parse_qsl(p.query, keep_blank_values=True)]
        missing_url = urlunparse(p._replace(query=urlencode(nq)))
    else:
        return None

    r_miss = _safe_send(client, "GET", missing_url, headers=b_hdrs, reason="idor:existence_oracle")
    if r_miss is not None and r_miss.status_code == 404:
        return _emit_idor(
            ci,
            fid="idor_existence_oracle",
            title=f"Object Existence Oracle (`403` vs `404`) at {base_path}",
            severity=Severity.LOW.value,
            confidence=Confidence.MEDIUM.value,
            endpoint=fr.path,
            classification="IDOR / BOLA Existence Enumeration Oracle",
            methodology="active_status_existence_oracle_diff",
            extra={
                "valid_id_status": blocked_status,
                "missing_id_status": r_miss.status_code,
                "probed_missing_url": missing_url,
            },
            poc=f"Compare `GET {fr.url}` (403) vs `GET {missing_url}` (404) as User B.",
            notes="Returning 403 on valid IDs and 404 on nonexistent IDs leaks object existence before ownership authorization.",
        )
    return None


def _try_blocked_bypasses(
    ci: CheckInput,
    fr: FlowRecord,
    victim,
    attacker,
    victim_markers: list[str],
    attacker_ids: list[str],
    struct_ids: list[tuple[str, str]],
    *,
    b_own=None,
    blocked_status: int = 403,
) -> Finding | None:
    """When direct User B replay returned 401/403, safely probe read-only BOLA filter bypasses."""
    if not victim_markers:
        return None
    b_hdrs = _build_identity_headers(fr, attacker)
    attacker_fallback = str(attacker.user_id or attacker.account_id or (attacker_ids[0] if attacker_ids else "0"))

    client = SafeClient(ci.ctx)
    try:
        for probe_fn in (
            lambda: _probe_hpp_and_arrays(ci, client, fr, b_hdrs, attacker_fallback, victim_markers, b_own),
            lambda: _probe_version_suffix_and_norm(ci, client, fr, b_hdrs, struct_ids, victim_markers, b_own),
            lambda: _probe_identity_headers(ci, client, fr, b_hdrs, victim, victim_markers, b_own),
            lambda: _probe_json_and_graphql(ci, client, fr, b_hdrs, attacker_fallback, victim_markers, b_own),
        ):
            finding = probe_fn()
            if finding is not None:
                return finding

        # 5) Wildcard object ID check (`*`) with negative-control verification
        p = urlparse(fr.url)
        base_path = (fr.path or "").split("?")[0]
        if (fr.method or "").upper() == "GET":
            for loc, val in struct_ids[:2]:
                w_url = None
                if loc.startswith("query:"):
                    qk = loc.split(":", 1)[1]
                    nq = [(k, "*" if k == qk and v == val else v) for k, v in parse_qsl(p.query, keep_blank_values=True)]
                    w_url = urlunparse(p._replace(query=urlencode(nq)))
                elif loc == "path":
                    w_url = urlunparse(p._replace(path=p.path.replace(f"/{val}", "/*", 1)))
                if w_url and w_url != fr.url:
                    rw = _safe_send(client, "GET", w_url, headers=b_hdrs, reason="idor:wildcard")
                    hits = _hits_victim_markers(rw, victim_markers, b_own)
                    if hits:
                        return _emit_idor(
                            ci,
                            fid="idor_wildcard_bypass",
                            title=f"IDOR via wildcard (`*`) object ID at {base_path}",
                            severity=Severity.HIGH.value,
                            confidence=Confidence.HIGH.value,
                            endpoint=fr.path,
                            classification="Wildcard Object-ID BOLA Bypass",
                            methodology="active_wildcard_id_bola",
                            extra={"shared_markers": hits, "status": rw.status_code, "url": w_url},
                            poc=f"GET {w_url} with User B credentials.",
                            notes="Wildcard object identifier bypassed ownership check and returned victim records.",
                        )

        # 6) Existence oracle (`403` vs `404`) when object ownership check is intact
        oracle = _probe_existence_oracle(ci, client, fr, b_hdrs, struct_ids, blocked_status)
        if oracle is not None:
            return oracle
    finally:
        client.close()
    return None


def _probe_relay_global_id_swap(
    ci: CheckInput,
    victim,
    attacker,
    victim_markers: list[str],
    all_victim_ids: list[str],
    seen: set[tuple[str, str]],
) -> list[Finding]:
    """Forge Base64 Relay Global Node IDs from User B's captured flows toward Victim IDs."""
    findings: list[Finding] = []
    target_vids = [str(v) for v in (victim.user_id, victim.account_id, *all_victim_ids) if v and str(v) != victim.email]
    if not target_vids or not victim_markers:
        return findings

    client = SafeClient(ci.ctx)
    try:
        for fb in ci.store.iter_flows("B"):
            if (fb.method or "").upper() != "GET":
                continue
            base_path = (fb.path or "").split("?", 1)[0]
            if _PUBLIC_SKIP_PATH_RE.search(base_path) or ("GET", base_path) in seen:
                continue
            struct_ids = _structural_id_values(fb)
            relays = [(loc, val, _decode_relay_global_id(val)) for loc, val in struct_ids]
            relays = [(loc, val, dec) for loc, val, dec in relays if dec is not None]
            if not relays:
                continue
            b_own = replay(ci.ctx, fb, as_identity=attacker, reason="idor:relay_b_own")
            b_hdrs = _build_identity_headers(fb, attacker)
            p = urlparse(fb.url)
            for loc, orig_tok, (_dec_str, typ, _inner_id) in relays:
                for vid in target_vids[:3]:
                    forged_tok = _encode_relay_id(f"{typ}:{vid}")
                    if forged_tok == orig_tok:
                        continue
                    if loc == "path":
                        forged_url = urlunparse(p._replace(path=p.path.replace(orig_tok, forged_tok, 1)))
                    elif loc.startswith("query:"):
                        qk = loc.split(":", 1)[1]
                        nq = [(k, forged_tok if k == qk and v == orig_tok else v) for k, v in parse_qsl(p.query, keep_blank_values=True)]
                        forged_url = urlunparse(p._replace(query=urlencode(nq)))
                    else:
                        continue
                    rf = _safe_send(client, "GET", forged_url, headers=b_hdrs, reason="idor:relay_forge")
                    hits = _hits_victim_markers(rf, victim_markers, b_own)
                    if hits:
                        seen.add(("GET", base_path))
                        findings.append(_emit_idor(
                            ci,
                            fid="idor_relay_global_id_bypass",
                            title=f"IDOR via Base64 Relay Global ID Tampering ({typ}:{vid}) at {base_path}",
                            severity=Severity.HIGH.value,
                            confidence=Confidence.HIGH.value,
                            endpoint=fb.path,
                            classification="Relay Global Node ID Broken Object-Level Authorization",
                            methodology="active_relay_global_id_decode_tamper",
                            extra={
                                "original_token": orig_tok,
                                "decoded_type": typ,
                                "forged_inner": f"{typ}:{vid}",
                                "forged_token": forged_tok,
                                "forged_url": forged_url,
                                "shared_markers": hits,
                                "status": rf.status_code,
                            },
                            poc=f"Decode `{orig_tok}` -> `{typ}:...`, encode `{typ}:{vid}` -> `{forged_tok}`, and replay `GET {forged_url}` as User B.",
                            notes="Opaque-looking Base64 Relay Global Node ID lacked server-side ownership enforcement when swapped to victim's entity ID.",
                        ))
                        break
    finally:
        client.close()
    return findings


def _resolve_recon_idor_flows(ci: CheckInput, victim, seen: set[tuple[str, str]]) -> list[FlowRecord]:
    """Gather uncaptured recon `idor`-tagged GET flows (including `{id}` template hydration)."""
    out: list[FlowRecord] = []
    try:
        synth = synthetic_flows_from_endpoints(ci, tag="idor", methods=("GET",), limit=6)
    except Exception:
        synth = []
    for fr in synth:
        base_path = (fr.path or "").split("?", 1)[0]
        if not _PUBLIC_SKIP_PATH_RE.search(base_path) and (fr.method.upper(), base_path) not in seen:
            out.append(fr)

    # Also resolve `{id}` / `{user_id}` path templates from recon if victim has numeric/user IDs
    vid = str(victim.user_id or victim.account_id or "")
    if vid and getattr(ci, "endpoints", None) and ci.base_url:
        base_hdrs = {}
        for f in collect_flows(ci):
            rh = {k.lower(): v for k, v in (f.req_headers or {}).items()}
            if rh.get("cookie") and "Cookie" not in base_hdrs:
                base_hdrs["Cookie"] = rh["cookie"]
            if rh.get("authorization") and "Authorization" not in base_hdrs:
                base_hdrs["Authorization"] = rh["authorization"]
        for ep in ci.endpoints[:25]:
            if len(out) >= 8:
                break
            m = (ep.get("method", "GET") if isinstance(ep, dict) else getattr(ep, "method", "GET")).upper()
            tags = ep.get("tags", []) if isinstance(ep, dict) else getattr(ep, "tags", [])
            tmpl = ep.get("url_template", "") if isinstance(ep, dict) else getattr(ep, "url_template", "")
            if m != "GET" or "idor" not in (tags or []) or not _PATH_TMPL_ID_RE.search(tmpl or ""):
                continue
            concrete = _PATH_TMPL_ID_RE.sub(vid, tmpl)
            if "{" in concrete or _PUBLIC_SKIP_PATH_RE.search(concrete):
                continue
            url = ci.base_url.rstrip("/") + (concrete if concrete.startswith("/") else "/" + concrete)
            if ("GET", concrete) in seen:
                continue
            out.append(FlowRecord(
                user="A", method="GET", url=url, host=urlparse(url).hostname or "",
                path=concrete, req_headers=dict(base_hdrs), status=200,
            ))
    return out


def run(ci: CheckInput) -> list[Finding]:
    ids = ci.identities
    if "A" not in ids or "B" not in ids:
        return []
    out: list[Finding] = []
    attacker = ids["B"]
    victim = ids["A"]
    victim_markers = _victim_markers(victim)
    all_victim_ids = _all_id_markers(victim)
    attacker_markers = _all_id_markers(attacker)
    if not all_victim_ids:
        return out

    seen: set[tuple[str, str]] = set()
    captured = list(collect_flows(ci))
    recon_flows = _resolve_recon_idor_flows(ci, victim, seen)

    candidates: list[tuple[FlowRecord, bool]] = [(fr, False) for fr in captured] + [(fr, True) for fr in recon_flows]
    for fr, is_recon in candidates:
        if not _is_safe_read_flow(fr):
            continue
        base_path = (fr.path or "").split("?")[0]
        if _PUBLIC_SKIP_PATH_RE.search(base_path):
            continue

        struct_ids = _structural_id_values(fr)
        req_blob = _expanded_req_tokens(fr, struct_ids)
        body_l = (fr.resp_body or "").lower()

        req_has_id = any(mk.lower() in req_blob for mk in all_victim_ids)
        body_has_id = any(mk.lower() in body_l for mk in all_victim_ids)
        body_has_victim_marker = any(mk.lower() in body_l for mk in victim_markers)

        if is_recon:
            # Recon synthetic flows have empty resp_body until replayed as User A
            if not (req_has_id or struct_ids):
                continue
        elif not ((req_has_id and body_has_id) or (struct_ids and body_has_victim_marker)):
            continue

        key = (fr.method.upper(), base_path)
        if key in seen:
            continue
        seen.add(key)

        a_own = replay(ci.ctx, fr, as_identity=victim, reason="idor baseline A")
        if is_recon:
            a_text_l = ((a_own.text if a_own else "") or "").lower()
            if a_own is None or a_own.status_code != 200 or not any(mk.lower() in a_text_l for mk in victim_markers):
                continue

        fb = _find_b_equivalent(ci, fr.method, base_path)
        b_own = replay(ci.ctx, fb, as_identity=attacker, reason="idor baseline B") if fb else None
        b_as_a = replay(ci.ctx, fr, as_identity=attacker, reason="idor swap B-as-A")

        d = compare_three_way(a_own, b_own, b_as_a, victim_markers or all_victim_ids, attacker_markers)
        pred_meta = [pm for _, v in struct_ids if (pm := _classify_id_predictability(v)) is not None]

        if d.verdict == "match":
            # Guard structural-ID fallback against static public catalog responses when B-own matched A-own byte-identically
            if not (req_has_id and body_has_id) and b_own is not None and responses_near_identical(a_own, b_own, len_tol=5) and not d.shared_markers:
                continue
            extra: dict[str, Any] = {
                "baseline_status": a_own.status_code if a_own else None,
                "b_own_status": b_own.status_code if b_own else None,
                "mutated_status": b_as_a.status_code if b_as_a else None,
                "shared_markers": d.shared_markers,
                "detail": d.detail,
            }
            if is_recon:
                extra["recon_discovered"] = True
            if pred_meta:
                extra["predictable_ids"] = pred_meta
            out.append(_emit_idor(
                ci,
                fid=ci.signature.get("id", "idor_ato"),
                title=f"IDOR / BOLA: B read A's resource at {base_path}",
                severity=Severity.HIGH.value,
                confidence=Confidence.HIGH.value if d.shared_markers else Confidence.MEDIUM.value,
                endpoint=fr.path,
                classification="Broken Object-Level Authorization (BOLA/IDOR)",
                methodology="active_three_way_a_b_swap_recon" if is_recon else "active_three_way_a_b_swap",
                extra=extra,
                poc=f"Replay `{fr.method} {fr.url}` with User B's session/Bearer token.",
                notes="3-way A/B swap confirmed User B can access User A's object.",
            ))
        elif b_as_a is not None and b_as_a.status_code in (401, 403):
            bypass_f = _try_blocked_bypasses(
                ci, fr, victim, attacker, victim_markers, attacker_markers, struct_ids,
                b_own=b_own, blocked_status=b_as_a.status_code,
            )
            if bypass_f is not None:
                out.append(bypass_f)
            elif pred_meta and not _PUBLIC_SKIP_PATH_RE.search(base_path):
                out.append(_emit_idor(
                    ci,
                    fid="idor_predictable_object_id",
                    title=f"Predictable `{pred_meta[0]['id_type']}` Object Identifier at {base_path}",
                    severity=Severity.LOW.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=fr.path,
                    classification="Predictable / Weakly Opaque Object Identifier",
                    methodology="passive_structural_id_predictability_audit",
                    extra={"predictable_ids": pred_meta, "direct_status": b_as_a.status_code},
                    poc=f"Inspect object identifier `{pred_meta[0]['value']}` -> {pred_meta[0]['reason']}.",
                    notes="Direct cross-user access returned 401/403, but the identifier leaks predictable timing/sequence structure instead of a random UUIDv4/CSPRNG key.",
                ))
        elif pred_meta and a_own is not None and a_own.status_code == 200 and not _PUBLIC_SKIP_PATH_RE.search(base_path):
            if b_own is None or not responses_near_identical(a_own, b_own, len_tol=5):
                out.append(_emit_idor(
                    ci,
                    fid="idor_predictable_object_id",
                    title=f"Predictable `{pred_meta[0]['id_type']}` Object Identifier at {base_path}",
                    severity=Severity.LOW.value,
                    confidence=Confidence.MEDIUM.value,
                    endpoint=fr.path,
                    classification="Predictable / Weakly Opaque Object Identifier",
                    methodology="passive_structural_id_predictability_audit",
                    extra={"predictable_ids": pred_meta},
                    poc=f"Inspect object identifier `{pred_meta[0]['value']}` -> {pred_meta[0]['reason']}.",
                    notes="Endpoint uses an opaque-looking identifier whose internal structure (UUIDv1/ObjectId/Base64 Relay ID) is enumerable.",
                ))

    out.extend(_probe_relay_global_id_swap(ci, victim, attacker, victim_markers, all_victim_ids, seen))
    out.extend(_probe_multi_tenant_and_batch_reads(ci, captured, victim, attacker, victim_markers, attacker_markers, seen))
    out.extend(_probe_second_order_chains(ci, captured, victim_markers, seen))
    return out


def _probe_multi_tenant_and_batch_reads(
    ci: CheckInput,
    captured: list[FlowRecord],
    victim,
    attacker,
    victim_markers: list[str],
    attacker_markers: list[str],
    seen: set[tuple[str, str]],
) -> list[Finding]:
    """Probe captured authenticated endpoints for multi-tenant header switches (`X-Tenant-ID`,
    `X-Workspace-ID`, `X-Org-ID`) and batch/array IDOR POST endpoints."""
    findings: list[Finding] = []
    client = SafeClient(ci.ctx)
    try:
        for fr in captured:
            base_path = (fr.path or "").split("?")[0]
            if _PUBLIC_SKIP_PATH_RE.search(base_path) or _AUTH_STATE_PATH_RE.search(base_path):
                continue
            method = (fr.method or "").upper()
            # 1) Direct POST batch/array endpoints (e.g. POST /api/orders/batch {"ids": [victim_id]})
            if method == "POST" and (fr.req_body or "").lstrip().startswith("{"):
                try:
                    obj = json.loads(fr.req_body)
                except Exception:
                    obj = None
                if isinstance(obj, dict) and any(k in obj for k in _BATCH_ARRAY_KEYS):
                    if ("POST", base_path) not in seen:
                        seen.add(("POST", base_path))
                        b_hdrs = _build_identity_headers(fr, attacker)
                        fb = _find_b_equivalent(ci, "POST", base_path)
                        b_own = replay(ci.ctx, fb, as_identity=attacker, reason="idor:batch_b_own") if fb else None
                        attacker_fallback = str(attacker.user_id or attacker.account_id or (attacker_markers[0] if attacker_markers else "0"))
                        for ak in _BATCH_ARRAY_KEYS:
                            arr_val = obj.get(ak)
                            if not isinstance(arr_val, list) or not arr_val:
                                continue
                            atk_elem = int(attacker_fallback) if isinstance(arr_val[0], int) and not isinstance(arr_val[0], bool) and str(attacker_fallback).isdigit() else attacker_fallback
                            for payload_arr in (arr_val, [atk_elem, arr_val[0]]):
                                mut_obj = dict(obj)
                                mut_obj[ak] = payload_arr
                                r_b = _safe_send(client, "POST", fr.url, headers=b_hdrs, json_body=mut_obj, reason=f"idor:batch:{ak}")
                                hits = _hits_victim_markers(r_b, victim_markers, b_own)
                                if hits:
                                    findings.append(_emit_idor(
                                        ci,
                                        fid="idor_batch_array_bypass",
                                        title=f"Batch/Array IDOR on `{ak}` at {base_path}",
                                        severity=Severity.HIGH.value,
                                        confidence=Confidence.HIGH.value,
                                        endpoint=fr.path,
                                        classification="Batch / Array Broken Object-Level Authorization",
                                        methodology="active_batch_array_idor",
                                        extra={"param": ak, "payload": mut_obj, "shared_markers": hits, "status": r_b.status_code},
                                        poc=f"POST {fr.url} as User B with `{json.dumps(mut_obj)}`.",
                                        notes="Batch array endpoint returned victim data to User B.",
                                    ))
                                    break

            # 2) Multi-tenant header switch on GET flows when Victim has tenant/workspace IDs
            if method == "GET" and ("TENANT", base_path) not in seen and ("GET", base_path) not in seen:
                tenant_vals = _extract_victim_tenant_candidates(victim, fr)
                if tenant_vals:
                    seen.add(("TENANT", base_path))
                    b_hdrs = _build_identity_headers(fr, attacker)
                    fb = _find_b_equivalent(ci, "GET", base_path)
                    b_own = replay(ci.ctx, fb, as_identity=attacker, reason="idor:tenant_b_own") if fb else None
                    f_hdr = _probe_identity_headers(ci, client, fr, b_hdrs, victim, victim_markers, b_own)
                    if f_hdr is not None and f_hdr.id == "idor_multi_tenant_header_switch":
                        findings.append(f_hdr)
    finally:
        client.close()
    return findings


def _probe_second_order_chains(
    ci: CheckInput,
    captured: list[FlowRecord],
    victim_markers: list[str],
    seen: set[tuple[str, str]],
) -> list[Finding]:
    """Mine Create (User A) -> Read (User B) second-order IDOR chains and verify live."""
    try:
        from engine.workflow_miner import mine_second_order_idor_chains
        from engine.yaml_probe import execute_chain_probe
    except Exception:
        return []
    chains = mine_second_order_idor_chains(captured, identities=ci.identities)
    out: list[Finding] = []
    for ch in chains[:3]:
        sig = ch.get("probe_sig")
        read_tmpl = ch.get("read_template", "")
        if not sig or ("2ND_IDOR", read_tmpl) in seen:
            continue
        seen.add(("2ND_IDOR", read_tmpl))
        if victim_markers:
            # Prefer proving victim markers appear if present; otherwise rely on 200 non-error body
            steps = sig.get("probe", {}).get("steps", [])
            if len(steps) >= 2 and isinstance(steps[1], dict):
                steps[1].setdefault("expect", {})["status_in"] = [200]
        hits = execute_chain_probe(ci.ctx, sig, captured, ci.identities, base_url=ci.base_url)
        for h in hits:
            h.evidence["mined_kind"] = "second_order_cross_user_idor"
            h.evidence["create_endpoint"] = ch.get("create_endpoint", "")
            h.evidence["read_template"] = read_tmpl
        out.extend(hits)
    return out
