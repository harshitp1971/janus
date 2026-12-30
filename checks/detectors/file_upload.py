"""File upload security detector (OWASP WSTG-BUSL-08/09 + modern defense checks).

Passive (`detector_fn: passive`):
  - Identifies multipart/upload endpoints, auth posture, and client filename preservation.
  - Detects path-traversal sequences reflected in upload responses.
  - Audits file-serving responses for inline SVG/HTML/XML serving, missing
    Content-Disposition: attachment, missing X-Content-Type-Options: nosniff, and
    missing origin/CSP sandbox isolation.

Active (`detector_fn: active`):
  - Cross-user BOLA/IDOR replay on uploaded attachment URLs (User A -> User B).
  - Benign Content-Type mismatch validation probe (.txt disguised as image/png).
  - Benign magic-byte validation & re-encoding check (raw text .png vs inert PNG header).
  - Benign double-extension filter bypass check (.png.txt when .txt is rejected).
  - Benign inert script-free SVG upload + live serving-header inspection.
  - Safe path-normalization check (ar7k9z_sub/../ar7k9z_norm.txt canonicalization).
"""
from __future__ import annotations

import io
import json
import re
import zipfile
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urljoin, urlunparse

from checks.base import CheckInput
from checks.common import (
    build_evidence,
    clean_req_headers,
    collect_flows,
    hdr_map,
    make_finding,
)
from core.http import SafeClient
from core.models import Confidence, Finding, FlowRecord, Severity
from engine.diff import compare_three_way
from engine.replay import replay

_UPLOAD_PATH = re.compile(
    r"(?i)(/upload|/avatar|/import|/attachment|/media|/file|/change-profile-pic|/document|/receipt)"
)
_SERVE_PATH = re.compile(r"(?i)(/uploads/|/files/|/attachments/|/media/|/avatars/|/storage/|/documents/)")
_FIRST_PARTY_ASSET = re.compile(r"(?i)(^/assets/|^/static/|^/_next/|^/favicon)")
_FILENAME_RE = re.compile(r'filename="([^"]+)"', re.I)
_TRAVERSAL_NAME_RE = re.compile(r"(?:\.\./|\.\.\\|%2e%2e|%252e)", re.I)
_PRESIGNED_HINT_RE = re.compile(r"(?i)(x-amz-signature|x-amz-credential|policy=|signature=|googleapis\.com)")
_DANGEROUS_INLINE_CTS = (
    "image/svg+xml",
    "text/html",
    "application/xhtml+xml",
    "application/xml",
    "text/xml",
)

_BENIGN_TEXT = b"janus-benign-validation-check\n"
_BENIGN_PNG_POLY = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x02\x00\x00\x00\x90wS\xdejanus-benign-polyglot-marker"
)
_INERT_SVG = b'<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"><rect width="1" height="1"/></svg>'
_BENIGN_ENTITY_SVG = (
    b'<?xml version="1.0" encoding="UTF-8"?>'
    b'<!DOCTYPE svg [<!ENTITY ar_svg_e "ar7k9z_svg_xxe_ok">]>'
    b'<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"><text>&ar_svg_e;</text></svg>'
)
_CSV_EXPORT_PATH_RE = re.compile(r"(?i)(/export|/download|/report|/csv|\.csv$)")
_CSV_FORMULA_CELL_RE = re.compile(r"(?:^|[\r\n,])(?:=|\+|-(?!\d)|@)[A-Za-z0-9_(]")


def _build_benign_zip_slip_bytes() -> bytes:
    """Create an in-memory benign ZIP archive with one harmless relative probe path."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("ar7k9z_zip_sub/../ar7k9z_zip_norm.txt", _BENIGN_TEXT)
    return buf.getvalue()


def _upload_finding(
    ci: CheckInput,
    *,
    fid: str,
    title: str,
    severity: str,
    confidence: str,
    endpoint: str,
    classification: str,
    methodology: str,
    param: str = "",
    defense_profile: dict[str, Any] | None = None,
    false_positive_assessment: str = "",
    reproduction_steps: str = "",
    remediation: str = "",
    extra: dict[str, Any] | None = None,
    poc: str = "",
    notes: str = "",
) -> Finding:
    ev = build_evidence(
        classification=classification,
        methodology=methodology,
        target=endpoint,
        param=param,
        defense_profile=defense_profile,
        false_positive_assessment=false_positive_assessment,
        reproduction_steps=reproduction_steps,
        remediation=remediation,
        extra=extra,
    )
    return make_finding(
        ci.signature,
        fid=fid,
        title=title,
        category="file-upload",
        severity=severity,
        confidence=confidence,
        endpoint=endpoint,
        default_ref="OWASP WSTG-BUSL-08",
        evidence=ev,
        poc=poc,
        notes=notes,
    )


def _serving_defense_profile(resp_headers: dict[str, str]) -> dict[str, Any]:
    """Summarize defensive headers on a file-serving HTTP response."""
    rh = hdr_map(resp_headers)
    ct = rh.get("content-type", "").lower()
    disp = rh.get("content-disposition", "").lower()
    nosniff = rh.get("x-content-type-options", "").lower()
    csp = rh.get("content-security-policy", "").lower()
    return {
        "content_type": ct,
        "content_disposition": disp or "missing",
        "has_attachment": "attachment" in disp,
        "has_nosniff": "nosniff" in nosniff,
        "has_csp_sandbox": ("sandbox" in csp or "default-src 'none'" in csp),
        "csp": csp or "missing",
    }


def _collect_urls_from_json(obj: Any, base_url: str, out: list[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, str) and v and (
                k.lower() in {"url", "file_url", "path", "download_url", "location", "href", "src", "avatar_url", "image_url"}
                or _SERVE_PATH.search(v)
            ):
                out.append(urljoin(base_url, v))
            elif isinstance(v, (dict, list)):
                _collect_urls_from_json(v, base_url, out)
    elif isinstance(obj, list):
        for item in obj[:10]:
            _collect_urls_from_json(item, base_url, out)


def _extract_served_urls(base_url: str, body: str) -> list[str]:
    """Extract likely uploaded-file URLs from an upload response JSON/body."""
    urls: list[str] = []
    text = body or ""
    if "{" in text or "[" in text:
        try:
            parsed = json.loads(text)
            _collect_urls_from_json(parsed, base_url, urls)
        except Exception:
            pass
    # Deduplicate while preserving order
    deduped: list[str] = []
    seen: set[str] = set()
    for u in urls:
        if u not in seen:
            seen.add(u)
            deduped.append(u)
    return deduped


def _build_multipart(
    field_name: str,
    filename: str,
    part_ct: str,
    data: bytes,
    boundary: str = "----JanusUploadCheck9x",
) -> tuple[str, bytes]:
    """Build a standard RFC 7578 multipart/form-data request body cleanly."""
    prefix = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'
        f"Content-Type: {part_ct}\r\n\r\n"
    ).encode()
    suffix = f"\r\n--{boundary}--\r\n".encode()
    return f"multipart/form-data; boundary={boundary}", prefix + data + suffix


def _post_upload(
    client: SafeClient,
    fr: FlowRecord,
    *,
    field_name: str,
    filename: str,
    part_ct: str,
    data: bytes,
    reason: str,
):
    """Send a benign multipart upload probe against a captured upload endpoint."""
    ct_header, body = _build_multipart(field_name, filename, part_ct, data)
    hdrs = clean_req_headers(fr.req_headers, extra_drop=frozenset({"content-type"}))
    hdrs["Content-Type"] = ct_header
    try:
        return client.post(fr.url, headers=hdrs, content=body, reason=reason)
    except Exception:
        return None


def run_passive(ci: CheckInput) -> list[Finding]:
    """Passive upload surface, filename retention, traversal, and serving-header audit."""
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    flows = collect_flows(ci)
    any_auth_in_store = any(
        hdr_map(x.req_headers).get("cookie") or hdr_map(x.req_headers).get("authorization")
        for x in flows
    )

    for fr in flows:
        ep = (fr.path or "").split("?")[0]
        reqh = hdr_map(fr.req_headers)
        req_ct = reqh.get("content-type", "").lower()
        has_auth = bool(reqh.get("cookie") or reqh.get("authorization"))

        # 1) Multipart upload POST surface & filename handling checks
        if "multipart/form-data" in req_ct or (_UPLOAD_PATH.search(ep) and fr.method.upper() == "POST"):
            m = _FILENAME_RE.search(fr.req_body or "")
            fname = m.group(1) if m else ""
            surface_profile = {
                "auth_present": has_auth,
                "multipart": "multipart/form-data" in req_ct,
                "filename_present": bool(fname),
            }
            if ("surface", ep) not in seen:
                seen.add(("surface", ep))
                out.append(_upload_finding(
                    ci,
                    fid="file_upload_surface",
                    title=f"File upload endpoint observed ({ep})",
                    severity=Severity.INFO.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    param="filename" if fname else "file",
                    classification="File Upload Attack Surface",
                    methodology="passive_multipart_discovery",
                    defense_profile=surface_profile,
                    remediation="Enforce strict extension allowlists, magic-byte decoding, UUID renaming, and isolated storage.",
                    extra={"endpoint": ep, "filename_sample": fname},
                    notes="Verify strict extension allowlist, filename randomization, re-encoding, and isolated storage.",
                ))

            if fname and fname in (fr.resp_body or ""):
                if _TRAVERSAL_NAME_RE.search(fname) and ("trav_name", ep) not in seen:
                    seen.add(("trav_name", ep))
                    out.append(_upload_finding(
                        ci,
                        fid="file_upload_traversal_filename_reflected",
                        title=f"Upload preserves unnormalized path-traversal filename '{fname}' ({ep})",
                        severity=Severity.HIGH.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        param="filename",
                        classification="Uncanonicalized Upload Filename",
                        methodology="passive_filename_reflection_audit",
                        defense_profile=surface_profile,
                        remediation="Strip directory components via os.path.basename and replace with a generated UUID.",
                        extra={"endpoint": ep, "filename": fname},
                        notes="Reflected filename retains '../' or encoded path traversal sequences.",
                    ))
                elif ("keep_name", ep) not in seen:
                    seen.add(("keep_name", ep))
                    out.append(_upload_finding(
                        ci,
                        fid="file_upload_filename_preserved",
                        title=f"Upload preserves client-supplied filename '{fname}' ({ep})",
                        severity=Severity.LOW.value,
                        confidence=Confidence.MEDIUM.value,
                        endpoint=ep,
                        param="filename",
                        classification="Client Filename Retention",
                        methodology="passive_filename_reflection_audit",
                        defense_profile=surface_profile,
                        remediation="Generate random server-side UUID filenames and strip client path/extension control.",
                        extra={"endpoint": ep, "filename": fname},
                        notes="Preserving original filenames risks path traversal, overwrites, and extension tricks; generate UUID names.",
                    ))

            if (
                any_auth_in_store
                and not has_auth
                and fr.status in (200, 201)
                and not _PRESIGNED_HINT_RE.search(fr.url or "")
                and ("unauth_upload", ep) not in seen
            ):
                seen.add(("unauth_upload", ep))
                out.append(_upload_finding(
                    ci,
                    fid="file_upload_unauthenticated_surface",
                    title=f"Upload endpoint accepted file without Cookie/Authorization ({ep})",
                    severity=Severity.MEDIUM.value,
                    confidence=Confidence.MEDIUM.value,
                    endpoint=ep,
                    classification="Unauthenticated File Upload",
                    methodology="passive_upload_auth_audit",
                    defense_profile=surface_profile,
                    remediation="Require user authentication and per-user quota checks before accepting file uploads.",
                    extra={"endpoint": ep, "status": fr.status},
                    notes="Endpoint returned 2xx without session cookies or bearer authorization.",
                ))

        # 2) File-serving response header audit on uploaded-content paths
        if fr.status == 200 and _SERVE_PATH.search(ep) and not _FIRST_PARTY_ASSET.search(ep):
            profile = _serving_defense_profile(fr.resp_headers)
            resp_ct = profile["content_type"]

            if any(dct in resp_ct for dct in _DANGEROUS_INLINE_CTS) and not profile["has_attachment"]:
                if ("inline_render", ep) not in seen:
                    seen.add(("inline_render", ep))
                    sev = Severity.MEDIUM.value if profile["has_csp_sandbox"] else Severity.HIGH.value
                    out.append(_upload_finding(
                        ci,
                        fid="file_upload_inline_svg_html",
                        title=f"Upload/file route serves '{resp_ct.split(';')[0]}' inline without attachment disposition ({ep})",
                        severity=sev,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        classification="Inline Executable Markup Serving",
                        methodology="passive_serving_header_audit",
                        defense_profile=profile,
                        remediation=(
                            "Serve user uploads from a separate sandbox domain with Content-Disposition: attachment, "
                            "X-Content-Type-Options: nosniff, and Content-Security-Policy: default-src 'none'; sandbox."
                        ),
                        extra={"content_type": resp_ct, "content_disposition": profile["content_disposition"]},
                        notes="Serving SVG/HTML/XML inline on the main application origin enables Stored XSS.",
                    ))
            else:
                if not profile["has_nosniff"] and ("nosniff", ep) not in seen:
                    seen.add(("nosniff", ep))
                    out.append(_upload_finding(
                        ci,
                        fid="file_upload_missing_nosniff",
                        title=f"File-serving response missing X-Content-Type-Options: nosniff ({ep})",
                        severity=Severity.LOW.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        classification="Missing nosniff MIME Hardening",
                        methodology="passive_serving_header_audit",
                        defense_profile=profile,
                        remediation="Add X-Content-Type-Options: nosniff and Content-Disposition: attachment.",
                        extra={"endpoint": ep, "content_type": resp_ct},
                        notes="Add X-Content-Type-Options: nosniff and Content-Disposition: attachment.",
                    ))
                if not profile["has_attachment"] and not profile["has_csp_sandbox"] and ("isolation", ep) not in seen:
                    seen.add(("isolation", ep))
                    out.append(_upload_finding(
                        ci,
                        fid="file_upload_missing_origin_isolation",
                        title=f"Uploaded file served inline without attachment or CSP sandbox isolation ({ep})",
                        severity=Severity.LOW.value,
                        confidence=Confidence.MEDIUM.value,
                        endpoint=ep,
                        classification="Missing Upload Origin/CSP Isolation",
                        methodology="passive_serving_header_audit",
                        defense_profile=profile,
                        remediation="Force Content-Disposition: attachment and Content-Security-Policy: sandbox on user-uploaded routes.",
                        extra={"endpoint": ep, "content_type": resp_ct},
                        notes="User-controlled files served without attachment or CSP sandbox weaken defense-in-depth on main origin.",
                    ))

        # 3) Passive CSV/Spreadsheet Formula Injection surface in export responses
        if fr.status == 200 and fr.resp_body and (
            "csv" in reqh.get("accept", "").lower()
            or "csv" in hdr_map(fr.resp_headers).get("content-type", "").lower()
            or _CSV_EXPORT_PATH_RE.search(ep)
        ):
            if _CSV_FORMULA_CELL_RE.search(fr.resp_body[:4000]) and ("csv_formula", ep) not in seen:
                seen.add(("csv_formula", ep))
                out.append(_upload_finding(
                    ci,
                    fid="csv_formula_injection_surface",
                    title=f"CSV/spreadsheet export contains unquoted formula prefix characters ({ep})",
                    severity=Severity.MEDIUM.value,
                    confidence=Confidence.MEDIUM.value,
                    endpoint=ep,
                    classification="CSV / Spreadsheet Formula Injection Surface",
                    methodology="passive_csv_export_formula_audit",
                    remediation="Prefix exported cell values beginning with =, +, -, @, tab, or CR with a single quote and quote all fields properly.",
                    extra={"endpoint": ep, "status": fr.status},
                    notes="Unescaped leading formula characters in CSV exports can execute spreadsheet formulas when opened in Excel/Sheets.",
                ))
    return out


def _check_live_served_headers(
    ci: CheckInput,
    client: SafeClient,
    urls: list[str],
    upload_ep: str,
    seen: set[str],
    out: list[Finding],
    *,
    tag: str = "upload",
) -> None:
    """Optionally fetch a newly uploaded benign URL (if SafeClient exposes .get) to audit headers."""
    if not urls or not hasattr(client, "get"):
        return
    target_url = urls[0]
    served_ep = urlparse(target_url).path or target_url
    key = f"served_live:{tag}:{served_ep}"
    if key in seen:
        return
    try:
        r_get = client.get(target_url, reason="file_upload:verify_served_headers")
    except Exception:
        return
    if r_get is None or r_get.status_code != 200:
        return
    seen.add(key)
    profile = _serving_defense_profile(dict(r_get.headers))
    resp_ct = profile["content_type"]
    if any(dct in resp_ct for dct in _DANGEROUS_INLINE_CTS) and not profile["has_attachment"]:
        sev = Severity.MEDIUM.value if profile["has_csp_sandbox"] else Severity.HIGH.value
        out.append(_upload_finding(
            ci,
            fid="file_upload_inline_svg_risk",
            title=f"Uploaded inert SVG/HTML is served inline without attachment disposition ({served_ep})",
            severity=sev,
            confidence=Confidence.HIGH.value,
            endpoint=served_ep,
            classification="Confirmed Inline Upload Serving Risk",
            methodology="active_post_upload_serving_header_check",
            defense_profile=profile,
            reproduction_steps=f"Upload inert SVG to {upload_ep} and fetch {served_ep}; inspect Content-Type and Content-Disposition.",
            remediation="Reject SVG uploads or serve them from an isolated sandbox domain with Content-Disposition: attachment and CSP sandbox.",
            extra={"upload_endpoint": upload_ep, "served_url": target_url, "status": r_get.status_code},
            notes="Newly uploaded SVG content is served inline without attachment or isolating CSP.",
        ))
    elif not profile["has_nosniff"] or (not profile["has_attachment"] and not profile["has_csp_sandbox"]):
        out.append(_upload_finding(
            ci,
            fid="file_upload_served_unsafe_headers",
            title=f"Uploaded file URL served without full browser hardening headers ({served_ep})",
            severity=Severity.MEDIUM.value,
            confidence=Confidence.HIGH.value,
            endpoint=served_ep,
            classification="Weak Uploaded File Serving Headers",
            methodology="active_post_upload_serving_header_check",
            defense_profile=profile,
            reproduction_steps=f"Upload benign probe to {upload_ep} and fetch {served_ep}.",
            remediation="Set X-Content-Type-Options: nosniff, Content-Disposition: attachment, and Content-Security-Policy: sandbox.",
            extra={"upload_endpoint": upload_ep, "served_url": target_url, "status": r_get.status_code},
            notes="Live fetch of uploaded file confirmed missing nosniff or attachment/CSP sandbox headers.",
        ))


def run_active(ci: CheckInput) -> list[Finding]:
    """Run active upload BOLA/IDOR and benign upload validation/serving probes."""
    out: list[Finding] = []
    ids = ci.identities
    seen: set[str] = set()
    client = SafeClient(ci.ctx)

    try:
        # 1) Cross-user BOLA/IDOR on served uploaded files (captured GETs + URLs in POST responses)
        if "B" in ids:
            candidate_gets: list[FlowRecord] = []
            for fr in ci.store.iter_flows("A"):
                ep = (fr.path or "").split("?")[0]
                if fr.method.upper() == "GET" and fr.status == 200 and _SERVE_PATH.search(ep):
                    candidate_gets.append(fr)
                elif fr.method.upper() == "POST" and fr.status in (200, 201):
                    for u in _extract_served_urls(fr.url, fr.resp_body or "")[:2]:
                        p = urlparse(u)
                        if _SERVE_PATH.search(p.path or ""):
                            candidate_gets.append(FlowRecord(
                                user="A", method="GET", url=u, host=p.netloc or fr.host,
                                path=p.path, req_headers={}, status=200,
                            ))
            for fr in candidate_gets:
                ep = (fr.path or "").split("?")[0]
                if f"idor:{ep}" in seen:
                    continue
                seen.add(f"idor:{ep}")
                a_own = replay(ci.ctx, fr, as_identity=ids.get("A"), reason="file_upload:idor_a")
                b_as_a = replay(ci.ctx, fr, as_identity=ids["B"], reason="file_upload:idor_b")
                d = compare_three_way(a_own, None, b_as_a, [], [])
                if d.verdict == "match" and b_as_a is not None and b_as_a.status_code == 200:
                    out.append(_upload_finding(
                        ci,
                        fid="file_upload_idor",
                        title=f"BOLA/IDOR: User B accessed User A's uploaded file ({ep})",
                        severity=Severity.HIGH.value,
                        confidence=Confidence.MEDIUM.value,
                        endpoint=ep,
                        classification="Cross-User Uploaded File IDOR",
                        methodology="active_three_way_auth_replay",
                        reproduction_steps=f"Fetch {fr.url} authenticated as User B after uploading as User A.",
                        remediation="Enforce ownership authorization on file-serving routes or issue short-lived signed URLs.",
                        extra={"endpoint": ep, "status": b_as_a.status_code, "detail": d.detail},
                        poc=f"GET {fr.url} with User B session",
                        notes="Private uploaded file URL is accessible across user accounts.",
                    ))

        # 2) Benign validation probes on multipart POST upload endpoints
        probed_endpoints = 0
        for fr in ci.store.iter_flows("A"):
            if probed_endpoints >= 6:
                break
            if fr.method.upper() != "POST":
                continue
            req_ct = hdr_map(fr.req_headers).get("content-type", "").lower()
            ep = (fr.path or "").split("?")[0]
            if "multipart/form-data" not in req_ct and not _UPLOAD_PATH.search(ep):
                continue
            if f"probe:{ep}" in seen:
                continue
            seen.add(f"probe:{ep}")
            probed_endpoints += 1

            m_field = re.search(r'name="([^"]+)"', fr.req_body or "")
            field_name = m_field.group(1) if m_field else "file"

            # 2a) Benign Content-Type mismatch (.txt uploaded with image/png Content-Type)
            r_ct = _post_upload(
                client, fr, field_name=field_name, filename="ar7k9z_check.txt",
                part_ct="image/png", data=_BENIGN_TEXT, reason="file_upload:benign_ct_mismatch",
            )
            txt_accepted = r_ct is not None and r_ct.status_code in (200, 201)
            if txt_accepted:
                served = (
                    _extract_served_urls(str(getattr(r_ct, "url", "") or fr.url), r_ct.text or "")
                    or _extract_served_urls(fr.url, fr.resp_body or "")
                )
                out.append(_upload_finding(
                    ci,
                    fid="file_upload_ct_mismatch_accepted",
                    title=f"Upload accepted benign .txt file disguised as image/png ({ep})",
                    severity=Severity.MEDIUM.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    param=field_name,
                    classification="Weak Content-Type / Extension Validation",
                    methodology="active_benign_ct_mismatch_probe",
                    reproduction_steps=f"POST benign ar7k9z_check.txt with Content-Type: image/png to {ep}.",
                    remediation="Validate extension allowlists server-side alongside full content/magic-byte decoding.",
                    extra={
                        "endpoint": ep,
                        "status": r_ct.status_code,
                        "filename": "ar7k9z_check.txt",
                        "claimed_ct": "image/png",
                        "served_urls": served[:2],
                    },
                    notes="Server accepted non-image plain text with Content-Type: image/png — extension or content verification is weak or missing.",
                ))
                _check_live_served_headers(ci, client, served, ep, seen, out, tag="ct_mismatch")

            # 2b) Magic-byte & image re-encoding probe
            r_raw_png = _post_upload(
                client, fr, field_name=field_name, filename="ar7k9z_rawtext.png",
                part_ct="image/png", data=_BENIGN_TEXT, reason="file_upload:benign_raw_png",
            )
            if r_raw_png is not None and r_raw_png.status_code in (200, 201):
                out.append(_upload_finding(
                    ci,
                    fid="file_upload_no_magic_bytes",
                    title=f"Image upload accepted plain text as .png without magic-byte verification ({ep})",
                    severity=Severity.MEDIUM.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    param=field_name,
                    classification="Missing Magic-Byte / Image Decode Verification",
                    methodology="active_benign_non_image_bytes_probe",
                    false_positive_assessment="Verified with non-PNG plain text body labeled as ar7k9z_rawtext.png (image/png).",
                    reproduction_steps=f"POST non-PNG plain text as ar7k9z_rawtext.png to {ep}.",
                    remediation="Parse and re-encode uploaded images via Pillow/libvips rather than checking filenames or MIME headers.",
                    extra={"endpoint": ep, "status": r_raw_png.status_code, "filename": "ar7k9z_rawtext.png"},
                    notes="Server accepted non-image plain text bytes under a .png filename without image decoding.",
                ))
            elif r_raw_png is not None and r_raw_png.status_code in (400, 403, 415, 422):
                # Server rejected raw text .png; test if it only inspects leading PNG magic bytes without re-encoding
                r_poly = _post_upload(
                    client, fr, field_name=field_name, filename="ar7k9z_poly.png",
                    part_ct="image/png", data=_BENIGN_PNG_POLY, reason="file_upload:benign_png_poly",
                )
                if r_poly is not None and r_poly.status_code in (200, 201) and hasattr(client, "get"):
                    poly_urls = _extract_served_urls(str(getattr(r_poly, "url", "") or fr.url), r_poly.text or "")
                    if poly_urls:
                        try:
                            r_fetch = client.get(poly_urls[0], reason="file_upload:verify_reencode")
                        except Exception:
                            r_fetch = None
                        if r_fetch is not None and r_fetch.status_code == 200:
                            body_bytes = getattr(r_fetch, "content", None)
                            if body_bytes is None:
                                body_bytes = (getattr(r_fetch, "text", "") or "").encode()
                        else:
                            body_bytes = b""
                        if b"janus-benign-polyglot-marker" in body_bytes:
                            out.append(_upload_finding(
                                ci,
                                fid="file_upload_magic_header_only_no_reencode",
                                title=f"Image upload verifies leading magic bytes without re-encoding ({ep})",
                                severity=Severity.MEDIUM.value,
                                confidence=Confidence.HIGH.value,
                                endpoint=ep,
                                param=field_name,
                                classification="Header-Only Magic-Byte Check (No Re-encoding)",
                                methodology="active_benign_png_polyglot_reencode_check",
                                reproduction_steps=f"Upload inert PNG header + trailing ASCII marker as ar7k9z_poly.png to {ep} and fetch served file.",
                                remediation="Decode and re-encode uploaded images to new raster buffers so trailing polyglot bytes are stripped.",
                                extra={"endpoint": ep, "served_url": poly_urls[0]},
                                notes="Trailing marker bytes survived round-trip storage intact without image re-encoding.",
                            ))

            # 2c) Double-extension / substring bypass probe when .txt was rejected
            if not txt_accepted:
                r_dbl = _post_upload(
                    client, fr, field_name=field_name, filename="ar7k9z_benign.png.txt",
                    part_ct="image/png", data=_BENIGN_TEXT, reason="file_upload:benign_double_ext",
                )
                if r_dbl is not None and r_dbl.status_code in (200, 201):
                    out.append(_upload_finding(
                        ci,
                        fid="file_upload_double_ext_accepted",
                        title=f"Upload rejected .txt yet accepted double-extension '.png.txt' ({ep})",
                        severity=Severity.HIGH.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        param=field_name,
                        classification="Double-Extension Filter Bypass",
                        methodology="active_differential_double_ext_probe",
                        false_positive_assessment="Control ar7k9z_check.txt was rejected while ar7k9z_benign.png.txt succeeded.",
                        reproduction_steps=f"Compare rejection of ar7k9z_check.txt against acceptance of ar7k9z_benign.png.txt on {ep}.",
                        remediation="Extract only the final lowercased extension suffix cleanly and reject multiple or unrecognized extensions.",
                        extra={"endpoint": ep, "filename": "ar7k9z_benign.png.txt", "status": r_dbl.status_code},
                        notes="Server appears to match allowed extension substring/first-dot instead of enforcing strict terminal extension.",
                    ))

            # 2d) Benign inert SVG upload + live serving-header check + benign SVG XML entity check
            r_svg = _post_upload(
                client, fr, field_name=field_name, filename="ar7k9z_inert.svg",
                part_ct="image/svg+xml", data=_INERT_SVG, reason="file_upload:benign_inert_svg",
            )
            if r_svg is not None and r_svg.status_code in (200, 201):
                svg_urls = _extract_served_urls(str(getattr(r_svg, "url", "") or fr.url), r_svg.text or "")
                before_count = len(out)
                _check_live_served_headers(ci, client, svg_urls, ep, seen, out, tag="svg")
                if len(out) == before_count:
                    out.append(_upload_finding(
                        ci,
                        fid="file_upload_svg_accepted",
                        title=f"Upload endpoint accepts SVG image uploads ({ep})",
                        severity=Severity.MEDIUM.value,
                        confidence=Confidence.MEDIUM.value,
                        endpoint=ep,
                        param=field_name,
                        classification="SVG Upload Permitted",
                        methodology="active_benign_inert_svg_probe",
                        reproduction_steps=f"Upload script-free inert rectangle SVG (ar7k9z_inert.svg) to {ep}.",
                        remediation="Block SVG uploads or serve them from an isolated sandbox origin with Content-Disposition: attachment and CSP sandbox.",
                        extra={"endpoint": ep, "status": r_svg.status_code, "served_urls": svg_urls[:2]},
                        notes="SVG files are XML documents capable of active rendering if served inline without isolation.",
                    ))

                # 2d-ii) Benign internal XML entity check via SVG (zero external/file access)
                r_ent = _post_upload(
                    client, fr, field_name=field_name, filename="ar7k9z_entity.svg",
                    part_ct="image/svg+xml", data=_BENIGN_ENTITY_SVG, reason="file_upload:benign_svg_entity",
                )
                if r_ent is not None and r_ent.status_code in (200, 201):
                    ent_bodies = [r_ent.text or ""]
                    ent_urls = _extract_served_urls(str(getattr(r_ent, "url", "") or fr.url), r_ent.text or "")
                    if ent_urls and hasattr(client, "get"):
                        try:
                            rg_ent = client.get(ent_urls[0], reason="file_upload:verify_svg_entity")
                            if rg_ent is not None and rg_ent.status_code == 200:
                                ent_bodies.append(rg_ent.text or "")
                        except Exception:
                            pass
                    if any("ar7k9z_svg_xxe_ok" in b and "&ar_svg_e;" not in b for b in ent_bodies):
                        out.append(_upload_finding(
                            ci,
                            fid="file_upload_svg_xxe_entity_expansion",
                            title=f"Uploaded SVG triggered server-side XML DTD entity expansion ({ep})",
                            severity=Severity.CRITICAL.value,
                            confidence=Confidence.HIGH.value,
                            endpoint=ep,
                            param=field_name,
                            classification="Upload SVG/XML XXE (DTD Entity Processing Enabled)",
                            methodology="active_benign_svg_inline_entity_expansion",
                            reproduction_steps=f"Upload benign inline-entity SVG ar7k9z_entity.svg to {ep} and check rendered output for expanded 'ar7k9z_svg_xxe_ok'.",
                            remediation="Disable DTD and external entity resolution in server-side SVG/XML rasterizers and parsers.",
                            extra={"endpoint": ep, "status": r_ent.status_code},
                            notes="Server-side XML processor expanded an inline <!ENTITY> inside an uploaded SVG file.",
                        ))

            # 2e) Path-traversal filename canonicalization probe
            r_trav = _post_upload(
                client, fr, field_name=field_name, filename="ar7k9z_sub/../ar7k9z_norm.txt",
                part_ct="text/plain", data=_BENIGN_TEXT, reason="file_upload:benign_traversal_name",
            )
            if r_trav is not None and r_trav.status_code in (200, 201):
                trav_body = r_trav.text or ""
                if ".." in trav_body or "ar7k9z_sub" in trav_body:
                    out.append(_upload_finding(
                        ci,
                        fid="file_upload_traversal_filename",
                        title=f"Upload accepted and echoed unnormalized path-traversal filename ({ep})",
                        severity=Severity.HIGH.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        param=field_name,
                        classification="Filename Path Traversal Surface",
                        methodology="active_benign_filename_canonicalization_probe",
                        reproduction_steps=f"Upload benign ar7k9z_sub/../ar7k9z_norm.txt to {ep} and check whether '..' or subpath survives in response.",
                        remediation="Discard client filenames completely and write to randomized server-generated UUID paths.",
                        extra={"endpoint": ep, "status": r_trav.status_code, "filename": "ar7k9z_sub/../ar7k9z_norm.txt"},
                        notes="Server retained unnormalized traversal segments from client-supplied filename.",
                    ))

            # 2f) Benign Zip Slip archive traversal check
            r_zip = _post_upload(
                client, fr, field_name=field_name, filename="ar7k9z_archive.zip",
                part_ct="application/zip", data=_build_benign_zip_slip_bytes(),
                reason="file_upload:benign_zip_slip",
            )
            if r_zip is not None and r_zip.status_code in (200, 201):
                zb = r_zip.text or ""
                if "ar7k9z_zip_sub" in zb or "../ar7k9z_zip_norm" in zb or "..\\ar7k9z_zip_norm" in zb:
                    out.append(_upload_finding(
                        ci,
                        fid="file_upload_zip_slip_surface",
                        title=f"Archive upload echoed/processed unnormalized Zip Slip entry path ({ep})",
                        severity=Severity.HIGH.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        param=field_name,
                        classification="Zip Slip Archive Path Traversal",
                        methodology="active_benign_inmemory_zip_traversal_probe",
                        reproduction_steps=f"Upload benign ar7k9z_archive.zip containing 'ar7k9z_zip_sub/../ar7k9z_zip_norm.txt' to {ep}.",
                        remediation="Canonicalize each archive member destination path via os.path.realpath and verify it starts within the extraction directory before writing.",
                        extra={"endpoint": ep, "status": r_zip.status_code, "zip_entry": "ar7k9z_zip_sub/../ar7k9z_zip_norm.txt"},
                        notes="Archive handler preserved unnormalized '..' entry segments during extraction.",
                    ))

        # 3) Active CSV formula injection check on captured CSV export GET endpoints with query params
        if hasattr(client, "get"):
            for fr in collect_flows(ci):
                ep = (fr.path or "").split("?", 1)[0]
                if fr.method.upper() != "GET" or not _CSV_EXPORT_PATH_RE.search(ep) or f"csv_act:{ep}" in seen:
                    continue
                p = urlparse(fr.url or "")
                q_params = parse_qsl(p.query, keep_blank_values=True)
                if not q_params:
                    continue
                seen.add(f"csv_act:{ep}")
                hdrs = clean_req_headers(fr.req_headers)
                k0 = q_params[0][0]
                mut = [(pk, "=ar7k9z_calc" if i == 0 else pv) for i, (pk, pv) in enumerate(q_params)]
                test_u = urlunparse(p._replace(query=urlencode(mut)))
                try:
                    rcsv = client.get(test_u, headers=hdrs, reason="file_upload:csv_formula_probe")
                except Exception:
                    rcsv = None
                if rcsv is not None and rcsv.status_code == 200:
                    ct_csv = hdr_map(dict(getattr(rcsv, "headers", {}) or {})).get("content-type", "").lower()
                    body_csv = rcsv.text or ""
                    if ("csv" in ct_csv or "," in body_csv) and "=ar7k9z_calc" in body_csv and "'=ar7k9z_calc" not in body_csv:
                        out.append(_upload_finding(
                            ci,
                            fid="csv_formula_injection_confirmed",
                            title=f"CSV export echoed unescaped '=...' formula cell via `{k0}` ({ep})",
                            severity=Severity.MEDIUM.value,
                            confidence=Confidence.HIGH.value,
                            endpoint=ep,
                            param=k0,
                            classification="Confirmed CSV / Formula Injection",
                            methodology="active_csv_formula_reflection_probe",
                            extra={"endpoint": ep, "param": k0, "status": rcsv.status_code},
                            poc=test_u,
                            notes="Spreadsheet export reflected leading '=' character without escaping or apostrophe prefixing.",
                        ))
    finally:
        client.close()
    return out


def run(ci: CheckInput) -> list[Finding]:
    if ci.signature.get("detector_fn") == "active":
        return run_active(ci)
    return run_passive(ci)
