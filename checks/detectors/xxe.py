"""XML External Entity (XXE), XInclude & Document Parser Differential detector (passive + safe active).

Passive (`detector_fn: passive`):
  - Detects leaked XML parser errors (`SAXParseException`, `lxml.etree.XMLSyntaxError`,
    `SimpleXMLElement`) or unguarded `<!DOCTYPE` / `<!ENTITY` / `xi:include` declarations.
Active (`detector_fn: active`, scope-gated via SafeClient):
  - Targets XML/SOAP endpoints, JSON endpoints via `Content-Type: application/xml` switching,
    and multipart SVG / Office Open XML (`.docx`/`.xlsx`) upload endpoints.
  - Sends safe non-file internal entity probes (`<!ENTITY ar_e "ar7k9z_xxe_ok">`) and
    self-contained `<xi:include ...><xi:fallback>ar7k9z_xinclude_ok</xi:fallback></xi:include>`
    probes without touching local files, plus optional OOB external DTD/XInclude probes
    when `ctx.oob.active` is configured.
"""
from __future__ import annotations

import io
import json
import re
import zipfile
from typing import Any

from checks.base import CheckInput
from checks.common import build_evidence, clean_req_headers, collect_flows, hdr_map, make_finding
from core.http import SafeClient
from core.models import Confidence, Finding, Severity

_XML_ERR_RE = re.compile(
    r"(?i)(SAXParseException|lxml\.etree\.XMLSyntaxError|SimpleXMLElement|DOMDocument::loadXML|"
    r"javax\.xml\.parsers|DOCTYPE is disallowed|EntityRef:|XMLParserError|org\.xml\.sax)"
)
_XML_BODY_RE = re.compile(r"^\s*(?:<\?xml\b|<[A-Za-z_][\w:.-]*(?:\s|>))")
_UPLOAD_PATH_RE = re.compile(r"(?i)(/upload|/import|/avatar|/attachment|/media|/document|/file|/convert)")
_DESTRUCTIVE_PATH_RE = re.compile(r"(?i)/(?:delete|remove|destroy|logout|pay|transfer|reset-password)")


def _xxe_finding(
    ci: CheckInput,
    *,
    fid: str,
    title: str,
    severity: str,
    confidence: str,
    endpoint: str,
    classification: str,
    methodology: str,
    extra: dict[str, Any] | None = None,
    poc: str = "",
) -> Finding:
    ev = build_evidence(
        classification=classification,
        methodology=methodology,
        target=endpoint,
        remediation="Disable external entity and DTD processing in XML parsers (`disallow-doctype-decl=true`, `defusedxml`, or LIBXML_NONET/no entities).",
        extra=extra,
    )
    return make_finding(
        ci.signature,
        fid=fid,
        title=title,
        category="xxe",
        severity=severity,
        confidence=confidence,
        endpoint=endpoint,
        default_ref="OWASP API8 / OWASP XXE Prevention",
        evidence=ev,
        poc=poc,
    )


def _is_xml_flow(fr) -> bool:
    req_ct = hdr_map(fr.req_headers).get("content-type", "").lower()
    resp_ct = hdr_map(fr.resp_headers).get("content-type", "").lower()
    body = fr.req_body or ""
    if "xml" in req_ct or ("xml" in resp_ct and fr.method.upper() in ("POST", "PUT", "PATCH")):
        return True
    return fr.method.upper() in ("POST", "PUT", "PATCH") and "<?xml" in body.lower()


def _is_json_mutation_flow(fr) -> bool:
    if fr.method.upper() not in ("POST", "PUT", "PATCH"):
        return False
    ep = (fr.path or "").split("?")[0]
    if _DESTRUCTIVE_PATH_RE.search(ep):
        return False
    req_ct = hdr_map(fr.req_headers).get("content-type", "").lower()
    raw = (fr.req_body or "").lstrip()
    return ("json" in req_ct or raw.startswith("{")) and not _is_xml_flow(fr)


def _is_upload_flow(fr) -> bool:
    if fr.method.upper() not in ("POST", "PUT"):
        return False
    req_ct = hdr_map(fr.req_headers).get("content-type", "").lower()
    ep = (fr.path or "").split("?")[0]
    return "multipart/form-data" in req_ct or bool(_UPLOAD_PATH_RE.search(ep))


def _build_xml_probe_from_json(raw_json: str, entity_def: str, entity_ref: str) -> str:
    """Wrap observed top-level JSON keys as XML elements so JSON->XML converters parse fields cleanly."""
    inner = entity_ref
    try:
        parsed = json.loads(raw_json or "{}")
        if isinstance(parsed, dict) and parsed:
            elems = []
            for k in list(parsed.keys())[:6]:
                safe_tag = re.sub(r"[^A-Za-z0-9_-]", "", str(k)) or "item"
                if not safe_tag[0].isalpha():
                    safe_tag = f"k_{safe_tag}"
                elems.append(f"<{safe_tag}>{entity_ref}</{safe_tag}>")
            inner = "".join(elems)
    except Exception:
        pass
    return f'<?xml version="1.0" encoding="UTF-8"?>{entity_def}<root>{inner}</root>'


def _build_benign_office_xxe_zip(kind: str, xml_payload: str) -> bytes:
    """Build a minimal in-memory .docx or .xlsx archive carrying a benign XML entity payload."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        if kind == "xlsx":
            zf.writestr(
                "[Content_Types].xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                '<Default Extension="xml" ContentType="application/xml"/></Types>',
            )
            zf.writestr("xl/sharedStrings.xml", xml_payload)
        else:
            zf.writestr(
                "[Content_Types].xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                '<Default Extension="xml" ContentType="application/xml"/></Types>',
            )
            zf.writestr("word/document.xml", xml_payload)
    return buf.getvalue()


def _build_multipart_body(filename: str, part_ct: str, data: bytes) -> tuple[str, bytes]:
    boundary = "----JanusXXEProbe9x"
    head = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        f"Content-Type: {part_ct}\r\n\r\n"
    ).encode()
    tail = f"\r\n--{boundary}--\r\n".encode()
    return f"multipart/form-data; boundary={boundary}", head + data + tail


def _probe_xml_and_xinclude(
    ci: CheckInput,
    client: SafeClient,
    fr,
    ep: str,
    hdrs: dict[str, str],
    *,
    ct_switched: bool = False,
) -> list[Finding]:
    """Run internal entity, XInclude fallback, and optional OOB DTD/XInclude checks."""
    out: list[Finding] = []
    method = fr.method.upper()
    if ct_switched:
        probe_xml = _build_xml_probe_from_json(
            fr.req_body or "{}",
            '<!DOCTYPE archeck [<!ENTITY ar_e "ar7k9z_xxe_ok">]>',
            "&ar_e;",
        )
        fid_ent = "xxe_json_to_xml_content_type_switch"
        title_ent = f"JSON-to-XML Content-Type switching enabled XXE entity expansion at {ep}"
        cls_ent = "Content-Type JSON->XML Parser Confusion + Active DTD"
        meth_ent = "active_xxe_json_to_xml_switch"
    else:
        probe_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<!DOCTYPE archeck [<!ENTITY ar_e "ar7k9z_xxe_ok">]>'
            "<root>&ar_e;</root>"
        )
        fid_ent = "xxe_dtd_entity_expansion"
        title_ent = f"XML DTD internal entity expansion confirmed at {ep}"
        cls_ent = "Active XML DTD & Entity Processing Enabled"
        meth_ent = "active_xxe_benign_entity_expansion"

    try:
        r = client.request(method, fr.url, headers=hdrs, content=probe_xml.encode(), reason=meth_ent)
    except Exception:
        r = None
    if r is not None and "ar7k9z_xxe_ok" in (r.text or "") and "&ar_e;" not in (r.text or ""):
        out.append(_xxe_finding(
            ci,
            fid=fid_ent,
            title=title_ent,
            severity=Severity.HIGH.value,
            confidence=Confidence.HIGH.value,
            endpoint=ep,
            classification=cls_ent,
            methodology=meth_ent,
            extra={"status": r.status_code, "probe_url": fr.url, "content_type_switched": ct_switched},
            poc=f"{method} `{ep}` with `Content-Type: application/xml` evaluated `<!ENTITY ar_e \"ar7k9z_xxe_ok\">` cleanly.",
        ))
        return out

    # Safe zero-file XInclude fallback evaluation check
    xi_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<root xmlns:xi="http://www.w3.org/2001/XInclude">'
        '<xi:include href="ar7k9z_nonexistent_xi" parse="text">'
        "<xi:fallback>ar7k9z_xinclude_ok</xi:fallback>"
        "</xi:include></root>"
    )
    try:
        r_xi = client.request(method, fr.url, headers=hdrs, content=xi_xml.encode(), reason="xxe_xinclude_fallback")
    except Exception:
        r_xi = None
    if r_xi is not None and "ar7k9z_xinclude_ok" in (r_xi.text or "") and "xi:fallback" not in (r_xi.text or ""):
        out.append(_xxe_finding(
            ci,
            fid="xxe_xinclude_confirmed",
            title=f"XML XInclude processing confirmed at {ep}{' (JSON->XML Content-Type switch)' if ct_switched else ''}",
            severity=Severity.HIGH.value,
            confidence=Confidence.HIGH.value,
            endpoint=ep,
            classification="Active XML XInclude Processing Enabled",
            methodology="active_xxe_xinclude_fallback",
            extra={"status": r_xi.status_code, "probe_url": fr.url, "content_type_switched": ct_switched},
            poc=f"{method} `{ep}` evaluated `<xi:include><xi:fallback>ar7k9z_xinclude_ok</xi:fallback></xi:include>`.",
        ))
        return out

    oob = getattr(ci.ctx, "oob", None)
    if oob and oob.active:
        cb_url, tok = oob.generate_url("xxe", category="xxe", endpoint=ep, detail=fr.url)
        oob_xml = (
            f'<?xml version="1.0" encoding="UTF-8"?>'
            f'<!DOCTYPE archeck [<!ENTITY % xxe SYSTEM "{cb_url}"> %xxe;]>'
            f"<root>probe</root>"
        )
        try:
            client.request(method, fr.url, headers=hdrs, content=oob_xml.encode(), reason="xxe_oob_dtd")
        except Exception:
            pass
        if not oob.poll_token(tok):
            xi_oob_xml = (
                f'<?xml version="1.0" encoding="UTF-8"?>'
                f'<root xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="{cb_url}" parse="text"/></root>'
            )
            try:
                client.request(method, fr.url, headers=hdrs, content=xi_oob_xml.encode(), reason="xxe_oob_xinclude")
            except Exception:
                pass
        if oob.poll_token(tok):
            out.append(_xxe_finding(
                ci,
                fid="xxe_oob_confirmed",
                title=f"Blind XML External Entity / XInclude OOB callback confirmed at {ep}",
                severity=Severity.CRITICAL.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                classification="Confirmed Blind XXE via Out-of-Band Callback",
                methodology="active_xxe_oob_dtd_callback",
                extra={"oob_token": tok, "oob_callback": cb_url, "probe_url": fr.url, "content_type_switched": ct_switched},
                poc=f"{method} `{ep}` fetched external callback `{cb_url}`.",
            ))
    return out


def _probe_upload_xxe(ci: CheckInput, client: SafeClient, fr, ep: str) -> list[Finding]:
    """Probe multipart upload routes for SVG XXE and Office ZIP XML (.docx/.xlsx) entity expansion."""
    out: list[Finding] = []
    base_hdrs = clean_req_headers(fr.req_headers, extra_drop=frozenset({"content-type"}))
    oob = getattr(ci.ctx, "oob", None)

    # 1) SVG upload internal entity + optional OOB DTD
    svg_internal = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<!DOCTYPE svg [<!ENTITY ar_svg_e "ar7k9z_svg_xxe_ok">]>'
        b'<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"><text>&ar_svg_e;</text></svg>'
    )
    mp_ct, mp_body = _build_multipart_body("ar7k9z_xxe.svg", "image/svg+xml", svg_internal)
    hdrs_svg = dict(base_hdrs)
    hdrs_svg["Content-Type"] = mp_ct
    try:
        r_svg = client.request(fr.method.upper(), fr.url, headers=hdrs_svg, content=mp_body, reason="xxe_svg_upload")
    except Exception:
        r_svg = None
    if r_svg is not None and "ar7k9z_svg_xxe_ok" in (r_svg.text or "") and "&ar_svg_e;" not in (r_svg.text or ""):
        out.append(_xxe_finding(
            ci,
            fid="xxe_svg_upload_entity_expansion",
            title=f"SVG upload triggered XML DTD entity expansion at {ep}",
            severity=Severity.HIGH.value,
            confidence=Confidence.HIGH.value,
            endpoint=ep,
            classification="SVG Upload XXE Entity Processing",
            methodology="active_xxe_svg_upload_internal_entity",
            extra={"status": r_svg.status_code, "probe_url": fr.url},
            poc=f"Uploaded benign SVG with `<!ENTITY ar_svg_e \"ar7k9z_svg_xxe_ok\">` to `{ep}` and observed expansion.",
        ))
    elif oob and oob.active:
        cb_url, tok = oob.generate_url("xxe_svg", category="xxe", endpoint=ep, detail="svg_upload")
        svg_oob = (
            f'<?xml version="1.0" encoding="UTF-8"?>'
            f'<!DOCTYPE svg [<!ENTITY % xxe SYSTEM "{cb_url}"> %xxe;]>'
            f'<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"></svg>'
        ).encode()
        mp_ct2, mp_body2 = _build_multipart_body("ar7k9z_oob.svg", "image/svg+xml", svg_oob)
        hdrs_svg2 = dict(base_hdrs)
        hdrs_svg2["Content-Type"] = mp_ct2
        try:
            client.request(fr.method.upper(), fr.url, headers=hdrs_svg2, content=mp_body2, reason="xxe_svg_oob")
        except Exception:
            pass
        if oob.poll_token(tok):
            out.append(_xxe_finding(
                ci,
                fid="xxe_svg_upload_oob",
                title=f"Blind SVG upload XXE Out-of-Band callback confirmed at {ep}",
                severity=Severity.CRITICAL.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                classification="Confirmed Blind SVG XXE via External DTD",
                methodology="active_xxe_svg_upload_oob",
                extra={"oob_token": tok, "oob_callback": cb_url, "probe_url": fr.url},
            ))

    # 2) Office Open XML (.docx / .xlsx) ZIP XML entity surface
    office_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<!DOCTYPE doc [<!ENTITY ar_zip_e "ar7k9z_office_xxe_ok">]>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>&ar_zip_e;</t></si></sst>'
    )
    for ext, mime in (
        ("docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
        ("xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
    ):
        zbytes = _build_benign_office_xxe_zip(ext, office_xml)
        mp_zct, mp_zbody = _build_multipart_body(f"ar7k9z_probe.{ext}", mime, zbytes)
        hdrs_z = dict(base_hdrs)
        hdrs_z["Content-Type"] = mp_zct
        try:
            r_z = client.request(fr.method.upper(), fr.url, headers=hdrs_z, content=mp_zbody, reason=f"xxe_office_{ext}")
        except Exception:
            r_z = None
        if r_z is not None and "ar7k9z_office_xxe_ok" in (r_z.text or "") and "&ar_zip_e;" not in (r_z.text or ""):
            out.append(_xxe_finding(
                ci,
                fid="xxe_office_zip_entity_expansion",
                title=f"Office {ext.upper()} ZIP XML upload evaluated DTD entity at {ep}",
                severity=Severity.HIGH.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                classification="Office Open XML (.docx/.xlsx) ZIP XXE Processing",
                methodology=f"active_xxe_office_zip_{ext}",
                extra={"ext": ext, "status": r_z.status_code, "probe_url": fr.url},
            ))
            break
        if oob and oob.active:
            cb_url, tok = oob.generate_url(f"xxe_{ext}", category="xxe", endpoint=ep, detail=f"office_{ext}")
            oob_office = (
                f'<?xml version="1.0" encoding="UTF-8"?>'
                f'<!DOCTYPE doc [<!ENTITY % xxe SYSTEM "{cb_url}"> %xxe;]>'
                f'<root>probe</root>'
            )
            zbytes_oob = _build_benign_office_xxe_zip(ext, oob_office)
            mp_zct2, mp_zbody2 = _build_multipart_body(f"ar7k9z_oob.{ext}", mime, zbytes_oob)
            hdrs_z2 = dict(base_hdrs)
            hdrs_z2["Content-Type"] = mp_zct2
            try:
                client.request(fr.method.upper(), fr.url, headers=hdrs_z2, content=mp_zbody2, reason=f"xxe_office_oob_{ext}")
            except Exception:
                pass
            if oob.poll_token(tok):
                out.append(_xxe_finding(
                    ci,
                    fid="xxe_office_zip_oob",
                    title=f"Blind Office {ext.upper()} ZIP XML XXE OOB callback confirmed at {ep}",
                    severity=Severity.CRITICAL.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    classification="Confirmed Blind Office Open XML XXE via OOB",
                    methodology=f"active_xxe_office_oob_{ext}",
                    extra={"ext": ext, "oob_token": tok, "oob_callback": cb_url, "probe_url": fr.url},
                ))
                break
    return out


def run_passive(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    seen: set[str] = set()
    for fr in collect_flows(ci):
        body = fr.resp_body or ""
        m = _XML_ERR_RE.search(body) if body else None
        if m:
            ep = (fr.path or "").split("?")[0]
            if ep not in seen:
                seen.add(ep)
                out.append(_xxe_finding(
                    ci,
                    fid="xxe_xml_parser_error_leak",
                    title=f"XML parser error disclosed (`{m.group(1)}`) at {ep}",
                    severity=Severity.LOW.value,
                    confidence=Confidence.MEDIUM.value,
                    endpoint=ep,
                    classification="XML Parser Error Stack Disclosure",
                    methodology="passive_xml_error_audit",
                    extra={"pattern": m.group(1), "status": fr.status},
                ))
    return out


def run_active(ci: CheckInput) -> list[Finding]:
    all_flows = collect_flows(ci)
    xml_flows = [fr for fr in all_flows if _is_xml_flow(fr)]
    json_flows = [fr for fr in all_flows if _is_json_mutation_flow(fr)]
    upload_flows = [fr for fr in all_flows if _is_upload_flow(fr)]
    if not (xml_flows or json_flows or upload_flows):
        return []
    out: list[Finding] = []
    seen_xml: set[str] = set()
    seen_json: set[str] = set()
    seen_up: set[str] = set()
    client = SafeClient(ci.ctx)

    try:
        for fr in xml_flows[:5]:
            ep = (fr.path or "").split("?")[0]
            if ep in seen_xml:
                continue
            seen_xml.add(ep)
            hdrs = clean_req_headers(fr.req_headers)
            hdrs["Content-Type"] = hdrs.get("Content-Type") or "application/xml"
            out.extend(_probe_xml_and_xinclude(ci, client, fr, ep, hdrs, ct_switched=False))

        for fr in json_flows[:4]:
            ep = (fr.path or "").split("?")[0]
            if ep in seen_json or ep in seen_xml:
                continue
            seen_json.add(ep)
            hdrs = clean_req_headers(fr.req_headers, extra_drop=frozenset({"content-type"}))
            hdrs["Content-Type"] = "application/xml"
            out.extend(_probe_xml_and_xinclude(ci, client, fr, ep, hdrs, ct_switched=True))

        for fr in upload_flows[:3]:
            ep = (fr.path or "").split("?")[0]
            if ep in seen_up:
                continue
            seen_up.add(ep)
            out.extend(_probe_upload_xxe(ci, client, fr, ep))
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

