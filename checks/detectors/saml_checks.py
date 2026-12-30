"""SAML 2.0 SSO vulnerability & parser-differential detector (passive + active).

Passive:
  - Decodes HTTP-POST (base64) and HTTP-Redirect (raw-DEFLATE + base64) SAML messages
  - Validates XML Signature scope (unsigned Assertion vs signed Response), weak SHA-1
    SignatureMethod/DigestMethod, duplicate Assertion elements (XSW), <NameID> XML comment
    injection, DOCTYPE/ENTITY XXE surfaces, missing Conditions/Recipient/Audience/NotOnOrAfter,
    and risky RelayState URLs.
Active (`detector_fn: active`):
  - Negative-controlled XML signature stripping, corrupted SignatureValue acceptance,
    and cloned unsigned-Assertion XSW probing.
"""
from __future__ import annotations

import base64
import re
import xml.etree.ElementTree as ET
import zlib
from urllib.parse import parse_qsl, urlencode, unquote, urlparse

from checks.base import CheckInput
from checks.common import (
    build_evidence,
    clean_req_headers,
    collect_flows,
    hdr_map,
    make_finding,
    responses_near_identical,
)
from core.http import SafeClient
from core.models import Confidence, Finding, Severity
from engine.diff import _is_error_body

_SAML_PARAM_RE = re.compile(r"(?:^|&)(SAMLResponse|SAMLRequest)=([^&]+)")
_NAMEID_RAW_RE = re.compile(r"(?is)<(?:[a-z0-9_-]+:)?NameID\b[^>]*>(.*?)</(?:[a-z0-9_-]+:)?NameID>")
_SIG_BLOCK_RE = re.compile(r"(?is)<(?:[a-z0-9_-]+:)?Signature\b[^>]*>.*?</(?:[a-z0-9_-]+:)?Signature>")
_SIGVAL_RE = re.compile(r"(?is)(<(?:[a-z0-9_-]+:)?SignatureValue\b[^>]*>)([^<]+)(</(?:[a-z0-9_-]+:)?SignatureValue>)")
_ASSERTION_BLOCK_RE = re.compile(r"(?is)<(?:([a-z0-9_-]+):)?Assertion\b[^>]*>.*?</(?:\1:)?Assertion>")
_DOCTYPE_RE = re.compile(r"(?is)<!(?:DOCTYPE|ENTITY)\b")


def _f(sig, fid: str, title: str, sev: str, conf: str, ev: dict, ep: str, poc: str = "", notes: str = "") -> Finding:
    return make_finding(
        sig,
        fid=fid,
        title=title,
        category="saml",
        severity=sev,
        confidence=conf,
        endpoint=ep,
        default_ref="OWASP WSTG-ATHN-12 / SAML 2.0 Security",
        evidence=ev,
        poc=poc,
        notes=notes,
    )


def _decode_saml(raw_val: str, *, deflated: bool = False) -> str:
    try:
        cleaned = re.sub(r"[\r\n\t]", "", unquote(raw_val)).strip().replace(" ", "+")
        cleaned += "=" * (-len(cleaned) % 4)
        raw_bytes = base64.b64decode(cleaned)
        if deflated:
            try:
                return zlib.decompress(raw_bytes, -15).decode("utf-8", "replace")
            except Exception:
                pass
        txt = raw_bytes.decode("utf-8", "replace")
        if "<" not in txt:
            try:
                return zlib.decompress(raw_bytes, -15).decode("utf-8", "replace")
            except Exception:
                pass
        return txt
    except Exception:
        return ""


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _extract_saml_payloads(fr) -> list[tuple[str, str, str, str]]:
    """Return list of `(param_name, raw_b64, xml_text, binding)` tuples from body or query."""
    found: list[tuple[str, str, str, str]] = []
    body = fr.req_body or ""
    if body:
        for k, v in parse_qsl(body, keep_blank_values=True):
            if k in ("SAMLResponse", "SAMLRequest") and v:
                xml = _decode_saml(v, deflated=False)
                if xml and "<" in xml:
                    found.append((k, v, xml, "HTTP-POST"))
        if not found:
            m = _SAML_PARAM_RE.search(body)
            if m:
                xml = _decode_saml(m.group(2), deflated=False)
                if xml and "<" in xml:
                    found.append((m.group(1), m.group(2), xml, "HTTP-POST"))

    parsed = urlparse(fr.url or "")
    if parsed.query:
        for k, v in parse_qsl(parsed.query, keep_blank_values=True):
            if k in ("SAMLResponse", "SAMLRequest") and v:
                xml = _decode_saml(v, deflated=True)
                if xml and "<" in xml:
                    found.append((k, v, xml, "HTTP-Redirect"))
    return found


def _inspect_xml_structure(xml: str) -> dict:
    info: dict = {
        "has_doctype": bool(_DOCTYPE_RE.search(xml)),
        "has_comment_in_nameid": False,
        "assertion_count": 0,
        "nameid_count": 0,
        "signature_count": 0,
        "response_signed": False,
        "assertion_signed": False,
        "signature_algs": [],
        "digest_algs": [],
        "has_not_on_or_after": "NotOnOrAfter" in xml,
        "has_recipient": "Recipient=" in xml,
        "has_audience": False,
        "has_in_response_to": "InResponseTo=" in xml,
    }
    for nm in _NAMEID_RAW_RE.findall(xml):
        if "<!--" in nm:
            info["has_comment_in_nameid"] = True

    if info["has_doctype"]:
        # Refuse to feed DTD/ENTITY xml into ElementTree; fall back to structural regex hints
        info["signature_count"] = len(_SIG_BLOCK_RE.findall(xml))
        return info

    try:
        root = ET.fromstring(xml)
    except Exception:
        info["signature_count"] = len(_SIG_BLOCK_RE.findall(xml))
        return info

    for elem in root.iter():
        lname = _local(elem.tag)
        if lname == "Assertion":
            info["assertion_count"] += 1
            for child in list(elem):
                if _local(child.tag) == "Signature":
                    info["assertion_signed"] = True
        elif lname == "NameID":
            info["nameid_count"] += 1
        elif lname == "Signature":
            info["signature_count"] += 1
        elif lname == "SignatureMethod":
            alg = elem.attrib.get("Algorithm", "")
            if alg:
                info["signature_algs"].append(alg)
        elif lname == "DigestMethod":
            alg = elem.attrib.get("Algorithm", "")
            if alg:
                info["digest_algs"].append(alg)
        elif lname == "Audience" and (elem.text or "").strip():
            info["has_audience"] = True
        elif lname == "Conditions":
            if elem.attrib.get("NotOnOrAfter"):
                info["has_not_on_or_after"] = True
        elif lname == "SubjectConfirmationData":
            if elem.attrib.get("Recipient"):
                info["has_recipient"] = True
            if elem.attrib.get("InResponseTo"):
                info["has_in_response_to"] = True

    for child in list(root):
        if _local(child.tag) == "Signature":
            info["response_signed"] = True
    return info


def run_passive(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    seen: set[str] = set()

    for fr in collect_flows(ci, include_b=True):
        payloads = _extract_saml_payloads(fr)
        if not payloads:
            continue
        ep = (fr.path or "").split("?", 1)[0]
        if ep in seen:
            continue
        seen.add(ep)

        param_name, _, xml, binding = payloads[0]
        if param_name == "SAMLRequest" and binding == "HTTP-Redirect":
            # SAMLRequest AuthnRequest isn't an assertion response; only inspect DOCTYPE/RelayState
            info = _inspect_xml_structure(xml)
            if info["has_doctype"]:
                ev = build_evidence(
                    classification="SAML XML DOCTYPE / ENTITY Surface",
                    methodology="passive_saml_xml_structure_inspection",
                    target=ep,
                    remediation="Disable DTD processing and external entities in XML parsers.",
                    extra={"endpoint": ep, "binding": binding, "param": param_name},
                )
                out.append(_f(
                    ci.signature, "saml_doctype_xxe_surface",
                    f"SAML {param_name} contains XML DOCTYPE/ENTITY declaration",
                    Severity.HIGH.value, Confidence.HIGH.value, ev, ep,
                    notes="DOCTYPE/ENTITY declarations inside SAML payloads expose XXE risk.",
                ))
            continue

        info = _inspect_xml_structure(xml)

        if info["has_doctype"]:
            ev = build_evidence(
                classification="SAML XML DOCTYPE / ENTITY Surface",
                methodology="passive_saml_xml_structure_inspection",
                target=ep,
                remediation="Disable external DTDs/entities strictly across SAML XML parsers.",
                extra={"endpoint": ep, "binding": binding},
            )
            out.append(_f(
                ci.signature, "saml_doctype_xxe_surface",
                "SAMLResponse contains XML DOCTYPE/ENTITY declaration (XXE risk)",
                Severity.HIGH.value, Confidence.HIGH.value, ev, ep,
                notes="SAML parser receives DOCTYPE/ENTITY syntax before signature validation.",
            ))

        if info["has_comment_in_nameid"]:
            ev = build_evidence(
                classification="SAML NameID XML Comment Injection Differential",
                methodology="passive_saml_nameid_comment_inspection",
                target=ep,
                remediation="Use canonicalized single-text extraction cleanly stripping/rejecting comments inside NameID.",
                extra={"endpoint": ep},
            )
            out.append(_f(
                ci.signature, "saml_comment_injection",
                "SAML <NameID> contains embedded XML comment (parser differential risk)",
                Severity.HIGH.value, Confidence.HIGH.value, ev, ep,
                notes="Embedded XML comments inside NameID cause signing vs verification identity mismatches.",
            ))

        if info["assertion_count"] > 1 or info["nameid_count"] > 1:
            ev = build_evidence(
                classification="SAML Multiple Assertion / NameID Parser Confusion",
                methodology="passive_saml_assertion_cardinality_check",
                target=ep,
                remediation="Reject any SAMLResponse containing more than one Assertion or NameID element.",
                extra={"endpoint": ep, "assertion_count": info["assertion_count"], "nameid_count": info["nameid_count"]},
            )
            out.append(_f(
                ci.signature, "saml_multi_assertion_xsw",
                f"SAMLResponse contains multiple Assertion/NameID elements ({info['assertion_count']}/{info['nameid_count']})",
                Severity.CRITICAL.value, Confidence.HIGH.value, ev, ep,
                notes="Multiple assertions indicate active XSW payloads or dangerously permissive multi-assertion parsing.",
            ))

        if info["signature_count"] == 0 and "Signature" not in xml:
            ev = build_evidence(
                classification="Unsigned SAML Assertion / Response",
                methodology="passive_saml_signature_presence_check",
                target=ep,
                remediation="Require valid XML DSig wrapping every SAML Assertion with strict trusted IdP certificate pinning.",
                extra={"endpoint": ep, "binding": binding},
            )
            out.append(_f(
                ci.signature, "saml_unsigned",
                "SAMLResponse lacks XML <Signature>",
                Severity.CRITICAL.value, Confidence.HIGH.value, ev, ep,
                notes="Unsigned SAML assertions can be forged arbitrarily.",
            ))
        else:
            weak_sha1 = [
                a for a in (info["signature_algs"] + info["digest_algs"])
                if a.lower().endswith(("sha1", "sha-1"))
            ]
            if weak_sha1:
                ev_w = build_evidence(
                    classification="Deprecated SHA-1 SAML Signature Algorithm",
                    methodology="passive_saml_xmldsig_algorithm_audit",
                    target=ep,
                    remediation="Upgrade SAML XML DSig SignatureMethod/DigestMethod to RSA-SHA256 / ECDSA-SHA256.",
                    extra={"endpoint": ep, "weak_algorithms": weak_sha1},
                )
                out.append(_f(
                    ci.signature, "saml_weak_signature_alg",
                    "SAML assertion uses deprecated SHA-1 XML signature/digest algorithm",
                    Severity.MEDIUM.value, Confidence.HIGH.value, ev_w, ep,
                    notes="SHA-1 XML signatures are deprecated and should be migrated to SHA-256+.",
                ))

            partial_sig = info["response_signed"] and not info["assertion_signed"] and info["assertion_count"] >= 1
            ev_s = build_evidence(
                classification="SAML SSO Assertion Surface",
                methodology="passive_saml_assertion_structure_audit",
                target=ep,
                remediation="Sign the <Assertion> directly, reject unsigned assertions, and enforce single Assertion cardinality.",
                extra={
                    "endpoint": ep,
                    "binding": binding,
                    "response_signed": info["response_signed"],
                    "assertion_signed": info["assertion_signed"],
                    "assertion_count": info["assertion_count"],
                    "signature_algs": info["signature_algs"],
                    "has_not_on_or_after": info["has_not_on_or_after"],
                    "has_recipient": info["has_recipient"],
                    "has_audience": info["has_audience"],
                },
            )
            out.append(_f(
                ci.signature, "saml_sso_surface",
                "SAML SSO response signs outer Response without Assertion signature (XSW surface)"
                if partial_sig
                else "SAML SSO assertion observed — test XSW, comment injection & stripping",
                Severity.LOW.value if partial_sig else Severity.INFO.value,
                Confidence.HIGH.value, ev_s, ep,
                poc="Test stripping <ds:Signature>, duplicating <saml:Assertion> (XSW), and NameID comment differential.",
                notes="SAML endpoints should be checked for XML signature wrapping and parser differentials.",
            ))

        if not info["has_not_on_or_after"] or not info["has_recipient"]:
            ev_c = build_evidence(
                classification="SAML Assertion Missing Replay/Recipient Constraints",
                methodology="passive_saml_conditions_validation",
                target=ep,
                remediation="Enforce strict NotBefore/NotOnOrAfter replay windows, Recipient ACS URL matching, AudienceRestriction, and assertion ID single-use cache.",
                extra={
                    "has_not_on_or_after": info["has_not_on_or_after"],
                    "has_recipient": info["has_recipient"],
                    "has_audience": info["has_audience"],
                    "has_in_response_to": info["has_in_response_to"],
                },
            )
            out.append(_f(
                ci.signature, "saml_missing_conditions",
                "SAML assertion missing NotOnOrAfter or Recipient binding",
                Severity.MEDIUM.value, Confidence.MEDIUM.value, ev_c, ep,
                notes="Missing time/recipient constraints increase cross-SP assertion replay risk.",
            ))

        # Check RelayState for open-redirect / javascript URL risk
        if fr.req_body:
            for k, v in parse_qsl(fr.req_body, keep_blank_values=True):
                if k == "RelayState" and re.match(r"(?i)^(https?://|//|javascript:)", v or ""):
                    ev_r = build_evidence(
                        classification="SAML RelayState URL Redirect Surface",
                        methodology="passive_saml_relaystate_check",
                        target=ep,
                        param="RelayState",
                        remediation="Allowlist relative paths or strictly validate RelayState destination URLs against SP origin.",
                        extra={"endpoint": ep, "relay_state": v[:120]},
                    )
                    out.append(_f(
                        ci.signature, "saml_relaystate_url_risk",
                        "SAML RelayState carries external/absolute redirect URL",
                        Severity.LOW.value, Confidence.MEDIUM.value, ev_r, ep,
                        notes="Unvalidated RelayState URLs frequently cause open redirects or DOM XSS post-SSO.",
                    ))
                    break
    return out


def _post_saml(client, fr, new_xml: str, reason: str):
    hdrs = clean_req_headers(fr.req_headers)
    b64 = base64.b64encode(new_xml.encode("utf-8")).decode()
    pairs = [(k, b64 if k == "SAMLResponse" else v) for k, v in parse_qsl(fr.req_body or "", keep_blank_values=True)]
    if not any(k == "SAMLResponse" for k, _ in pairs):
        pairs.append(("SAMLResponse", b64))
    body = urlencode(pairs).encode()
    if hasattr(client, "post"):
        return client.post(fr.url, headers=hdrs, content=body, reason=reason)
    return client.request("POST", fr.url, headers=hdrs, content=body, reason=reason)


def run_active(ci: CheckInput) -> list[Finding]:
    """ACTIVE: Negative-controlled signature stripping, corrupted signature, and XSW probes."""
    out: list[Finding] = []
    client = SafeClient(ci.ctx)
    try:
        seen: set[str] = set()
        for fr in collect_flows(ci):
            if fr.method.upper() != "POST":
                continue
            payloads = _extract_saml_payloads(fr)
            if not payloads:
                continue
            param_name, _, xml, _ = payloads[0]
            if param_name != "SAMLResponse" or "Signature" not in xml:
                continue
            ep = (fr.path or "").split("?", 1)[0]
            if ep in seen:
                continue
            seen.add(ep)

            # Negative control: malformed XML must be rejected by ACS before trusting probes
            try:
                r_ctrl = _post_saml(client, fr, "<samlp:Response>invalid</samlp:Response>", "saml:ctrl_invalid")
            except Exception:
                r_ctrl = None

            # 1) Strip Signature block entirely
            stripped_xml = _SIG_BLOCK_RE.sub("", xml)
            if stripped_xml != xml:
                try:
                    r_strip = _post_saml(client, fr, stripped_xml, "saml:strip_sig")
                except Exception:
                    r_strip = None
                if (
                    r_strip is not None
                    and r_strip.status_code in (200, 302, 303)
                    and not _is_error_body(r_strip.text or "")
                    and not responses_near_identical(r_strip, r_ctrl)
                ):
                    ev = build_evidence(
                        classification="SAML Signature Stripping Accepted",
                        methodology="active_saml_signature_strip_with_invalid_xml_control",
                        target=ep,
                        remediation="Require a verified cryptographic XML signature on every SAMLResponse/Assertion and fail closed when absent.",
                        extra={
                            "endpoint": ep,
                            "strip_status": r_strip.status_code,
                            "control_status": r_ctrl.status_code if r_ctrl else None,
                        },
                    )
                    out.append(_f(
                        ci.signature, "saml_signature_strip_accepted",
                        f"SAML ACS accepted assertion after <Signature> block stripped ({ep})",
                        Severity.CRITICAL.value, Confidence.HIGH.value, ev, ep,
                        poc=f"Remove <ds:Signature> from SAMLResponse and POST to {ep}; returned HTTP {r_strip.status_code}.",
                        notes="Server processed an unsigned modified SAML assertion when XML Signature element was removed.",
                    ))
                    continue

            # 2) Corrupt SignatureValue bytes while preserving Signature structure
            def _corrupt_sigval(m):
                val = m.group(2).strip()
                flipped = ("B" if val[:1] != "B" else "C") + val[1:]
                return f"{m.group(1)}{flipped}{m.group(3)}"

            corrupt_xml = _SIGVAL_RE.sub(_corrupt_sigval, xml, count=1)
            sig_corrupted_accepted = False
            if corrupt_xml != xml:
                try:
                    r_cor = _post_saml(client, fr, corrupt_xml, "saml:corrupt_sigval")
                except Exception:
                    r_cor = None
                if (
                    r_cor is not None
                    and r_cor.status_code in (200, 302, 303)
                    and not _is_error_body(r_cor.text or "")
                    and not responses_near_identical(r_cor, r_ctrl)
                ):
                    sig_corrupted_accepted = True
                    ev = build_evidence(
                        classification="SAML Invalid XML Signature Accepted",
                        methodology="active_saml_corrupted_signature_with_control",
                        target=ep,
                        remediation="Verify cryptographic XML DSig validity strictly against trusted IdP public certificate.",
                        extra={
                            "endpoint": ep,
                            "corrupt_status": r_cor.status_code,
                            "control_status": r_ctrl.status_code if r_ctrl else None,
                        },
                    )
                    out.append(_f(
                        ci.signature, "saml_signature_not_verified",
                        f"SAML ACS accepted corrupted SignatureValue without rejection ({ep})",
                        Severity.CRITICAL.value, Confidence.HIGH.value, ev, ep,
                        notes="Mutated XML SignatureValue did not fail ACS verification.",
                    ))

            # 3) XML Signature Wrapping (XSW) active probes when basic signature validation was active
            m_asrt = _ASSERTION_BLOCK_RE.search(xml)
            if not sig_corrupted_accepted and m_asrt:
                orig_assertion = m_asrt.group(0)
                unsigned_clone = _SIG_BLOCK_RE.sub("", orig_assertion)
                unsigned_clone = _NAMEID_RAW_RE.sub(
                    lambda nm: nm.group(0).replace(nm.group(1), "ar7k9z-xsw@invalid.example", 1) if nm.group(1) else nm.group(0),
                    unsigned_clone,
                    count=1,
                )
                xsw_variants: list[tuple[str, str]] = []
                # XSW-sibling: unsigned cloned Assertion inserted immediately BEFORE original signed Assertion
                xsw_variants.append(("xsw_sibling_prepend", xml[:m_asrt.start()] + unsigned_clone + xml[m_asrt.start():]))
                # XSW-extensions: tuck original signed Assertion inside <samlp:Extensions> while unsigned clone occupies top level
                if "</" in xml:
                    ext_wrapped = f"<samlp:Extensions>{orig_assertion}</samlp:Extensions>{unsigned_clone}"
                    xsw_variants.append(("xsw_extensions_wrap", xml[:m_asrt.start()] + ext_wrapped + xml[m_asrt.end():]))

                for xsw_name, xsw_xml in xsw_variants:
                    try:
                        r_xsw = _post_saml(client, fr, xsw_xml, f"saml:{xsw_name}")
                    except Exception:
                        r_xsw = None
                    if (
                        r_xsw is not None
                        and r_xsw.status_code in (200, 302, 303)
                        and not _is_error_body(r_xsw.text or "")
                        and not responses_near_identical(r_xsw, r_ctrl)
                    ):
                        ev_xsw = build_evidence(
                            classification=f"SAML XML Signature Wrapping Accepted ({xsw_name})",
                            methodology=f"active_saml_{xsw_name}_with_control",
                            target=ep,
                            remediation="Verify XML DSig Reference URI ID matches the exact single Assertion consumed, reject multiple Assertions, and validate against strict SAML XSD.",
                            extra={
                                "endpoint": ep,
                                "xsw_variant": xsw_name,
                                "status": r_xsw.status_code,
                                "control_status": r_ctrl.status_code if r_ctrl else None,
                            },
                        )
                        out.append(_f(
                            ci.signature, "saml_xsw_accepted",
                            f"SAML ACS accepted XML Signature Wrapping ({xsw_name}) assertion ({ep})",
                            Severity.CRITICAL.value, Confidence.HIGH.value, ev_xsw, ep,
                            notes="SP accepted an unsigned wrapped Assertion while a separate signed Assertion remained in the envelope.",
                        ))
                        break

                # 4) Active NameID XML comment injection check
                m_nid = _NAMEID_RAW_RE.search(xml)
                if m_nid and "<!--" not in m_nid.group(1):
                    commented_nid = f"{m_nid.group(1)}<!--ar7-->"
                    comment_xml = xml[:m_nid.start(1)] + commented_nid + xml[m_nid.end(1):]
                    try:
                        r_cm = _post_saml(client, fr, comment_xml, "saml:nameid_comment")
                    except Exception:
                        r_cm = None
                    if (
                        r_cm is not None
                        and r_cm.status_code in (200, 302, 303)
                        and not _is_error_body(r_cm.text or "")
                        and not responses_near_identical(r_cm, r_ctrl)
                    ):
                        ev_cm = build_evidence(
                            classification="SAML NameID Comment Injection Accepted",
                            methodology="active_saml_nameid_comment_probe",
                            target=ep,
                            remediation="Canonicalize/reject XML comments inside <NameID> prior to signature and identity lookup.",
                            extra={"endpoint": ep, "status": r_cm.status_code},
                        )
                        out.append(_f(
                            ci.signature, "saml_comment_injection_accepted",
                            f"SAML ACS accepted modified NameID with injected XML comment ({ep})",
                            Severity.CRITICAL.value, Confidence.HIGH.value, ev_cm, ep,
                            notes="SP accepted assertion after injecting an XML comment inside <NameID>.",
                        ))

            # 5) Active RelayState Open-Redirect verification (with original intact SAMLResponse)
            orig_pairs = parse_qsl(fr.req_body or "", keep_blank_values=True)
            if any(k == "RelayState" for k, _ in orig_pairs):
                clean_b64 = base64.b64encode(xml.encode("utf-8")).decode()
                rs_pairs = [
                    (k, "https://evil.ar7k9z.example/sso" if k == "RelayState" else (clean_b64 if k == "SAMLResponse" else v))
                    for k, v in orig_pairs
                ]
                try:
                    hdrs = clean_req_headers(fr.req_headers)
                    rs_body = urlencode(rs_pairs).encode()
                    r_rs = client.post(fr.url, headers=hdrs, content=rs_body, reason="saml:relaystate_redirect") if hasattr(client, "post") else client.request("POST", fr.url, headers=hdrs, content=rs_body, reason="saml:relaystate_redirect")
                except Exception:
                    r_rs = None
                if r_rs is not None and r_rs.status_code in (301, 302, 303, 307):
                    loc = hdr_map(dict(getattr(r_rs, "headers", {}) or {})).get("location", "")
                    if "evil.ar7k9z.example" in loc.lower():
                        ev_rs = build_evidence(
                            classification="SAML RelayState Open Redirect Confirmed",
                            methodology="active_saml_relaystate_redirect_probe",
                            target=ep,
                            param="RelayState",
                            remediation="Validate RelayState against an allowlist of same-origin/configured post-SSO URLs.",
                            extra={"endpoint": ep, "location": loc, "status": r_rs.status_code},
                        )
                        out.append(_f(
                            ci.signature, "saml_relaystate_open_redirect",
                            f"SAML ACS redirected to external RelayState host ({ep})",
                            Severity.MEDIUM.value, Confidence.HIGH.value, ev_rs, ep,
                            notes="ACS honored external RelayState redirect target.",
                        ))
    finally:
        client.close()
    return out


DISPATCH = {
    "passive": run_passive,
    "active": run_active,
}


def run(ci: CheckInput) -> list[Finding]:
    which = ci.signature.get("detector_fn")
    if which in DISPATCH:
        return DISPATCH[which](ci)
    return run_passive(ci)
