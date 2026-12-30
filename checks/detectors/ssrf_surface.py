"""SSRF surface discovery (passive) & OOB/safe-diagnostic verification (active).

Strictly defensive and non-destructive:
  - Never probes internal cloud metadata IPs or internal RFC1918 ports.
  - Passive (`detector_fn: passive`): scans GET query params, nested JSON fields,
    form-urlencoded parameters, SSRF-prone headers, and recon attack_surface.json URL
    inputs, plus leaked server-side outbound HTTP stack/DNS traces.
  - Active (`detector_fn: active`, scope-gated via SafeClient):
      1) When ctx.oob.active: sends controlled OOB callback URLs (and authorized OOB
         allowlist userinfo differential) across GET, JSON POST, and form POST URL inputs.
      2) Non-OOB safe diagnostic: sends RFC 2606 non-existent `.invalid` domain probe to
         detect explicit server-side outbound DNS/connection error stack traces.
"""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from checks.base import CheckInput
from checks.common import (
    build_evidence,
    clean_req_headers,
    collect_flows,
    flatten_json_strings,
    get_endpoints_by_tag,
    hdr_map,
    make_finding,
)
from core.http import SafeClient
from core.models import Confidence, Finding, Severity

_SSRF_KEYS = frozenset({
    "url", "uri", "webhook", "webhook_url", "callback", "callback_url",
    "dest", "destination", "feed", "image_url", "avatar", "avatar_url", "logo_uri",
    "jwks_uri", "request_uri", "sector_identifier_uri", "icon_uri", "proxy", "fetch",
    "endpoint", "target_url", "remote_url", "import_url", "file_url", "source_url",
    "pdf_url", "icon_url", "render_url",
})
_RENDER_BODY_KEYS = frozenset({"html", "content", "markdown", "svg", "template", "markup"})
_RENDER_PATH_RE = re.compile(r"(?i)(/pdf|/export|/render|/preview|/unfurl|/convert|/report)")
_LESS_STYLE_RE = re.compile(r"(?i)(/css|/style|/less|/theme|/preview)")
_LESS_PARAM_KEYS = frozenset({"style", "css", "less", "theme", "stylesheet"})
_SSRF_HEADER_KEYS = frozenset({
    "x-webhook-url", "x-callback-url", "x-proxy-url", "x-fetch-url",
    "x-wap-profile", "profile", "destination", "contact",
})
_URL_VAL_RE = re.compile(r"^https?://", re.I)
_FETCH_PATH_RE = re.compile(r"(?i)(/fetch|/proxy|/import|/webhook|/unfurl|/preview|/export|/pdf|/render|/register)")
_OUTBOUND_ERR_RE = re.compile(
    r"(?i)(getaddrinfo\s+(?:ENOTFOUND|EAI_AGAIN)|ECONNREFUSED|Could not resolve host|"
    r"NameResolutionError|NXDOMAIN|requests\.exceptions\.(?:ConnectionError|Timeout)|"
    r"urllib3\.exceptions\.|httpx\.ConnectError|Failed to connect to\s+[a-z0-9.\-]+|"
    r"cURL error \d+:|java\.net\.(?:UnknownHostException|ConnectException))"
)
_RFC2606_PROBE_URL = "https://ar7k9z-nonexistent.invalid/ssrf-check"


def _ssrf_finding(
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
        false_positive_assessment=false_positive_assessment,
        reproduction_steps=reproduction_steps,
        remediation=(
            remediation
            or "Enforce an explicit outbound host/scheme allowlist, block link-local and private IP ranges, disable redirects on server fetchers, and enforce IMDSv2."
        ),
        extra=extra,
    )
    return make_finding(
        ci.signature,
        fid=fid,
        title=title,
        category="ssrf",
        severity=severity,
        confidence=confidence,
        endpoint=endpoint,
        default_ref="OWASP API7:2023 (SSRF)",
        evidence=ev,
        poc=poc,
        notes=notes,
    )


def _set_nested_json_str(obj: Any, dotted_path: str, new_val: str) -> Any:
    """Return a shallow-copied JSON structure with `dotted_path` replaced by `new_val`."""
    parts = dotted_path.split(".")
    if not parts:
        return obj
    if isinstance(obj, dict) and parts[0] in obj:
        cloned = dict(obj)
        if len(parts) == 1:
            cloned[parts[0]] = new_val
        else:
            cloned[parts[0]] = _set_nested_json_str(cloned[parts[0]], ".".join(parts[1:]), new_val)
        return cloned
    return obj


def _extract_ssrf_inputs(fr) -> list[tuple[str, str, str]]:
    """Return `[(surface, key_or_dotted_path, url_val)]` for URL-fetch inputs in a FlowRecord."""
    found: list[tuple[str, str, str]] = []
    p = urlparse(fr.url or "")
    ep = p.path or (fr.path or "").split("?")[0]
    fetch_hint = bool(_FETCH_PATH_RE.search(ep))

    for k, v in parse_qsl(p.query, keep_blank_values=True):
        if (k.lower() in _SSRF_KEYS and _URL_VAL_RE.search(v)) or (fetch_hint and _URL_VAL_RE.search(v)):
            found.append(("query", k, v))

    raw = fr.req_body or ""
    if raw:
        req_ct = hdr_map(fr.req_headers).get("content-type", "").lower()
        if "json" in req_ct or raw.lstrip().startswith("{"):
            try:
                parsed = json.loads(raw)
                for dk, val in flatten_json_strings(parsed):
                    leaf = dk.rsplit(".", 1)[-1].split("[", 1)[0].lower()
                    if _URL_VAL_RE.search(val) and (leaf in _SSRF_KEYS or fetch_hint):
                        found.append(("json", dk, val))
            except Exception:
                pass
        elif "x-www-form-urlencoded" in req_ct or ("=" in raw and "<" not in raw[:20]):
            for k, v in parse_qsl(raw, keep_blank_values=True):
                if (k.lower() in _SSRF_KEYS and _URL_VAL_RE.search(v)) or (fetch_hint and _URL_VAL_RE.search(v)):
                    found.append(("form", k, v))

    for hk, hv in (fr.req_headers or {}).items():
        if hk.lower() in _SSRF_HEADER_KEYS and _URL_VAL_RE.search(hv):
            found.append(("header", hk, hv))
    return found


def run_passive(ci: CheckInput) -> list[Finding]:
    """Identify SSRF URL-fetch parameters, OIDC/PDF/webhook surfaces, recon targets, and error leaks."""
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    for fr in collect_flows(ci):
        ep = (fr.path or "").split("?")[0]
        m_err = _OUTBOUND_ERR_RE.search(fr.resp_body or "")
        if m_err and ("ssrf_err", ep) not in seen:
            seen.add(("ssrf_err", ep))
            out.append(_ssrf_finding(
                ci,
                fid="ssrf_outbound_error_leak",
                title=f"Server-side outbound HTTP fetch error leaked in response ({ep})",
                severity=Severity.LOW.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                classification="Outbound HTTP Fetch Trace Leak",
                methodology="passive_outbound_error_fingerprint",
                extra={"match": m_err.group(0), "endpoint": ep},
                notes="Response reveals server-side HTTP client/DNS fetch errors.",
            ))

        for surface, key, val in _extract_ssrf_inputs(fr):
            if ("surface", ep, key) in seen:
                continue
            seen.add(("surface", ep, key))
            is_oidc = key.lower() in ("jwks_uri", "request_uri", "logo_uri")
            out.append(_ssrf_finding(
                ci,
                fid="ssrf_surface",
                title=f"SSRF surface: {surface} '{key}' at {ep}",
                severity=Severity.INFO.value,
                confidence=Confidence.MEDIUM.value,
                endpoint=ep,
                param=key,
                classification="OIDC Dynamic Fetch Surface" if is_oidc else f"Server-Side URL Fetch Surface ({surface})",
                methodology="passive_url_parameter_discovery",
                extra={
                    "param" if surface == "query" else "field": key,
                    "surface": surface,
                    "sample_value": val[:80],
                },
                notes="Verify egress allowlisting and metadata-IP blocking using a controlled collaborator.",
            ))
        if len(out) >= 18:
            break

    # Include uncaptured SSRF-tagged endpoints discovered by Recon/OpenAPI/JS
    for ep_obj in get_endpoints_by_tag(ci, "ssrf")[:8]:
        tmpl = ep_obj.get("url_template", "") if isinstance(ep_obj, dict) else getattr(ep_obj, "url_template", "")
        qp = ep_obj.get("query_params", []) if isinstance(ep_obj, dict) else getattr(ep_obj, "query_params", [])
        bp = ep_obj.get("body_params", []) if isinstance(ep_obj, dict) else getattr(ep_obj, "body_params", [])
        ssrf_p = next((k for k in (list(qp or []) + list(bp or [])) if str(k).lower() in _SSRF_KEYS), "")
        if tmpl and ssrf_p and ("surface", tmpl, ssrf_p) not in seen:
            seen.add(("surface", tmpl, ssrf_p))
            out.append(_ssrf_finding(
                ci,
                fid="ssrf_surface",
                title=f"SSRF surface discovered by recon: '{ssrf_p}' at {tmpl}",
                severity=Severity.INFO.value,
                confidence=Confidence.MEDIUM.value,
                endpoint=tmpl,
                param=ssrf_p,
                classification="Recon-Discovered URL Fetch Surface",
                methodology="passive_recon_endpoint_correlation",
                extra={"param": ssrf_p, "source": ep_obj.get("source", "recon") if isinstance(ep_obj, dict) else ep_obj.source},
                notes="Verify outbound fetch destinations discovered during recon.",
            ))
    return out


def _send_ssrf_probe(client: SafeClient, fr, surface: str, key: str, new_url: str, hdrs: dict[str, str], reason: str):
    p = urlparse(fr.url)
    if surface == "query":
        params = parse_qsl(p.query, keep_blank_values=True)
        mut = [(pk, new_url if pk == key else pv) for pk, pv in params]
        test_url = urlunparse(p._replace(query=urlencode(mut)))
        try:
            return test_url, client.get(test_url, headers=hdrs, reason=reason)
        except Exception:
            return test_url, None

    if surface == "json" and hasattr(client, "post"):
        try:
            obj = json.loads(fr.req_body or "{}")
        except Exception:
            return fr.url, None
        mut_obj = _set_nested_json_str(obj, key, new_url)
        post_hdrs = dict(hdrs)
        post_hdrs.setdefault("Content-Type", "application/json")
        try:
            return fr.url, client.post(fr.url, headers=post_hdrs, content=json.dumps(mut_obj).encode(), reason=reason)
        except Exception:
            return fr.url, None

    if surface == "form" and hasattr(client, "post"):
        params = parse_qsl(fr.req_body or "", keep_blank_values=True)
        mut = [(pk, new_url if pk == key else pv) for pk, pv in params]
        post_hdrs = dict(hdrs)
        post_hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
        try:
            return fr.url, client.post(fr.url, headers=post_hdrs, content=urlencode(mut).encode(), reason=reason)
        except Exception:
            return fr.url, None

    if surface == "header":
        mut_hdrs = dict(hdrs)
        mut_hdrs[key] = new_url
        method = (fr.method or "GET").upper()
        try:
            if method == "POST" and hasattr(client, "post"):
                return fr.url, client.post(fr.url, headers=mut_hdrs, content=(fr.req_body or "").encode(), reason=reason)
            if method == "GET" and hasattr(client, "get"):
                return fr.url, client.get(fr.url, headers=mut_hdrs, reason=reason)
            if hasattr(client, "request"):
                return fr.url, client.request(method, fr.url, headers=mut_hdrs, content=(fr.req_body or "").encode() or None, reason=reason)
        except Exception:
            return fr.url, None

    return fr.url, None


def _probe_render_html_ssrf(ci: CheckInput, client: SafeClient, fr, ep: str, hdrs: dict[str, str], oob, seen_render: set[str]) -> list[Finding]:
    """Send harmless <img src=OOB> to server-side HTML-to-PDF/preview fields."""
    if not _RENDER_PATH_RE.search(ep) or not fr.req_body or not hasattr(client, "post") or ep in seen_render:
        return []
    req_ct = hdr_map(fr.req_headers).get("content-type", "").lower()
    raw = fr.req_body or ""
    if "json" not in req_ct and not raw.lstrip().startswith("{"):
        return []
    try:
        parsed = json.loads(raw)
    except Exception:
        return []
    if not isinstance(parsed, dict):
        return []
    field = next((k for k, v in parsed.items() if k.lower() in _RENDER_BODY_KEYS and isinstance(v, str)), "")
    if not field:
        return []
    seen_render.add(ep)
    oob_url, oob_tok = oob.generate_url(f"ssrf_pdf_{field}")
    mut_obj = dict(parsed)
    mut_obj[field] = f'<img src="{oob_url}" alt="ar7k9z"/>'
    post_hdrs = dict(hdrs)
    post_hdrs.setdefault("Content-Type", "application/json")
    try:
        client.post(fr.url, headers=post_hdrs, content=json.dumps(mut_obj).encode(), reason=f"ssrf_pdf:{field}")
    except Exception:
        return []
    hits = oob.poll_token(oob_tok)
    if hits:
        return [_ssrf_finding(
            ci,
            fid="ssrf_html_renderer_oob",
            title=f"Server-side HTML/PDF renderer fetched injected OOB URL on '{field}' at {ep}",
            severity=Severity.HIGH.value,
            confidence=Confidence.HIGH.value,
            endpoint=ep,
            param=field,
            classification="Server-Side HTML/PDF Renderer SSRF",
            methodology="active_oob_html_img_render_probe",
            extra={"field": field, "oob_url": oob_url, "hits": len(hits)},
            notes="HTML/PDF conversion endpoint rendered user markup containing an external resource reference.",
        )]
    return []


def _probe_oidc_dcr_ssrf(ci: CheckInput, flows: list[Any], oob) -> list[Finding]:
    """Auto-run OIDC Dynamic Client Registration `logo_uri` SSRF check when active OOB exists."""
    from engine.oidc_ssrf import OIDCRegistrationSSRF

    origins: list[str] = []
    seen_o: set[str] = set()
    for candidate in [getattr(ci.oauth_a, "authorize_url", None), getattr(ci.oauth_a, "token_url", None), ci.base_url]:
        if isinstance(candidate, str) and candidate.startswith(("http://", "https://")):
            p = urlparse(candidate)
            orig = f"{p.scheme}://{p.netloc}"
            if orig not in seen_o and ci.ctx.scope.allowed(orig):
                seen_o.add(orig)
                origins.append(orig)
    for fr in flows:
        if "openid-configuration" in (fr.path or "").lower() or "/register" in (fr.path or "").lower():
            p = urlparse(fr.url or "")
            if p.scheme and p.netloc:
                orig = f"{p.scheme}://{p.netloc}"
                if orig not in seen_o and ci.ctx.scope.allowed(orig):
                    seen_o.add(orig)
                    origins.append(orig)

    out: list[Finding] = []
    for orig in origins[:2]:
        oob_url, oob_tok = oob.generate_url("oidc_dcr_logo")
        runner = OIDCRegistrationSSRF(ci.ctx, orig)
        try:
            res = runner.run(oob_url)
        except Exception:
            res = None
        finally:
            runner.close()
        if res is None or not res.registration_endpoint:
            continue
        hits = oob.poll_token(oob_tok)
        if hits or (res.fetched and oob_tok in res.fetched):
            reg_ep = urlparse(res.registration_endpoint).path or res.registration_endpoint
            out.append(_ssrf_finding(
                ci,
                fid="ssrf_oidc_dynamic_registration",
                title=f"OIDC Dynamic Client Registration logo_uri SSRF confirmed ({reg_ep})",
                severity=Severity.HIGH.value,
                confidence=Confidence.HIGH.value,
                endpoint=reg_ep,
                param="logo_uri",
                classification="OIDC Dynamic Registration SSRF (RFC 7591)",
                methodology="active_oidc_dcr_oob_logo_uri",
                extra={
                    "registration_endpoint": res.registration_endpoint,
                    "client_id": res.client_id,
                    "oob_url": oob_url,
                    "hits": len(hits),
                },
                notes="Authorization server accepted dynamic registration with attacker logo_uri and fetched it server-side.",
            ))
    return out


def _probe_less_oob_ssrf(
    ci: CheckInput,
    client: SafeClient,
    fr,
    ep: str,
    hdrs: dict[str, str],
    oob,
    seen_less_oob: set[tuple[str, str]],
) -> list[Finding]:
    """Probe style/CSS/LESS inputs across GET query, POST JSON, and POST form for `@import (inline)` OOB SSRF."""
    if len(seen_less_oob) >= 4:
        return []
    out: list[Finding] = []
    p = urlparse(fr.url or "")
    method = (fr.method or "GET").upper()
    less_ep = bool(_LESS_STYLE_RE.search(ep))
    candidates: list[tuple[str, str, str]] = []
    if method == "GET":
        for pk, pv in parse_qsl(p.query, keep_blank_values=True):
            if pk.lower() in _LESS_PARAM_KEYS or less_ep:
                candidates.append(("query", pk, pv))
    elif method == "POST" and fr.req_body and hasattr(client, "post"):
        raw = fr.req_body or ""
        req_ct = hdr_map(fr.req_headers).get("content-type", "").lower()
        if "json" in req_ct or raw.lstrip().startswith("{"):
            try:
                obj = json.loads(raw)
            except Exception:
                obj = None
            if isinstance(obj, dict):
                for pk, pv in obj.items():
                    if isinstance(pv, str) and (pk.lower() in _LESS_PARAM_KEYS or less_ep):
                        candidates.append(("json", pk, pv))
        elif "x-www-form-urlencoded" in req_ct or "=" in raw:
            for pk, pv in parse_qsl(raw, keep_blank_values=True):
                if pk.lower() in _LESS_PARAM_KEYS or less_ep:
                    candidates.append(("form", pk, pv))

    for surf, pk, _pv in candidates[:2]:
        if (ep, pk) in seen_less_oob or len(seen_less_oob) >= 4:
            continue
        seen_less_oob.add((ep, pk))
        oob_l_url, oob_l_tok = oob.generate_url(f"ssrf_less_{pk}")
        test_l_url, _rl = _send_ssrf_probe(
            client, fr, surf, pk, f'; @import (inline) "{oob_l_url}";', hdrs, f"ssrf_oob:less_{pk}"
        )
        lhits = oob.poll_token(oob_l_tok)
        if lhits:
            out.append(_ssrf_finding(
                ci,
                fid="ssrf_less_import_oob",
                title=f"LESS Code Injection `@import` SSRF confirmed (OOB) on '{pk}' ({surf}) at {ep}",
                severity=Severity.HIGH.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                param=pk,
                classification="Confirmed LESS Preprocessor @import SSRF",
                methodology=f"active_oob_less_import_{surf}_probe",
                reproduction_steps=f"Inject `; @import (inline) \"{oob_l_url}\";` into {surf} `{pk}` at {ep}.",
                extra={"param": pk, "surface": surf, "oob_url": oob_l_url, "hits": len(lhits)},
                poc=test_l_url,
                notes="Server-side LESS compiler fetched external URL via injected `@import (inline)`.",
            ))
            break
    return out


def run_active(ci: CheckInput) -> list[Finding]:
    """Run OOB callback confirmation (when active) and RFC 2606 non-destructive fetch error probes."""
    oob = getattr(ci.ctx, "oob", None)
    oob_enabled = bool(oob and oob.active)

    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    client = SafeClient(ci.ctx)

    try:
        flows = collect_flows(ci, include_recon=True)
        seen_render: set[str] = set()
        seen_wap_oob: set[str] = set()
        seen_less_oob: set[tuple[str, str]] = set()
        for fr in flows:
            p = urlparse(fr.url)
            ep = p.path or (fr.path or "").split("?")[0]
            hdrs = clean_req_headers(fr.req_headers)
            baseline_err = _OUTBOUND_ERR_RE.search(fr.resp_body or "")

            if oob_enabled:
                out.extend(_probe_render_html_ssrf(ci, client, fr, ep, hdrs, oob, seen_render))
                out.extend(_probe_less_oob_ssrf(ci, client, fr, ep, hdrs, oob, seen_less_oob))
                if ep not in seen_wap_oob and len(seen_wap_oob) < 3 and fr.method.upper() in ("GET", "POST"):
                    seen_wap_oob.add(ep)
                    oob_wap_url, oob_wap_tok = oob.generate_url("ssrf_x_wap_profile")
                    test_wap_url, _r_wap = _send_ssrf_probe(
                        client, fr, "header", "X-WAP-Profile", oob_wap_url, hdrs, "ssrf_oob:x_wap_profile"
                    )
                    wap_hits = oob.poll_token(oob_wap_tok)
                    if wap_hits:
                        out.append(_ssrf_finding(
                            ci,
                            fid="ssrf_header_oob_confirmed",
                            title=f"SSRF confirmed via special header 'X-WAP-Profile' (OOB) at {ep}",
                            severity=Severity.HIGH.value,
                            confidence=Confidence.HIGH.value,
                            endpoint=ep,
                            param="X-WAP-Profile",
                            classification="Confirmed Blind/OOB SSRF (Header)",
                            methodology="active_oob_x_wap_profile_probe",
                            reproduction_steps=f"Send `X-WAP-Profile: {oob_wap_url}` on {fr.method.upper()} {ep}.",
                            extra={"param": "X-WAP-Profile", "surface": "header", "oob_url": oob_wap_url, "hits": len(wap_hits)},
                            poc=test_wap_url,
                            notes="Server fetched the OOB URL injected in legacy `X-WAP-Profile` HTTP header.",
                        ))

            for surface, key, orig_val in _extract_ssrf_inputs(fr):
                if (ep, surface, key) in seen:
                    continue
                if surface in ("json", "form") and not hasattr(client, "post"):
                    continue
                if surface == "query" and fr.method.upper() != "GET":
                    continue
                seen.add((ep, surface, key))

                # 1) OOB Callback verification (direct OOB + authorized OOB allowlist parser bypasses)
                if oob_enabled:
                    oob_url, oob_tok = oob.generate_url(f"ssrf_{key}")
                    test_url, _r = _send_ssrf_probe(client, fr, surface, key, oob_url, hdrs, f"ssrf_oob:{key}")
                    hits = oob.poll_token(oob_tok)
                    if hits:
                        out.append(_ssrf_finding(
                            ci,
                            fid="ssrf_header_oob_confirmed" if surface == "header" else "ssrf_oob_confirmed",
                            title=f"SSRF confirmed via Out-of-Band callback on '{key}' ({surface}) at {ep}",
                            severity=Severity.HIGH.value,
                            confidence=Confidence.HIGH.value,
                            endpoint=ep,
                            param=key,
                            classification="Confirmed Blind/OOB SSRF (Header)" if surface == "header" else "Confirmed Blind/OOB SSRF",
                            methodology=f"active_oob_{surface}_callback_probe",
                            reproduction_steps=f"Supply OOB callback URL in {surface} '{key}' at {ep}.",
                            extra={"param": key, "surface": surface, "oob_url": oob_url, "hits": len(hits)},
                            poc=test_url,
                            notes="Server fetched the injected OOB callback URL from input.",
                        ))
                        continue

                    orig_host = (urlparse(orig_val).hostname or "").lower()
                    oob_parsed = urlparse(oob_url)
                    if orig_host and oob_parsed.netloc and orig_host != oob_parsed.hostname:
                        bypass_confirmed = False
                        for bp_mode, bp_fn in (
                            ("userinfo_at", lambda bp: f"{bp.scheme}://{orig_host}@{bp.netloc}{bp.path}"),
                            ("fragment_allowlist", lambda bp: f"{bp.scheme}://{bp.netloc}{bp.path}#{orig_host}"),
                            ("query_allowlist", lambda bp: f"{bp.scheme}://{bp.netloc}{bp.path}?allow={orig_host}"),
                        ):
                            oob_url2, oob_tok2 = oob.generate_url(f"ssrf_{bp_mode}_{key}")
                            bypass_oob = bp_fn(urlparse(oob_url2))
                            test_url2, _r2 = _send_ssrf_probe(client, fr, surface, key, bypass_oob, hdrs, f"ssrf_oob_{bp_mode}:{key}")
                            hits2 = oob.poll_token(oob_tok2)
                            if hits2:
                                out.append(_ssrf_finding(
                                    ci,
                                    fid="ssrf_allowlist_parser_bypass_oob",
                                    title=f"SSRF allowlist ({bp_mode}) bypass confirmed via OOB on '{key}' at {ep}",
                                    severity=Severity.HIGH.value,
                                    confidence=Confidence.HIGH.value,
                                    endpoint=ep,
                                    param=key,
                                    classification=f"SSRF Host Allowlist Bypass ({bp_mode})",
                                    methodology=f"active_oob_{bp_mode}_allowlist_bypass",
                                    extra={"param": key, "surface": surface, "bypass_url": bypass_oob, "hits": len(hits2)},
                                    poc=test_url2,
                                    notes=f"URL parser bypassed domain allowlist via {bp_mode} pointing to OOB listener.",
                                ))
                                bypass_confirmed = True
                                break
                        if bypass_confirmed:
                            continue

                # 2) Non-destructive RFC 2606 `.invalid` outbound fetch error confirmation
                test_inv_url, r_inv = _send_ssrf_probe(
                    client, fr, surface, key, _RFC2606_PROBE_URL, hdrs, f"ssrf_diag_invalid:{key}"
                )
                if r_inv is not None and not baseline_err:
                    m_inv = _OUTBOUND_ERR_RE.search(r_inv.text or "")
                    if m_inv:
                        out.append(_ssrf_finding(
                            ci,
                            fid="ssrf_outbound_fetch_confirmed",
                            title=f"Server-side outbound URL fetch confirmed via DNS error leak on '{key}' ({surface}) at {ep}",
                            severity=Severity.MEDIUM.value,
                            confidence=Confidence.HIGH.value,
                            endpoint=ep,
                            param=key,
                            classification="Diagnostic Outbound Fetch Confirmation",
                            methodology="active_rfc2606_invalid_dns_error_probe",
                            false_positive_assessment="Triggered HTTP client/DNS error using strictly reserved RFC 2606 .invalid hostname.",
                            extra={"param": key, "surface": surface, "match": m_inv.group(0), "status": r_inv.status_code},
                            poc=test_inv_url,
                            notes="Server attempted an outbound network request to user-controlled URL input.",
                        ))

            if len(seen) >= 14:
                break

        if oob_enabled:
            out.extend(_probe_oidc_dcr_ssrf(ci, flows, oob))
    finally:
        client.close()
    return out


def run(ci: CheckInput) -> list[Finding]:
    if ci.signature.get("detector_fn") == "active":
        return run_active(ci)
    return run_passive(ci)
