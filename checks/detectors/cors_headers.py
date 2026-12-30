"""CORS misconfiguration + Security Headers / Clickjacking / CSP / PNA detector.

Passive (`detector_fn: passive`):
  - CORS wildcard/reflected/null/insecure-HTTP Origin with credentials, Vary: Origin gaps,
    and exposed Access-Control-Allow-Private-Network (PNA / CORS-RFC1918) headers.
  - Missing X-Frame-Options / CSP frame-ancestors on auth/OAuth/sensitive HTML pages.
  - Weak CSP (`unsafe-inline`, `unsafe-eval`, wildcard `script-src`, `data:` script sources).
  - Missing HSTS on HTTPS endpoints, insecure Referrer-Policy on token-bearing URLs,
    and missing nosniff / COOP hardening on sensitive flows.

Active (`detector_fn: active`, scope-gated via SafeClient):
  - Arbitrary Origin (`https://evil.example`), `null` Origin, prefix/suffix/subdomain/backtick
    parser-confusion Origin validation bypass probes, and HTTP scheme downgrade probe.
  - Optional CORS-RFC1918 Private Network Access preflight (`OPTIONS`) audit when supported.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from checks.base import CheckInput
from checks.common import build_evidence, clean_req_headers, collect_flows, hdr_map, make_finding
from core.http import SafeClient
from core.models import Confidence, Finding, Severity

_SENSITIVE_PAGE = re.compile(
    r"(?i)(authorize|consent|login|signin|oauth|account|profile|settings|admin|billing|api/)"
)
_SEARCH_ORACLE_EP_RE = re.compile(
    r"(?i)(search|filter|query|find|lookup|users|messages|inbox|notes|orders|autocomplete|export)"
)
_SEARCH_PARAM_KEYS = frozenset({
    "q", "query", "search", "term", "filter", "keyword", "name", "email", "user", "status",
})
_WEAK_CSP_RE = re.compile(r"(?i)('unsafe-inline'|'unsafe-eval'|script-src[^;]*\bdata:|script-src[^;]*\*)")
_SENSITIVE_QUERY_RE = re.compile(r"(?i)(?:^|[?&])(code|token|access_token|id_token|state|reset_token|ticket)=")


def _is_ip_host(host: str) -> bool:
    if not host:
        return True
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _cors_finding(
    ci: CheckInput,
    *,
    fid: str,
    title: str,
    category: str,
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
    default_ref = "OWASP WSTG-CLNT-07" if category == "cors" else "OWASP Secure Headers"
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
        category=category,
        severity=severity,
        confidence=confidence,
        endpoint=endpoint,
        default_ref=default_ref,
        evidence=ev,
        poc=poc,
        notes=notes,
    )


def _cors_defense_profile(rh: dict[str, str]) -> dict[str, Any]:
    vary = rh.get("vary", "")
    return {
        "acao": rh.get("access-control-allow-origin", ""),
        "acac": rh.get("access-control-allow-credentials", "").lower(),
        "acam": rh.get("access-control-allow-methods", ""),
        "acah": rh.get("access-control-allow-headers", ""),
        "acapn": rh.get("access-control-allow-private-network", "").lower(),
        "vary_has_origin": "origin" in vary.lower(),
        "vary": vary,
    }


def _header_defense_profile(rh: dict[str, str]) -> dict[str, Any]:
    csp = rh.get("content-security-policy", "")
    return {
        "x_frame_options": rh.get("x-frame-options", "") or "missing",
        "has_frame_ancestors": "frame-ancestors" in csp.lower(),
        "has_csp": bool(csp),
        "x_content_type_options": rh.get("x-content-type-options", "") or "missing",
        "referrer_policy": rh.get("referrer-policy", "") or "missing",
        "hsts": rh.get("strict-transport-security", "") or "missing",
        "coop": rh.get("cross-origin-opener-policy", "") or "missing",
        "corp": rh.get("cross-origin-resource-policy", "") or "missing",
        "coep": rh.get("cross-origin-embedder-policy", "") or "missing",
    }


def run_passive(ci: CheckInput) -> list[Finding]:
    """Inspect captured flows for CORS and security-header weaknesses."""
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    flows = collect_flows(ci)

    for fr in flows:
        if fr.status not in (200, 201, 204):
            continue
        ep = (fr.path or "").split("?")[0]
        rh = hdr_map(fr.resp_headers)
        reqh = hdr_map(fr.req_headers)
        ct = rh.get("content-type", "").lower()

        # 1) CORS passive checks
        cors_prof = _cors_defense_profile(rh)
        acao = cors_prof["acao"]
        acac = cors_prof["acac"]
        acapn = cors_prof["acapn"]
        req_orig = reqh.get("origin", "")
        target_host = (fr.host or urlparse(fr.url).hostname or "").lower()

        if acao == "*" and acac == "true" and ("cors_star", ep) not in seen:
            seen.add(("cors_star", ep))
            out.append(_cors_finding(
                ci,
                fid="cors_wildcard_creds",
                title=f"CORS wildcard with credentials at {ep}",
                category="cors",
                severity=Severity.HIGH.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                param="Access-Control-Allow-Origin",
                classification="CORS Wildcard + Allow-Credentials",
                methodology="passive_cors_header_audit",
                defense_profile=cors_prof,
                remediation="Replace Access-Control-Allow-Origin: * with an explicit exact-origin allowlist.",
                extra={"acao": acao, "acac": acac},
                notes="Misconfigured CORS allows credentialed cross-origin reads.",
            ))
        elif acao.lower() == "null" and ("cors_null_passive", ep) not in seen:
            seen.add(("cors_null_passive", ep))
            sev = Severity.HIGH.value if acac == "true" else Severity.LOW.value
            out.append(_cors_finding(
                ci,
                fid="cors_null_origin_trusted",
                title=f"CORS trusts opaque 'null' Origin at {ep}",
                category="cors",
                severity=sev,
                confidence=Confidence.HIGH.value if acac == "true" else Confidence.MEDIUM.value,
                endpoint=ep,
                param="Access-Control-Allow-Origin",
                classification="Trusted 'null' Origin",
                methodology="passive_cors_header_audit",
                defense_profile=cors_prof,
                remediation="Remove 'null' from CORS origin allowlists; sandboxed iframes/redirects emit Origin: null.",
                extra={"acao": acao, "acac": acac},
                notes="Sandboxed cross-origin contexts send Origin: null to read responses.",
            ))
        elif req_orig and acao == req_orig and acac == "true":
            orig_parsed = urlparse(req_orig)
            orig_host = (orig_parsed.hostname or "").lower()
            if orig_host and target_host and orig_host != target_host and ("cors_refl", ep) not in seen:
                seen.add(("cors_refl", ep))
                out.append(_cors_finding(
                    ci,
                    fid="cors_origin_reflected",
                    title=f"CORS reflects Origin with credentials at {ep}",
                    category="cors",
                    severity=Severity.HIGH.value,
                    confidence=Confidence.MEDIUM.value,
                    endpoint=ep,
                    param="Origin -> Access-Control-Allow-Origin",
                    classification="Cross-Origin Credentialed Reflection",
                    methodology="passive_cors_origin_reflection",
                    defense_profile=cors_prof,
                    remediation="Validate Origin against an exact allowlist rather than dynamically echoing the request Origin.",
                    extra={"origin": req_orig, "acao": acao, "acac": acac},
                    notes="Test arbitrary Origin and subdomain/regex variants to confirm missing allowlist.",
                ))

        if (
            acao.startswith("http://")
            and fr.url.startswith("https://")
            and acac == "true"
            and ("cors_http_orig", ep) not in seen
        ):
            seen.add(("cors_http_orig", ep))
            out.append(_cors_finding(
                ci,
                fid="cors_insecure_http_origin",
                title=f"HTTPS endpoint trusts plaintext http:// Origin with credentials ({ep})",
                category="cors",
                severity=Severity.MEDIUM.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                param="Access-Control-Allow-Origin",
                classification="Insecure Scheme CORS Trust",
                methodology="passive_cors_scheme_audit",
                defense_profile=cors_prof,
                remediation="Permit only HTTPS origins in CORS allowlists.",
                extra={"acao": acao, "acac": acac},
                notes="Active network adversaries on the cleartext origin can pivot into authenticated HTTPS API reads.",
            ))

        if acapn == "true" and (acao == "*" or acao == req_orig) and ("cors_pna", ep) not in seen:
            seen.add(("cors_pna", ep))
            out.append(_cors_finding(
                ci,
                fid="cors_private_network_exposed",
                title=f"CORS Private Network Access (PNA) enabled with permissive Origin ({ep})",
                category="cors",
                severity=Severity.MEDIUM.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                param="Access-Control-Allow-Private-Network",
                classification="Permissive CORS-RFC1918 Private Network Access",
                methodology="passive_pna_header_audit",
                defense_profile=cors_prof,
                remediation="Restrict Access-Control-Allow-Private-Network: true strictly to explicit trusted origins.",
                extra={"acao": acao, "acapn": acapn},
                notes="Permits public web origins to pass Private Network Access preflight checks.",
            ))

        if acao and acao != "*" and not cors_prof["vary_has_origin"] and ("cors_vary", ep) not in seen:
            seen.add(("cors_vary", ep))
            out.append(_cors_finding(
                ci,
                fid="cors_missing_vary_origin",
                title=f"Dynamic CORS ACAO response lacks 'Vary: Origin' header ({ep})",
                category="cors",
                severity=Severity.LOW.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                param="Vary",
                classification="Missing Vary: Origin on Dynamic CORS",
                methodology="passive_cors_cache_safety_audit",
                defense_profile=cors_prof,
                remediation="Include 'Vary: Origin' whenever Access-Control-Allow-Origin varies per request.",
                extra={"acao": acao, "vary": cors_prof["vary"]},
                notes="Omitting Vary: Origin risks cross-origin cache collisions on intermediaries.",
            ))

        # 2) Security headers & Clickjacking checks on sensitive HTML pages
        hdr_prof = _header_defense_profile(rh)
        if "text/html" in ct and _SENSITIVE_PAGE.search(ep):
            xfo = rh.get("x-frame-options", "")
            csp = rh.get("content-security-policy", "")
            has_fa = hdr_prof["has_frame_ancestors"]
            xfo_weak = xfo.lower().strip() == "allowall"

            if (not xfo or xfo_weak) and not has_fa and ("clickjack", ep) not in seen:
                seen.add(("clickjack", ep))
                out.append(_cors_finding(
                    ci,
                    fid="clickjacking_auth_page",
                    title=f"Missing anti-clickjacking headers on auth/consent page ({ep})",
                    category="headers",
                    severity=Severity.MEDIUM.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    param="X-Frame-Options / CSP frame-ancestors",
                    classification="Framable Sensitive Page (Clickjacking)",
                    methodology="passive_framing_header_audit",
                    defense_profile=hdr_prof,
                    remediation="Set Content-Security-Policy: frame-ancestors 'none' (or 'self') and X-Frame-Options: DENY/SAMEORIGIN.",
                    extra={"x_frame_options": xfo, "has_frame_ancestors": has_fa},
                    notes="OAuth consent/login/account pages without X-Frame-Options or CSP frame-ancestors can be framed.",
                ))

            if csp and _WEAK_CSP_RE.search(csp) and ("weak_csp", ep) not in seen:
                seen.add(("weak_csp", ep))
                out.append(_cors_finding(
                    ci,
                    fid="weak_csp",
                    title=f"Weak CSP allows unsafe-inline/unsafe-eval/wildcard ({ep})",
                    category="headers",
                    severity=Severity.LOW.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    param="Content-Security-Policy",
                    classification="Permissive Content-Security-Policy",
                    methodology="passive_csp_policy_audit",
                    defense_profile=hdr_prof,
                    remediation="Remove 'unsafe-inline', 'unsafe-eval', data:, and wildcards from script-src; adopt nonces or hashes.",
                    extra={"csp": csp[:240]},
                    notes="Weak CSP directives undermine XSS defense-in-depth on sensitive pages.",
                ))
            elif not csp and ("no_csp", ep) not in seen:
                seen.add(("no_csp", ep))
                out.append(_cors_finding(
                    ci,
                    fid="missing_csp",
                    title=f"Missing Content-Security-Policy on {ep}",
                    category="headers",
                    severity=Severity.LOW.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    param="Content-Security-Policy",
                    classification="Absent Content-Security-Policy",
                    methodology="passive_csp_policy_audit",
                    defense_profile=hdr_prof,
                    remediation="Deploy a nonce/hash-based Content-Security-Policy with explicit frame-ancestors.",
                    extra={"endpoint": ep},
                    notes="No CSP header present to restrict script execution or framing.",
                ))

            ref_pol = hdr_prof["referrer_policy"].lower()
            if _SENSITIVE_QUERY_RE.search(fr.url or "") and ref_pol in {"missing", "unsafe-url", "no-referrer-when-downgrade"}:
                if ("ref_pol", ep) not in seen:
                    seen.add(("ref_pol", ep))
                    out.append(_cors_finding(
                        ci,
                        fid="weak_referrer_policy_sensitive_url",
                        title=f"Token/code-bearing URL lacks strict Referrer-Policy ({ep})",
                        category="headers",
                        severity=Severity.LOW.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        param="Referrer-Policy",
                        classification="Referrer Leakage Risk",
                        methodology="passive_referrer_policy_audit",
                        defense_profile=hdr_prof,
                        remediation="Set Referrer-Policy: no-referrer or strict-origin-when-cross-origin.",
                        extra={"referrer_policy": hdr_prof["referrer_policy"]},
                        notes="Authorization codes/tokens in query strings can leak to external resources via Referer.",
                    ))

        if fr.url.startswith("https://") and _SENSITIVE_PAGE.search(ep) and hdr_prof["hsts"] == "missing":
            if ("hsts", target_host) not in seen:
                seen.add(("hsts", target_host))
                out.append(_cors_finding(
                    ci,
                    fid="missing_hsts",
                    title=f"HTTPS auth/API response missing Strict-Transport-Security ({target_host})",
                    category="headers",
                    severity=Severity.LOW.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    param="Strict-Transport-Security",
                    classification="Absent HSTS Policy",
                    methodology="passive_transport_security_audit",
                    defense_profile=hdr_prof,
                    remediation="Send Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                    extra={"host": target_host},
                    notes="Missing HSTS weakens downgrade protection on HTTPS auth routes.",
                ))

        # 3) XS-Leaks / XS-Search cross-origin isolation gap on authenticated/search surfaces
        is_search_or_auth = bool(
            reqh.get("cookie")
            and (
                _SEARCH_ORACLE_EP_RE.search(ep)
                or _SENSITIVE_PAGE.search(ep)
                or any(pk.lower() in _SEARCH_PARAM_KEYS for pk, _ in parse_qsl(urlparse(fr.url or "").query))
            )
        )
        missing_corp = hdr_prof["corp"].lower() not in ("same-origin", "same-site")
        missing_coop = hdr_prof["coop"].lower() != "same-origin"
        missing_framing = (
            hdr_prof["x_frame_options"].lower() in ("missing", "allowall")
            and not hdr_prof["has_frame_ancestors"]
        )
        if is_search_or_auth and missing_corp and missing_coop and missing_framing and ("xs_iso", ep) not in seen:
            seen.add(("xs_iso", ep))
            out.append(_cors_finding(
                ci,
                fid="xs_leak_missing_isolation_headers",
                title=f"Authenticated/search route lacks XS-Leak isolation (COOP/CORP/frame-ancestors) at {ep}",
                category="headers",
                severity=Severity.LOW.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                param="COOP / CORP / frame-ancestors",
                classification="Missing Cross-Origin XS-Leak Isolation Defenses",
                methodology="passive_xs_leak_isolation_audit",
                defense_profile=hdr_prof,
                remediation=(
                    "Set `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, "
                    "`X-Content-Type-Options: nosniff`, `CSP: frame-ancestors 'none'`, `SameSite=Lax/Strict`, and enforce `Sec-Fetch-Site`."
                ),
                extra={
                    "coop": hdr_prof["coop"],
                    "corp": hdr_prof["corp"],
                    "nosniff": hdr_prof["x_content_type_options"],
                    "framing": "unprotected",
                },
                notes="Missing COOP/CORP/framing isolation exposes status/timing/event-loop/frame-count XS-Search side channels.",
            ))

        if len(out) >= 35:
            break
    return out


def _origin_probe_candidates(target_url: str) -> list[tuple[str, str, str]]:
    """Build prioritized CORS Origin bypass probe matrix `(probe_name, origin, finding_id)`."""
    p = urlparse(target_url)
    host = (p.hostname or "").lower()
    scheme = p.scheme or "https"
    netloc = p.netloc or host

    probes: list[tuple[str, str, str]] = [
        ("arbitrary_evil", "https://evil.example", "cors_arbitrary_origin"),
        ("null_origin", "null", "cors_null_origin"),
    ]
    if host and not _is_ip_host(host):
        probes.extend([
            ("suffix_confusion", f"{scheme}://{host}.evil.example", "cors_origin_regex_bypass"),
            ("prefix_confusion", f"{scheme}://evil{host}", "cors_origin_regex_bypass"),
            ("backtick_confusion", f"{scheme}://{host}_.evil.example", "cors_origin_regex_bypass"),
            ("subdomain_arbitrary", f"{scheme}://ar7k9z-sub.{host}", "cors_subdomain_wildcard_creds"),
        ])
    elif netloc:
        probes.append(("suffix_confusion", f"{scheme}://example.com.evil.example", "cors_origin_regex_bypass"))

    if scheme == "https" and netloc:
        probes.append(("http_downgrade", f"http://{netloc}", "cors_http_downgrade_trusted"))
    return probes


def _probe_xs_leak_oracles(
    ci: CheckInput,
    client: SafeClient,
    flows: list[Any],
) -> list[Finding]:
    """Safely check authenticated search/GET endpoints for Fetch-Metadata acceptance & status/size XS-Leak oracles."""
    out: list[Finding] = []
    tested_eps: set[str] = set()
    for fr in flows:
        if fr.method.upper() != "GET" or fr.status not in (200, 201):
            continue
        p = urlparse(fr.url or "")
        ep = p.path or "/"
        if ep in tested_eps:
            continue
        reqh = hdr_map(fr.req_headers)
        if not reqh.get("cookie"):
            continue
        qs = parse_qsl(p.query, keep_blank_values=True)
        search_param = next(
            ((idx, k, v) for idx, (k, v) in enumerate(qs) if k.lower() in _SEARCH_PARAM_KEYS),
            None,
        )
        if search_param is None and not _SEARCH_ORACLE_EP_RE.search(ep):
            continue
        tested_eps.add(ep)

        cross_hdrs = clean_req_headers(fr.req_headers, extra_drop=frozenset({"sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest"}))
        cross_hdrs["Sec-Fetch-Site"] = "cross-site"
        cross_hdrs["Sec-Fetch-Mode"] = "no-cors"
        cross_hdrs["Sec-Fetch-Dest"] = "document"
        try:
            r_hit = client.get(fr.url, headers=cross_hdrs, reason="xs_leak:cross_site_hit")
        except Exception:
            continue
        if r_hit is None or r_hit.status_code not in (200, 201):
            continue

        rh_hit = hdr_map(dict(r_hit.headers))
        prof_hit = _header_defense_profile(rh_hit)
        corp_ok = prof_hit["corp"].lower() in ("same-origin", "same-site")
        framing_ok = prof_hit["x_frame_options"].lower() in ("deny", "sameorigin") or prof_hit["has_frame_ancestors"]
        coop_ok = prof_hit["coop"].lower() == "same-origin"

        # 1) Search hit-vs-miss status/redirect/length differential under Sec-Fetch-Site: cross-site
        if search_param is not None:
            idx, pk, _pv = search_param
            miss_qs = [(k, "__ar_xsleak_nomatch_9x__" if i == idx else v) for i, (k, v) in enumerate(qs)]
            miss_url = urlunparse(p._replace(query=urlencode(miss_qs)))
            try:
                r_miss = client.get(miss_url, headers=cross_hdrs, reason="xs_leak:cross_site_miss")
            except Exception:
                r_miss = None
            if r_miss is not None and r_miss.status_code not in (429, 502, 503, 504) and not (corp_ok and coop_ok and framing_ok):
                hit_len = len(r_hit.text or "")
                miss_len = len(r_miss.text or "")
                status_div = r_hit.status_code != r_miss.status_code
                len_div = abs(hit_len - miss_len) >= 500
                if status_div or len_div:
                    oracle_kind = "status_error_or_redirect_oracle" if status_div else "response_size_or_timing_oracle"
                    sev = Severity.HIGH.value if (status_div and not corp_ok) else Severity.MEDIUM.value
                    out.append(_cors_finding(
                        ci,
                        fid="xs_leak_search_oracle",
                        title=f"XS-Search cross-origin oracle ({oracle_kind}) on '{pk}' at {ep}",
                        category="headers",
                        severity=sev,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        param=pk,
                        classification=f"XS-Search / XS-Leak Oracle ({oracle_kind})",
                        methodology="active_cross_site_search_differential",
                        defense_profile=prof_hit,
                        reproduction_steps=(
                            f"Send authenticated GET {ep} with `Sec-Fetch-Site: cross-site` comparing match vs miss on `{pk}`."
                        ),
                        remediation=(
                            "Enforce Fetch Metadata (`Sec-Fetch-Site: cross-site` blocking), set `Cross-Origin-Resource-Policy: same-origin`, "
                            "`Cross-Origin-Opener-Policy: same-origin`, `frame-ancestors 'none'`, `SameSite=Lax/Strict`, and return uniform status codes/padding."
                        ),
                        extra={
                            "param": pk,
                            "hit_status": r_hit.status_code,
                            "miss_status": r_miss.status_code,
                            "hit_len": hit_len,
                            "miss_len": miss_len,
                            "oracle_kind": oracle_kind,
                            "corp": prof_hit["corp"],
                            "coop": prof_hit["coop"],
                        },
                        poc=miss_url,
                        notes="Authenticated search endpoint leaked distinct status/size across hits vs misses while accepting `Sec-Fetch-Site: cross-site` without full COOP/CORP isolation.",
                    ))
                    if len(tested_eps) >= 3:
                        break
                    continue

        if not corp_ok and not framing_ok and len(r_hit.text or "") > 40:
            out.append(_cors_finding(
                ci,
                fid="xs_leak_cross_site_fetch_metadata_ignored",
                title=f"Authenticated route accepts `Sec-Fetch-Site: cross-site` without CORP/framing isolation ({ep})",
                category="headers",
                severity=Severity.LOW.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                param="Sec-Fetch-Site / CORP",
                classification="Missing Fetch Metadata & Cross-Origin Resource Policy",
                methodology="active_sec_fetch_site_audit",
                defense_profile=prof_hit,
                remediation="Reject unexpected `Sec-Fetch-Site: cross-site` resource loads and send `Cross-Origin-Resource-Policy: same-origin` + `frame-ancestors 'none'`.",
                extra={"corp": prof_hit["corp"], "coop": prof_hit["coop"], "status": r_hit.status_code},
                notes="Cookie-authenticated GET returned full body to `Sec-Fetch-Site: cross-site` without CORP or frame protection.",
            ))

        if len(tested_eps) >= 3:
            break
    return out


def run_active(ci: CheckInput) -> list[Finding]:
    """Actively probe captured GET endpoints for CORS validation flaws, PNA preflights & XS-Leak oracles."""
    out: list[Finding] = []
    client = SafeClient(ci.ctx)
    tested: set[str] = set()

    try:
        flows = collect_flows(ci)
        for fr in flows:
            if fr.method.upper() != "GET" or fr.status not in (200, 201):
                continue
            ep = (fr.path or "").split("?")[0]
            if ep in tested:
                continue
            tested.add(ep)

            base_hdrs = clean_req_headers(fr.req_headers, extra_drop=frozenset({"origin"}))
            confirmed_any = False

            for probe_name, test_origin, fid in _origin_probe_candidates(fr.url):
                h = dict(base_hdrs)
                h["Origin"] = test_origin
                try:
                    r = client.get(fr.url, headers=h, reason=f"cors_probe:{probe_name}")
                except Exception:
                    continue
                if r is None:
                    continue

                rh = hdr_map(dict(r.headers))
                prof = _cors_defense_profile(rh)
                acao = prof["acao"]
                acac = prof["acac"]

                if acao == test_origin and acac == "true":
                    sev = Severity.MEDIUM.value if fid == "cors_subdomain_wildcard_creds" else Severity.HIGH.value
                    out.append(_cors_finding(
                        ci,
                        fid=fid,
                        title=f"CORS trusts {probe_name} Origin ({test_origin}) with credentials: {ep}",
                        category="cors",
                        severity=sev,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        param="Origin",
                        classification=f"Confirmed CORS Misconfiguration ({probe_name})",
                        methodology="active_origin_allowlist_probe",
                        defense_profile=prof,
                        reproduction_steps=f"GET {ep} with Origin: {test_origin} and inspect ACAO/ACAC headers.",
                        remediation="Compare parsed Origin scheme+host+port against an exact static allowlist; reject untrusted origins.",
                        extra={
                            "probe": probe_name,
                            "origin_sent": test_origin,
                            "acao": acao,
                            "acac": acac,
                            "vary_has_origin": prof["vary_has_origin"],
                        },
                        poc=f"Verify GET {fr.url} with Origin: {test_origin} returning ACAO: {acao}, ACAC: true.",
                        notes="Authenticated cross-origin responses can be read by unauthorized origins.",
                    ))
                    confirmed_any = True
                    # Once arbitrary Origin: https://evil.example works, bypass variants are strictly weaker/redundant
                    if probe_name == "arbitrary_evil":
                        break
                    if len(out) >= 25:
                        break

            # Optional Private Network Access (CORS-RFC1918) preflight probe on first 3 endpoints
            if not confirmed_any and len(tested) <= 3:
                pna_hdrs = clean_req_headers(fr.req_headers, strip_auth=True, extra_drop=frozenset({"origin"}))
                pna_hdrs["Origin"] = "https://evil.example"
                pna_hdrs["Access-Control-Request-Method"] = "GET"
                pna_hdrs["Access-Control-Request-Private-Network"] = "true"
                r_opt = None
                try:
                    if hasattr(client, "options"):
                        r_opt = client.options(fr.url, headers=pna_hdrs, reason="cors_probe:pna_preflight")
                    elif hasattr(client, "request"):
                        r_opt = client.request("OPTIONS", fr.url, headers=pna_hdrs, reason="cors_probe:pna_preflight")
                except Exception:
                    r_opt = None
                if r_opt is not None:
                    rh_opt = hdr_map(dict(r_opt.headers))
                    prof_opt = _cors_defense_profile(rh_opt)
                    if prof_opt["acapn"] == "true" and prof_opt["acao"] in ("https://evil.example", "*"):
                        out.append(_cors_finding(
                            ci,
                            fid="cors_private_network_preflight_open",
                            title=f"CORS-RFC1918 PNA preflight allows untrusted origin ({ep})",
                            category="cors",
                            severity=Severity.MEDIUM.value,
                            confidence=Confidence.HIGH.value,
                            endpoint=ep,
                            param="Access-Control-Request-Private-Network",
                            classification="Open Private Network Access Preflight",
                            methodology="active_pna_options_preflight",
                            defense_profile=prof_opt,
                            remediation="Do not emit Access-Control-Allow-Private-Network: true for untrusted external origins.",
                            extra={"status": r_opt.status_code, "acao": prof_opt["acao"], "acapn": "true"},
                            notes="Preflight permits external origins to pass Private Network Access checks.",
                        ))

            if len(tested) >= 10:
                break
        out.extend(_probe_xs_leak_oracles(ci, client, flows))
    finally:
        client.close()
    return out


def run(ci: CheckInput) -> list[Finding]:
    if ci.signature.get("detector_fn") == "active":
        return run_active(ci)
    return run_passive(ci)
