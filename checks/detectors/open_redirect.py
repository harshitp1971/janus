"""Open Redirect detector (active, scope-gated) covering server & client-side redirects.

Features:
  - Expanded redirect parameter dictionary + baseline Location reflection auto-discovery.
  - Strict authority/hostname verification after WHATWG whitespace/backslash normalization
    so query-echo redirects (`/login?next=https://evil.example`) do NOT false-positive.
  - Comprehensive PortSwigger / OWASP parser-differential bypass matrix:
    direct URL, protocol-relative `//`, `/\\`, `https:\\\\`, `////`, tab stripping `/\\t/`,
    userinfo `@`, domain-suffix confusion, backslash-userinfo `\\@`, and `/%2f%2f`.
  - Client-side 200 OK detection for `<meta http-equiv="refresh">` and JS `location` sinks.
  - Optional form-urlencoded POST redirect check when SafeClient supports .post.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urlparse, urlunparse

from checks.base import CheckInput
from checks.common import build_evidence, clean_req_headers, collect_flows, hdr_map, make_finding
from core.http import SafeClient
from core.models import Confidence, Finding, Severity

REDIRECT_PARAMS = frozenset({
    "next", "next_url", "redirect", "redirect_uri", "redirect_url", "redirect_to",
    "redirect_path", "redir", "url", "return", "returnto", "return_to",
    "returnurl", "return_url", "continue", "dest", "destination", "go", "goto",
    "target", "callback", "success_url", "cancel_url", "fallback", "forward",
    "forward_url", "out", "link", "ref", "back", "after_login", "view", "to",
})
_POST_REDIR_PATH_RE = re.compile(r"(?i)(login|signin|sso|auth|redir|redirect|callback|go)")
_META_REFRESH_RE = re.compile(
    r'(?is)<meta[^>]+http-equiv\s*=\s*["\']?refresh["\']?[^>]+content\s*=\s*["\'][^"\']*url\s*=\s*([^"\'>\s]+)'
)
_JS_LOC_RE = re.compile(
    r'(?is)(?:window\.|document\.|top\.|self\.)?location(?:\.href|\.assign|\.replace)?\s*(?:=|\()\s*["\']([^"\']+)["\']'
)
_EVIL_HOST = "evil.example"


def _probe_targets(target_url: str) -> list[tuple[str, str]]:
    """Generate ordered benign open-redirect probe payloads targeting `evil.example`."""
    host = (urlparse(target_url).hostname or "app.example").lower()
    return [
        ("direct_url", f"https://{_EVIL_HOST}/ar"),
        ("protocol_rel", f"//{_EVIL_HOST}/ar"),
        ("backslash_slash", f"/\\{_EVIL_HOST}/ar"),
        ("backslash_scheme", f"https:\\\\{_EVIL_HOST}/ar"),
        ("quad_slash", f"////{_EVIL_HOST}/ar"),
        ("tab_prefix", f"/\t/{_EVIL_HOST}/ar"),
        ("userinfo_bypass", f"https://{host}@{_EVIL_HOST}/ar"),
        ("suffix_bypass", f"https://{host}.{_EVIL_HOST}/ar"),
        ("backslash_userinfo", f"https://{host}\\@{_EVIL_HOST}/ar"),
        ("encoded_slash", f"/%2f%2f{_EVIL_HOST}/ar"),
        ("encoded_slash_backslash", f"/%2f%5c{_EVIL_HOST}/ar"),
        ("triple_slash", f"///{_EVIL_HOST}/ar"),
        ("scheme_no_slash", f"https:{_EVIL_HOST}/ar"),
    ]


def _location_targets_evil(raw_dest: str, evil_host: str = _EVIL_HOST) -> tuple[bool, str]:
    """Verify whether redirect destination's normalized authority resolves to `evil_host`."""
    if not raw_dest:
        return False, ""
    # Browsers strip ASCII control/whitespace tabs/newlines inside Location URLs
    cleaned = re.sub(r"[\x00-\x20]+", "", raw_dest).strip()
    if not cleaned:
        return False, ""

    # Handle encoded slash/backslash only at the leading authority boundary
    lower_cl = cleaned.lower()
    if lower_cl.startswith(("/%2f", "/%5c", "\\%2f", "\\%5c")):
        prefix = unquote(cleaned[:24]) + cleaned[24:]
        cleaned = prefix

    # Normalize backslashes into forward slashes only before query/fragment
    q_split = re.split(r"([?#])", cleaned, maxsplit=1)
    head = q_split[0].replace("\\", "/")
    tail = "".join(q_split[1:])
    norm = head + tail

    # Single leading slash followed by path (not '//') stays same-origin unless multi-slash
    if norm.startswith("/") and not norm.startswith("//"):
        return False, norm
    # Normalize triple/quad leading slashes `////evil.example` -> `//evil.example`
    if norm.startswith("//"):
        norm = "//" + norm.lstrip("/")
    # Normalize single/missing-slash special scheme quirks (`https:/evil.example`, `https:evil.example`)
    norm = re.sub(r"^(https?:)/*(?=[A-Za-z0-9.\[\]-])", r"\1//", norm, flags=re.I)
    if not norm.startswith(("http://", "https://", "//")):
        return False, norm

    parsed = urlparse(norm if not norm.startswith("//") else f"https:{norm}")
    dest_host = (parsed.hostname or "").lower()
    is_evil = dest_host == evil_host or dest_host.endswith(f".{evil_host}")
    return is_evil, norm


def _find_client_redirect_sink(body: str) -> tuple[str, str] | None:
    """Detect reflected `evil.example` destination inside HTML meta refresh or JS location."""
    if not body or _EVIL_HOST not in body.lower():
        return None
    for sink_kind, pat in (("meta_refresh", _META_REFRESH_RE), ("js_location", _JS_LOC_RE)):
        for m in pat.finditer(body):
            dest = m.group(1).strip()
            ok, norm = _location_targets_evil(dest)
            if ok:
                return sink_kind, norm
    return None


def _candidate_param_indices(params: list[tuple[str, str]], fr) -> list[int]:
    """Select parameter indices matching REDIRECT_PARAMS or reflected in 3xx Location."""
    rh = hdr_map(fr.resp_headers)
    loc = rh.get("location", "")
    picked: list[int] = []
    for idx, (k, v) in enumerate(params):
        low_k = k.lower()
        if low_k in REDIRECT_PARAMS:
            picked.append(idx)
            continue
        if fr.status in (301, 302, 303, 307, 308) and v and len(v) >= 2:
            if (v.startswith(("/", "http://", "https://")) and v in loc):
                picked.append(idx)
    return picked


def _emit_redirect_finding(
    ci: CheckInput,
    *,
    fid: str,
    title: str,
    endpoint: str,
    param: str,
    pname: str,
    pval: str,
    dest: str,
    status: int,
    sink: str,
    oauth_chain: bool,
    poc_url: str,
) -> Finding:
    sev = Severity.HIGH.value if (oauth_chain and fid == "open_redirect") else Severity.MEDIUM.value
    ev = build_evidence(
        classification=f"Open Redirect ({sink})",
        methodology=f"active_{sink}_{pname}",
        target=endpoint,
        param=param,
        false_positive_assessment=(
            "Parsed normalized destination authority against evil.example (query-parameter echo on same host is excluded)."
        ),
        reproduction_steps=f"Send parameter '{param}={pval}' to {endpoint} and inspect {sink} destination.",
        remediation=(
            "Validate redirect destinations against an explicit allowlist of exact hosts or server-mapped destination IDs; "
            "reject protocol-relative '//', backslashes, and userinfo authorities."
        ),
        extra={
            "param": param,
            "payload": pval,
            "location": dest,
            "status": status,
            "sink": sink,
            "oauth_chain_candidate": oauth_chain,
        },
    )
    return make_finding(
        ci.signature,
        fid=fid,
        title=title,
        category="open-redirect",
        severity=sev,
        confidence=Confidence.HIGH.value,
        endpoint=endpoint,
        default_ref="OWASP WSTG-CLNT-04",
        evidence=ev,
        poc=poc_url,
        notes=(
            "Unvalidated redirect destination can be chained with OAuth redirect_uri or SSRF allowlists."
            if oauth_chain
            else "Unvalidated redirect destination allows off-domain redirection."
        ),
    )


def run(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    client = SafeClient(ci.ctx)
    flows = collect_flows(ci, include_recon=True)
    oauth_chain = bool(getattr(ci.oauth_a, "authorize_url", None)) or any(
        "authorize" in (f.path or "").lower() for f in flows
    )

    try:
        for fr in flows:
            method = fr.method.upper()
            if "authorize" in (fr.path or "").lower():
                continue
            p = urlparse(fr.url)
            ep = p.path
            hdrs = clean_req_headers(fr.req_headers)
            targets = _probe_targets(fr.url)

            # 1) Query parameter probes (GET)
            if method == "GET":
                params = parse_qsl(p.query, keep_blank_values=True)
                for idx in _candidate_param_indices(params, fr):
                    k = params[idx][0]
                    if (ep, k.lower()) in seen:
                        continue
                    seen.add((ep, k.lower()))
                    for pname, pval in targets:
                        mut = list(params)
                        mut[idx] = (k, pval)
                        test_url = urlunparse(p._replace(query=urlencode(mut)))
                        try:
                            r = client.get(test_url, headers=hdrs, reason=f"open_redirect:{pname}:{k}")
                        except Exception:
                            continue
                        if r is None:
                            continue
                        if r.status_code in (301, 302, 303, 307, 308):
                            loc = hdr_map(dict(r.headers)).get("location", "")
                            ok, norm_loc = _location_targets_evil(loc)
                            if ok:
                                out.append(_emit_redirect_finding(
                                    ci,
                                    fid="open_redirect",
                                    title=f"Open Redirect ({pname}): parameter '{k}' at {ep}",
                                    endpoint=ep,
                                    param=k,
                                    pname=pname,
                                    pval=pval,
                                    dest=loc or norm_loc,
                                    status=r.status_code,
                                    sink="location_header",
                                    oauth_chain=oauth_chain,
                                    poc_url=test_url,
                                ))
                                break
                        elif r.status_code == 200:
                            sink_hit = _find_client_redirect_sink(r.text or "")
                            if sink_hit is not None:
                                sink_kind, dest = sink_hit
                                out.append(_emit_redirect_finding(
                                    ci,
                                    fid="open_redirect_client_side",
                                    title=f"Client-Side Open Redirect ({sink_kind}/{pname}): '{k}' at {ep}",
                                    endpoint=ep,
                                    param=k,
                                    pname=pname,
                                    pval=pval,
                                    dest=dest,
                                    status=r.status_code,
                                    sink=sink_kind,
                                    oauth_chain=oauth_chain,
                                    poc_url=test_url,
                                ))
                                break

            # 2) Form-urlencoded POST redirect parameters on auth/redirect endpoints
            elif (
                method == "POST"
                and _POST_REDIR_PATH_RE.search(ep)
                and hasattr(client, "post")
                and "application/x-www-form-urlencoded" in hdr_map(fr.req_headers).get("content-type", "").lower()
            ):
                form_params = parse_qsl(fr.req_body or "", keep_blank_values=True)
                for idx in _candidate_param_indices(form_params, fr):
                    k = form_params[idx][0]
                    if (ep, k.lower()) in seen:
                        continue
                    seen.add((ep, k.lower()))
                    for pname, pval in targets[:4]:
                        mut = list(form_params)
                        mut[idx] = (k, pval)
                        try:
                            r = client.post(
                                fr.url, headers=hdrs, content=urlencode(mut).encode(),
                                reason=f"open_redirect:post:{pname}:{k}",
                            )
                        except Exception:
                            continue
                        if r is not None and r.status_code in (301, 302, 303, 307, 308):
                            loc = hdr_map(dict(r.headers)).get("location", "")
                            ok, norm_loc = _location_targets_evil(loc)
                            if ok:
                                out.append(_emit_redirect_finding(
                                    ci,
                                    fid="open_redirect",
                                    title=f"POST Open Redirect ({pname}): field '{k}' at {ep}",
                                    endpoint=ep,
                                    param=k,
                                    pname=pname,
                                    pval=pval,
                                    dest=loc or norm_loc,
                                    status=r.status_code,
                                    sink="post_location_header",
                                    oauth_chain=oauth_chain,
                                    poc_url=fr.url,
                                ))
                                break

            if len(seen) >= 18:
                break
    finally:
        client.close()
    return out
