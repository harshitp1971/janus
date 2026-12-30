"""Native / Desktop OAuth 2.0 Loopback & Custom URI Scheme Audits (RFC 8252).

Passive (`detector_fn: passive`):
  - Audits captured `/authorize` flows using loopback (`127.0.0.1`, `localhost`,
    `[::1]`) or custom URI schemes (`app://`, `com.vendor.app:/...`) for missing
    or `plain` PKCE and missing `state`.
Active (`detector_fn: active`, scope-gated via SafeClient):
  - Tests loopback arbitrary port acceptance (`http://127.0.0.1:59999/cb`) when PKCE
    is absent or registered redirect_uri is non-loopback.
  - Tests loopback host confusion (`http://127.0.0.1.attacker.example/cb`).
  - Tests custom URI scheme substitution (`ar7k9z-app://cb` and suffix mutation)
    and optionally traces browser redirect chains via `BrowserVerify` when enabled.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from checks.base import CheckInput
from checks.common import build_evidence, collect_flows, hdr_map, make_finding
from core.http import SafeClient
from core.models import Confidence, Finding, Severity

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_CUSTOM_SCHEME_RE = re.compile(r"^([a-z][a-z0-9+.\-]{1,40}):/", re.I)
_ATK_HOST = "attacker.example"


def _native_finding(
    ci: CheckInput,
    *,
    fid: str,
    title: str,
    severity: str,
    confidence: str,
    endpoint: str,
    classification: str,
    methodology: str,
    remediation: str,
    extra: dict[str, Any] | None = None,
    poc: str = "",
) -> Finding:
    ev = build_evidence(
        classification=classification,
        methodology=methodology,
        target=endpoint,
        param="redirect_uri",
        remediation=remediation,
        extra=extra,
    )
    return make_finding(
        ci.signature,
        fid=fid,
        title=title,
        category="oauth-native",
        severity=severity,
        confidence=confidence,
        endpoint=endpoint,
        default_ref="RFC 8252 (OAuth 2.0 for Native Apps)",
        evidence=ev,
        poc=poc,
    )


def _is_loopback_uri(uri: str) -> bool:
    p = urlparse(uri or "")
    return p.scheme.lower() in ("http", "https") and (p.hostname or "").lower() in _LOOPBACK_HOSTS


def _is_custom_scheme_uri(uri: str) -> bool:
    if not uri:
        return False
    p = urlparse(uri)
    scheme = (p.scheme or "").lower()
    if scheme and scheme not in ("http", "https", "javascript", "data"):
        return True
    return bool(_CUSTOM_SCHEME_RE.match(uri) and not uri.lower().startswith(("http://", "https://")))


def _authorize_urls(ci: CheckInput) -> list[str]:
    urls: list[str] = []
    if getattr(ci.oauth_a, "authorize_url", None):
        urls.append(ci.oauth_a.authorize_url)
    for fr in collect_flows(ci):
        if "authorize" in (fr.url or "").lower() and "redirect_uri=" in (fr.url or "").lower():
            if fr.url not in urls:
                urls.append(fr.url)
    return urls


def run_passive(ci: CheckInput) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    for auth_u in _authorize_urls(ci):
        p = urlparse(auth_u)
        ep = p.path or "/authorize"
        qs = dict(parse_qsl(p.query, keep_blank_values=True))
        redir = qs.get("redirect_uri", "")
        if not redir:
            continue
        is_loop = _is_loopback_uri(redir)
        is_custom = _is_custom_scheme_uri(redir)
        if not (is_loop or is_custom):
            continue

        challenge = qs.get("code_challenge", "")
        method = (qs.get("code_challenge_method") or "").lower()
        if (not challenge or method == "plain") and ("pkce", ep) not in seen:
            seen.add(("pkce", ep))
            out.append(_native_finding(
                ci,
                fid="oauth_native_missing_pkce",
                title=f"Native/Loopback OAuth request lacks S256 PKCE ({ep})",
                severity=Severity.HIGH.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                classification="Native OAuth Missing S256 PKCE (RFC 8252 §8.1)",
                methodology="passive_rfc8252_pkce_audit",
                remediation="Require `code_challenge_method=S256` PKCE for all native/loopback and custom-scheme OAuth public clients (RFC 8252 §8.1).",
                extra={"redirect_uri": redir, "code_challenge_method": method or "missing", "is_loopback": is_loop, "is_custom_scheme": is_custom},
            ))

        if not qs.get("state") and ("state", ep) not in seen:
            seen.add(("state", ep))
            out.append(_native_finding(
                ci,
                fid="oauth_native_missing_state",
                title=f"Native/Loopback OAuth authorize request lacks `state` parameter ({ep})",
                severity=Severity.MEDIUM.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                classification="Native OAuth Missing CSRF State",
                methodology="passive_rfc8252_state_audit",
                remediation="Generate a per-request high-entropy `state` parameter to protect loopback/custom-scheme callbacks from code-injection CSRF.",
                extra={"redirect_uri": redir},
            ))

        if is_custom and ("custom_surface", ep) not in seen:
            seen.add(("custom_surface", ep))
            out.append(_native_finding(
                ci,
                fid="oauth_native_custom_scheme_surface",
                title=f"Native OAuth uses custom URI scheme callback ({urlparse(redir).scheme}://) at {ep}",
                severity=Severity.INFO.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                classification="Custom URI Scheme OAuth Callback Surface (RFC 8252 §7.1)",
                methodology="passive_custom_scheme_discovery",
                remediation="Prefer Claimed HTTPS Universal Links / App Links over custom URI schemes, and enforce S256 PKCE.",
                extra={"redirect_uri": redir, "scheme": urlparse(redir).scheme},
            ))
    return out


def _location_matches(resp, needle: str) -> tuple[bool, str]:
    if resp is None:
        return False, ""
    rh = hdr_map(resp.headers)
    loc = rh.get("location", "")
    if resp.status_code in (301, 302, 303, 307, 308) and loc:
        if needle.lower() in loc.lower() and "error=" not in loc.lower():
            return True, loc
    if resp.status_code == 200:
        body = resp.text or ""
        if re.search(rf'(?i)(?:location(?:\.href)?|url|action)\s*=\s*["\']?[^"\'\s>]*{re.escape(needle)}', body):
            return True, f"body_redirect:{needle}"
    return False, ""


def run_active(ci: CheckInput) -> list[Finding]:
    auth_urls = _authorize_urls(ci)
    if not auth_urls:
        return []
    out: list[Finding] = []
    client = SafeClient(ci.ctx)
    use_browser = bool(((getattr(ci.ctx, "settings", None) or {}).get("agent") or {}).get("browser_verify", False))
    seen: set[tuple[str, str]] = set()

    try:
        for auth_u in auth_urls[:3]:
            parsed = urlparse(auth_u)
            ep = parsed.path or "/authorize"
            base_qs = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True) if k != "redirect_uri"]
            orig_redir = dict(parse_qsl(parsed.query, keep_blank_values=True)).get("redirect_uri", "")
            has_pkce = bool(dict(base_qs).get("code_challenge"))
            if not orig_redir:
                continue

            is_orig_loop = _is_loopback_uri(orig_redir)
            is_orig_custom = _is_custom_scheme_uri(orig_redir)

            probes: list[tuple[str, str, str, str]] = [
                ("loopback_host_confusion", f"http://127.0.0.1.{_ATK_HOST}/cb", f"127.0.0.1.{_ATK_HOST}", "oauth_native_loopback_host_confusion"),
                ("localhost_host_confusion", f"http://localhost.{_ATK_HOST}/cb", f"localhost.{_ATK_HOST}", "oauth_native_loopback_host_confusion"),
                ("custom_scheme_arbitrary", "ar7k9z-app://callback", "ar7k9z-app://", "oauth_native_custom_scheme_hijack"),
            ]
            # Arbitrary port 59999 hijack: risky when PKCE is absent OR original redirect wasn't loopback
            if (not has_pkce) or (not is_orig_loop):
                probes.append((
                    "loopback_arbitrary_port",
                    "http://127.0.0.1:59999/cb",
                    "127.0.0.1:59999",
                    "oauth_native_loopback_port_hijack",
                ))
            if is_orig_custom:
                orig_scheme = urlparse(orig_redir).scheme
                if orig_scheme:
                    probes.append((
                        "custom_scheme_suffix_confusion",
                        f"{orig_scheme}-ar7k9z://callback",
                        f"{orig_scheme}-ar7k9z://",
                        "oauth_native_custom_scheme_hijack",
                    ))

            for label, test_redir, needle, fid in probes:
                if (fid, ep) in seen:
                    continue
                test_url = urlunparse(parsed._replace(query=urlencode(base_qs + [("redirect_uri", test_redir)], doseq=True)))
                try:
                    r = client.get(test_url, reason=f"oauth_native:{label}")
                except Exception:
                    continue
                hit, loc = _location_matches(r, needle)
                if not hit and use_browser:
                    try:
                        from agent.browser import BrowserVerify
                        bv = BrowserVerify(ci.ctx)
                        if bv.available():
                            try:
                                res = bv.check(test_url)
                                final_u = str(res.get("url") or "")
                                if needle.lower() in final_u.lower():
                                    hit, loc = True, final_u
                            finally:
                                bv.close()
                    except Exception:
                        pass
                if hit:
                    seen.add((fid, ep))
                    sev = Severity.CRITICAL.value if "host_confusion" in fid or "custom_scheme" in fid else Severity.HIGH.value
                    out.append(_native_finding(
                        ci,
                        fid=fid,
                        title=f"Native OAuth {label.replace('_', ' ')} accepted at {ep}",
                        severity=sev,
                        confidence=Confidence.HIGH.value,
                        endpoint=ep,
                        classification="Native / Loopback OAuth Redirect Hijack (RFC 8252)",
                        methodology=f"active_oauth_native_{label}",
                        remediation="Enforce exact redirect URI scheme/host allowlists, bind loopback redirections strictly to `127.0.0.1`/`[::1]` with `S256` PKCE, and reject arbitrary custom schemes.",
                        extra={"technique": label, "redirect_uri": test_redir, "location": loc, "status": r.status_code, "has_pkce": has_pkce},
                        poc=test_url,
                    ))
    finally:
        client.close()
    return out


def run(ci: CheckInput) -> list[Finding]:
    if ci.signature.get("detector_fn") == "active":
        return run_active(ci)
    return run_passive(ci)

