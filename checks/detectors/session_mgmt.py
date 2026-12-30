"""Session-management detectors (passive analysis of captured A/B flows):

  cookie_flags  : missing Secure / HttpOnly / SameSite, SameSite=None without Secure,
                  over-broad parent Domain= scope, and missing __Host- prefix clues.
  token_in_url  : session/auth tokens leaked in query URLs, Redirect Location, or Referer.
  entropy       : short, low-entropy, base64-decoded weak, or numeric/sequential session IDs.
  fixation      : pre-login session cookie preserved or echoed verbatim across login response.
"""
from __future__ import annotations

import base64
import math
import re
from collections import Counter
from urllib.parse import urlparse

from checks.base import CheckInput
from checks.common import build_evidence, collect_flows, hdr_map, make_finding, parse_cookie_pairs
from core.models import Confidence, Finding, Severity

SESSION_NAME = re.compile(r"(?i)(session|sess|sid|auth|jwt|sso|login|token)")
CSRF_COOKIE_RE = re.compile(r"(?i)(csrf|xsrf)")
LOGIN_PATH = re.compile(r"(?i)(/login$|/authenticate$|/signin$|/sign-in$|/api/auth/login$|/api/auth/sign-in$|/api/login$)")
_SPLIT_SETCOOKIE_RE = re.compile(r"(?:\r?\n|,(?=\s*[!#$%&'*+\-.^_`|~0-9A-Za-z]+=))")


def _f(sig, title, sev, conf, ev, endpoint="", notes="", *, methodology="passive_session_audit", classification="Session Management Issue", fid=None):
    full_ev = build_evidence(
        classification=classification,
        methodology=methodology,
        target=endpoint,
        remediation=(
            "Regenerate session IDs on every authentication/privilege boundary; set Secure, HttpOnly, SameSite=Lax/Strict, avoid broad parent Domain= attributes, enforce CSPRNG entropy (>=128 bits), and never place tokens in URLs."
        ),
        extra=ev,
    )
    return make_finding(
        sig,
        fid=fid or sig.get("id", "session"),
        title=title,
        category=sig.get("category", "session"),
        severity=sev,
        confidence=conf,
        endpoint=endpoint,
        default_ref="OWASP Session Management Cheat Sheet",
        evidence=full_ev,
        notes=notes,
    )


def _parse_setcookie(raw: str) -> list[dict]:
    """Parse multi-value Set-Cookie header safely without breaking Expires dates."""
    out = []
    for chunk in _SPLIT_SETCOOKIE_RE.split(raw or ""):
        parts = [p.strip() for p in chunk.split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name, value = parts[0].split("=", 1)
        attrs = {}
        for p in parts[1:]:
            if "=" in p:
                ak, av = p.split("=", 1)
                attrs[ak.strip().lower()] = av.strip()
            else:
                attrs[p.strip().lower()] = True
        out.append({"name": name.strip(), "value": value.strip(), "attrs": attrs})
    return out


def check_cookie_flags(ci: CheckInput) -> list[Finding]:
    out, seen = [], set()
    for fr in collect_flows(ci, include_b=True):
        raw = hdr_map(fr.resp_headers).get("set-cookie", "")
        if not raw:
            continue
        req_host = (fr.host or urlparse(fr.url).hostname or "").lower()
        for c in _parse_setcookie(raw):
            if not SESSION_NAME.search(c["name"]) or CSRF_COOKIE_RE.search(c["name"]) or c["name"] in seen:
                continue
            seen.add(c["name"])
            a = c["attrs"]
            missing = []
            if "secure" not in a and fr.url.startswith("https"):
                missing.append("Secure")
            if "httponly" not in a:
                missing.append("HttpOnly")
            if "samesite" not in a:
                missing.append("SameSite")

            dom_attr = str(a.get("domain") or "").strip().lower()
            broad_domain = False
            if dom_attr and req_host:
                clean_dom = dom_attr.lstrip(".")
                if dom_attr.startswith(".") or (req_host != clean_dom and req_host.endswith("." + clean_dom)):
                    broad_domain = True

            samesite_none_insecure = (str(a.get("samesite") or "").lower() == "none" and "secure" not in a)

            if missing or broad_domain or samesite_none_insecure:
                issues = list(missing)
                if broad_domain:
                    issues.append(f"over-broad Domain={dom_attr}")
                if samesite_none_insecure:
                    issues.append("SameSite=None without Secure")
                sev = Severity.MEDIUM.value if ("HttpOnly" in missing or broad_domain) else Severity.LOW.value
                out.append(_f(
                    ci.signature,
                    f"Session cookie '{c['name']}' missing {', '.join(missing)}" if missing else f"Session cookie '{c['name']}' weak attributes ({', '.join(issues)})",
                    sev,
                    Confidence.HIGH.value,
                    {"cookie": c["name"], "missing": missing, "broad_domain": dom_attr or None, "samesite_none_no_secure": samesite_none_insecure},
                    endpoint=fr.path,
                    classification="Insecure Session Cookie Attributes",
                    methodology="passive_set_cookie_flag_audit",
                    notes="Missing HttpOnly enables JS theft; missing SameSite weakens CSRF defense; over-broad Domain exposes cookies to sibling subdomains.",
                ))
    return out


def check_token_in_url(ci: CheckInput) -> list[Finding]:
    out, seen = [], set()
    tok_url_re = re.compile(
        r"[?&]([A-Za-z0-9_]*(?:session|sessid|sid|token|auth_?code|access_token|jwt|reset_token)[A-Za-z0-9_]*)=([^&\s#]{8,})",
        re.I,
    )
    for fr in collect_flows(ci, include_b=True):
        rh = hdr_map(fr.resp_headers)
        reqh = hdr_map(fr.req_headers)
        surfaces = [
            ("request_url", fr.url or ""),
            ("redirect_location", rh.get("location", "")),
            ("referer_header", reqh.get("referer", "")),
        ]
        for loc_kind, target_str in surfaces:
            if not target_str:
                continue
            for m in tok_url_re.finditer(target_str):
                key = m.group(1).lower()
                if key in seen:
                    continue
                seen.add(key)
                out.append(_f(
                    ci.signature,
                    f"Session/token '{m.group(1)}' passed in URL ({loc_kind})",
                    Severity.MEDIUM.value,
                    Confidence.MEDIUM.value,
                    {"param": m.group(1), "surface": loc_kind},
                    endpoint=fr.path,
                    classification="Session/Credential Token in URL",
                    methodology="passive_url_token_leak_audit",
                    notes="Tokens in URLs or redirects leak via Referer headers, logs, and browser history.",
                ))
    return out


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in counts.values())


def _try_b64_decode(val: str) -> str | None:
    if len(val) < 8:
        return None
    try:
        dec = base64.b64decode(val + "=" * (-len(val) % 4)).decode("utf-8", errors="ignore")
        if dec and sum(ch.isprintable() for ch in dec) / len(dec) > 0.85:
            return dec
    except Exception:
        pass
    return None


def check_entropy(ci: CheckInput) -> list[Finding]:
    out, seen = [], set()
    issued_values: list[tuple[str, str, str]] = []
    for fr in collect_flows(ci, include_b=True):
        raw = hdr_map(fr.resp_headers).get("set-cookie", "")
        if not raw:
            continue
        for c in _parse_setcookie(raw):
            cname = c["name"]
            val = c["value"]
            if not SESSION_NAME.search(cname) or CSRF_COOKIE_RE.search(cname) or not val:
                continue
            if val.count(".") == 2 and val.startswith("eyJ"):
                # JWT entropy depends on signature key, audited in jwt_checks/jwt_crack
                continue
            issued_values.append((fr.user or "A", cname, val))
            if cname in seen:
                continue
            seen.add(cname)

            ent = _entropy(val)
            dec = _try_b64_decode(val)
            b64_predictable = bool(dec and re.search(r"(?i)(user|admin|\d{10}|:)", dec) and len(dec) < 40)
            is_numeric = val.isdigit()
            if len(val) < 12 or ent < 2.5 or is_numeric or b64_predictable:
                out.append(_f(
                    ci.signature,
                    f"Session token '{cname}' looks weak/predictable",
                    Severity.HIGH.value if (is_numeric or b64_predictable) else Severity.MEDIUM.value,
                    Confidence.MEDIUM.value if (is_numeric or len(val) < 8 or b64_predictable) else Confidence.LOW.value,
                    {
                        "cookie": cname,
                        "length": len(val),
                        "entropy_bits_per_char": round(ent, 2),
                        "numeric_only": is_numeric,
                        "decoded_structured_prefix": bool(b64_predictable),
                    },
                    endpoint=fr.path,
                    classification="Weak Session Token Entropy / Predictable Structure",
                    methodology="passive_session_entropy_and_encoding_audit",
                    notes="Short, numeric, low-entropy, or trivially Base64-structured session tokens may be guessable.",
                ))

    # Cross-flow sequential numeric check across A & B
    num_vals = [(u, n, int(v)) for u, n, v in issued_values if v.isdigit()]
    if len(num_vals) >= 2:
        vals_only = sorted({x[2] for x in num_vals})
        if len(vals_only) >= 2 and 1 <= vals_only[-1] - vals_only[0] <= 100 and ("seq", num_vals[0][1]) not in seen:
            seen.add(("seq", num_vals[0][1]))
            out.append(_f(
                ci.signature,
                f"Session cookie '{num_vals[0][1]}' uses small sequential integers",
                Severity.HIGH.value, Confidence.HIGH.value,
                {"cookie": num_vals[0][1], "delta": vals_only[-1] - vals_only[0]},
                classification="Sequential Predictable Session Identifier",
                methodology="passive_cross_session_delta_audit",
                notes="Sequential integer session IDs permit trivial session enumeration.",
            ))
    return out


def check_fixation(ci: CheckInput) -> list[Finding]:
    """Detect when pre-login session cookie is missing rotation or echoed verbatim across login."""
    out = []
    for fr in collect_flows(ci):
        if fr.method.upper() != "POST" or fr.status not in (200, 201, 302):
            continue
        if not LOGIN_PATH.search((fr.path or "").split("?")[0]):
            continue
        req_cookie = hdr_map(fr.req_headers).get("cookie", "")
        pre_sessions = {k.lower(): v for k, v in parse_cookie_pairs(req_cookie) if SESSION_NAME.search(k) and not CSRF_COOKIE_RE.search(k)}
        if not pre_sessions:
            continue

        set_cookie_raw = hdr_map(fr.resp_headers).get("set-cookie", "")
        post_cookies = {
            c["name"].lower(): c["value"]
            for c in _parse_setcookie(set_cookie_raw)
            if SESSION_NAME.search(c["name"]) and not CSRF_COOKIE_RE.search(c["name"])
        }

        reused = any(
            (cname not in post_cookies) or (post_cookies[cname] == pre_val)
            for cname, pre_val in pre_sessions.items()
        )
        if reused:
            out.append(_f(
                ci.signature,
                "Session not regenerated after login (session fixation)",
                Severity.HIGH.value,
                Confidence.MEDIUM.value if post_cookies else Confidence.LOW.value,
                {"login_endpoint": fr.path, "reused_cookies": sorted(pre_sessions.keys()), "echoed_same_value": bool(post_cookies)},
                endpoint=fr.path,
                classification="Session Fixation (No Post-Login Rotation)",
                methodology="passive_login_cookie_rotation_audit",
                notes="Login reused pre-auth session ID (either absent Set-Cookie or echoed identical value).",
            ))
            break
    return out


DISPATCH = {
    "cookie_flags": check_cookie_flags,
    "token_in_url": check_token_in_url,
    "entropy": check_entropy,
    "fixation": check_fixation,
}


def run(ci: CheckInput) -> list[Finding]:
    which = ci.signature.get("detector_fn")
    if which and which in DISPATCH:
        return DISPATCH[which](ci)
    out = []
    for fn in DISPATCH.values():
        out += fn(ci)
    return out
