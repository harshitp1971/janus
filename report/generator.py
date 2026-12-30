"""Render findings to markdown, JSON, interactive HTML, SARIF v2.1.0, and HackerOne/Bugcrowd markdown."""
from __future__ import annotations

import html
import json
import os
import time
from typing import Any
from urllib.parse import urljoin

from core.models import Finding, dump_json

_CWE_BY_CATEGORY: dict[str, tuple[str, str, str]] = {
    "injection-sqli-nosqli": ("CWE-89", "Attackers can read, modify, or extract arbitrary database contents and bypass authentication.", "Use parameterized queries/prepared statements strictly and disable dynamic query string concatenation."),
    "nosqli": ("CWE-943", "Attackers can manipulate NoSQL query operators to bypass authentication or exfiltrate records.", "Validate input scalar types via strict schemas and strip `$`-prefixed operator keys."),
    "command-surface": ("CWE-78", "Attackers can execute arbitrary OS commands on the application host.", "Replace shell invocation with parameterized argv APIs (`shell=False`) and strict character allowlists."),
    "ssti": ("CWE-1336", "Attackers can evaluate arbitrary template expressions leading to server-side code execution.", "Never pass untrusted input into template compilation; render untrusted values strictly as template data."),
    "xxe": ("CWE-611", "Attackers can disclose internal files, perform SSRF, or trigger parser DoS via XML DTD/XInclude processing.", "Disable external entities, DTD declarations, and XInclude in all XML/SVG/Office document parsers."),
    "ssrf": ("CWE-918", "Attackers can pivot server-side HTTP/DNS clients to internal services or cloud metadata endpoints.", "Enforce strict outbound host/scheme allowlists, block private/link-local CIDRs, and disable redirects."),
    "xss": ("CWE-79", "Attackers can execute arbitrary JavaScript in victim browsers to hijack sessions or perform authenticated actions.", "Apply context-aware output encoding, enforce strict CSP/Trusted Types, and sanitize HTML with DOMPurify."),
    "cspt": ("CWE-22", "Attackers can traverse client-side API fetch/XHR paths to trigger unauthorized CSRF actions or cache-deception ATO.", "Encode interpolated path parameters with `encodeURIComponent()` and validate path segments against strict allowlists."),
    "path-traversal": ("CWE-22", "Attackers can traverse directories to read arbitrary files from the host filesystem.", "Canonicalize file paths against an explicit chroot/base directory and validate against a strict file allowlist."),
    "access-control": ("CWE-639", "Unauthorized or lower-privilege users can access or modify cross-tenant objects or privileged functions.", "Enforce server-side object ownership and role authorization checks on every endpoint handler."),
    "mass-assignment": ("CWE-915", "Attackers can bind internal model attributes or trigger excessive sensitive data exposure.", "Bind inputs and serialize outputs strictly via explicit DTO/schema allowlists."),
    "bopla": ("CWE-213", "APIs expose sensitive credential, role, or multi-user PII attributes in responses.", "Filter serialized API responses through explicit public field allowlists."),
    "jwt": ("CWE-347", "Attackers can forge or replay authentication tokens due to weak signature verification or key handling.", "Enforce explicit asymmetric/strong HMAC algorithms, pin trusted JWKS keys, and validate exp/nbf/iss/aud."),
    "oauth-redirect": ("CWE-601", "Attackers can steal OAuth authorization codes or tokens via permissive redirect_uri validation.", "Enforce exact byte-for-byte redirect_uri matching against pre-registered client URLs."),
    "oauth-csrf": ("CWE-352", "Attackers can force victims to link or authorize attacker-controlled OAuth sessions.", "Require high-entropy single-use `state` parameters bound to the user's browser session."),
    "oauth-pkce": ("CWE-345", "Attackers can intercept and redeem authorization codes without possessing the PKCE code_verifier.", "Require `S256` PKCE challenges and reject missing or mismatched `code_verifier` values."),
    "account-linking": ("CWE-287", "Attackers can hijack accounts through unverified email linking or authentication logic flaws.", "Require verified identity claims and explicit authenticated confirmation before linking external IdP accounts."),
    "saml": ("CWE-347", "Attackers can forge SAML assertions via XML signature wrapping, stripping, or comment truncation.", "Verify XML signatures against the exact parsed assertion element using canonicalized strict schema validation."),
    "webauthn": ("CWE-287", "Authentication assertions accept weak ceremonies, missing user verification, or replayed challenges.", "Validate single-use challenges, exact origin/RP ID, signCount monotonicity, and UV flags server-side."),
    "mfa": ("CWE-287", "Attackers can bypass second-factor authentication via step-skipping, brute-force, or type confusion.", "Bind MFA completion to server-side session state and enforce strict per-account attempt lockouts."),
    "password-reset": ("CWE-640", "Attackers can hijack password-reset links via Host header poisoning or token validation flaws.", "Generate reset URLs strictly from a configured canonical origin and use single-use CSPRNG tokens."),
    "csrf": ("CWE-352", "Attackers can force authenticated victims to execute unintended state-changing actions.", "Enforce anti-CSRF tokens alongside `SameSite=Lax/Strict` cookies and Origin/Fetch-Metadata checks."),
    "cors": ("CWE-942", "Malicious origins can make credentialed cross-origin reads of sensitive authenticated API responses.", "Restrict `Access-Control-Allow-Origin` to an exact static allowlist and never combine wildcard/null with credentials."),
    "headers": ("CWE-693", "Missing clickjacking/isolation/CSP headers expose users to framing or cross-site oracle leaks.", "Set `Content-Security-Policy` (`frame-ancestors`), `X-Content-Type-Options: nosniff`, `COOP`, and `CORP`."),
    "host-header-injection": ("CWE-644", "Untrusted Host/X-Forwarded-Host headers poison links, redirects, or routing decisions.", "Ignore forwarding host headers unless received from a trusted proxy and validate against an allowlist."),
    "web-cache-poisoning": ("CWE-444", "Unkeyed headers or path-suffix discrepancies poison shared caches or leak authenticated responses.", "Normalize cache keys, set `Cache-Control: private, no-store` on dynamic/authenticated routes, and strip unkeyed overrides."),
    "crlf-injection": ("CWE-113", "Attackers can inject arbitrary HTTP headers, cookies, or split responses via unescaped line breaks.", "Strip or reject all CR, LF, and Unicode line-break sequences before writing HTTP header values."),
    "http-smuggling": ("CWE-444", "Front-end and back-end proxies disagree on HTTP framing boundaries, enabling request smuggling.", "Enforce HTTP/2 end-to-end where possible and reject ambiguous `Content-Length`/`Transfer-Encoding` combinations."),
    "prototype-pollution": ("CWE-1321", "Attackers can pollute `Object.prototype` properties on the server or client DOM to alter control flow.", "Block `__proto__`, `constructor`, and `prototype` keys during parsing/merging and freeze `Object.prototype`."),
    "deserialization": ("CWE-502", "Untrusted serialized objects reach unsafe deserializers, risking remote code execution.", "Replace native object serialization with JSON schemas and enforce strict type allowlists."),
    "business-logic": ("CWE-840", "Attackers can abuse numeric bounds, currency mismatches, duplicate items, or workflow step skipping.", "Enforce positive server-side bounds, recalculate prices from catalog state, and enforce strict state transitions."),
    "file-upload": ("CWE-434", "Permissive upload handling allows dangerous content-types, Zip Slip, SVG XSS/XXE, or formula injection.", "Validate magic bytes, rename files to UUIDs, enforce `Content-Disposition: attachment`, and sandbox file origins."),
    "race-conditions": ("CWE-362", "Concurrent requests bypass single-use limits, coupon redemption, or balance checks.", "Use database row locks (`SELECT ... FOR UPDATE`), atomic constraints, or idempotency keys."),
    "subdomain-takeover": ("CWE-350", "Dangling DNS CNAME records allow third-party registration and origin takeover.", "Remove dangling DNS records or claim/deprovision unused external hosting endpoints."),
    "secrets-exposure": ("CWE-798", "Credentials, `.env`/`.git` files, or source maps leak sensitive secrets and internal routes.", "Revoke exposed credentials immediately, block dotfile access, and strip source maps from production."),
    "websocket": ("CWE-1385", "Missing Origin validation or frame authorization exposes authenticated WebSocket channels to hijacking.", "Validate `Origin` strictly during WebSocket handshake and authorize every inbound frame."),
    "graphql": ("CWE-285", "Exposed introspection, batching, or unauthenticated resolvers leak schema and sensitive data.", "Disable introspection in production, enforce query depth/batch limits, and authorize every field resolver."),
    "session": ("CWE-613", "Weak cookie flags, predictable tokens, or missing logout invalidation allow session hijacking.", "Set `HttpOnly`, `Secure`, `SameSite` flags, use CSPRNG tokens, and revoke sessions server-side on logout."),
    "open-redirect": ("CWE-601", "Attackers can redirect users from trusted origins to external phishing or OAuth token-capture URLs.", "Restrict redirect targets to relative paths or an exact allowlisted host set."),
    "modern-api": ("CWE-287", "Modern streaming, RPC, or SSR hydration endpoints (Next.js Server Actions/RSC, tRPC, gRPC-Web, SSE) expose unauthenticated or cross-tenant execution.", "Enforce per-action session checks, Origin validation, and object ownership authorization inside RSC/RPC handlers."),
    "ai-security": ("CWE-284", "AI/LLM endpoints or tool integrations allow unauthenticated inference, cross-tenant RAG context leakage, or outbound tool SSRF.", "Enforce tenant isolation across RAG stores/threads, authenticate inference APIs, and allowlist tool outbound URLs."),
    "webhook-security": ("CWE-345", "Webhook receivers accept unsigned/invalid HMAC payloads or stale timestamps, or webhook delivery URLs trigger outbound SSRF.", "Verify raw-body HMAC signatures with constant-time comparison, enforce a 5-minute timestamp window, and allowlist outbound webhook hosts."),
    "oauth-native": ("CWE-601", "Native/desktop OAuth authorization flows allow loopback host confusion, arbitrary custom schemes, or lack S256 PKCE.", "Enforce RFC 8252 S256 PKCE, restrict loopback binds strictly to 127.0.0.1/[::1], and validate exact custom scheme redirect URIs."),
    "attack-chain": ("CWE-284", "Multiple verified vulnerabilities chain together into a high-impact compromise path.", "Remediate every underlying primitive in the chain to break the multi-step exploit path."),
}

_CVSS_BY_SEVERITY: dict[str, tuple[str, float, str]] = {
    "critical": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N", 9.3, "P1 / Critical"),
    "high": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 8.2, "P2 / High"),
    "medium": ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N", 5.4, "P3 / Medium"),
    "low": ("CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N", 3.1, "P4 / Low"),
    "info": ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "Informational"),
}


def _cwe_and_cvss(f: Finding) -> tuple[str, str, float, str, str, str]:
    cat = (f.category or "").lower()
    sev = (f.severity or "medium").lower()
    cwe, impact, default_rem = _CWE_BY_CATEGORY.get(
        cat,
        ("CWE-200", "Verified security weakness exposing application data or authorization boundaries.", "Apply defense-in-depth validation and least-privilege access controls."),
    )
    if cat == "mass-assignment" and "bopla" in (f.id or "").lower():
        cwe, impact, default_rem = _CWE_BY_CATEGORY["bopla"]
    vec, score, prio = _CVSS_BY_SEVERITY.get(sev, _CVSS_BY_SEVERITY["medium"])
    remediation = str((f.evidence or {}).get("remediation") or default_rem)
    return cwe, vec, score, prio, impact, remediation


def _sarif_uri(endpoint: str, target: str) -> str:
    ep = (endpoint or "").strip() or "/"
    if ep.startswith(("http://", "https://")):
        return ep
    if target and target.startswith(("http://", "https://")):
        return urljoin(target.rstrip("/") + "/", ep.lstrip("/"))
    return ep.lstrip("/") or "root"


def generate_sarif(run_dir: str, findings: list[Finding], target: str = "") -> str:
    """Export findings to SARIF v2.1.0 (`report.sarif`) for GitHub Code Scanning / CI."""
    findings = _sorted_findings(findings)
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        sev = (f.severity or "info").lower()
        cwe, vec, score, _prio, impact, remediation = _cwe_and_cvss(f)
        rid = str(f.id or f.category or "janus_finding")
        if rid not in rules_by_id:
            rules_by_id[rid] = {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": (f.title or rid)[:200]},
                "fullDescription": {"text": f"{f.notes or impact} Remediation: {remediation}"[:1000]},
                "help": {"text": remediation, "markdown": f"**CWE:** {cwe}\n\n**Remediation:** {remediation}"},
                "properties": {
                    "tags": ["security", f.category or "appsec", cwe],
                    "security-severity": f"{score:.1f}",
                },
            }

        level = "error" if sev in ("critical", "high") else ("warning" if sev == "medium" else "note")
        verdict = (f.evidence or {}).get("verdict", "heuristic")
        poc_txt = _format_poc_text(f)
        results.append({
            "ruleId": rid,
            "level": level,
            "message": {
                "text": f"{f.title} [severity={sev}, confidence={f.confidence}, verdict={verdict}, cwe={cwe}]",
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": _sarif_uri(f.endpoint, target)},
                },
            }],
            "properties": {
                "category": f.category,
                "severity": sev,
                "confidence": f.confidence,
                "verdict": verdict,
                "cwe": cwe,
                "cvss_vector": vec,
                "cvss_score": score,
                "endpoint": f.endpoint,
                "poc": poc_txt,
            },
        })

    sarif_doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Janus",
                    "semanticVersion": "0.1.0",
                    "informationUri": "https://github.com/janus/janus",
                    "rules": list(rules_by_id.values()),
                },
            },
            "results": results,
        }],
    }
    sarif_path = os.path.join(run_dir, "report.sarif")
    dump_json(sarif_path, sarif_doc)
    return sarif_path


def generate_bounty_submissions(run_dir: str, findings: list[Finding], target: str = "") -> str:
    """Write ready-to-submit HackerOne / Bugcrowd Markdown reports (`bounty_submissions.md`)
    for P1/P2 (and confirmed P3) findings with CWE, CVSS v3.1, Impact, PoC, and Remediation."""
    findings = _sorted_findings(findings)
    eligible = [
        f for f in findings
        if (f.severity or "").lower() in ("critical", "high")
        or (f.category or "") == "attack-chain"
        or ((f.severity or "").lower() == "medium" and (f.evidence or {}).get("verdict") == "confirmed")
    ]
    lines = [
        "# Janus Bug Bounty Submission Drafts (HackerOne / Bugcrowd Format)",
        "",
        f"- **Target:** `{target or 'n/a'}`",
        f"- **Generated:** {time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"- **Ready Submissions:** {len(eligible)}",
        "",
        "---",
        "",
    ]
    if not eligible:
        lines.append("_No P1/P2 or confirmed P3 findings require bounty submission export in this run._")
    for idx, f in enumerate(eligible, 1):
        cwe, vec, score, prio, impact, remediation = _cwe_and_cvss(f)
        verdict = (f.evidence or {}).get("verdict", "heuristic")
        poc_txt = _format_poc_text(f) or f"Target endpoint: `{f.endpoint or target or '/'}`"
        lines += [
            f"## Submission {idx}: {f.title}",
            "",
            f"- **Severity / Priority:** `{prio}` (`{(f.severity or '').upper()}`)",
            f"- **Weakness:** `{cwe}`  ·  **Category:** `{f.category}`",
            f"- **CVSS v3.1:** `{score:.1f}` (`{vec}`)",
            f"- **Asset / Endpoint:** `{f.endpoint or target or '—'}`",
            f"- **Verification Verdict:** `{verdict}` (Confidence: `{f.confidence}`)",
            "",
            "### Summary",
            f"{f.notes or f.title}",
            "",
            "### Impact",
            impact,
            "",
            "### Steps to Reproduce (PoC)",
            "```bash",
            poc_txt,
            "```",
            "",
            "### Remediation",
            remediation,
            "",
            "---",
            "",
        ]
    bounty_path = os.path.join(run_dir, "bounty_submissions.md")
    with open(bounty_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    return bounty_path

_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_CONF_ORDER = {"high": 0, "medium": 1, "low": 2}
_SEV_COLORS = {
    "critical": "#ef4444",
    "high": "#f97316",
    "medium": "#eab308",
    "low": "#38bdf8",
    "info": "#94a3b8",
}


def _sorted_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            _ORDER.get((f.severity or "info").lower(), 9),
            0 if (f.category or "") == "attack-chain" else 1,
            _CONF_ORDER.get((f.confidence or "low").lower(), 9),
            (f.category or "").lower(),
        ),
    )


def _format_poc_text(f: Finding) -> str:
    repro = (f.evidence or {}).get("repro_steps_curl")
    if isinstance(repro, list) and repro and not (f.poc or "").strip():
        return "\n".join(str(x) for x in repro)
    return str(f.poc or "")


def _load_trace(run_dir: str) -> list[dict[str, Any]]:
    trace_path = os.path.join(run_dir, "thinking_trace.json")
    if not os.path.isfile(trace_path):
        return []
    try:
        with open(trace_path) as f:
            data = json.load(f)
            return data if isinstance(data, list) else []
    except Exception:
        return []


def _load_attack_surface(run_dir: str) -> dict[str, Any]:
    surf_path = os.path.join(run_dir, "attack_surface.json")
    if not os.path.isfile(surf_path):
        return {}
    try:
        with open(surf_path) as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def generate_html(run_dir: str, findings: list[Finding], target: str = "",
                  trace: list[dict[str, Any]] | None = None,
                  surface: dict[str, Any] | None = None) -> str:
    """Write a self-contained, XSS-escaped interactive HTML report in `run_dir`."""
    findings = _sorted_findings(findings)
    trace = trace if trace is not None else _load_trace(run_dir)
    surface = surface if surface is not None else _load_attack_surface(run_dir)
    counts: dict[str, int] = {k: 0 for k in _ORDER}
    for f in findings:
        sev = (f.severity or "info").lower()
        counts[sev] = counts.get(sev, 0) + 1

    esc = lambda v: html.escape(str(v or ""), quote=True)
    pills = "".join(
        f'<button class="pill" data-sev="{sev}" style="border-color:{_SEV_COLORS[sev]}" '
        f'onclick="filterSev(\'{sev}\')">{sev.upper()}: <strong>{counts[sev]}</strong></button>'
        for sev in _ORDER
    )

    surface_html = ""
    if surface:
        tp = surface.get("tech_profile") or {}
        techs = ", ".join(tp.get("technologies") or []) or "none"
        wafs = ", ".join(tp.get("waf_cdn") or []) or "none"
        specs = ", ".join((surface.get("discovered_specs") or {}).keys()) or "none"
        recs = ", ".join(surface.get("recommended_categories") or []) or "—"
        idps = ", ".join(surface.get("idp_providers") or tp.get("idp_providers") or []) or "none"
        privs = ", ".join(surface.get("privileged_field_candidates") or []) or "none"
        shadows = len(surface.get("shadow_routes") or [])
        hid_m = len(surface.get("hidden_methods") or [])
        subs = surface.get("subdomains") or {}
        in_subs = len(subs.get("in_scope_subdomains") or [])
        hyps = surface.get("recon_hypotheses") or []
        hyp_conf = sum(1 for h in hyps if h.get("verdict") == "confirmed")
        drift = surface.get("surface_drift") or {}
        drift_html = ""
        if drift.get("has_previous"):
            drift_html = (
                f'<p class="sub">Surface Drift: +<strong>{len(drift.get("new_endpoints") or [])}</strong> new endpoints, '
                f'-<strong>{len(drift.get("removed_endpoints") or [])}</strong> removed, '
                f'+<strong>{len(drift.get("new_js_params") or [])}</strong> new JS params, '
                f'secrets delta: <strong>{esc(drift.get("secrets_delta", 0))}</strong></p>'
            )
        surface_html = (
            f'<section class="card telemetry">'
            f'<h2>Recon &amp; Attack Surface Intelligence</h2>'
            f'<p>Endpoints: <strong>{esc(surface.get("endpoint_count", 0))}</strong> · '
            f'Tech: <code>{esc(techs)}</code> · WAF/CDN: <code>{esc(wafs)}</code> · IdPs: <code>{esc(idps)}</code> · '
            f'Specs: <code>{esc(specs)}</code> · SourceMaps: <strong>{len(surface.get("exposed_sourcemaps") or [])}</strong> · '
            f'Secrets: <strong>{len(surface.get("exposed_secrets") or [])}</strong></p>'
            f'<p class="sub">Adaptive Recon: hypotheses confirmed <strong>{hyp_conf}/{len(hyps)}</strong> · '
            f'Subdomains (in-scope): <strong>{in_subs}</strong> · API Shadows: <strong>{shadows}</strong> · '
            f'Hidden Verbs: <strong>{hid_m}</strong> · Privileged Schema Keys: <code>{esc(privs)}</code></p>'
            f'{drift_html}'
            f'<p class="sub">Recommended checks: <code>{esc(recs)}</code></p>'
            f'</section>'
        )

    trace_html = ""
    if trace:
        confirmed_t = [t for t in trace if t.get("verdict") == "confirmed"]
        rejected_t = [t for t in trace if t.get("verdict") == "rejected"]
        items = "".join(
            f'<li><span class="tag">{esc(t.get("lens"))}</span> '
            f'{esc(t.get("hypothesis"))} <code>{esc(t.get("target_path"))}</code></li>'
            for t in confirmed_t[:10]
        )
        trace_html = (
            f'<section class="card telemetry">'
            f'<h2>Agent Deep-Thinking &amp; Grounding Telemetry</h2>'
            f'<p>Lateral hypotheses tested: <strong>{len(trace)}</strong> · '
            f'Confirmed: <strong>{len(confirmed_t)}</strong> · '
            f'Filtered/Rejected: <strong>{len(rejected_t)}</strong></p>'
            f'{"<ul>" + items + "</ul>" if items else ""}'
            f'</section>'
        )

    cards: list[str] = []
    info_cards: list[str] = []
    for i, f in enumerate(findings, 1):
        sev = (f.severity or "info").lower()
        color = _SEV_COLORS.get(sev, "#94a3b8")
        ev_block = (
            f'<details open><summary>Evidence</summary><pre>{esc(_short(f.evidence))}</pre></details>'
            if f.evidence else ""
        )
        poc_txt = _format_poc_text(f)
        poc_block = (
            f'<details open><summary>Reproducible Verification Sequence</summary><pre>{esc(poc_txt)}</pre></details>'
            if poc_txt else ""
        )
        cves = f" · CVEs: {esc(', '.join(f.cve_examples))}" if f.cve_examples else ""
        card_html = (
            f'<article class="card finding" data-sev="{esc(sev)}" '
            f'data-text="{esc((f.title + " " + f.category + " " + (f.endpoint or "")).lower())}">'
            f'<div class="card-head">'
            f'<span class="badge" style="background:{color}">{esc(sev.upper())}</span>'
            f'<h3>{i}. {esc(f.title)}</h3>'
            f'</div>'
            f'<div class="meta">Category: <code>{esc(f.category)}</code> · '
            f'Verdict: <strong>{esc((f.evidence or {}).get("verdict", "heuristic"))}</strong> · '
            f'Confidence: <strong>{esc(f.confidence)}</strong> · '
            f'Endpoint: <code>{esc(f.endpoint or "—")}</code> · '
            f'Ref: {esc(f.rfc9700_ref or "—")}{cves}</div>'
            f'{"<p>" + esc(f.notes) + "</p>" if f.notes else ""}'
            f'{ev_block}{poc_block}'
            f'</article>'
        )
        if sev == "info":
            info_cards.append(card_html)
        else:
            cards.append(card_html)

    if not cards and not info_cards:
        empty_msg = '<p class="empty">No findings detected.</p>'
    else:
        empty_msg = "".join(cards)
        if info_cards:
            empty_msg += (
                f'<details class="card"><summary>Informational &amp; Reconnaissance Surface Leads ({len(info_cards)})</summary>'
                f'<div style="margin-top:12px">{"".join(info_cards)}</div></details>'
            )
    doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Janus Security Report — {esc(target or "target")}</title>
<style>
  :root {{ --bg:#0f172a; --card:#1e293b; --border:#334155; --fg:#f8fafc; --muted:#94a3b8; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--fg); line-height:1.5; padding:24px; }}
  .wrap {{ max-width:1050px; margin:0 auto; }}
  header {{ display:flex; flex-wrap:wrap; justify-content:space-between; align-items:flex-end; gap:12px; border-bottom:1px solid var(--border); padding-bottom:16px; margin-bottom:20px; }}
  h1 {{ margin:0; font-size:1.6rem; }}
  .sub {{ color:var(--muted); font-size:0.9rem; }}
  .controls {{ display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-bottom:18px; }}
  .pill {{ background:var(--card); color:var(--fg); border:1.5px solid var(--border); border-radius:999px; padding:5px 12px; cursor:pointer; font-size:0.8rem; }}
  .pill.active {{ background:#334155; }}
  input[type="search"] {{ margin-left:auto; background:var(--card); color:var(--fg); border:1px solid var(--border); border-radius:8px; padding:7px 12px; min-width:240px; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; margin-bottom:14px; }}
  .card-head {{ display:flex; align-items:center; gap:10px; margin-bottom:8px; }}
  .card-head h3 {{ margin:0; font-size:1.05rem; }}
  .badge {{ color:#0f172a; font-weight:700; font-size:0.72rem; padding:3px 8px; border-radius:6px; letter-spacing:0.03em; }}
  .meta {{ color:var(--muted); font-size:0.85rem; margin-bottom:8px; }}
  code {{ background:#0b1220; padding:1px 6px; border-radius:4px; font-size:0.85em; }}
  pre {{ background:#0b1220; padding:12px; border-radius:8px; overflow-x:auto; font-size:0.82rem; border:1px solid #1f2937; }}
  summary {{ cursor:pointer; color:#38bdf8; font-size:0.88rem; margin-top:6px; }}
  .tag {{ background:#334155; padding:2px 6px; border-radius:4px; font-size:0.78rem; }}
  .telemetry h2 {{ margin-top:0; font-size:1.1rem; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>Janus Security Report</h1>
      <div class="sub">Target: <code>{esc(target or "n/a")}</code> · Generated: {esc(time.strftime("%Y-%m-%d %H:%M:%S"))} · Total Findings: <strong>{len(findings)}</strong></div>
    </div>
  </header>
  <div class="controls">
    <button class="pill active" data-sev="all" onclick="filterSev('all')">ALL: <strong>{len(findings)}</strong></button>
    {pills}
    <input id="searchBox" type="search" placeholder="Filter by title, category, endpoint..." oninput="applyFilters()"/>
  </div>
  {surface_html}
  {trace_html}
  <main id="findingsList">{empty_msg}</main>
</div>
<script>
let currentSev = 'all';
function filterSev(sev) {{
  currentSev = sev;
  document.querySelectorAll('.pill').forEach(p => p.classList.toggle('active', p.dataset.sev === sev));
  applyFilters();
}}
function applyFilters() {{
  const q = (document.getElementById('searchBox').value || '').toLowerCase();
  document.querySelectorAll('.finding').forEach(el => {{
    const okSev = (currentSev === 'all' || el.dataset.sev === currentSev);
    const okTxt = (!q || el.dataset.text.includes(q));
    el.style.display = (okSev && okTxt) ? '' : 'none';
  }});
}}
</script>
</body>
</html>
"""
    html_path = os.path.join(run_dir, "report.html")
    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(doc)
    return html_path


def generate(run_dir: str, findings: list[Finding], target: str = "") -> tuple[str, str]:
    findings = _sorted_findings(findings)
    json_path = os.path.join(run_dir, "report.json")
    md_path = os.path.join(run_dir, "report.md")
    dump_json(json_path, [f.to_dict() for f in findings])

    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    lines = [
        "# Janus Report",
        "",
        f"- **Target:** {target or 'n/a'}",
        f"- **Date:** {time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"- **Findings:** {len(findings)}  "
        + " · ".join(f"{k}: {v}" for k, v in sorted(counts.items(), key=lambda x: _ORDER.get(x[0], 9))),
        "",
        "---",
        "",
    ]

    surface = _load_attack_surface(run_dir)
    if surface:
        tp = surface.get("tech_profile") or {}
        idps = ", ".join(surface.get("idp_providers") or tp.get("idp_providers") or []) or "none"
        privs = ", ".join(surface.get("privileged_field_candidates") or []) or "none"
        hyps = surface.get("recon_hypotheses") or []
        hyp_conf = sum(1 for h in hyps if h.get("verdict") == "confirmed")
        subs = surface.get("subdomains") or {}
        lines += [
            "## Recon & Attack Surface Intelligence",
            "",
            f"- **Endpoints Mapped:** {surface.get('endpoint_count', 0)}  ·  **In-Scope Subdomains:** {len(subs.get('in_scope_subdomains') or [])}",
            f"- **Tech Stack:** {', '.join(tp.get('technologies') or []) or 'none'}  ·  "
            f"**WAF/CDN:** {', '.join(tp.get('waf_cdn') or []) or 'none'}  ·  "
            f"**IdPs:** {idps}  ·  "
            f"**Auth:** {', '.join(tp.get('auth_schemes') or []) or 'none'}",
            f"- **Specs:** {', '.join((surface.get('discovered_specs') or {}).keys()) or 'none'}  ·  "
            f"**Exposed SourceMaps:** {len(surface.get('exposed_sourcemaps') or [])}  ·  "
            f"**Secret Matches:** {len(surface.get('exposed_secrets') or [])}",
            f"- **Adaptive Recon:** hypotheses confirmed {hyp_conf}/{len(hyps)}  ·  "
            f"**API Shadow Versions:** {len(surface.get('shadow_routes') or [])}  ·  "
            f"**Hidden Verbs:** {len(surface.get('hidden_methods') or [])}  ·  "
            f"**Privileged Fields:** {privs}",
        ]
        drift = surface.get("surface_drift") or {}
        if drift.get("has_previous"):
            lines.append(
                f"- **Attack Surface Drift:** +{len(drift.get('new_endpoints') or [])} new endpoints · "
                f"-{len(drift.get('removed_endpoints') or [])} removed · "
                f"+{len(drift.get('new_js_params') or [])} JS params · "
                f"secrets delta `{drift.get('secrets_delta', 0)}`"
            )
        lines += [
            "",
            "---\n",
        ]

    trace = _load_trace(run_dir)
    if trace:
        confirmed_t = [t for t in trace if t.get("verdict") == "confirmed"]
        rejected_t = [t for t in trace if t.get("verdict") == "rejected"]
        lines += [
            "## Agent Thinking & Grounding Telemetry",
            "",
            f"- **Lateral hypotheses tested:** {len(trace)} "
            f"(`confirmed`: {len(confirmed_t)}, `rejected/filtered`: {len(rejected_t)})",
            "",
        ]
        for t in confirmed_t[:5]:
            lines.append(f"- **Confirmed [{t.get('lens')}]:** {t.get('hypothesis')} (`{t.get('target_path')}`)")
        if confirmed_t:
            lines.append("")
        lines.append("---\n")

    actionable_md = [f for f in findings if (f.severity or "").lower() != "info"]
    info_md = [f for f in findings if (f.severity or "").lower() == "info"]

    if not findings:
        lines.append("_No findings._")
    for i, f in enumerate(actionable_md, 1):
        lines += [
            f"## {i}. {f.title}  `{f.severity.upper()}`  _[{(f.evidence or {}).get('verdict', 'heuristic')}]_",
            "",
            f"- **Category:** {f.category}",
            f"- **Verification:** `{(f.evidence or {}).get('verdict', 'heuristic')}`"
            " (confirmed = direct proof · plausible = active differential · heuristic = static/passive, verify manually)",
            f"- **Confidence:** {f.confidence}",
            f"- **Endpoint:** {f.endpoint or '—'}",
            f"- **Reference:** {f.rfc9700_ref or '—'}"
            + (f"  ·  CVEs: {', '.join(f.cve_examples)}" if f.cve_examples else ""),
            "",
        ]
        if f.notes:
            lines += [f"{f.notes}", ""]
        if f.evidence:
            lines += ["**Evidence:**", "", "```json", _short(f.evidence), "```", ""]
        poc_txt = _format_poc_text(f)
        if poc_txt:
            lines += ["**Reproducible Verification Sequence:**", "", "```bash", poc_txt, "```", ""]
        lines.append("---\n")

    if info_md:
        lines += [
            f"## Informational & Reconnaissance Surface Appendix ({len(info_md)})",
            "",
        ]
        for idx_i, f in enumerate(info_md, 1):
            lines.append(
                f"{idx_i}. **[{f.category}]** {f.title} (`{f.endpoint or '—'}` · conf: `{f.confidence}`)"
            )
        lines.append("\n---\n")

    with open(md_path, "w") as fh:
        fh.write("\n".join(lines))
    generate_html(run_dir, findings, target, trace=trace, surface=surface)
    generate_sarif(run_dir, findings, target)
    generate_bounty_submissions(run_dir, findings, target)
    return md_path, json_path


def _short(obj) -> str:
    s = json.dumps(obj, indent=2, default=str)
    return s if len(s) < 1500 else s[:1500] + "\n..."
