"""Unified post-processing pipeline shared by core runner, CLI, and PentestAgent.

Stages:
  1. Grounding / sanity filter (`agent.grounding.filter_grounded`)
  2. Evidence-driven confidence calibration
  3. Verification verdict assignment (confirmed / plausible / heuristic)
  4. Optional independent re-verification replay pass (`checks.reverify`) — replays
     confirmed/plausible PoCs + negative control and demotes non-reproducible ones
  5. Cross-detector canonical deduplication (merging passive+active & multi-URL dupes)
  6. Low-signal INFO surface suppression when stronger findings confirm on same endpoint
  7. Optional unified exploit-chain correlation (`checks.correlator.correlate_findings`)
  8. Submission-grade multi-step reproducible `curl` PoC enrichment
"""
from __future__ import annotations

import copy
import re
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

from agent.grounding import filter_grounded
from checks.correlator import correlate_findings
from core.models import Confidence, Finding, FlowRecord, Severity

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_CONF_RANK = {"high": 0, "medium": 1, "low": 2}
_SIGNAL_NORM_PREFIX_RE = re.compile(r"^(?:deep_[a-z0-9_]+_|auto_[a-z0-9-]+_)")
_SIGNAL_NORM_SUFFIX_RE = re.compile(r"(?:_confirmed|_active|_passive|_surface|_lead|_check)$")

_SYNONYM_GROUPS: dict[str, str] = {
    "oauth_authn_bypass": "authn_bypass",
    "oauth_authn_bypass_confirmed": "authn_bypass",
    "subdomain_takeover_fingerprint": "subdomain_takeover",
    "subdomain_takeover_confirmed": "subdomain_takeover",
    "host_header_xfh_reflection": "host_header_reflection",
    "host_header_injection": "host_header_reflection",
    "xss_passive": "xss_reflected",
    "xss_reflected": "xss_reflected",
    "xss_context_breakout": "xss_reflected",
    "xss_canary_probe": "xss_reflected",
    "ssrf_surface": "ssrf_probe",
    "ssrf_oob_confirmed": "ssrf_probe",
    "ssrf_outbound_fetch_confirmed": "ssrf_probe",
    "file_upload_missing_nosniff": "file_upload_headers",
    "file_upload_missing_origin_isolation": "file_upload_headers",
    "file_upload_served_unsafe_headers": "file_upload_headers",
}


def _canonical_endpoint(endpoint: str) -> str:
    raw = (endpoint or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        raw = urlparse(raw).path or "/"
    else:
        raw = raw.split("?", 1)[0]
    if len(raw) > 1:
        raw = raw.rstrip("/")
    return raw.lower()


def _extract_primary_param(ev: dict[str, Any]) -> str:
    for key in ("param", "field", "header", "cookie", "jwt_field", "query_field"):
        val = ev.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip().lower()
    return ""


def _signal_family(f: Finding) -> str:
    fid = (f.id or "").strip().lower()
    if fid in _SYNONYM_GROUPS:
        return _SYNONYM_GROUPS[fid]
    cleaned = _SIGNAL_NORM_PREFIX_RE.sub("", fid)
    cleaned = _SIGNAL_NORM_SUFFIX_RE.sub("", cleaned)
    return _SYNONYM_GROUPS.get(cleaned, cleaned or fid)


def _winner_score(f: Finding) -> tuple[int, int, int, int, int]:
    """Higher tuple wins when collapsing duplicate findings."""
    ev = f.evidence or {}
    has_ctrl = int(bool(
        ev.get("ctrl_status") is not None
        or ev.get("control_status") is not None
        or ev.get("false_positive_assessment")
        or ev.get("oob_url")
        or ev.get("hits")
        or ev.get("browser_confirmed")
    ))
    return (
        -_SEV_RANK.get((f.severity or "info").lower(), 9),
        -_CONF_RANK.get((f.confidence or "low").lower(), 9),
        has_ctrl,
        1 if (f.poc or "").strip() else 0,
        len(ev),
    )


def _has_strong_proof(ev: dict[str, Any], fid: str, status: Any) -> bool:
    """True when a finding carries direct verification evidence (OOB hit, distinct cross-user
    IDs, cracked secret, confirmed write, non-4xx control differential, etc.) rather than a
    bare passive/static pattern match. Single source of truth for calibration + verdicts."""
    return bool(
        ev.get("oob_url")
        or ev.get("oob_callback")
        or int(ev.get("hits", 0) or 0) > 0
        or ev.get("browser_confirmed") is True
        or ev.get("browser_verification") == "confirmed_unsafe_flow"
        or ev.get("evaluated_marker")
        or ev.get("distinct_ids")
        or ev.get("cracked_secret")
        or ev.get("write_endpoint")
        or ev.get("injected_header")
        or ev.get("oracle_kind")
        or ev.get("css_selector_breakout_survived")
        or (
            (ev.get("ctrl_status") is not None or ev.get("control_status") is not None or ev.get("false_positive_assessment"))
            and status not in (401, 403, 404)
        )
        or (ev.get("dbms_hint") and fid in ("sqli_error_based", "sqli_header_error_based", "sqli_cookie_error_based", "sqli_graphql_arg_error_based", "sqli_xml_error_based"))
        or fid in (
            "jwt_alg_none", "jwt_null_signature", "saml_unsigned", "saml_signature_strip_accepted",
            "crlf_header_injection_confirmed", "crlf_response_splitting_confirmed",
            "crlf_path_header_injection", "crlf_set_cookie_injection",
            "crlf_location_injection", "crlf_passive_header_reflection",
            "command_injection_echo_confirmed", "command_injection_filter_bypass",
            "command_injection_argument_flag", "command_injection_time_blind",
            "command_injection_oob_confirmed",
            "cspt_active_unencoded_path_sink", "cspt_cache_deception_ato",
            "cspt_passive_flow_taint", "cspt_passive_traversal_redirect_trace",
            "cspt_waf_encoding_level_bypass", "cspt_browser_request_confirmed",
            "client_prototype_pollution_confirmed",
            "server_side_prototype_pollution",
            "server_side_prototype_pollution_exposed_headers",
            "server_side_prototype_pollution_status_override",
            "xxe_dtd_entity_expansion", "xxe_json_to_xml_content_type_switch",
            "xxe_xinclude_confirmed", "xxe_svg_upload_entity_expansion",
            "xxe_office_zip_entity_expansion",
            "websocket_unauth_frame_accepted", "websocket_cross_user_frame_idor",
            "bopla_active_field_projection_leak",
            "mass_assignment_unfiltered_canary_bound",
            "priv_esc_active_bfla_confirmed", "priv_esc_active_exposed_admin_route",
            "business_logic_decimal_rounding_abuse", "business_logic_currency_confusion",
            "secrets_dotenv_exposed", "secrets_git_head_exposed",
            "api_hop_by_hop_bypass", "api_scheme_header_bypass",
            "cpdos_hop_by_hop", "cache_poisoning_range_cpdos",
            "path_traversal_less_import_lfi", "ssrf_less_import_oob",
            "xs_leak_search_oracle",
            "modern_api_nextjs_server_action_unauth", "modern_api_nextjs_rsc_unauth_leak",
            "modern_api_sse_unauth_access", "modern_api_grpc_unauth_access", "modern_api_trpc_unauth_access",
            "modern_api_sse_ab_bola", "modern_api_grpc_ab_bola", "modern_api_trpc_ab_bola",
            "ai_unauth_endpoint_accessible", "ai_cross_tenant_context_leak", "ai_tool_ssrf_oob",
            "webhook_hmac_signature_bypass", "webhook_hmac_missing_signature",
            "webhook_stale_timestamp_replay", "webhook_delivery_ssrf_oob",
            "webhook_async_job_unauth",
            "oauth_native_loopback_host_confusion", "oauth_native_loopback_port_hijack",
            "oauth_native_custom_scheme_hijack",
        )
    )


def _is_active_differential(ev: dict[str, Any]) -> bool:
    """An active request was sent and a response/status was observed (weaker than strong proof)."""
    return bool(
        ev.get("ctrl_status") is not None
        or ev.get("control_status") is not None
        or ev.get("mutated_status")
        or ev.get("replay_status")
        or ev.get("probe_url")
        or ev.get("bypass_url")
    )


def assign_verification_verdict(findings: list[Finding]) -> list[Finding]:
    """Tag each finding with an explicit verification verdict so the report (and the human
    triager) can instantly separate what was *verified* from a mere lead. This directly
    targets the #1 failure mode of automated/LLM pentest tools: unverified / hallucinated
    findings reported as if confirmed (see ATOBench, 'Hackers or hallucinators?', 2026).

      confirmed  -> direct proof in evidence (OOB hit, cross-user IDs, write, non-4xx bypass)
      plausible  -> an active probe ran and showed a differential, but no decisive proof
      heuristic  -> passive/static pattern match only; needs manual confirmation
    """
    out: list[Finding] = []
    for orig in findings or []:
        f = copy.copy(orig)
        ev = dict(f.evidence or {})
        fid = (f.id or "").lower()
        status = ev.get("status") or ev.get("mutated_status") or ev.get("replay_status")
        if _has_strong_proof(ev, fid, status):
            verdict = "confirmed"
        elif _is_active_differential(ev) and status not in (401, 403, 404):
            verdict = "plausible"
        else:
            verdict = "heuristic"
        ev["verdict"] = verdict
        f.evidence = ev
        out.append(f)
    return out


def calibrate_confidence(findings: list[Finding]) -> list[Finding]:
    """Normalize Confidence labels consistently based on recorded verification evidence."""
    out: list[Finding] = []
    for orig in findings or []:
        f = copy.copy(orig)
        ev = dict(f.evidence or {})
        sev = (f.severity or Severity.INFO.value).lower()
        fid = (f.id or "").lower()
        status = ev.get("status") or ev.get("mutated_status") or ev.get("replay_status")

        strong_proof = _has_strong_proof(ev, fid, status)

        is_surface_only = bool(sev == Severity.INFO.value or fid.endswith("_surface") or fid in ("webauthn_present", "saml_sso_surface"))
        if sev == Severity.INFO.value and not strong_proof:
            if (f.confidence or "").lower() == Confidence.HIGH.value and is_surface_only:
                f.confidence = Confidence.MEDIUM.value
        elif strong_proof and status not in (401, 403, 404):
            f.confidence = Confidence.HIGH.value
        elif not f.confidence:
            f.confidence = Confidence.MEDIUM.value

        f.evidence = ev
        out.append(f)
    return out


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Collapse passive/active or multi-URL duplicates sharing category, endpoint, param & signal."""
    groups: dict[tuple[str, str, str, str], list[Finding]] = {}
    order: list[tuple[str, str, str, str]] = []

    for f in findings or []:
        ev = f.evidence or {}
        cat = (f.category or "").lower()
        ep = _canonical_endpoint(f.endpoint or str(ev.get("url") or ""))
        param = _extract_primary_param(ev)
        sig = _signal_family(f) if cat != "attack-chain" else (f.id or "")
        key = (cat, ep, param, sig)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(f)

    deduped: list[Finding] = []
    for key in order:
        bucket = groups[key]
        if len(bucket) == 1:
            deduped.append(bucket[0])
            continue
        winner = copy.copy(max(bucket, key=_winner_score))
        ev = dict(winner.evidence or {})
        alt_urls: list[str] = []
        merged_ids: list[str] = []
        for item in bucket:
            if item.endpoint and item.endpoint != winner.endpoint and item.endpoint not in alt_urls:
                alt_urls.append(item.endpoint)
            if item.id and item.id != winner.id and item.id not in merged_ids:
                merged_ids.append(item.id)
        if alt_urls:
            ev["alternate_endpoints"] = alt_urls[:6]
        if merged_ids:
            ev["merged_finding_ids"] = merged_ids[:6]
        ev["deduplicated_count"] = len(bucket)
        winner.evidence = ev
        deduped.append(winner)
    return deduped


def suppress_redundant_info_surfaces(findings: list[Finding]) -> list[Finding]:
    """Drop redundant INFO surface-only hints when the same category+endpoint already confirmed."""
    confirmed_pairs = {
        ((f.category or "").lower(), _canonical_endpoint(f.endpoint))
        for f in findings
        if (f.severity or "").lower() in (
            Severity.CRITICAL.value, Severity.HIGH.value, Severity.MEDIUM.value
        )
    }
    out: list[Finding] = []
    for f in findings:
        sev = (f.severity or "").lower()
        ep_c = _canonical_endpoint(f.endpoint)
        cat = (f.category or "").lower()
        if sev == Severity.INFO.value and (cat, ep_c) in confirmed_pairs:
            continue
        out.append(f)
    return out


def _resolve_target_url(f: Finding, base_url: str = "") -> str:
    ev = f.evidence or {}
    for k in ("probe_url", "bypass_url", "mutated_url", "bucket_url", "url", "device_auth_url", "jwks_url"):
        val = ev.get(k)
        if isinstance(val, str) and val.startswith(("http://", "https://")):
            return val
    ep = (f.endpoint or "").strip()
    if ep.startswith(("http://", "https://")):
        return ep
    base = (base_url or "").strip().rstrip("/") or "https://target.example"
    if ep.startswith("/"):
        return urljoin(base + "/", ep.lstrip("/"))
    return f"{base}/{ep.lstrip('/')}" if ep else base


def _build_repro_steps(f: Finding, *, base_url: str = "") -> list[str]:
    """Build concrete, benign multi-step diagnostic curl commands from Finding evidence."""
    cat = (f.category or "").lower()
    ev = f.evidence or {}
    target_u = _resolve_target_url(f, base_url)
    param = _extract_primary_param(ev) or "id"

    if cat == "attack-chain":
        supp = ev.get("supporting") or []
        steps = [
            f"Step {idx}: Reproduce `{s.get('id')}` ({s.get('category')}) at `{s.get('endpoint') or '/'}`"
            for idx, s in enumerate(supp[:4], 1)
        ]
        if steps:
            steps.append(f"Verify combined outcome: {f.title}")
        return steps

    if cat in ("access-control", "mass-assignment", "graphql"):
        bypass_hdr = ev.get("connection_header")
        if bypass_hdr:
            return [
                f"Step 1 (Negative Control): curl -i -s -H 'Connection: close, X-AR-Bogus-Ctrl-9x' '{target_u}'  # Expect 401/403",
                f"Step 2 (Hop-by-Hop Strip Probe): curl -i -s --http1.1 -H 'Connection: {bypass_hdr}' '{target_u}'",
                f"Expected Signal: Non-401/403 bypass response matching restricted route (observed status={ev.get('status') or '200'}).",
            ]
        return [
            f"Step 1 (Control / Owner A): curl -i -s -H 'Cookie: <SESSION_A>' '{target_u}'  # Expect 200 owner payload",
            f"Step 2 (Cross-User / Bypass): curl -i -s -H 'Cookie: <SESSION_B>' '{target_u}'"
            + (f"  # Or test bypass via `{ev.get('header') or ev.get('bypass_via')}`" if (ev.get("header") or ev.get("bypass_via")) else ""),
            f"Expected Signal: Non-401/403 status matching baseline markers (observed status={ev.get('status') or '200'}).",
        ]

    if cat == "headers":
        return [
            f"Step 1 (Cross-Site Baseline): curl -i -s -H 'Cookie: <SESSION_A>' -H 'Sec-Fetch-Site: cross-site' '{target_u}'",
            f"Step 2 (Search/Isolation Differential): curl -i -s -H 'Cookie: <SESSION_A>' -H 'Sec-Fetch-Site: cross-site' '{ev.get('probe_url') or f.poc or target_u}'",
            f"Expected Signal: Divergent status/size ({ev.get('oracle_kind') or 'missing COOP/CORP/frame-ancestors'}) without Cross-Origin-Resource-Policy enforcement.",
        ]

    if cat == "cors":
        return [
            f"Step 1 (Control Same-Origin): curl -i -s -H 'Origin: https://trusted.example' '{target_u}'",
            f"Step 2 (Untrusted Origin Probe): curl -i -s -H 'Origin: https://evil.example' '{target_u}'",
            "Expected Signal: Response sets `Access-Control-Allow-Origin: https://evil.example` (or `null`) with `Access-Control-Allow-Credentials: true`.",
        ]

    if cat in ("host-header-injection", "web-cache-poisoning", "crlf-injection", "http-smuggling"):
        if f.id == "cpdos_hop_by_hop":
            conn_hdr = f"close, {ev.get('stripped_header') or 'X-Forwarded-Host'}"
            return [
                f"Step 1 (Control Connection Header): curl -i -s --http1.1 -H 'Connection: close, X-AR-Bogus-Ctrl-9x' '{target_u}'  # Expect 200 OK",
                f"Step 2 (Poison Cache via Connection Strip): curl -i -s --http1.1 -H 'Connection: {conn_hdr}' '{target_u}' && curl -i -s '{target_u}'",
                f"Expected Signal: Subsequent clean GET receives cached status {ev.get('cached_status') or '4xx/3xx'}.",
            ]
        if f.id == "cache_poisoning_range_cpdos":
            return [
                f"Step 1 (Baseline Clean GET): curl -i -s '{target_u}'  # Expect full 200 body",
                f"Step 2 (Single-Byte Range Seed + Clean Re-fetch): curl -i -s -H 'Range: bytes=0-0' '{target_u}' && curl -i -s '{target_u}'",
                f"Expected Signal: Subsequent clean GET serves cached partial/206 response ({ev.get('cached_status') or '206'}).",
            ]
        hdr = ev.get("injected_header") or ev.get("header") or ev.get("source") or ("X-Forwarded-Host" if cat != "crlf-injection" else "Query/Path")
        probe_val = ev.get("injected_value") or ev.get("injected") or ev.get("reflected") or "poison-probe.example"
        if cat == "crlf-injection":
            expected_sig = (
                "Arbitrary `Set-Cookie: ar7k9z_ck=1` injected into HTTP response headers enabling session fixation."
                if f.id == "crlf_set_cookie_injection"
                else (
                    "Arbitrary `Location: https://evil.ar7k9z.example/crlf` injected into HTTP response headers."
                    if f.id == "crlf_location_injection"
                    else (
                        "Double-CRLF escaped HTTP headers into response body emitting `ar7k9z_split_body`."
                        if f.id == "crlf_response_splitting_confirmed"
                        else "Arbitrary response header `X-Janus-CRLF: ar7k9z_crlf` injected into HTTP response headers (or split body marker)."
                    )
                )
            )
            return [
                f"Step 1 (Control Request): curl -i -s '{target_u}'  # Confirm canary header/cookie/body absent",
                f"Step 2 (CRLF Canary Probe): curl -i -s '{ev.get('probe_url') or f.poc or target_u}'",
                f"Expected Signal: {expected_sig}",
            ]
        return [
            f"Step 1 (Baseline Cache/Host Control): curl -i -s '{target_u}'",
            f"Step 2 (Unkeyed/Host Differential Probe): curl -i -s -H '{hdr}: {probe_val}' '{target_u}'",
            "Expected Signal: Unkeyed header/value reflected in Location/body or cached for subsequent clean GET.",
        ]

    if cat == "command-surface":
        if f.id == "command_injection_oob_confirmed":
            oob_cb = ev.get("oob_url") or "<OOB_CALLBACK_URL>"
            return [
                f"Step 1 (Control Request): curl -i -s '{target_u}'  # Expect clean response without OOB lookup",
                f"Step 2 (OOB Command Probe on `{param}`): Submit benign callback lookup `{oob_cb}` at `{ev.get('probe_url') or target_u}`",
                f"Expected Signal: Outbound DNS/HTTP hit recorded on OOB listener (`{ev.get('variant') or 'oob'}`).",
            ]
        if f.id == "command_injection_time_blind":
            return [
                f"Step 1 (0s Negative Control): time curl -s '{target_u}'  # Baseline {ev.get('base_s', '<0.8')}s / zero-sleep {ev.get('control_zero_s', '<1')}s",
                f"Step 2 (2s Bounded Delay Probe): time curl -s '{ev.get('probe_url') or target_u}'",
                f"Expected Signal: Consistent ~2s server response delta (`delay_s={ev.get('delay_s')}`, `repeat_s={ev.get('repeat_s')}`).",
            ]
        return [
            f"Step 1 (Clean Control): curl -i -s '{target_u}'  # Verify `{ev.get('evaluated_marker') or 'Usage:'}` absent",
            f"Step 2 (Command/Flag Probe on `{param}`): curl -i -s '{ev.get('probe_url') or f.poc or target_u}'",
            f"Expected Signal: Evaluated marker or CLI flag response observed (`{ev.get('evaluated_marker') or ev.get('match') or f.id}`).",
        ]

    if cat == "cspt":
        if f.id == "cspt_cache_deception_ato":
            decep = ev.get("url") or ev.get("deception_path") or f.poc or target_u
            return [
                f"Step 1 (Victim Authenticated CSPT Trigger): curl -i -s -H 'Cookie: <SESSION_A>' -H 'Authorization: Bearer <TOKEN_A>' '{decep}'",
                f"Step 2 (Attacker Unauthenticated Replay): curl -i -s '{decep}'",
                f"Expected Signal: Unauthenticated replay returns HTTP 200 with cached User A data/tokens (`{ev.get('leaked_markers') or 'token leaked'}`).",
            ]
        return [
            f"Step 1 (Clean Control): curl -i -s '{target_u}'  # Verify `ar7k9z_cspt` absent",
            f"Step 2 (CSPT Traversal Probe on `{param}`): curl -i -s '{ev.get('probe_url') or f.poc or target_u}'",
            f"Expected Signal: Unencoded `../` or `..;/` reaches client `fetch`/`axios`/URL sink (`{ev.get('path_template') or ev.get('variant') or f.id}`).",
        ]

    if cat in ("ssrf", "xxe") or f.id == "ai_tool_ssrf_oob":
        oob_cb = ev.get("oob_url") or ev.get("oob_callback") or "<OOB_CALLBACK_URL>"
        return [
            f"Step 1 (Normal Baseline): curl -i -s '{target_u}'",
            f"Step 2 (Benign Canary Probe): Supply `{oob_cb}` via `{param}` against `{target_u}`",
            "Expected Signal: Outbound callback hit received on controlled OOB listener (or internal entity marker matched).",
        ]

    if cat in ("modern-api", "ai-security"):
        return [
            f"Step 1 (Authorized Baseline): Replay `{target_u}` with User A credentials and inspect HTTP {ev.get('status') or 200} body.",
            f"Step 2 (Unauth / Cross-Tenant Replay): Strip credentials (or swap to User B) at `{ev.get('probe_url') or target_u}`.",
            f"Expected Signal: Endpoint returned HTTP {ev.get('status') or 200} with unauthorized/cross-tenant data (`{f.id}`).",
        ]

    if cat in ("injection-sqli-nosqli", "nosqli", "ssti", "xss", "path-traversal", "open-redirect"):
        write_ep = ev.get("write_endpoint")
        read_ep = ev.get("read_endpoint")
        if write_ep and read_ep:
            w_u = urljoin(base_url.rstrip("/") + "/", str(write_ep).lstrip("/")) if base_url else str(write_ep)
            r_u = urljoin(base_url.rstrip("/") + "/", str(read_ep).lstrip("/")) if base_url else str(read_ep)
            return [
                f"Step 1 (Store Benign Canary): curl -i -s -X POST -H 'Content-Type: application/json' -d '{{\"{param}\":\"{ev.get('probe') or 'canary'}\"}}' '{w_u}'",
                f"Step 2 (Trigger Stored Read): curl -i -s '{r_u}'",
                f"Expected Signal: Second-order evaluation/error differential observed at `{read_ep}` (`{ev.get('evaluated_marker') or ev.get('dbms_hint') or 'confirmed'}`).",
            ]
        return [
            f"Step 1 (Benign Negative Control): curl -i -s '{target_u}'",
            f"Step 2 (Differential Probe on `{param}`): Reproduce probe `{ev.get('probe') or ev.get('context') or param}` at `{target_u}`",
            f"Expected Signal: Differential status/body behavior (`{ev.get('dbms_hint') or ev.get('evaluated_marker') or ev.get('context') or ev.get('status') or 'verified'}`).",
        ]

    if f.id.startswith("dom_") or ev.get("store"):
        store_name = ev.get("store") or "browser storage"
        return [
            f"Step 1 (Inspect Client State): Open `{target_u}` and inspect `window.{store_name}` / DOM script context.",
            f"Expected Signal: Verify `{ev.get('key') or param}` sensitive token exposure in `{store_name}`.",
        ]

    if cat in ("jwt", "oauth-redirect", "oauth-csrf", "oauth-pkce", "oauth-modern", "account-linking", "saml", "webauthn", "password-reset", "mfa"):
        return [
            f"Step 1 (Negative Control / Invalid Assertion): Replay invalid signature/token to `{target_u}` and verify 401/403 rejection.",
            f"Step 2 (Bypass / Tampered Replay): Submit modified parameter/header (`{f.id}`) against `{target_u}`.",
            f"Expected Signal: Accepted with HTTP {ev.get('status') or ev.get('replay_status') or '200/302'} despite failed negative control.",
        ]

    return [
        f"Step 1 (Verify Endpoint): curl -i -s '{target_u}'",
        f"Expected Signal: Confirm `{f.id}` behavior ({ev.get('classification') or f.title}).",
    ]


def enrich_repro_pocs(findings: list[Finding], *, base_url: str = "") -> list[Finding]:
    """Ensure every actionable finding carries structured multi-step reproducible verification."""
    out: list[Finding] = []
    for orig in findings or []:
        f = copy.copy(orig)
        ev = dict(f.evidence or {})
        sev = (f.severity or Severity.INFO.value).lower()
        if sev != Severity.INFO.value:
            steps = _build_repro_steps(f, base_url=base_url)
            if steps:
                ev.setdefault("repro_steps_curl", steps)
                existing_poc = (f.poc or "").strip()
                if not existing_poc or ("Step 1" not in existing_poc and "\n" not in existing_poc):
                    if existing_poc:
                        steps_text = f"Observed Probe: {existing_poc}\n" + "\n".join(steps)
                    else:
                        steps_text = "\n".join(steps)
                    f.poc = steps_text
        f.evidence = ev
        out.append(f)
    return out


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Sort findings deterministically: Severity -> Attack Chains -> Confidence -> Category."""
    return sorted(
        findings or [],
        key=lambda f: (
            _SEV_RANK.get((f.severity or "info").lower(), 9),
            0 if (f.category or "") == "attack-chain" else 1,
            _CONF_RANK.get((f.confidence or "low").lower(), 9),
            (f.category or "").lower(),
            (f.endpoint or "").lower(),
            (f.title or "").lower(),
        ),
    )


def postprocess_with_rejected(
    findings: list[Finding],
    *,
    flows: Optional[list[FlowRecord]] = None,
    endpoints: Optional[list] = None,
    base_url: Optional[str] = None,
    scope=None,
    audit=None,
    correlate: bool = False,
    suppress_info: bool = True,
    target_memory: Any = None,
    reverify_client: Any = None,
    reverify_trials: int = 1,
) -> tuple[list[Finding], list[tuple[Finding, str]]]:
    """Run unified calibration, grounding, deduplication, triage, optional re-verification,
    correlation, and PoC enrichment.

    When `reverify_client` (a `core.http.SafeClient`-like object) is provided, an
    independent replay pass re-sends each confirmed/plausible finding's probe plus a
    negative control and demotes anything that fails to reproduce. It is a no-op when
    `reverify_client` is None (the default), so offline/passive runs are unaffected.
    """
    working = list(findings or [])
    rejected: list[tuple[Finding, str]] = []

    if flows is not None:
        working, rejected = filter_grounded(working, flows, endpoints, base_url, scope, audit)

    if target_memory is not None and base_url:
        kept: list[Finding] = []
        for f in working:
            if target_memory.is_suppressed(base_url, f):
                rejected.append((f, "suppressed by TargetMemory triage history"))
                if audit is not None:
                    audit.record("triage_suppress", f.endpoint or f.id, reason="TargetMemory false_positive/suppressed", finding_id=f.id)
            else:
                kept.append(f)
        working = kept

    working = calibrate_confidence(working)
    working = assign_verification_verdict(working)
    if reverify_client is not None:
        from checks.reverify import reverify_findings
        working = reverify_findings(working, reverify_client, trials=reverify_trials, audit=audit)
    working = deduplicate_findings(working)
    if suppress_info:
        working = suppress_redundant_info_surfaces(working)

    if correlate:
        chains = correlate_findings(working)
        existing_ids = {f.id for f in working}
        for ch in chains:
            if ch.id not in existing_ids:
                working.append(ch)
                existing_ids.add(ch.id)

    working = enrich_repro_pocs(working, base_url=base_url or "")
    working = sort_findings(working)
    return working, rejected


def postprocess_findings(
    findings: list[Finding],
    *,
    flows: Optional[list[FlowRecord]] = None,
    endpoints: Optional[list] = None,
    base_url: Optional[str] = None,
    scope=None,
    audit=None,
    correlate: bool = False,
    suppress_info: bool = True,
    target_memory: Any = None,
    reverify_client: Any = None,
    reverify_trials: int = 1,
) -> list[Finding]:
    """Convenience wrapper returning processed findings cleanly."""
    processed, _ = postprocess_with_rejected(
        findings,
        flows=flows,
        endpoints=endpoints,
        base_url=base_url,
        scope=scope,
        audit=audit,
        correlate=correlate,
        suppress_info=suppress_info,
        target_memory=target_memory,
        reverify_client=reverify_client,
        reverify_trials=reverify_trials,
    )
    return processed
