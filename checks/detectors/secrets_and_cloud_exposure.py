"""Exposed Secrets, Source Maps, Sensitive Configs & Open Cloud Bucket detector (passive + active).

Passive (`detector_fn: passive`):
  - Emits scored Findings for recon-mined JS/source-map secrets (`attack_surface.json` /
    `js_analysis.json`), masking sensitive credential bodies cleanly.
  - Flags exposed `.js.map` source maps reconstructing first-party application code.
  - Audits captured flows and recon hits for readable `/.git/HEAD`, `/.env`, `/actuator/env`,
    and open S3/GCS/Azure Blob `<ListBucketResult>` / `EnumerationResults` directory listings.

Active (`detector_fn: active`, scope-gated via SafeClient):
  - Safely checks scoped dotfiles/config endpoints (`/.git/HEAD`, `/.env`, `/actuator/env`)
    and in-scope cloud bucket endpoints with soft-404 negative controls.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any
from urllib.parse import urljoin, urlparse

from checks.base import CheckInput
from checks.common import build_evidence, collect_flows, load_attack_surface, make_finding
from core.http import SafeClient
from core.models import Confidence, Finding, Severity

_HIGH_RISK_SECRET_PAT = re.compile(
    r"(?i)(private[_\s-]?key|aws[_\s-]?secret|AKIA[0-9A-Z]{16}|"
    r"sk_live_[0-9a-zA-Z]{10,}|ghp_[0-9A-Za-z]{20,}|xox[baprs]-|"
    r"AIza[0-9A-Za-z_-]{20,}|-----BEGIN\s+[A-Z ]*PRIVATE KEY-----|"
    r"jwt[_\s-]?secret|signing[_\s-]?secret|db[_\s-]?password|database[_\s-]?url)"
)
_GIT_HEAD_RE = re.compile(r"^ref:\s+refs/(?:heads|tags)/[^\r\n]+", re.M)
_DOTENV_RE = re.compile(r"(?m)^(?:APP_KEY|DB_PASSWORD|DB_HOST|AWS_SECRET_ACCESS_KEY|JWT_SECRET|SECRET_KEY|STRIPE_SECRET)\s*=\s*\S+")
_ACTUATOR_SECRET_RE = re.compile(r'(?i)"(password|secret|apiKey|privateKey|jwtSecret|databaseUrl)"\s*:\s*"([^"]{3,})"')
_OPEN_BUCKET_RE = re.compile(
    r"(?is)(<ListBucketResult\b|<EnumerationResults\b[^>]*ServiceEndpoint=|\"kind\"\s*:\s*\"storage#objects\")"
)

_ACTIVE_DOTFILE_CHECKS: tuple[tuple[str, str, str, re.Pattern[str]], ...] = (
    ("/.git/HEAD", "secrets_git_head_exposed", "Exposed Git repository HEAD metadata", _GIT_HEAD_RE),
    ("/.env", "secrets_dotenv_exposed", "Exposed environment configuration (.env)", _DOTENV_RE),
    ("/actuator/env", "secrets_actuator_env_exposed", "Exposed Spring Boot /actuator/env configuration", _ACTUATOR_SECRET_RE),
)


def _mask_secret(raw: str) -> str:
    s = str(raw or "").strip()
    if len(s) <= 8:
        return "****"
    return f"{s[:4]}...{s[-4:]}"


def _sec_finding(
    ci: CheckInput,
    *,
    fid: str,
    title: str,
    severity: str,
    confidence: str,
    endpoint: str,
    classification: str,
    methodology: str,
    remediation: str = "",
    extra: dict[str, Any] | None = None,
    poc: str = "",
    notes: str = "",
) -> Finding:
    ev = build_evidence(
        classification=classification,
        methodology=methodology,
        target=endpoint,
        remediation=(
            remediation
            or "Remove sensitive files/source maps from public web roots, rotate leaked credentials immediately, enforce IAM authentication on cloud storage buckets, and restrict actuator routes."
        ),
        extra=extra,
    )
    return make_finding(
        ci.signature,
        fid=fid,
        title=title,
        category="secrets-exposure",
        severity=severity,
        confidence=confidence,
        endpoint=endpoint,
        default_ref="OWASP A02:2021 / WSTG-CONF-05",
        evidence=ev,
        poc=poc,
        notes=notes,
    )


def _load_js_analysis(ci: CheckInput) -> dict[str, Any]:
    run_dir = getattr(getattr(ci, "ctx", None), "run_dir", "") or ""
    if not run_dir:
        return {}
    path = os.path.join(run_dir, "js_analysis.json")
    if not os.path.isfile(path):
        return {}
    try:
        with open(path) as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _is_soft_404(probe_resp, ctrl_resp) -> bool:
    if probe_resp is None:
        return True
    if probe_resp.status_code != 200:
        return True
    body = probe_resp.text or ""
    if "<html" in body.lower()[:300] or "<!doctype html" in body.lower()[:300]:
        return True
    if ctrl_resp is not None and ctrl_resp.status_code == 200 and body == (ctrl_resp.text or ""):
        return True
    return False


def run_passive(ci: CheckInput) -> list[Finding]:
    """Emit findings for recon secrets, sourcemaps, dotfiles, and open cloud bucket listings."""
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    surface = load_attack_surface(ci)
    js_data = _load_js_analysis(ci)

    # 1) Recon JS / SourceMap extracted secrets (masked cleanly)
    raw_secrets = list(surface.get("exposed_secrets") or []) + list(js_data.get("secrets") or [])
    for item in raw_secrets[:25]:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("type") or item.get("kind") or item.get("name") or "secret")
        val = str(item.get("value") or item.get("match") or item.get("preview") or "")
        src = str(item.get("url") or item.get("file") or item.get("source") or ci.base_url or "/")
        ep = urlparse(src).path if "://" in src else src
        key = ("secret", f"{kind}:{ep}:{_mask_secret(val)}")
        if key in seen:
            continue
        seen.add(key)
        is_crit = bool(_HIGH_RISK_SECRET_PAT.search(kind + " " + val))
        out.append(_sec_finding(
            ci,
            fid="secrets_js_credential_exposed",
            title=f"Hardcoded secret exposed in client asset ({kind}) at {ep}",
            severity=Severity.CRITICAL.value if is_crit else Severity.HIGH.value,
            confidence=Confidence.HIGH.value if val else Confidence.MEDIUM.value,
            endpoint=ep or "/",
            classification="Client-Side Exposed Credential / API Key",
            methodology="passive_recon_js_secret_scan",
            extra={
                "secret_type": kind,
                "masked_preview": _mask_secret(val),
                "source_url": src,
            },
            notes="Client bundle or source map exposed credential material; rotate immediately.",
        ))

    # 2) Exposed source maps (.js.map)
    for sm in (surface.get("exposed_sourcemaps") or [])[:10]:
        if not isinstance(sm, dict):
            continue
        sm_url = str(sm.get("map_url") or "")
        if not sm_url:
            continue
        ep = urlparse(sm_url).path or sm_url
        if ("map", ep) in seen:
            continue
        seen.add(("map", ep))
        files = list(sm.get("first_party_files") or [])[:8]
        out.append(_sec_finding(
            ci,
            fid="secrets_exposed_sourcemap",
            title=f"Production JavaScript source map exposed ({ep})",
            severity=Severity.MEDIUM.value,
            confidence=Confidence.HIGH.value,
            endpoint=ep,
            classification="Exposed Production Source Map",
            methodology="passive_sourcemap_audit",
            extra={
                "sourcemap": sm_url,
                "first_party_files": files,
                "endpoints_recovered": sm.get("endpoints_recovered", 0),
            },
            notes="Exposed .map reveals original TypeScript/JS source, internal routes, and business logic.",
        ))

    # 3) Captured flows & recon-discovered configs/dotfiles/open cloud bucket listings
    for fr in collect_flows(ci, include_recon=True):
        if fr.status != 200 or not fr.resp_body:
            continue
        ep = (fr.path or urlparse(fr.url or "").path).split("?", 1)[0]
        body = fr.resp_body

        if ep.endswith("/.git/HEAD") and _GIT_HEAD_RE.search(body) and ("git", ep) not in seen:
            seen.add(("git", ep))
            out.append(_sec_finding(
                ci,
                fid="secrets_git_head_exposed",
                title=f"Exposed Git repository metadata ({ep})",
                severity=Severity.HIGH.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                classification="Exposed .git Repository Metadata",
                methodology="passive_flow_dotfile_inspection",
                extra={"status": fr.status, "url": fr.url, "sample": body[:80]},
                notes="Publicly readable .git/HEAD frequently allows full source-code reconstruction.",
            ))

        if (ep.endswith("/.env") or "/.env." in ep) and _DOTENV_RE.search(body) and ("env", ep) not in seen:
            seen.add(("env", ep))
            out.append(_sec_finding(
                ci,
                fid="secrets_dotenv_exposed",
                title=f"Exposed environment variables file ({ep})",
                severity=Severity.CRITICAL.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                classification="Exposed .env Secret Configuration",
                methodology="passive_flow_dotenv_inspection",
                extra={"status": fr.status, "url": fr.url},
                notes="Publicly accessible .env file exposed environment secrets.",
            ))

        if "/actuator/env" in ep and _ACTUATOR_SECRET_RE.search(body) and ("act", ep) not in seen:
            seen.add(("act", ep))
            out.append(_sec_finding(
                ci,
                fid="secrets_actuator_env_exposed",
                title=f"Spring Boot actuator environment endpoint publicly readable ({ep})",
                severity=Severity.HIGH.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep,
                classification="Exposed Spring Boot Actuator Configuration",
                methodology="passive_flow_actuator_inspection",
                extra={"status": fr.status, "url": fr.url},
                notes="Actuator /env exposed runtime properties containing sensitive key names.",
            ))

        if _OPEN_BUCKET_RE.search(body) and ("bucket", fr.url) not in seen:
            seen.add(("bucket", fr.url))
            out.append(_sec_finding(
                ci,
                fid="cloud_bucket_public_listing",
                title=f"Public cloud storage bucket listing exposed ({fr.url})",
                severity=Severity.HIGH.value,
                confidence=Confidence.HIGH.value,
                endpoint=ep or fr.url,
                classification="Publicly Listable Cloud Storage Bucket",
                methodology="passive_bucket_listing_fingerprint",
                extra={"bucket_url": fr.url, "status": fr.status},
                notes="Storage endpoint returned unauthenticated bucket object listing XML/JSON.",
            ))

    # 4) Recon cloud_assets surface leads
    cloud_assets = ((surface.get("tech_profile") or {}).get("cloud_assets") or [])
    for asset_u in cloud_assets[:8]:
        u = str(asset_u or "")
        if not u or ("cloud_lead", u) in seen:
            continue
        seen.add(("cloud_lead", u))
        out.append(_sec_finding(
            ci,
            fid="cloud_asset_discovered_surface",
            title=f"Cloud storage/asset URL referenced by application ({urlparse(u).netloc or u})",
            severity=Severity.INFO.value,
            confidence=Confidence.MEDIUM.value,
            endpoint=u,
            classification="Cloud Storage Asset Surface",
            methodology="passive_cloud_asset_discovery",
            extra={"bucket_url": u},
            notes="Verify S3/GCS/Azure ACLs prevent anonymous listing (`ListBucket`) and public object writes.",
        ))
    return out


def run_active(ci: CheckInput) -> list[Finding]:
    """Safely check scoped dotfiles/actuators and in-scope cloud bucket URLs."""
    out: list[Finding] = []
    seen: set[str] = set()
    client = SafeClient(ci.ctx)
    surface = load_attack_surface(ci)

    base = (ci.base_url or "").rstrip("/")
    if not base:
        for fr in collect_flows(ci):
            if fr.url and "://" in fr.url:
                p = urlparse(fr.url)
                base = f"{p.scheme}://{p.netloc}"
                break

    try:
        if base and ci.ctx.scope.allowed(base):
            ctrl_url = f"{base}/__ar_nonexistent_secret_ctrl__"
            try:
                ctrl_resp = client.get(ctrl_url, reason="secrets_exposure:soft404_ctrl")
            except Exception:
                ctrl_resp = None

            for rel_path, fid, title, pat in _ACTIVE_DOTFILE_CHECKS:
                full_u = urljoin(base + "/", rel_path.lstrip("/"))
                if not ci.ctx.scope.allowed(full_u) or rel_path in seen:
                    continue
                try:
                    r = client.get(full_u, reason=f"secrets_exposure:{rel_path}")
                except Exception:
                    continue
                if _is_soft_404(r, ctrl_resp):
                    continue
                if pat.search(r.text or ""):
                    seen.add(rel_path)
                    out.append(_sec_finding(
                        ci,
                        fid=fid,
                        title=f"{title} ({rel_path})",
                        severity=Severity.CRITICAL.value if fid == "secrets_dotenv_exposed" else Severity.HIGH.value,
                        confidence=Confidence.HIGH.value,
                        endpoint=rel_path,
                        classification=title,
                        methodology="active_soft404_verified_config_probe",
                        extra={"url": full_u, "status": r.status_code},
                        poc=f"GET {full_u} returned HTTP {r.status_code} matching verified signature.",
                        notes="Verified with soft-404 control that sensitive file is served publicly.",
                    ))

        # Verify in-scope cloud_assets URLs for anonymous listing without downloading objects
        cloud_assets = ((surface.get("tech_profile") or {}).get("cloud_assets") or [])
        for raw_u in cloud_assets[:6]:
            u = str(raw_u or "").strip()
            if not u.startswith(("http://", "https://")) or u in seen:
                continue
            p = urlparse(u)
            root_u = f"{p.scheme}://{p.netloc}/?list-type=2&max-keys=5"
            if not ci.ctx.scope.allowed(root_u):
                continue
            seen.add(u)
            try:
                rb = client.get(root_u, reason="secrets_exposure:bucket_list_check")
            except Exception:
                continue
            if rb is not None and rb.status_code == 200 and _OPEN_BUCKET_RE.search(rb.text or ""):
                out.append(_sec_finding(
                    ci,
                    fid="cloud_bucket_public_listing",
                    title=f"In-scope cloud storage bucket allows anonymous listing ({p.netloc})",
                    severity=Severity.HIGH.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=f"/{p.netloc}",
                    classification="Publicly Listable Cloud Storage Bucket",
                    methodology="active_scoped_bucket_list_probe",
                    extra={"bucket_url": root_u, "status": rb.status_code},
                    poc=f"GET {root_u} returned HTTP 200 bucket listing.",
                    notes="Storage endpoint allows unauthenticated object enumeration.",
                ))
    finally:
        client.close()
    return out


def run(ci: CheckInput) -> list[Finding]:
    if ci.signature.get("detector_fn") == "active":
        return run_active(ci)
    return run_passive(ci)

