"""Per-target persistent security intelligence across runs.

Stores discovered tech stack, WAF signatures, effective attack methods, and
false-positive endpoint exclusions cleanly under a JSON file per target host.
"""
from __future__ import annotations

import json
import os
import re
import time
from typing import Any
from urllib.parse import urlparse

DEFAULT_TARGET_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "learning",
    "targets",
)


def _safe_host(host_or_url: str) -> str:
    raw = host_or_url or "unknown"
    if "://" in raw:
        raw = urlparse(raw).hostname or raw
    raw = raw.split(":", 1)[0].lower()
    return re.sub(r"[^a-z0-9._-]", "_", raw) or "unknown"


class TargetMemory:
    def __init__(self, base_dir: str | None = None):
        self.base_dir = base_dir or os.environ.get("JANUS_TARGET_MEMORY_DIR") or DEFAULT_TARGET_DIR

    def _path(self, host_or_url: str) -> str:
        return os.path.join(self.base_dir, f"{_safe_host(host_or_url)}.json")

    def load(self, host_or_url: str) -> dict[str, Any]:
        p = self._path(host_or_url)
        if not os.path.isfile(p):
            return {
                "host": _safe_host(host_or_url),
                "technologies": [],
                "waf_cdn": [],
                "auth_schemes": [],
                "effective_methods": {},
                "rejected_endpoints": [],
                "suppressed_findings": [],
                "confirmed_findings": [],
                "triage_history": [],
                "last_surface_snapshot": {},
                "last_findings": [],
                "last_drift": {},
                "runs": 0,
                "last_seen": "",
            }
        try:
            with open(p) as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) else {"host": _safe_host(host_or_url)}
        except Exception:
            return {"host": _safe_host(host_or_url)}

    @staticmethod
    def _extract_ep_keys(endpoints: list | None, surface: dict[str, Any] | None = None) -> list[str]:
        keys: set[str] = set()
        for ep in endpoints or []:
            m = (ep.get("method", "GET") if isinstance(ep, dict) else getattr(ep, "method", "GET")).upper()
            u = ep.get("url_template", "") if isinstance(ep, dict) else getattr(ep, "url_template", "")
            if u:
                keys.add(f"{m} {u}")
        for t in (surface or {}).get("top_targets") or []:
            if isinstance(t, dict) and t.get("url_template"):
                keys.add(f"{str(t.get('method', 'GET')).upper()} {t['url_template']}")
        return sorted(keys)[:250]

    def diff_surface(
        self,
        host_or_url: str,
        current_surface: dict[str, Any],
        endpoints: list | None = None,
        findings: list | None = None,
    ) -> dict[str, Any]:
        """Compare current recon surface & findings against previous run snapshot (read-only)."""
        prev = self.load(host_or_url)
        snap = prev.get("last_surface_snapshot") or {}
        if not snap:
            return {"has_previous": False, "new_endpoints": [], "removed_endpoints": [], "new_js_params": [], "new_findings": [], "resolved_findings": [], "secrets_delta": 0, "sourcemaps_delta": 0}

        prev_eps = set(snap.get("endpoints") or [])
        cur_eps = set(self._extract_ep_keys(endpoints, current_surface))
        prev_params = set(snap.get("js_params") or [])
        cur_params = set(current_surface.get("js_params") or [])
        prev_subs = set(snap.get("subdomains") or [])
        cur_subs = set(((current_surface.get("subdomains") or {}).get("in_scope_subdomains")) or [])

        prev_f = set(prev.get("last_findings") or [])
        cur_f = {
            f"{getattr(f, 'id', '')}:{getattr(f, 'endpoint', '')}"
            for f in (findings or [])
            if str(getattr(f, "severity", "info")).lower() != "info"
        }

        return {
            "has_previous": True,
            "previous_last_seen": prev.get("last_seen", ""),
            "new_endpoints": sorted(cur_eps - prev_eps)[:40],
            "removed_endpoints": sorted(prev_eps - cur_eps)[:40],
            "new_js_params": sorted(cur_params - prev_params)[:30],
            "new_subdomains": sorted(cur_subs - prev_subs)[:20],
            "secrets_delta": len(current_surface.get("exposed_secrets") or []) - int(snap.get("secrets_count", 0)),
            "sourcemaps_delta": len(current_surface.get("exposed_sourcemaps") or []) - int(snap.get("sourcemaps_count", 0)),
            "new_findings": sorted(cur_f - prev_f)[:20] if findings is not None else [],
            "resolved_findings": sorted(prev_f - cur_f)[:20] if findings is not None else [],
        }

    def update_from_run(
        self,
        host_or_url: str,
        profile: dict[str, Any],
        findings: list,
        rejected: list | None = None,
        *,
        surface: dict[str, Any] | None = None,
        endpoints: list | None = None,
    ) -> str:
        os.makedirs(self.base_dir, exist_ok=True)
        cur = self.load(host_or_url)
        if surface is not None or endpoints is not None:
            cur["last_drift"] = self.diff_surface(host_or_url, surface or {}, endpoints=endpoints, findings=findings)

        cur["runs"] = int(cur.get("runs", 0)) + 1
        cur["last_seen"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        for key in ("technologies", "waf_cdn", "auth_schemes"):
            prof_vals = profile.get("tech_stack" if key == "technologies" else key) or []
            merged = sorted(set(cur.get(key) or []) | {str(v) for v in prof_vals if v})
            cur[key] = merged

        eff = dict(cur.get("effective_methods") or {})
        for f in findings or []:
            cat = getattr(f, "category", "")
            fid = getattr(f, "id", "")
            meth = (getattr(f, "evidence", None) or {}).get("methodology") or fid
            if cat and meth:
                lst = list(eff.get(cat) or [])
                if meth not in lst:
                    lst.append(meth)
                eff[cat] = lst[:20]
        cur["effective_methods"] = eff

        rej_eps = set(cur.get("rejected_endpoints") or [])
        for f, _reason in (rejected or []):
            ep = getattr(f, "endpoint", "")
            if ep:
                rej_eps.add(ep)
        cur["rejected_endpoints"] = sorted(rej_eps)[:40]

        if surface is not None or endpoints is not None:
            surf = surface or {}
            cur["last_surface_snapshot"] = {
                "endpoints": self._extract_ep_keys(endpoints, surf),
                "js_params": sorted({str(p) for p in (surf.get("js_params") or [])})[:100],
                "subdomains": sorted({str(s) for s in ((surf.get("subdomains") or {}).get("in_scope_subdomains") or [])})[:60],
                "secrets_count": len(surf.get("exposed_secrets") or []),
                "sourcemaps_count": len(surf.get("exposed_sourcemaps") or []),
            }
        cur["last_findings"] = sorted({
            f"{getattr(f, 'id', '')}:{getattr(f, 'endpoint', '')}"
            for f in (findings or [])
            if str(getattr(f, "severity", "info")).lower() != "info"
        })[:100]

        p = self._path(host_or_url)
        with open(p, "w") as fh:
            json.dump(cur, fh, indent=2)
        return p

    @staticmethod
    def _norm_ep(endpoint: str) -> str:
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

    def record_triage(
        self,
        host_or_url: str,
        *,
        finding_id: str,
        category: str = "",
        endpoint: str = "",
        status: str,
        note: str = "",
    ) -> dict[str, Any]:
        """Persist human triage feedback (`confirmed` | `false_positive` | `suppressed` | `open`)
        back into `TargetMemory` so subsequent scans automatically suppress confirmed FPs."""
        st = (status or "").strip().lower()
        if st not in ("confirmed", "false_positive", "suppressed", "open"):
            raise ValueError(f"Invalid triage status: {status}")

        os.makedirs(self.base_dir, exist_ok=True)
        cur = self.load(host_or_url)
        norm_ep = self._norm_ep(endpoint)
        triage_key = f"{str(finding_id).strip()}:{norm_ep}"

        suppressed = set(cur.get("suppressed_findings") or [])
        confirmed = set(cur.get("confirmed_findings") or [])
        rej_eps = set(cur.get("rejected_endpoints") or [])

        if st in ("false_positive", "suppressed"):
            suppressed.add(triage_key)
            confirmed.discard(triage_key)
            if norm_ep and norm_ep not in ("/", "*"):
                rej_eps.add(norm_ep)
        elif st == "confirmed":
            confirmed.add(triage_key)
            suppressed.discard(triage_key)
            if norm_ep in rej_eps:
                rej_eps.discard(norm_ep)
            if category:
                eff = dict(cur.get("effective_methods") or {})
                lst = list(eff.get(category) or [])
                if finding_id and finding_id not in lst:
                    lst.append(finding_id)
                eff[category] = lst[:20]
                cur["effective_methods"] = eff
        else:
            suppressed.discard(triage_key)
            confirmed.discard(triage_key)
            if norm_ep in rej_eps:
                rej_eps.discard(norm_ep)

        cur["suppressed_findings"] = sorted(suppressed)[:200]
        cur["confirmed_findings"] = sorted(confirmed)[:200]
        cur["rejected_endpoints"] = sorted(rej_eps)[:100]

        hist = list(cur.get("triage_history") or [])
        hist.append({
            "key": triage_key,
            "finding_id": finding_id,
            "category": category,
            "endpoint": norm_ep,
            "status": st,
            "note": note[:500],
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        })
        cur["triage_history"] = hist[-100:]

        p = self._path(host_or_url)
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(cur, fh, indent=2)
        return cur

    def is_suppressed(self, host_or_url: str, finding: Any) -> bool:
        """Return True when prior human triage rejected this finding or endpoint."""
        if not host_or_url:
            return False
        cur = self.load(host_or_url)
        fid = str(finding.get("id", "") if isinstance(finding, dict) else getattr(finding, "id", "")).strip()
        ep_raw = str(finding.get("endpoint", "") if isinstance(finding, dict) else getattr(finding, "endpoint", ""))
        norm_ep = self._norm_ep(ep_raw)
        key = f"{fid}:{norm_ep}"
        if key in set(cur.get("suppressed_findings") or []):
            return True
        if norm_ep and norm_ep not in ("/", "*") and norm_ep in {self._norm_ep(e) for e in (cur.get("rejected_endpoints") or [])}:
            return True
        return False

