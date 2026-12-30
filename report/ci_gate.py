"""CI/CD SARIF 2.1.0 Differential PR Gate for Janus."""
from __future__ import annotations

import json
from typing import Any, Iterable
from urllib.parse import urlparse

_LEVEL_TO_SEV = {"error": "high", "warning": "medium", "note": "low", "none": "info"}


def _canonical_uri(uri: str) -> str:
    raw = (uri or "").strip()
    if not raw:
        return "/"
    if "://" in raw:
        raw = urlparse(raw).path or "/"
    else:
        raw = raw.split("?", 1)[0]
    if len(raw) > 1:
        raw = raw.rstrip("/")
    return raw.lower()


def _extract_sarif_items(sarif_path: str) -> list[dict[str, Any]]:
    with open(sarif_path, encoding="utf-8") as fh:
        doc = json.load(fh) or {}
    items: list[dict[str, Any]] = []
    for run in doc.get("runs") or []:
        if not isinstance(run, dict):
            continue
        for res in run.get("results") or []:
            if not isinstance(res, dict):
                continue
            props = res.get("properties") or {}
            rule_id = str(res.get("ruleId") or "janus_finding")
            level = str(res.get("level") or "warning").lower()
            sev = str(props.get("severity") or _LEVEL_TO_SEV.get(level, "medium")).lower()
            conf = str(props.get("confidence") or "medium").lower()
            verdict = str(props.get("verdict") or "heuristic").lower()
            cat = str(props.get("category") or "")
            cwe = str(props.get("cwe") or "")
            msg = str(((res.get("message") or {}).get("text")) or rule_id)
            locs = res.get("locations") or []
            loc_uri = ""
            if locs and isinstance(locs[0], dict):
                loc_uri = str((((locs[0].get("physicalLocation") or {}).get("artifactLocation") or {}).get("uri")) or "")
            endpoint = str(props.get("endpoint") or loc_uri or "/")
            fp = f"{rule_id}|{_canonical_uri(endpoint)}"
            items.append({
                "fingerprint": fp,
                "rule_id": rule_id,
                "level": level,
                "severity": sev,
                "confidence": conf,
                "verdict": verdict,
                "category": cat,
                "cwe": cwe,
                "endpoint": endpoint,
                "uri": loc_uri or endpoint,
                "message": msg,
            })
    return items


def evaluate_sarif_gate(
    current_sarif: str,
    baseline_sarif: str | None = None,
    *,
    fail_on: Iterable[str] = ("critical", "high"),
    only_verified: bool = False,
) -> dict[str, Any]:
    """Compare current SARIF results against optional baseline SARIF and determine CI gate verdict."""
    cur_items = _extract_sarif_items(current_sarif)
    base_items = _extract_sarif_items(baseline_sarif) if baseline_sarif else []
    base_fps = {i["fingerprint"] for i in base_items}
    cur_fps = {i["fingerprint"] for i in cur_items}

    new_findings = [i for i in cur_items if i["fingerprint"] not in base_fps] if baseline_sarif else list(cur_items)
    resolved_findings = [i for i in base_items if i["fingerprint"] not in cur_fps] if baseline_sarif else []

    fail_set = {str(s).strip().lower() for s in fail_on if str(s).strip()}
    blocking: list[dict[str, Any]] = []
    for item in new_findings:
        if item["severity"] not in fail_set:
            continue
        if only_verified and item["verdict"] != "confirmed" and item["confidence"] != "high":
            continue
        blocking.append(item)

    return {
        "total_findings": len(cur_items),
        "baseline_findings": len(base_items),
        "new_count": len(new_findings),
        "resolved_count": len(resolved_findings),
        "blocking_count": len(blocking),
        "should_fail": bool(blocking),
        "fail_on": sorted(fail_set),
        "only_verified": bool(only_verified),
        "new_findings": new_findings,
        "blocking_findings": blocking,
        "resolved_findings": resolved_findings,
    }


def render_github_annotations(gate_res: dict[str, Any]) -> str:
    """Format GitHub Actions workflow annotation lines (`::error` / `::warning`)."""
    lines: list[str] = []
    blocking_fps = {i["fingerprint"] for i in (gate_res.get("blocking_findings") or [])}
    for item in gate_res.get("new_findings") or []:
        level = "error" if item["fingerprint"] in blocking_fps else "warning"
        title = f"Janus [{item['severity'].upper()}] {item['rule_id']} ({item['cwe'] or item['category']})"
        msg = f"{item['endpoint']}: {item['message']}".replace("\n", " ")
        lines.append(f"::{level} title={title}::{msg}")
    return "\n".join(lines)


def render_markdown_summary(gate_res: dict[str, Any]) -> str:
    """Render a PR-friendly Markdown summary table for CI differential gating."""
    status_badge = "FAIL" if gate_res.get("should_fail") else "PASS"
    lines = [
        f"## Janus CI Security Gate — **{status_badge}**",
        "",
        f"- **Total Findings:** {gate_res.get('total_findings', 0)}",
        f"- **Baseline Findings:** {gate_res.get('baseline_findings', 0)}",
        f"- **Newly Introduced:** {gate_res.get('new_count', 0)}",
        f"- **Resolved:** {gate_res.get('resolved_count', 0)}",
        f"- **Blocking Threshold (`{', '.join(gate_res.get('fail_on') or [])}`):** {gate_res.get('blocking_count', 0)}",
        "",
    ]
    new_list = gate_res.get("new_findings") or []
    if new_list:
        lines += [
            "| Severity | Verdict | Rule | Category / CWE | Endpoint |",
            "|---|---|---|---|---|",
        ]
        for item in new_list[:50]:
            lines.append(
                f"| `{item['severity'].upper()}` | `{item['verdict']}` | `{item['rule_id']}` | "
                f"`{item['category']}` / `{item['cwe']}` | `{item['endpoint']}` |"
            )
    else:
        lines.append("_No newly introduced findings relative to baseline._")
    lines.append("")
    return "\n".join(lines)

