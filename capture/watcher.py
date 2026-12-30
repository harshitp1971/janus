"""Real-time passive log watcher & captured A-vs-B surface analyzer.

Automates vulnerability analysis whenever new `.mitm` / `.jsonl` flows are
written into a run directory — sending ZERO active requests in passive mode.
"""
from __future__ import annotations

import glob
import json
import os
import re
import time
from typing import Optional

from capture.flow_store import FlowStore
from checks import runner as checks_runner
from core.config import build_context
from core.models import Confidence, Finding, Severity
from parser.identity import learn as learn_identities
from report import generator as report_gen

_OBJ_PARAM_RE = re.compile(r'"(pid|program_?id|report_?id|user_?id|org_?id|team_?id|vaultId|id)"\s*:\s*"([0-9a-f]{24})"', re.I)
_STATIC_ASSET_RE = re.compile(r"(?i)(\.(js|css|svg|png|jpe?g|gif|webp|woff2?|ico|map|txt)$|^/_next/|^/assets/|^/static/)")
_GENERIC_EMAIL_PREFIX = ("support@", "queries@", "hello@", "security@", "contact@", "noreply@", "admin@", "info@")


def _snapshot_mtimes(run_dir: str) -> tuple[tuple[str, int, float], ...]:
    files = sorted(
        glob.glob(os.path.join(run_dir, "flows_*.mitm"))
        + glob.glob(os.path.join(run_dir, "flows_*.jsonl"))
        + glob.glob(os.path.join(run_dir, "requests_*.jsonl"))
        + glob.glob(os.path.join(run_dir, "dom_findings.jsonl"))
    )
    snap = []
    for fp in files:
        try:
            st = os.stat(fp)
            snap.append((fp, st.st_size, st.st_mtime))
        except OSError:
            continue
    return tuple(snap)


def _load_dom_findings(run_dir: str) -> list[Finding]:
    out: list[Finding] = []
    for fp in glob.glob(os.path.join(run_dir, "dom_findings.jsonl")):
        for line in open(fp):
            if line.strip():
                d = json.loads(line)
                out.append(Finding(**{k: d.get(k) for k in Finding.__dataclass_fields__}))
    return out


def passive_ab_and_object_leads(run_dir: str) -> list[Finding]:
    """Purely offline analysis of captured flows:
    1) Check if User B's captured responses accidentally contain any of User A's distinctive markers.
    2) Flag POST/GET API endpoints accepting 24-hex ObjectIds (manual BOLA test leads).
    """
    store = FlowStore(run_dir)
    ids = learn_identities(store)
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    # 1) Passive cross-user leak check across captured B responses
    ident_a = ids.get("A")
    ident_b = ids.get("B")
    markers_b = {m.lower() for m in ([ident_b.email, ident_b.user_id] + list(ident_b.emails)) if m} if ident_b else set()
    markers_a: list[str] = []
    if ident_a:
        markers_a = [m for m in [ident_a.email, ident_a.user_id] + list(ident_a.emails) if m and len(m) >= 5]
    # Also include user emails from A's JSON auth/profile/dashboard responses (excluding generic contact emails & static JS)
    from parser.identity import EMAIL_RE
    for fa in store.iter_flows("A"):
        ep_a = (fa.path or "").split("?")[0]
        if fa.status == 200 and fa.resp_body and not _STATIC_ASSET_RE.search(ep_a):
            ct_a = (fa.resp_headers.get("content-type") or fa.resp_headers.get("Content-Type") or "").lower()
            if "json" in ct_a or not ct_a:
                if any(k in ep_a.lower() for k in ("/auth/status", "/me", "/profile", "/dashboard", "/settings")):
                    for e in EMAIL_RE.findall(fa.resp_body):
                        el = e.lower()
                        if el not in markers_b and not el.startswith(_GENERIC_EMAIL_PREFIX) and e not in markers_a and len(e) >= 5:
                            markers_a.append(e)

    if markers_a:
        for fb in store.iter_flows("B"):
            if fb.status != 200 or not fb.resp_body:
                continue
            ep = (fb.path or "").split("?")[0]
            if _STATIC_ASSET_RE.search(ep):
                continue
            body_l = fb.resp_body.lower()
            hits = [mk for mk in markers_a if mk.lower() in body_l]
            if hits and ("passive_leak", ep) not in seen:
                seen.add(("passive_leak", ep))
                out.append(Finding(
                    id="passive_ab_marker_in_b",
                    title=f"Captured B response contains A marker ({hits[0]}) at {ep}",
                    category="access-control", severity=Severity.HIGH.value,
                    confidence=Confidence.MEDIUM.value, endpoint=ep,
                    evidence={"markers": hits[:4], "status": fb.status},
                    notes="Verify whether this data is intentionally public or cross-user leakage."))

    # 2) Captured API routes taking 24-hex ObjectIds (manual BOLA leads)
    for fa in store.iter_flows("A"):
        ep = (fa.path or "").split("?")[0]
        if fa.status not in (200, 201) or ("obj_lead", ep) in seen:
            continue
        blob = (fa.url or "") + " " + (fa.req_body or "")
        m = _OBJ_PARAM_RE.search(blob)
        if m and "/api/" in ep:
            seen.add(("obj_lead", ep))
            out.append(Finding(
                id="captured_object_id_surface",
                title=f"API accepts ObjectId '{m.group(1)}' ({ep}) — verify BOLA/ownership",
                category="access-control", severity=Severity.INFO.value,
                confidence=Confidence.HIGH.value, endpoint=ep,
                evidence={"field": m.group(1), "sample_id": m.group(2), "method": fa.method},
                poc=f"Replay {fa.method} {ep} in browser/DevTools with a different/private '{m.group(1)}'.",
                notes="Verify server-side ownership/invitation checks on this ObjectId parameter."))
    return out


def analyze_once(run_dir: str, target: Optional[str] = None, passive: bool = True) -> list[Finding]:
    ctx = build_context(run_dir=run_dir)
    findings = checks_runner.run(ctx, target, [], passive=passive)
    findings += _load_dom_findings(ctx.run_dir)
    findings += passive_ab_and_object_leads(ctx.run_dir)
    # Deduplicate by (id, endpoint, title)
    unique: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()
    for f in findings:
        key = (f.id, f.endpoint, f.title)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    report_gen.generate(ctx.run_dir, unique, target or "")
    return unique


def watch_run(run_dir: str, target: Optional[str] = None, passive: bool = True,
              interval: float = 2.0, max_cycles: Optional[int] = None) -> list[Finding]:
    """Continuously watch `run_dir` for new captured traffic and auto-analyze."""
    os.makedirs(run_dir, exist_ok=True)
    last_snap = None
    seen_keys: set[tuple[str, str, str]] = set()
    latest: list[Finding] = []
    cycles = 0
    mode = "PASSIVE" if passive else "ACTIVE"
    print(f"[watch] {mode} watching {run_dir} (interval={interval}s) — Ctrl-C to stop")

    try:
        while True:
            snap = _snapshot_mtimes(run_dir)
            if snap and snap != last_snap:
                last_snap = snap
                latest = analyze_once(run_dir, target=target, passive=passive)
                new_items = []
                for f in latest:
                    k = (f.id, f.endpoint, f.title)
                    if k not in seen_keys:
                        seen_keys.add(k)
                        new_items.append(f)
                if new_items:
                    print(f"[watch] +{len(new_items)} new lead(s) (total {len(latest)}) -> {os.path.join(run_dir, 'report.html')}")
                    for f in new_items:
                        print(f"    [{f.severity.upper():8}] {f.category:18} {f.title}")
            cycles += 1
            if max_cycles is not None and cycles >= max_cycles:
                break
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\n[watch] stopped.")
    return latest
