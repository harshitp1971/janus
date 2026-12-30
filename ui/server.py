"""Local loopback-only Triage UI server for inspecting Janus run directories."""
from __future__ import annotations

import html
import json
import os
import time
import webbrowser
from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from capture.flow_store import FlowStore
from core.models import Finding
from learning.target_memory import TargetMemory

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _load_json(path: str, default: Any) -> Any:
    if not os.path.isfile(path):
        return default
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return default


def _load_text(path: str, default: str = "") -> str:
    if not os.path.isfile(path):
        return default
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except Exception:
        return default


def _report_meta(run_dir: str) -> dict[str, Any]:
    rep = _load_json(os.path.join(run_dir, "report.json"), {})
    return rep if isinstance(rep, dict) else {}


def _findings_from_report(run_dir: str) -> list[dict[str, Any]]:
    rep = _load_json(os.path.join(run_dir, "report.json"), [])
    raw = rep if isinstance(rep, list) else (rep.get("findings") if isinstance(rep, dict) else [])
    if isinstance(raw, list):
        items = [x for x in raw if isinstance(x, dict)]
        items.sort(key=lambda f: _SEV_ORDER.get(str(f.get("severity", "info")).lower(), 9))
        return items
    return []


def _to_finding_objs(raw: list[dict[str, Any]]) -> list[Finding]:
    fields = set(Finding.__dataclass_fields__.keys())
    out: list[Finding] = []
    for item in raw:
        kw = {k: item.get(k) for k in fields if k in item}
        kw.setdefault("id", str(item.get("id", "finding")))
        kw.setdefault("title", str(item.get("title", "Untitled finding")))
        kw.setdefault("category", str(item.get("category", "misc")))
        kw.setdefault("severity", str(item.get("severity", "info")))
        kw.setdefault("confidence", str(item.get("confidence", "low")))
        kw.setdefault("endpoint", str(item.get("endpoint", "")))
        try:
            out.append(Finding(**kw))
        except Exception:
            pass
    return out


def _build_summary(run_dir: str) -> dict[str, Any]:
    rep = _report_meta(run_dir)
    surf = _load_json(os.path.join(run_dir, "attack_surface.json"), {})
    if not isinstance(surf, dict):
        surf = {}
    findings = _findings_from_report(run_dir)
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        s = str(f.get("severity", "info")).lower()
        sev_counts[s] = sev_counts.get(s, 0) + 1

    store = FlowStore(run_dir)
    flows_a = len(list(store.iter_flows("A")))
    flows_b = len(list(store.iter_flows("B")))
    ws_count = len(list(store.iter_ws_messages()))
    return {
        "run_dir": run_dir,
        "target": rep.get("target") or surf.get("target") or "",
        "generated_at": rep.get("generated_at") or "",
        "finding_count": len(findings),
        "severity_counts": sev_counts,
        "flows_a": flows_a,
        "flows_b": flows_b,
        "ws_messages": ws_count,
        "endpoint_count": int(surf.get("endpoint_count", 0) or 0),
        "surface_drift": surf.get("surface_drift") or rep.get("surface_drift") or {},
        "technologies": list(((surf.get("tech_profile") or {}).get("technologies")) or []),
    }


def _triage_key(finding_id: str, endpoint: str) -> str:
    ep = (endpoint or "").split("?", 1)[0].strip()
    if "://" in ep:
        ep = urlparse(ep).path or "/"
    if len(ep) > 1:
        ep = ep.rstrip("/")
    return f"{str(finding_id).strip()}:{ep.lower()}"


def _load_triage(run_dir: str) -> dict[str, Any]:
    data = _load_json(os.path.join(run_dir, "triage.json"), {})
    if not isinstance(data, dict):
        return {"items": {}}
    if not isinstance(data.get("items"), dict):
        data["items"] = {}
    return data


def _save_triage(run_dir: str, data: dict[str, Any]) -> str:
    path = os.path.join(run_dir, "triage.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    return path


def _resolve_target_url(run_dir: str) -> str:
    rep = _report_meta(run_dir)
    surf = _load_json(os.path.join(run_dir, "attack_surface.json"), {})
    return str(rep.get("target") or (surf.get("target") if isinstance(surf, dict) else "") or "")


def _render_dashboard_html(run_dir: str) -> str:
    summary = _build_summary(run_dir)
    findings = _findings_from_report(run_dir)
    triage_items = _load_triage(run_dir).get("items") or {}
    safe_target = html.escape(str(summary.get("target") or os.path.basename(run_dir)), quote=True)
    safe_dir = html.escape(run_dir, quote=True)
    sevs = summary.get("severity_counts") or {}
    crit_c = int(sevs.get("critical", 0))
    high_c = int(sevs.get("high", 0))
    med_c = int(sevs.get("medium", 0))
    low_c = int(sevs.get("low", 0))
    info_c = int(sevs.get("info", 0))

    # Build safe SSR preview rows alongside dynamic DOM client tabs
    rows_html: list[str] = []
    for idx, f in enumerate(findings[:200]):
        sev = html.escape(str(f.get("severity", "info")).lower(), quote=True)
        fid = html.escape(str(f.get("id", "")), quote=True)
        title = html.escape(str(f.get("title", "")), quote=True)
        cat = html.escape(str(f.get("category", "")), quote=True)
        ep = html.escape(str(f.get("endpoint", "")), quote=True)
        conf = html.escape(str(f.get("confidence", "")), quote=True)
        tkey = _triage_key(str(f.get("id", "")), str(f.get("endpoint", "")))
        tstatus = html.escape(str((triage_items.get(tkey) or {}).get("status", "open")).lower(), quote=True)
        rows_html.append(
            f'<tr data-idx="{idx}" data-sev="{sev}" data-triage="{tstatus}" class="f-row">'
            f'<td><span class="badge badge-{sev}">{sev.upper()}</span></td>'
            f'<td><code>{cat}</code></td>'
            f'<td><button class="link-btn" onclick="showFinding({idx})">{title}</button>'
            f'<div class="muted"><code>{fid}</code> · {conf}</div></td>'
            f'<td><code>{ep}</code></td>'
            f'<td><span id="triage-badge-{idx}" class="badge triage-{tstatus}">{tstatus.upper().replace("_", " ")}</span></td>'
            f"</tr>"
        )
    ssr_rows = "\n".join(rows_html) if rows_html else '<tr><td colspan="5" class="muted">No findings loaded in report.json yet.</td></tr>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Janus Triage UI — {safe_target}</title>
  <style>
    :root {{
      --bg: #0b1020; --panel: #131a2e; --border: #232d4b;
      --text: #e2e8f0; --muted: #94a3b8; --accent: #38bdf8;
      --crit: #ef4444; --high: #f97316; --med: #eab308; --low: #3b82f6; --info: #64748b;
    }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: var(--bg); color: var(--text); }}
    header {{ padding: 18px 24px; border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center; gap: 16px; flex-wrap: wrap; }}
    h1 {{ margin: 0; font-size: 1.25rem; }}
    .muted {{ color: var(--muted); font-size: 0.85rem; }}
    .actions a {{ color: var(--accent); margin-left: 14px; text-decoration: none; font-size: 0.9rem; border: 1px solid var(--border); padding: 6px 10px; border-radius: 6px; }}
    main {{ padding: 20px 24px; max-width: 1400px; margin: 0 auto; }}
    .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 20px; }}
    .card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; }}
    .card .val {{ font-size: 1.5rem; font-weight: 700; margin-top: 4px; }}
    .tabs {{ display: flex; gap: 8px; margin-bottom: 14px; flex-wrap: wrap; }}
    .tab-btn {{ background: var(--panel); color: var(--text); border: 1px solid var(--border); padding: 8px 14px; border-radius: 6px; cursor: pointer; }}
    .tab-btn.active {{ border-color: var(--accent); color: var(--accent); }}
    .toolbar {{ display: flex; gap: 10px; margin-bottom: 12px; flex-wrap: wrap; }}
    input, select {{ background: var(--panel); color: var(--text); border: 1px solid var(--border); padding: 7px 10px; border-radius: 6px; }}
    .panel {{ background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 14px; overflow-x: auto; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
    th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
    th {{ color: var(--muted); font-weight: 600; }}
    .badge {{ display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 0.72rem; font-weight: 700; }}
    .badge-critical {{ background: rgba(239,68,68,.2); color: #fca5a5; }}
    .badge-high {{ background: rgba(249,115,22,.2); color: #fdba74; }}
    .badge-medium {{ background: rgba(234,179,8,.2); color: #fde047; }}
    .badge-low {{ background: rgba(59,130,246,.2); color: #93c5fd; }}
    .badge-info {{ background: rgba(100,116,139,.25); color: #cbd5e1; }}
    .triage-open {{ background: rgba(100,116,139,.22); color: #cbd5e1; }}
    .triage-confirmed {{ background: rgba(34,197,94,.22); color: #86efac; }}
    .triage-false_positive {{ background: rgba(239,68,68,.18); color: #fca5a5; }}
    .triage-suppressed {{ background: rgba(234,179,8,.2); color: #fde047; }}
    .triage-actions {{ display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin: 12px 0; }}
    .btn-action {{ background: #1e293b; color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 6px 11px; cursor: pointer; font-size: 0.85rem; }}
    .btn-action:hover {{ border-color: var(--accent); color: var(--accent); }}
    .link-btn {{ background: none; border: none; color: var(--accent); cursor: pointer; padding: 0; font-size: 0.92rem; text-align: left; }}
    pre {{ white-space: pre-wrap; word-break: break-word; background: #070b16; border: 1px solid var(--border); border-radius: 6px; padding: 10px; font-size: 0.82rem; }}
    .hidden {{ display: none; }}
    #detailBox {{ margin-top: 16px; }}
  </style>
</head>
<body>
  <header>
    <div>
      <h1>Janus Local Triage UI — {safe_target}</h1>
      <div class="muted">{safe_dir}</div>
    </div>
    <div class="actions">
      <a href="/api/report.sarif" target="_blank" rel="noopener">SARIF 2.1.0</a>
      <a href="/api/bounty.md" target="_blank" rel="noopener">Bounty Markdown</a>
      <a href="/api/summary" target="_blank" rel="noopener">Summary JSON</a>
    </div>
  </header>
  <main>
    <section class="cards">
      <div class="card"><div class="muted">Critical / High</div><div class="val">{crit_c} / {high_c}</div></div>
      <div class="card"><div class="muted">Medium / Low / Info</div><div class="val">{med_c} / {low_c} / {info_c}</div></div>
      <div class="card"><div class="muted">HTTP Flows (A / B)</div><div class="val">{summary.get("flows_a", 0)} / {summary.get("flows_b", 0)}</div></div>
      <div class="card"><div class="muted">WebSocket Frames</div><div class="val">{summary.get("ws_messages", 0)}</div></div>
      <div class="card"><div class="muted">Recon Endpoints</div><div class="val">{summary.get("endpoint_count", 0)}</div></div>
    </section>

    <div class="tabs">
      <button class="tab-btn active" onclick="switchTab('findings', this)">Findings</button>
      <button class="tab-btn" onclick="switchTab('flows', this)">Flows &amp; WS</button>
      <button class="tab-btn" onclick="switchTab('surface', this)">Attack Surface &amp; Drift</button>
      <button class="tab-btn" onclick="switchTab('metrics', this)">Detector Metrics &amp; Trace</button>
    </div>

    <section id="tab-findings" class="panel">
      <div class="toolbar">
        <select id="sevFilter" onchange="applyFilter()">
          <option value="">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>
        <input id="qFilter" type="search" placeholder="Filter by title, endpoint, category..." oninput="applyFilter()" />
      </div>
      <table>
        <thead><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Endpoint</th><th>Triage</th></tr></thead>
        <tbody id="findingsBody">{ssr_rows}</tbody>
      </table>
      <div id="detailBox" class="hidden">
        <h3 id="detailTitle"></h3>
        <div id="detailMeta" class="muted"></div>
        <div class="triage-actions">
          <button class="btn-action" onclick="submitTriage('confirmed')">Confirm</button>
          <button class="btn-action" onclick="submitTriage('false_positive')">False Positive</button>
          <button class="btn-action" onclick="submitTriage('suppressed')">Suppress</button>
          <button class="btn-action" onclick="reverifyCurrent()">Re-verify</button>
          <input id="triageNote" type="text" placeholder="Optional triage note..." />
          <span id="triageStatusMsg" class="muted"></span>
        </div>
        <h4>PoC &amp; Reproduction</h4>
        <pre id="detailPoc"></pre>
        <h4>Evidence JSON</h4>
        <pre id="detailEv"></pre>
      </div>
    </section>

    <section id="tab-flows" class="panel hidden">
      <h3>Captured HTTP Flows</h3>
      <pre id="flowsPre">Loading /api/flows ...</pre>
      <h3>Captured WebSocket Frames</h3>
      <pre id="wsPre">Loading /api/ws ...</pre>
    </section>

    <section id="tab-surface" class="panel hidden">
      <h3>Attack Surface &amp; Cross-Run Drift</h3>
      <pre id="surfacePre">Loading /api/surface ...</pre>
    </section>

    <section id="tab-metrics" class="panel hidden">
      <h3>Per-Detector Timing &amp; Yield</h3>
      <pre id="metricsPre">Loading /api/metrics ...</pre>
      <h3>Recon Trace</h3>
      <pre id="tracePre">Loading /api/trace ...</pre>
    </section>
  </main>
  <script>
    let _findingsCache = null;
    let _currentIdx = -1;
    async function loadFindings() {{
      if (_findingsCache) return _findingsCache;
      const r = await fetch('/api/findings');
      const d = await r.json();
      _findingsCache = d.findings || [];
      return _findingsCache;
    }}
    async function showFinding(idx) {{
      const list = await loadFindings();
      const f = list[idx];
      if (!f) return;
      _currentIdx = idx;
      document.getElementById('detailBox').classList.remove('hidden');
      document.getElementById('detailTitle').textContent = f.title || f.id || '';
      document.getElementById('detailMeta').textContent =
        (f.severity || '').toUpperCase() + ' | ' + (f.category || '') + ' | ' + (f.endpoint || '') + ' | ' + (f.rfc9700_ref || '');
      document.getElementById('detailPoc').textContent = f.poc || '(no poc recorded)';
      document.getElementById('detailEv').textContent = JSON.stringify(f.evidence || {{}}, null, 2);
      document.getElementById('triageStatusMsg').textContent = '';
    }}
    async function submitTriage(status) {{
      const list = await loadFindings();
      const f = list[_currentIdx];
      if (!f) return;
      const note = (document.getElementById('triageNote').value || '').trim();
      const r = await fetch('/api/triage', {{
        method: 'POST',
        headers: {{'Content-Type': 'application/json'}},
        body: JSON.stringify({{finding_id: f.id, category: f.category, endpoint: f.endpoint, status, note}})
      }});
      const d = await r.json();
      if (d && d.ok) {{
        const b = document.getElementById('triage-badge-' + _currentIdx);
        if (b) {{
          b.className = 'badge triage-' + status;
          b.textContent = status.toUpperCase().replace('_', ' ');
        }}
        document.getElementById('triageStatusMsg').textContent = 'Saved (' + status + ') + updated TargetMemory';
      }}
    }}
    async function reverifyCurrent() {{
      const list = await loadFindings();
      const f = list[_currentIdx];
      if (!f) return;
      document.getElementById('triageStatusMsg').textContent = 'Re-verifying...';
      const r = await fetch('/api/reverify', {{
        method: 'POST',
        headers: {{'Content-Type': 'application/json'}},
        body: JSON.stringify({{finding_id: f.id, category: f.category, endpoint: f.endpoint}})
      }});
      const d = await r.json();
      document.getElementById('triageStatusMsg').textContent =
        d && d.ok ? ('Re-verify: ' + (d.reproduced ? 'REPRODUCED' : 'NOT REPRODUCED')) : ('Error: ' + (d && d.error || 'failed'));
    }}
    function applyFilter() {{
      const sev = (document.getElementById('sevFilter').value || '').toLowerCase();
      const q = (document.getElementById('qFilter').value || '').toLowerCase();
      document.querySelectorAll('#findingsBody tr.f-row').forEach((tr) => {{
        const rSev = (tr.dataset.sev || '').toLowerCase();
        const txt = (tr.textContent || '').toLowerCase();
        const ok = (!sev || rSev === sev) && (!q || txt.includes(q));
        tr.style.display = ok ? '' : 'none';
      }});
    }}
    async function switchTab(name, btn) {{
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
      if (btn) btn.classList.add('active');
      ['findings', 'flows', 'surface', 'metrics'].forEach(t => {{
        const el = document.getElementById('tab-' + t);
        if (el) el.classList.toggle('hidden', t !== name);
      }});
      if (name === 'flows') {{
        const [fl, ws] = await Promise.all([fetch('/api/flows?limit=100').then(r => r.json()), fetch('/api/ws').then(r => r.json())]);
        document.getElementById('flowsPre').textContent = JSON.stringify(fl, null, 2);
        document.getElementById('wsPre').textContent = JSON.stringify(ws, null, 2);
      }} else if (name === 'surface') {{
        const sf = await fetch('/api/surface').then(r => r.json());
        document.getElementById('surfacePre').textContent = JSON.stringify(sf, null, 2);
      }} else if (name === 'metrics') {{
        const [mt, tr] = await Promise.all([fetch('/api/metrics').then(r => r.json()), fetch('/api/trace').then(r => r.json())]);
        document.getElementById('metricsPre').textContent = JSON.stringify(mt, null, 2);
        document.getElementById('tracePre').textContent = JSON.stringify(tr, null, 2);
      }}
    }}
  </script>
</body>
</html>
"""


def create_ui_handler(
    run_dir: str,
    *,
    target_memory_dir: str | None = None,
    reverify_fn: Any = None,
) -> type[BaseHTTPRequestHandler]:
    """Create a loopback HTTP request handler serving artifacts from `run_dir`."""
    resolved_dir = os.path.abspath(run_dir)
    tm = TargetMemory(base_dir=target_memory_dir)

    class TriageHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _read_json_body(self) -> dict[str, Any] | None:
            try:
                clen = int(self.headers.get("Content-Length") or "0")
            except Exception:
                return None
            if clen <= 0 or clen > 1_000_000:
                return None
            raw = self.rfile.read(clen)
            try:
                obj = json.loads(raw.decode("utf-8", errors="replace"))
                return obj if isinstance(obj, dict) else None
            except Exception:
                return None

        def _send_bytes(self, status: int, content_type: str, data: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'",
            )
            self.end_headers()
            self.wfile.write(data)

        def _send_json(self, obj: Any, status: int = HTTPStatus.OK, *, content_type: str = "application/json; charset=utf-8") -> None:
            payload = json.dumps(obj, indent=2, default=str).encode("utf-8")
            self._send_bytes(int(status), content_type, payload)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path == "/" or path == "/index.html":
                page = _render_dashboard_html(resolved_dir).encode("utf-8")
                self._send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", page)
                return

            if path == "/api/summary":
                self._send_json(_build_summary(resolved_dir))
                return

            if path == "/api/findings":
                items = _findings_from_report(resolved_dir)
                sev_f = (qs.get("severity") or [""])[0].strip().lower()
                cat_f = (qs.get("category") or [""])[0].strip().lower()
                if sev_f:
                    items = [f for f in items if str(f.get("severity", "")).lower() == sev_f]
                if cat_f:
                    items = [f for f in items if str(f.get("category", "")).lower() == cat_f]
                self._send_json({"findings": items, "total": len(items)})
                return

            if path == "/api/flows":
                user_f = (qs.get("user") or [""])[0].strip() or None
                try:
                    limit = max(1, min(1000, int((qs.get("limit") or ["200"])[0])))
                except Exception:
                    limit = 200
                store = FlowStore(resolved_dir)
                rows = []
                for fr in store.iter_flows(user_f):
                    d = asdict(fr)
                    d["req_body"] = (d.get("req_body") or "")[:1200]
                    d["resp_body"] = (d.get("resp_body") or "")[:1200]
                    rows.append(d)
                    if len(rows) >= limit:
                        break
                self._send_json({"flows": rows, "total": len(rows)})
                return

            if path == "/api/ws":
                user_f = (qs.get("user") or [""])[0].strip() or None
                store = FlowStore(resolved_dir)
                msgs = list(store.iter_ws_messages(user_f))[:500]
                self._send_json({"messages": msgs, "total": len(msgs)})
                return

            if path == "/api/metrics":
                metrics = _load_json(os.path.join(resolved_dir, "detector_metrics.json"), None)
                if metrics is None:
                    rep = _load_json(os.path.join(resolved_dir, "report.json"), {})
                    metrics = rep.get("detector_metrics") or {}
                self._send_json({"metrics": metrics})
                return

            if path == "/api/trace":
                trace = _load_json(os.path.join(resolved_dir, "recon_trace.json"), {})
                self._send_json(trace)
                return

            if path == "/api/surface":
                surf = _load_json(os.path.join(resolved_dir, "attack_surface.json"), {})
                self._send_json(surf)
                return

            if path == "/api/triage":
                self._send_json(_load_triage(resolved_dir))
                return

            if path == "/api/report.sarif":
                sarif_path = os.path.join(resolved_dir, "report.sarif")
                sarif = _load_json(sarif_path, None) or _load_json(os.path.join(resolved_dir, "report.sarif.json"), None)
                if sarif is None:
                    from report.generator import generate_sarif
                    raw_findings = _findings_from_report(resolved_dir)
                    rep = _report_meta(resolved_dir)
                    surf = _load_json(os.path.join(resolved_dir, "attack_surface.json"), {})
                    tgt = str(rep.get("target") or (surf.get("target") if isinstance(surf, dict) else "") or "")
                    gen_path = generate_sarif(resolved_dir, _to_finding_objs(raw_findings), target=tgt)
                    sarif = _load_json(gen_path, {})
                self._send_json(sarif, content_type="application/sarif+json; charset=utf-8")
                return

            if path == "/api/bounty.md":
                bounty_path = os.path.join(resolved_dir, "bounty_submissions.md")
                md = _load_text(bounty_path, "")
                if not md:
                    raw_findings = _findings_from_report(resolved_dir)
                    if raw_findings:
                        from report.generator import generate_bounty_submissions
                        rep = _report_meta(resolved_dir)
                        surf = _load_json(os.path.join(resolved_dir, "attack_surface.json"), {})
                        tgt = str(rep.get("target") or (surf.get("target") if isinstance(surf, dict) else "") or "")
                        gen_md_path = generate_bounty_submissions(resolved_dir, _to_finding_objs(raw_findings), target=tgt)
                        md = _load_text(gen_md_path, "")
                    else:
                        md = _load_text(os.path.join(resolved_dir, "report.md"), "# Janus Bounty Submissions\n\nNo findings recorded.\n")
                self._send_bytes(HTTPStatus.OK, "text/markdown; charset=utf-8", md.encode("utf-8"))
                return

            self._send_json({"error": f"Unknown route: {path}"}, status=HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            body = self._read_json_body()
            if body is None:
                self._send_json({"error": "Expected JSON object body"}, status=HTTPStatus.BAD_REQUEST)
                return

            if path == "/api/triage":
                fid = str(body.get("finding_id") or body.get("id") or "").strip()
                cat = str(body.get("category") or "").strip()
                ep = str(body.get("endpoint") or "").strip()
                status_val = str(body.get("status") or "").strip().lower()
                note = str(body.get("note") or "").strip()
                if not fid or status_val not in ("confirmed", "false_positive", "suppressed", "open"):
                    self._send_json(
                        {"error": "Provide finding_id and valid status (confirmed|false_positive|suppressed|open)"},
                        status=HTTPStatus.BAD_REQUEST,
                    )
                    return

                triage = _load_triage(resolved_dir)
                tkey = _triage_key(fid, ep)
                entry = {
                    "finding_id": fid,
                    "category": cat,
                    "endpoint": ep,
                    "status": status_val,
                    "note": note,
                    "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                }
                triage["items"][tkey] = entry
                target_url = _resolve_target_url(resolved_dir)
                if target_url:
                    triage["target"] = target_url
                _save_triage(resolved_dir, triage)

                tm_updated = False
                if target_url:
                    try:
                        tm.record_triage(
                            target_url,
                            finding_id=fid,
                            category=cat,
                            endpoint=ep,
                            status=status_val,
                            note=note,
                        )
                        tm_updated = True
                    except Exception:
                        tm_updated = False

                self._send_json({
                    "ok": True,
                    "key": tkey,
                    "entry": entry,
                    "target_memory_updated": tm_updated,
                    "triage": triage,
                })
                return

            if path == "/api/reverify":
                fid = str(body.get("finding_id") or body.get("id") or "").strip()
                cat = str(body.get("category") or "").strip()
                ep = str(body.get("endpoint") or "").strip()
                target_url = _resolve_target_url(resolved_dir)
                if not target_url and reverify_fn is None:
                    self._send_json({"ok": False, "error": "No target URL in report.json or attack_surface.json"}, status=HTTPStatus.BAD_REQUEST)
                    return
                try:
                    if callable(reverify_fn):
                        res_findings = list(reverify_fn(resolved_dir, target_url, fid, cat, ep) or [])
                    else:
                        from checks import runner as checks_runner
                        from core.config import build_context
                        ctx = build_context(run_dir=resolved_dir)
                        cats = {cat} if cat else None
                        res_findings = checks_runner.run(ctx, target_url, categories=cats, postprocess=True)
                    matched = [
                        f.to_dict() if hasattr(f, "to_dict") else dict(f)
                        for f in res_findings
                        if (not fid or (getattr(f, "id", None) or (f.get("id") if isinstance(f, dict) else "")) == fid)
                        and (not ep or (getattr(f, "endpoint", None) or (f.get("endpoint") if isinstance(f, dict) else "")) == ep)
                    ]
                    self._send_json({
                        "ok": True,
                        "finding_id": fid,
                        "reproduced": bool(matched),
                        "matches": matched,
                        "checked_count": len(res_findings),
                    })
                except Exception as exc:
                    self._send_json({"ok": False, "error": str(exc)}, status=HTTPStatus.INTERNAL_SERVER_ERROR)
                return

            self._send_json({"error": f"Unknown route: {path}"}, status=HTTPStatus.NOT_FOUND)

    return TriageHandler


def serve_ui(run_dir: str, *, port: int = 8787, open_browser: bool = False) -> None:
    """Start loopback-only HTTP server for interactive triage UI."""
    resolved = os.path.abspath(run_dir)
    if not os.path.isdir(resolved):
        raise FileNotFoundError(f"Run directory not found: {resolved}")
    handler = create_ui_handler(resolved)
    srv = ThreadingHTTPServer(("127.0.0.1", int(port)), handler)
    actual_port = srv.server_address[1]
    url = f"http://127.0.0.1:{actual_port}/"
    print(f"[+] Janus Triage UI serving {resolved} at {url} (Ctrl-C to stop)")
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[+] Triage UI stopped.")
    finally:
        srv.server_close()
