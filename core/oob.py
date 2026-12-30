"""Out-of-Band (OOB / Collaborator) callback correlation for Janus.

Supports:
  1. External OOB domain (`JANUS_OOB_DOMAIN` or settings["oob"]["domain"]),
     e.g. an interactsh or Burp Collaborator host.
  2. Built-in LocalOOBServer (127.0.0.1:0) or in-process callback recorder for
     offline labs and deterministic verification.
"""
from __future__ import annotations

import os
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Optional
from urllib.parse import urlparse

_TOK_RE = re.compile(r"ar_oob_([a-z0-9]+)", re.I)


@dataclass
class OOBHit:
    token: str
    method: str
    path: str
    query: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)


class OOBManager:
    def __init__(self, domain: str = "", scheme: str = "https",
                 interactsh_url: str = "", interactsh_token: str = ""):
        self.domain = (domain or "").strip().strip("/")
        self.scheme = scheme
        self.interactsh_url = (interactsh_url or "").strip().rstrip("/")
        self.interactsh_token = (interactsh_token or "").strip()
        self._hits: list[OOBHit] = []
        self._registered: dict[str, dict[str, Any]] = {}
        self._collected_tokens: set[str] = set()
        self._lock = threading.Lock()
        self._srv: Optional[HTTPServer] = None
        self._local_base: str = ""

    @classmethod
    def from_settings(cls, settings: dict[str, Any] | None = None) -> "OOBManager":
        cfg = (settings or {}).get("oob", {}) or {}
        domain = os.environ.get("JANUS_OOB_DOMAIN") or cfg.get("domain", "")
        scheme = cfg.get("scheme", "https")
        interactsh_url = os.environ.get("JANUS_INTERACTSH_URL") or cfg.get("interactsh_url", "")
        interactsh_token = os.environ.get("JANUS_INTERACTSH_TOKEN") or cfg.get("interactsh_token", "")
        return cls(
            domain=domain, scheme=scheme,
            interactsh_url=interactsh_url, interactsh_token=interactsh_token,
        )

    @property
    def active(self) -> bool:
        return bool(self.domain or self._local_base)

    def register_token(self, token: str, category: str, endpoint: str, detail: str = "") -> None:
        with self._lock:
            self._registered[token] = {
                "category": category,
                "endpoint": endpoint,
                "detail": detail,
            }

    def generate_url(self, tag: str = "probe", category: str = "", endpoint: str = "", detail: str = "") -> tuple[str, str]:
        """Return (callback_url, correlation_token) and track metadata when provided."""
        tok = f"{re.sub(r'[^a-z0-9]', '', tag.lower())[:10]}{uuid.uuid4().hex[:8]}"
        if category or endpoint:
            self.register_token(tok, category or tag, endpoint, detail)
        if self._local_base:
            return f"{self._local_base}/ar_oob_{tok}", tok
        if self.domain:
            return f"{self.scheme}://ar-{tok}.{self.domain}/ar_oob_{tok}", tok
        return "", tok

    def record_hit(self, path_or_url: str, method: str = "GET",
                   headers: dict[str, str] | None = None, query: str = "") -> Optional[OOBHit]:
        blob = f"{path_or_url} {query} " + " ".join(f"{k}:{v}" for k, v in (headers or {}).items())
        m = _TOK_RE.search(blob)
        if not m:
            return None
        hit = OOBHit(
            token=m.group(1), method=method, path=path_or_url,
            query=query, headers=dict(headers or {}),
        )
        with self._lock:
            self._hits.append(hit)
        return hit

    def poll_token(self, token: str) -> list[OOBHit]:
        with self._lock:
            return [h for h in self._hits if h.token == token]

    def all_hits(self) -> list[OOBHit]:
        with self._lock:
            return list(self._hits)

    def start_local_server(self, port: int = 0) -> str:
        mgr = self

        class _OOBHandler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _handle(self, method: str):
                u = urlparse(self.path)
                mgr.record_hit(u.path, method=method, headers=dict(self.headers), query=u.query)
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"ok")

            def do_GET(self):
                self._handle("GET")

            def do_POST(self):
                self._handle("POST")

        self._srv = HTTPServer(("127.0.0.1", port), _OOBHandler)
        actual_port = self._srv.server_address[1]
        self._local_base = f"http://127.0.0.1:{actual_port}"
        t = threading.Thread(target=self._srv.serve_forever, daemon=True)
        t.start()
        return self._local_base

    def bind_in_process_base(self, base_url: str = "http://127.0.0.1:5999") -> None:
        """Bind a local OOB base URL for sandboxed in-process callback routing."""
        self._local_base = base_url.rstrip("/")

    def stop(self) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv = None

    def poll_interactsh(self, correlation_id: str = "", secret_key: str = "") -> list[OOBHit]:
        """Poll an Interactsh API `/poll` endpoint if `interactsh_url` is configured."""
        if not self.interactsh_url:
            return []
        import httpx
        cid = correlation_id or (self.domain.split(".", 1)[0] if self.domain else "")
        sec = secret_key or self.interactsh_token
        if not cid:
            return []
        try:
            headers = {"Authorization": sec} if sec else {}
            resp = httpx.get(
                f"{self.interactsh_url}/poll",
                params={"id": cid, "secret": sec},
                headers=headers,
                timeout=6.0,
            )
            if resp.status_code != 200:
                return []
            payload = resp.json() or {}
            items = payload.get("data") or payload.get("extra") or []
            recorded: list[OOBHit] = []
            for row in items:
                blob = str(row)
                hit = self.record_hit(blob, method="INTERACTSH", query=blob[:200])
                if hit:
                    recorded.append(hit)
            return recorded
        except Exception:
            return []

    def collect_unclaimed_findings(self) -> list:
        """Convert late/delayed OOB hits with registered metadata into confirmed Findings."""
        self.poll_interactsh()
        from core.models import Confidence, Finding, Severity
        out: list[Finding] = []
        with self._lock:
            for hit in self._hits:
                if hit.token in self._collected_tokens:
                    continue
                meta = self._registered.get(hit.token)
                if not meta:
                    continue
                self._collected_tokens.add(hit.token)
                cat = meta.get("category") or "ssrf"
                ep = meta.get("endpoint") or hit.path
                out.append(Finding(
                    id=f"oob_delayed_{re.sub(r'[^a-z0-9_]', '_', cat.lower())}",
                    title=f"Delayed Out-of-Band callback verified ({cat}) at {ep}",
                    category=cat,
                    severity=Severity.HIGH.value,
                    confidence=Confidence.HIGH.value,
                    endpoint=ep,
                    evidence={
                        "oob_callback": hit.path,
                        "oob_token": hit.token,
                        "method": hit.method,
                        "detail": meta.get("detail", ""),
                    },
                    poc=f"OOB callback token `{hit.token}` triggered {hit.method} {hit.path} from target.",
                    notes="Confirmed via delayed asynchronous OOB correlation sweep.",
                ))
        return out

