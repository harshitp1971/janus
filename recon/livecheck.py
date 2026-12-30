"""Probe URLs for liveness, soft-404 suppression, and metadata extraction.

Prefers projectdiscovery `httpx` binary when present; falls back to the
scope-gated SafeClient and suppresses SPA catch-all soft-404 responses cleanly.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from urllib.parse import urlparse

from core.config import RunContext
from core.http import SafeClient

_TITLE_RE = re.compile(r"(?is)<title[^>]*>(.*?)</title>")

# A different, unrelated program named `httpx` (the Python HTTP library's CLI,
# `pip install httpx[cli]`) frequently shadows ProjectDiscovery's `httpx` on PATH.
# It rejects PD's flags, so blindly running `httpx -l ... -json` yields zero output
# and silently kills live-check. Resolve + verify the real PD binary, else fall back.
_VERSION_RE = re.compile(r"v?\d+\.\d+\.\d+")
_PYTHON_HTTPX_MARKERS = ("httpx[cli]", "dependencies were not installed", "usage: httpx")
_httpx_bin_cache: list | None = None  # [resolved_path_or_None]


def _looks_like_projectdiscovery(bin_path: str) -> bool:
    """True only if `bin_path -version` identifies as ProjectDiscovery httpx."""
    try:
        out = subprocess.run([bin_path, "-version"], capture_output=True, text=True, timeout=15)
    except Exception:
        return False
    blob = f"{out.stdout}\n{out.stderr}".lower()
    if any(m in blob for m in _PYTHON_HTTPX_MARKERS):
        return False
    return "projectdiscovery" in blob or bool(_VERSION_RE.search(blob))


def resolve_httpx_bin() -> str | None:
    """Resolve a verified ProjectDiscovery `httpx` binary path, or None.

    Checks the common Go/user install locations before PATH, so a shadowing
    Python `httpx` on PATH never wins. Result is cached for the process.
    """
    global _httpx_bin_cache
    if _httpx_bin_cache is not None:
        return _httpx_bin_cache[0]
    candidates: list[str] = []
    for d in (os.path.expanduser("~/go/bin"), os.path.expanduser("~/.local/bin")):
        candidates.append(os.path.join(d, "httpx"))
    on_path = shutil.which("httpx")
    if on_path:
        candidates.append(on_path)
    resolved: str | None = None
    for c in candidates:
        if os.path.isfile(c) and _looks_like_projectdiscovery(c):
            resolved = c
            break
    _httpx_bin_cache = [resolved]
    return resolved


def _categorize(url: str, content_type: str) -> str:
    path = urlparse(url).path.lower()
    ct = (content_type or "").lower()
    if path.endswith(".js") or "javascript" in ct:
        return "js"
    if "json" in ct or "/api/" in path or path.endswith(".json"):
        return "api"
    return "html"


def _drop(url: str, drop_ext: list[str]) -> bool:
    path = urlparse(url).path.lower()
    return any(path.endswith(ext) for ext in drop_ext)


def _extract_title(text: str) -> str:
    m = _TITLE_RE.search(text[:20000] if text else "")
    return re.sub(r"\s+", " ", m.group(1)).strip()[:120] if m else ""


def _soft_404_baseline(client: SafeClient, urls: list[str]) -> dict[str, tuple[int, int, str]]:
    """Record 1 random nonexistent path response signature per scheme+netloc."""
    baselines: dict[str, tuple[int, int, str]] = {}
    for u in urls:
        p = urlparse(u)
        origin = f"{p.scheme}://{p.netloc}" if p.scheme and p.netloc else ""
        if not origin or origin in baselines:
            continue
        try:
            r = client.get(f"{origin}/ar7k9z_soft404_check_path", reason="livecheck:soft404")
        except Exception:
            r = None
        if r is not None and r.status_code not in (0, 404, 410):
            txt = r.text or ""
            baselines[origin] = (r.status_code, len(txt), _extract_title(txt))
        else:
            baselines[origin] = (404, 0, "")
    return baselines


def probe(ctx: RunContext, urls: list[str]) -> list[dict]:
    drop_ext = ctx.settings.get("recon", {}).get("drop_extensions", [])
    urls = [u for u in urls if not _drop(u, drop_ext)]
    if not urls:
        return []
    httpx_bin = resolve_httpx_bin()
    if httpx_bin:
        return _probe_httpx_bin(ctx, urls, httpx_bin)
    return _probe_safeclient(ctx, urls)


def _probe_httpx_bin(ctx: RunContext, urls: list[str], httpx_bin: str) -> list[dict]:
    tmp = os.path.join(ctx.run_dir, "_httpx_in.txt")
    with open(tmp, "w") as f:
        f.write("\n".join(urls))
    threads = str(ctx.settings.get("recon", {}).get("httpx_threads", 20))
    try:
        out = subprocess.run(
            [httpx_bin, "-l", tmp, "-silent", "-json", "-status-code",
             "-content-type", "-title", "-threads", threads],
            capture_output=True, text=True, timeout=600)
    except Exception:
        return _probe_safeclient(ctx, urls)
    # Defensive: if the binary produced nothing parseable, don't silently drop the
    # whole live-check — fall back to the scope-gated SafeClient probe.
    if not (out.stdout or "").strip():
        return _probe_safeclient(ctx, urls)
    results = []
    for line in out.stdout.splitlines():
        try:
            d = json.loads(line)
        except Exception:
            continue
        url = d.get("url", "")
        if not ctx.scope.allowed(url):
            continue
        sc = d.get("status_code") or d.get("status-code") or 0
        ct = d.get("content_type") or d.get("content-type") or ""
        results.append({
            "url": url,
            "status": sc,
            "alive": sc not in (0, 404, 410),
            "category": _categorize(url, ct),
            "title": d.get("title", ""),
            "content_type": ct,
        })
    return results


def _probe_safeclient(ctx: RunContext, urls: list[str]) -> list[dict]:
    client = SafeClient(ctx)
    results = []
    try:
        soft404_map = _soft_404_baseline(client, urls)
        for url in urls:
            try:
                r = client.get(url, reason="livecheck")
            except Exception:
                continue
            if r is None:
                continue
            p = urlparse(url)
            origin = f"{p.scheme}://{p.netloc}" if p.scheme and p.netloc else ""
            txt = r.text or ""
            title = _extract_title(txt)
            is_soft_404 = False
            s_sig = soft404_map.get(origin)
            if s_sig and s_sig[0] not in (404, 410):
                if r.status_code == s_sig[0] and abs(len(txt) - s_sig[1]) <= 40 and title == s_sig[2]:
                    is_soft_404 = True

            ct = r.headers.get("content-type", "")
            alive = (r.status_code not in (0, 404, 410)) and not is_soft_404
            results.append({
                "url": url,
                "status": r.status_code,
                "alive": alive,
                "soft_404": is_soft_404,
                "category": _categorize(url, ct),
                "title": title,
                "content_type": ct,
                "headers": dict(r.headers or {}),
                "body_preview": txt[:4000],
            })
    finally:
        client.close()
    return results
