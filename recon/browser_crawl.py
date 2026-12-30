"""Optional Playwright-backed dynamic SPA surface crawler.

Captures runtime XHR/fetch API calls, dynamic DOM links, and WebSocket URLs
that static HTML/JS regexes miss cleanly within target scope. Returns empty
gracefully when Playwright is unavailable or `passive=True`.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urljoin

from agent.browser import BrowserVerify
from core.config import RunContext


def crawl_spa(
    ctx: RunContext,
    base_url: str,
    *,
    passive: bool = False,
    max_clicks: int = 8,
    headers: dict[str, str] | None = None,
    storage_state_path: str | None = None,
    save_storage_path: str | None = None,
) -> dict[str, Any]:
    empty = {"requests": [], "websockets": [], "links": [], "routes": [], "available": False}
    if passive or not base_url:
        return empty
    try:
        bv = BrowserVerify(ctx, storage_state_path=storage_state_path)
    except TypeError:
        bv = BrowserVerify(ctx)
    if not bv.available():
        return empty
    try:
        try:
            res = bv.discover_spa_surface(
                base_url,
                max_clicks=max_clicks,
                headers=headers,
                save_storage_path=save_storage_path,
            )
        except TypeError:
            res = bv.discover_spa_surface(base_url, max_clicks=max_clicks, headers=headers)
        root = base_url.rstrip("/") + "/"
        norm_links = [
            urljoin(root, l) if not str(l).startswith(("http://", "https://")) else str(l)
            for l in (res.get("links") or [])
            if not str(l).startswith(("javascript:", "mailto:", "#"))
        ]
        res["links"] = [u for u in dict.fromkeys(norm_links) if ctx.scope.allowed(u)]
        res["available"] = True
        return res
    except Exception as exc:
        return {"requests": [], "websockets": [], "links": [], "routes": [], "available": True, "error": str(exc)[:200]}
    finally:
        bv.close()

