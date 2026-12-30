"""Replay a captured request, swapping ONLY auth material (Cookie / Bearer).

Everything else (method, path, body, other headers) is preserved so that any
difference in the response is attributable to the auth swap, not to drift.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import threading
from typing import Optional

import httpx

from core.config import RunContext
from core.models import FlowRecord, Identity
from core.http import SafeClient

# headers we must NOT copy verbatim (httpx recomputes them)
_SKIP = {"content-length", "host", "connection", "accept-encoding"}
_SWAP_AUTH_HDRS = {
    "cookie", "authorization", "x-api-key", "x-auth-token",
    "x-session-token", "x-access-token", "x-csrf-token", "x-xsrf-token", "csrf-token",
}


def _clean_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in _SKIP}


def _prepare_replay_request(
    fr: FlowRecord,
    *,
    as_identity: Optional[Identity] = None,
    extra_headers: Optional[dict] = None,
) -> tuple[dict[str, str], Optional[dict], Optional[bytes]]:
    headers = _clean_headers(fr.req_headers)
    cookies = None
    if as_identity is not None:
        headers = {k: v for k, v in headers.items() if k.lower() not in _SWAP_AUTH_HDRS}
        if as_identity.cookies:
            cookies = as_identity.cookies
        tok = as_identity.tokens.get("access_token")
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        for k, v in (getattr(as_identity, "extra_auth_headers", None) or {}).items():
            headers[k] = v
        for k, v in (getattr(as_identity, "csrf_headers", None) or {}).items():
            headers[k] = v
    if extra_headers:
        headers.update(extra_headers)
    body = fr.req_body.encode() if fr.req_body else None
    return headers, cookies, body


def replay(ctx: RunContext, fr: FlowRecord, *,
           as_identity: Optional[Identity] = None,
           extra_headers: Optional[dict] = None,
           reason: str = "replay",
           bypass_pacing: bool = False) -> Optional[httpx.Response]:
    """Replay fr. If as_identity given, swap ALL Cookies, Bearer tokens, API keys, and CSRF headers."""
    headers, cookies, body = _prepare_replay_request(fr, as_identity=as_identity, extra_headers=extra_headers)
    client = SafeClient(ctx)
    try:
        return client.request(fr.method, fr.url, headers=headers, cookies=cookies,
                              content=body, reason=reason, bypass_pacing=bypass_pacing)
    except Exception:
        return None
    finally:
        client.close()


def _make_race_client(ctx: RunContext, *, http2: bool = False):
    try:
        return SafeClient(ctx, http2=http2)
    except TypeError:
        return SafeClient(ctx)


def race_burst(ctx: RunContext, fr: FlowRecord, *, n: int = 5,
               as_identity: Optional[Identity] = None,
               reason: str = "race_burst",
               http2: bool = True) -> list[Optional[httpx.Response]]:
    """Send n barrier-synchronized concurrent replays of `fr`.
    Uses shared HTTP/2 multiplexing when available on HTTPS targets so streams arrive together."""
    count = max(2, min(int(n), 10))
    barrier = threading.Barrier(count, timeout=3.0)
    use_h2 = bool(http2 and (fr.url or "").lower().startswith("https://"))
    headers, cookies, body = _prepare_replay_request(fr, as_identity=as_identity)
    shared_client = _make_race_client(ctx, http2=True) if use_h2 else None

    def _worker(idx: int):
        local_client = shared_client or _make_race_client(ctx, http2=False)
        try:
            try:
                barrier.wait()
            except Exception:
                pass
            return local_client.request(
                fr.method, fr.url, headers=headers, cookies=cookies,
                content=body, reason=f"{reason}:{idx}", bypass_pacing=True,
            )
        except Exception:
            return None
        finally:
            if shared_client is None:
                local_client.close()

    try:
        with ThreadPoolExecutor(max_workers=count) as pool:
            futs = [pool.submit(_worker, i) for i in range(count)]
            return [f.result() for f in futs]
    finally:
        if shared_client is not None:
            shared_client.close()


def race_burst_multi(
    ctx: RunContext,
    flows: list[FlowRecord],
    *,
    as_identity: Optional[Identity] = None,
    reason: str = "race_burst_multi",
) -> list[Optional[httpx.Response]]:
    """Dispatch multiple distinct state-changing FlowRecords simultaneously behind one barrier."""
    if not flows:
        return []
    count = min(len(flows), 6)
    barrier = threading.Barrier(count, timeout=3.0)

    def _worker(idx: int, target_fr: FlowRecord):
        headers, cookies, body = _prepare_replay_request(target_fr, as_identity=as_identity)
        c = _make_race_client(ctx, http2=False)
        try:
            try:
                barrier.wait()
            except Exception:
                pass
            return c.request(
                target_fr.method, target_fr.url, headers=headers, cookies=cookies,
                content=body, reason=f"{reason}:{idx}", bypass_pacing=True,
            )
        except Exception:
            return None
        finally:
            c.close()

    with ThreadPoolExecutor(max_workers=count) as pool:
        futs = [pool.submit(_worker, i, flows[i]) for i in range(count)]
        return [f.result() for f in futs]
