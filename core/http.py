"""Scope-gated, rate-limited, audited HTTP client. All active testing goes
through here so scope/pacing/audit are never skipped."""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import inspect
import re
import time
from typing import Any, Optional

import httpx

_ORIG_HTTPX_CLIENT = httpx.Client
_ORIG_HTTPX_ASYNC_CLIENT = httpx.AsyncClient

from core.config import RunContext
from core.scope import ScopeError
from core.engagement import EngagementError

DEFAULT_UA = "Janus/0.1 (authorized-security-testing)"
_WAF_CHALLENGE_RE = re.compile(
    r"(?i)(attention required!?\s*\|\s*cloudflare|just a moment\.\.\.|"
    r"rate\s*limit\s*exceeded|too\s*many\s*requests|blocked\s*by\s*(?:cloudflare|waf|akamai|imperva)|"
    r"cf-mitigated|access\s*denied\s*-\s*sec|enable\s*cookies\s*and\s*reload)"
)
_NO_REFRESH_REASON_RE = re.compile(
    r"(?i)(unauth|noauth|no[-_]?token|null|swap|user[_-]?b|bypass|tamper|login|csrf|expired|wrong_sig|alg_none|invalid|neg_ctrl|ctrl)"
)


def _parse_retry_after(headers) -> float | None:
    if not headers:
        return None
    for k, v in headers.items():
        if str(k).lower() == "retry-after":
            try:
                return float(str(v).strip())
            except ValueError:
                return None
    return None


def _is_rate_or_waf_block(resp) -> bool:
    code = getattr(resp, "status_code", 0)
    if code == 429:
        return True
    if code not in (403, 503):
        return False
    hdrs = {str(k).lower(): str(v).lower() for k, v in (getattr(resp, "headers", None) or {}).items()}
    if "retry-after" in hdrs or "cf-mitigated" in hdrs or "x-amzn-waf-action" in hdrs:
        return True
    if code == 503 and any(h in hdrs for h in ("cf-ray", "x-sucuri-id", "x-iinfo")):
        return True
    sample = (getattr(resp, "text", "") or "")[:1500]
    return bool(_WAF_CHALLENGE_RE.search(sample))


class SafeClient:
    def __init__(self, ctx: RunContext, verify: bool = False, http2: bool = False):
        self.ctx = ctx
        self.status_counts: dict[int, int] = {}
        # verify=False: labs/mitm use self-signed certs. No evasion implied.
        use_h2 = False
        if http2:
            try:
                import h2  # noqa: F401
                use_h2 = True
            except ImportError:
                use_h2 = False
        self._client = httpx.Client(
            verify=verify,
            follow_redirects=False,
            timeout=20.0,
            http2=use_h2,
            headers={"User-Agent": DEFAULT_UA},
        )

    def request(self, method: str, url: str, *, reason: str = "", bypass_pacing: bool = False, **kwargs) -> Optional[httpx.Response]:
        try:
            self.ctx.scope.check(url)
        except ScopeError as e:
            self.ctx.audit.record("scope_drop", url, reason=str(e))
            raise
        # Engagement gate: never touch a non-allowlisted user/venue entity id.
        eng = getattr(self.ctx, "engagement", None)
        if eng is not None:
            body = kwargs.get("content") or kwargs.get("data")
            if isinstance(body, bytes):
                body = body.decode("utf-8", "replace")
            elif body is not None and not isinstance(body, str):
                body = str(body)
            try:
                bad = eng.check(url, body)
            except EngagementError as e:
                self.ctx.audit.record("engagement_block", url, reason=str(e))
                raise
            if bad:
                self.ctx.audit.record("engagement_warn", url, reason=f"unlisted ids {bad}")

        tried_refresh = False
        max_attempts = 1 if bypass_pacing else (self.ctx.ratelimit.max_retries + 1)
        for attempt in range(max_attempts):
            if not bypass_pacing:
                self.ctx.ratelimit.wait()
            self.ctx.audit.record("request", url, reason=reason, method=method, attempt=attempt)
            resp = self._client.request(method, url, **kwargs)
            code = getattr(resp, "status_code", 0)
            self.status_counts[code] = self.status_counts.get(code, 0) + 1
            tel = getattr(self.ctx, "http_telemetry", None)
            if isinstance(tel, dict):
                tel[code] = tel.get(code, 0) + 1

            # Optional transparent token refresh when non-negative-control authed requests hit 401
            if (
                code == 401
                and not tried_refresh
                and callable(getattr(self.ctx, "session_refresher", None))
                and not _NO_REFRESH_REASON_RE.search(reason or "")
            ):
                tried_refresh = True
                try:
                    updated_hdrs = self.ctx.session_refresher(self.ctx, resp)
                    if isinstance(updated_hdrs, dict) and updated_hdrs:
                        lower_new = {str(k).lower() for k in updated_hdrs}
                        req_hdrs = {
                            k: v for k, v in (kwargs.get("headers") or {}).items()
                            if str(k).lower() not in lower_new
                        }
                        req_hdrs.update(updated_hdrs)
                        kwargs["headers"] = req_hdrs
                        self.ctx.audit.record("session_refresh", url, reason="401_recovery")
                        resp = self._client.request(method, url, **kwargs)
                        code2 = getattr(resp, "status_code", 0)
                        self.status_counts[code2] = self.status_counts.get(code2, 0) + 1
                        if isinstance(tel, dict):
                            tel[code2] = tel.get(code2, 0) + 1
                except Exception as exc:
                    self.ctx.audit.record("session_refresh_err", url, reason=str(exc)[:120])

            if not bypass_pacing and _is_rate_or_waf_block(resp):
                ra = _parse_retry_after(getattr(resp, "headers", None))
                if self.ctx.ratelimit.on_block(attempt, retry_after=ra):
                    continue
            return resp
        return resp  # type: ignore[return-value]

    def get(self, url: str, **kw):
        return self.request("GET", url, **kw)

    def get_follow_scope(self, url: str, max_hops: int = 4, **kw) -> Optional[httpx.Response]:
        """Follow 3xx redirects ONLY while destinations stay strictly in scope."""
        from urllib.parse import urljoin
        cur = url
        resp = None
        for _ in range(max_hops + 1):
            resp = self.request("GET", cur, **kw)
            if resp is None or resp.status_code not in (301, 302, 303, 307, 308):
                return resp
            loc = ""
            for k, v in (getattr(resp, "headers", None) or {}).items():
                if str(k).lower() == "location":
                    loc = str(v)
                    break
            if not loc:
                return resp
            nxt = urljoin(cur, loc)
            if not self.ctx.scope.allowed(nxt):
                return resp
            cur = nxt
        return resp

    def post(self, url: str, **kw):
        return self.request("POST", url, **kw)

    def close(self):
        self._client.close()


class AsyncSafeClient:
    """Async scope-gated, rate-limited, audited HTTP client for concurrent scanning."""

    def __init__(self, ctx: RunContext, verify: bool = False, http2: bool = False):
        self.ctx = ctx
        self.status_counts: dict[int, int] = {}
        use_h2 = False
        if http2:
            try:
                import h2  # noqa: F401
                use_h2 = True
            except ImportError:
                use_h2 = False
        self._client = httpx.AsyncClient(
            verify=verify,
            follow_redirects=False,
            timeout=20.0,
            http2=use_h2,
            headers={"User-Agent": DEFAULT_UA},
        )
        self._pace_lock: Optional[asyncio.Lock] = None

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        await self.aclose()

    def _gate(self, url: str, kwargs: dict[str, Any]) -> None:
        try:
            self.ctx.scope.check(url)
        except ScopeError as e:
            self.ctx.audit.record("scope_drop", url, reason=str(e))
            raise
        eng = getattr(self.ctx, "engagement", None)
        if eng is not None:
            body = kwargs.get("content") or kwargs.get("data")
            if isinstance(body, bytes):
                body = body.decode("utf-8", "replace")
            elif body is not None and not isinstance(body, str):
                body = str(body)
            try:
                bad = eng.check(url, body)
            except EngagementError as e:
                self.ctx.audit.record("engagement_block", url, reason=str(e))
                raise
            if bad:
                self.ctx.audit.record("engagement_warn", url, reason=f"unlisted ids {bad}")

    async def _async_wait(self) -> None:
        rl = getattr(self.ctx, "ratelimit", None)
        if rl is None or getattr(rl, "min_interval", 0.0) <= 0.0:
            return
        if self._pace_lock is None:
            self._pace_lock = asyncio.Lock()
        async with self._pace_lock:
            now = time.monotonic()
            last = getattr(rl, "_last", 0.0)
            delta = now - last
            if delta < rl.min_interval:
                await asyncio.sleep(rl.min_interval - delta)
            rl._last = time.monotonic()

    async def request(
        self,
        method: str,
        url: str,
        *,
        reason: str = "",
        bypass_pacing: bool = False,
        **kwargs,
    ) -> Optional[httpx.Response]:
        self._gate(url, kwargs)
        tried_refresh = False
        max_attempts = 1 if bypass_pacing else (self.ctx.ratelimit.max_retries + 1)
        resp = None
        for attempt in range(max_attempts):
            if not bypass_pacing:
                await self._async_wait()
            self.ctx.audit.record("request", url, reason=reason, method=method, attempt=attempt)
            resp = await self._client.request(method, url, **kwargs)
            code = getattr(resp, "status_code", 0)
            self.status_counts[code] = self.status_counts.get(code, 0) + 1
            tel = getattr(self.ctx, "http_telemetry", None)
            if isinstance(tel, dict):
                tel[code] = tel.get(code, 0) + 1

            refresher = getattr(self.ctx, "session_refresher", None)
            if (
                code == 401
                and not tried_refresh
                and callable(refresher)
                and not _NO_REFRESH_REASON_RE.search(reason or "")
            ):
                tried_refresh = True
                try:
                    updated_hdrs = refresher(self.ctx, resp)
                    if inspect.isawaitable(updated_hdrs):
                        updated_hdrs = await updated_hdrs
                    if isinstance(updated_hdrs, dict) and updated_hdrs:
                        lower_new = {str(k).lower() for k in updated_hdrs}
                        req_hdrs = {
                            k: v for k, v in (kwargs.get("headers") or {}).items()
                            if str(k).lower() not in lower_new
                        }
                        req_hdrs.update(updated_hdrs)
                        kwargs["headers"] = req_hdrs
                        self.ctx.audit.record("session_refresh", url, reason="401_recovery")
                        resp = await self._client.request(method, url, **kwargs)
                        code2 = getattr(resp, "status_code", 0)
                        self.status_counts[code2] = self.status_counts.get(code2, 0) + 1
                        if isinstance(tel, dict):
                            tel[code2] = tel.get(code2, 0) + 1
                except Exception as exc:
                    self.ctx.audit.record("session_refresh_err", url, reason=str(exc)[:120])

            if not bypass_pacing and _is_rate_or_waf_block(resp):
                ra = _parse_retry_after(getattr(resp, "headers", None))
                if self.ctx.ratelimit.max_retries > attempt:
                    self.ctx.ratelimit.block_events += 1
                    delay = self.ctx.ratelimit.backoff * (attempt + 1)
                    if ra is not None and ra > 0 and self.ctx.ratelimit.backoff > 0:
                        delay = min(max(delay, float(ra)), max(self.ctx.ratelimit.backoff * 4, 30.0))
                    if delay > 0:
                        await asyncio.sleep(delay)
                    continue
            return resp
        return resp

    async def get(self, url: str, **kw):
        return await self.request("GET", url, **kw)

    async def post(self, url: str, **kw):
        return await self.request("POST", url, **kw)

    async def gather_requests(
        self,
        reqs: list[tuple[str, str, dict[str, Any]]],
        *,
        concurrency: int = 8,
    ) -> list[Optional[httpx.Response]]:
        """Execute bounded concurrent requests safely via AsyncSafeClient."""
        sem = asyncio.Semaphore(max(1, int(concurrency)))

        async def _one(m: str, u: str, kw: dict[str, Any]):
            async with sem:
                try:
                    return await self.request(m, u, **kw)
                except Exception:
                    return None

        return list(await asyncio.gather(*(_one(m, u, kw) for m, u, kw in reqs)))

    async def aclose(self) -> None:
        await self._client.aclose()


def _send_via_client(client: Any, method: str, url: str, kw: dict[str, Any]) -> Optional[httpx.Response]:
    m = method.upper()
    try:
        if hasattr(client, "request"):
            return client.request(m, url, **kw)
        if m == "GET" and hasattr(client, "get"):
            return client.get(url, **kw)
        if m == "POST" and hasattr(client, "post"):
            return client.post(url, **kw)
    except Exception:
        return None
    return None


def batch_requests(
    ctx: RunContext,
    reqs: list[tuple[str, str, dict[str, Any]]],
    *,
    client: Any = None,
    concurrency: Optional[int] = None,
    verify: bool = False,
    http2: bool = False,
) -> list[Optional[httpx.Response]]:
    """Execute a batch of `(method, url, kwargs)` requests using `AsyncSafeClient`
    when running live, while transparently preserving test monkeypatches of
    module-level `SafeClient` or `core.http.httpx.Client`."""
    if not reqs:
        return []
    cfg_conc = (getattr(ctx, "settings", {}) or {}).get("checks", {}).get("async_concurrency", 8)
    conc = max(1, int(concurrency if concurrency is not None else cfg_conc))

    # Preserve custom test doubles passed as `client` or patched `httpx.Client`
    custom_client = client is not None and type(client) is not SafeClient
    sync_patched = (
        httpx.Client is not _ORIG_HTTPX_CLIENT
        and httpx.AsyncClient is _ORIG_HTTPX_ASYNC_CLIENT
    )
    if custom_client or sync_patched:
        worker_client = client if client is not None else SafeClient(ctx, verify=verify, http2=http2)
        owns = client is None
        eff_conc = 1 if custom_client else conc
        try:
            if eff_conc <= 1 or len(reqs) <= 1:
                return [_send_via_client(worker_client, m, u, kw) for m, u, kw in reqs]
            with ThreadPoolExecutor(max_workers=min(eff_conc, len(reqs))) as pool:
                futs = [pool.submit(_send_via_client, worker_client, m, u, kw) for m, u, kw in reqs]
                return [f.result() for f in futs]
        finally:
            if owns and hasattr(worker_client, "close"):
                worker_client.close()

    async def _run_async() -> list[Optional[httpx.Response]]:
        async with AsyncSafeClient(ctx, verify=verify, http2=http2) as ac:
            return await ac.gather_requests(reqs, concurrency=conc)

    try:
        asyncio.get_running_loop()
        # Already inside a running event loop — execute in a dedicated worker thread
        with ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(lambda: asyncio.run(_run_async())).result()
    except RuntimeError:
        return asyncio.run(_run_async())
