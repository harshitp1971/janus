"""Mid-scan transparent session & OAuth token auto-refresh for SafeClient.

Attached to `ctx.session_refresher(ctx, resp)` by CLI entrypoints and
`PentestAgent` so long scans recover automatically when access tokens or session
cookies expire mid-run (`401`). Strictly scope-gated and rate-bounded.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
from typing import Any, Optional
from urllib.parse import parse_qsl, urlencode

import httpx

from capture.flow_store import FlowStore
from core.models import FlowRecord
from parser.oauth_flow import parse as parse_oauth

_REFRESH_PATH_RE = re.compile(
    r"(?i)(?:/refresh(?:/token)?|/token/refresh|/auth/refresh|/session/refresh|/oauth/token)$"
)
_DROP_HDRS = frozenset({"host", "content-length", "connection", "accept-encoding"})


def _hdr_lookup(headers: dict[str, str] | None, name: str) -> str:
    nl = name.lower()
    for k, v in (headers or {}).items():
        if str(k).lower() == nl:
            return str(v)
    return ""


def _parse_cookie_dict(raw_cookie: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in (raw_cookie or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            if k.strip():
                out[k.strip()] = v.strip()
    return out


def _extract_set_cookies(resp_headers: Any) -> dict[str, str]:
    """Extract name=value pairs from one or more Set-Cookie headers."""
    updates: dict[str, str] = {}
    if not resp_headers:
        return updates
    raw_values: list[str] = []
    if hasattr(resp_headers, "get_list"):
        raw_values.extend(resp_headers.get_list("set-cookie", split_cookies=True) or [])
    else:
        for k, v in resp_headers.items():
            if str(k).lower() == "set-cookie":
                raw_values.extend(str(v).splitlines())
    for item in raw_values:
        first = str(item).split(";", 1)[0].strip()
        if "=" in first:
            ck, cv = first.split("=", 1)
            if ck.strip():
                updates[ck.strip()] = cv.strip()
    return updates


class SessionRefresher:
    """Callable `ctx.session_refresher(ctx, resp)` supporting OAuth2 refresh_token
    and captured session refresh endpoint replay."""

    def __init__(
        self,
        ctx: Any,
        *,
        token_url: str = "",
        refresh_token: str = "",
        client_id: str = "",
        client_secret: str = "",
        token_headers: dict[str, str] | None = None,
        refresh_flow: Optional[FlowRecord] = None,
        base_cookies: dict[str, str] | None = None,
        auth_macro_path: str = "",
        auth_macro_user: str = "A",
        cooldown_s: float = 5.0,
    ):
        self.ctx = ctx
        self.token_url = token_url
        self.refresh_token = refresh_token
        self.client_id = client_id
        self.client_secret = client_secret
        self.token_headers = dict(token_headers or {})
        self.refresh_flow = refresh_flow
        self.cookies = dict(base_cookies or {})
        self.auth_macro_path = auth_macro_path
        self.auth_macro_user = auth_macro_user
        self.cooldown_s = cooldown_s
        self._lock = threading.Lock()
        self._last_attempt = 0.0
        self._latest_headers: dict[str, str] = {}
        self._last_auth_seen = ""

    @property
    def configured(self) -> bool:
        return bool(
            (self.token_url and self.refresh_token)
            or self.refresh_flow is not None
            or bool(self.auth_macro_path)
        )

    def _try_macro_refresh(self) -> dict[str, str]:
        if not self.auth_macro_path:
            return {}
        from agent.browser import run_auth_macro
        res = run_auth_macro(
            self.ctx,
            self.auth_macro_path,
            user_label=self.auth_macro_user,
            write_flows=False,
        )
        if res.get("ok") and isinstance(res.get("headers"), dict):
            return dict(res["headers"])
        return {}

    def _extract_req_auth(self, resp: Any) -> str:
        req = getattr(resp, "request", None)
        if req is None:
            return ""
        hdrs = getattr(req, "headers", None) or {}
        return f"{_hdr_lookup(hdrs, 'authorization')}|{_hdr_lookup(hdrs, 'cookie')}"

    def _apply_json_tokens(self, data: Any, out_hdrs: dict[str, str]) -> None:
        if not isinstance(data, dict):
            return
        tok = data.get("access_token") or data.get("token") or data.get("jwt")
        if isinstance(tok, str) and tok.strip():
            out_hdrs["Authorization"] = f"Bearer {tok.strip()}"
        rt = data.get("refresh_token")
        if isinstance(rt, str) and rt.strip():
            self.refresh_token = rt.strip()

    def _try_oauth_refresh(self) -> dict[str, str]:
        if not (self.token_url and self.refresh_token):
            return {}
        self.ctx.scope.check(self.token_url)
        form: dict[str, str] = {
            "grant_type": "refresh_token",
            "refresh_token": self.refresh_token,
        }
        if self.client_id:
            form["client_id"] = self.client_id
        if self.client_secret:
            form["client_secret"] = self.client_secret
        hdrs = {k: v for k, v in self.token_headers.items() if k.lower() not in _DROP_HDRS}
        hdrs["Content-Type"] = "application/x-www-form-urlencoded"
        with httpx.Client(verify=False, follow_redirects=False, timeout=10.0) as client:
            r = client.post(self.token_url, data=urlencode(form), headers=hdrs)
        if r.status_code not in (200, 201):
            return {}
        out: dict[str, str] = {}
        try:
            self._apply_json_tokens(r.json(), out)
        except Exception:
            pass
        sc = _extract_set_cookies(getattr(r, "headers", None))
        if sc:
            self.cookies.update(sc)
            out["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        return out

    def _try_flow_refresh(self) -> dict[str, str]:
        fr = self.refresh_flow
        if fr is None or not fr.url:
            return {}
        self.ctx.scope.check(fr.url)
        hdrs = {k: v for k, v in (fr.req_headers or {}).items() if k.lower() not in _DROP_HDRS}
        if self.cookies:
            merged = dict(self.cookies)
            merged.update(_parse_cookie_dict(_hdr_lookup(hdrs, "cookie")))
            hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in merged.items())
        body = fr.req_body.encode("utf-8") if fr.req_body else None
        with httpx.Client(verify=False, follow_redirects=False, timeout=10.0) as client:
            r = client.request(fr.method.upper(), fr.url, headers=hdrs, content=body)
        if r.status_code not in (200, 201, 204):
            return {}
        out: dict[str, str] = {}
        try:
            self._apply_json_tokens(r.json(), out)
        except Exception:
            pass
        sc = _extract_set_cookies(getattr(r, "headers", None))
        if sc:
            self.cookies.update(sc)
            out["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        return out

    def __call__(self, ctx: Any, resp: Any) -> dict[str, str]:
        if not self.configured:
            return {}
        with self._lock:
            req_auth = self._extract_req_auth(resp)
            # If another thread or previous request already refreshed away from this stale credential,
            # return the cached fresh headers immediately without issuing another refresh POST.
            if self._latest_headers and req_auth and req_auth != self._last_auth_seen:
                return dict(self._latest_headers)

            now = time.monotonic()
            if (now - self._last_attempt) < self.cooldown_s:
                return dict(self._latest_headers) if self._latest_headers else {}
            self._last_attempt = now

            updated: dict[str, str] = {}
            try:
                updated = self._try_oauth_refresh()
                if not updated:
                    updated = self._try_flow_refresh()
                if not updated:
                    updated = self._try_macro_refresh()
            except Exception as exc:
                self.ctx.audit.record("session_refresh_err", self.token_url or self.auth_macro_path or "", reason=str(exc)[:120])
                return {}

            if updated:
                self._latest_headers = dict(updated)
                self._last_auth_seen = "|".join([
                    updated.get("Authorization", ""),
                    updated.get("Cookie", ""),
                ])
                self.ctx.audit.record(
                    "session_refresh_ok",
                    self.token_url or (self.refresh_flow.url if self.refresh_flow else ""),
                    keys=sorted(updated.keys()),
                )
            return dict(updated)


def build_session_refresher(ctx: Any, store: Any = None) -> Optional[SessionRefresher]:
    """Discover OAuth refresh_token or captured refresh endpoint for User A and build a SessionRefresher."""
    st = store if store is not None else FlowStore(ctx.run_dir)
    oa = parse_oauth(st, "A")
    flows_a = list(st.iter_flows("A"))

    base_cookies: dict[str, str] = {}
    token_headers: dict[str, str] = {}
    client_id = oa.client_id or ""
    client_secret = ""
    refresh_flow: Optional[FlowRecord] = None

    for fr in flows_a:
        ck = _hdr_lookup(fr.req_headers, "cookie")
        if ck:
            base_cookies.update(_parse_cookie_dict(ck))
        low_path = (fr.path or "").split("?", 1)[0].lower()
        if "/token" in low_path and fr.method.upper() == "POST":
            token_headers = dict(fr.req_headers or {})
            for k, v in parse_qsl(fr.req_body or "", keep_blank_values=True):
                if k == "client_id" and v and not client_id:
                    client_id = v
                elif k == "client_secret" and v and not client_secret:
                    client_secret = v
        if refresh_flow is None and fr.method.upper() == "POST" and _REFRESH_PATH_RE.search(low_path):
            if fr.status in (200, 201, 204):
                refresh_flow = fr

    auth_cfg = (getattr(ctx, "settings", {}) or {}).get("auth", {}) or {}
    macro_path = str(getattr(ctx, "auth_macro_path", "") or auth_cfg.get("macro_path") or "")
    cfg_refresh_url = os.environ.get("JANUS_REFRESH_URL") or auth_cfg.get("refresh_url", "")
    if refresh_flow is None and cfg_refresh_url:
        refresh_flow = FlowRecord(
            user="A",
            method="POST",
            url=str(cfg_refresh_url),
            host="",
            path="",
            req_headers={"Cookie": "; ".join(f"{k}={v}" for k, v in base_cookies.items())} if base_cookies else {},
            req_body=json.dumps({"refresh_token": oa.refresh_token}) if oa.refresh_token else "",
            status=200,
        )

    refresher = SessionRefresher(
        ctx,
        token_url=oa.token_url or "",
        refresh_token=oa.refresh_token or "",
        client_id=client_id,
        client_secret=client_secret,
        token_headers=token_headers,
        refresh_flow=refresh_flow,
        base_cookies=base_cookies,
        auth_macro_path=macro_path,
    )
    return refresher if refresher.configured else None


def attach_session_refresher(ctx: Any, store: Any = None, *, force: bool = False) -> Optional[SessionRefresher]:
    """Attach a discovered SessionRefresher to `ctx.session_refresher` if none is set."""
    if getattr(ctx, "session_refresher", None) is not None and not force:
        return None
    refresher = build_session_refresher(ctx, store=store)
    if refresher is not None:
        ctx.session_refresher = refresher
    return refresher

