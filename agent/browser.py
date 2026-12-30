"""Agent-driven browser for VERIFICATION only (consent screen, login state,
JS-rendered checks, benign DOM-mutation XSS verification, live CSPT network
interception, client-side prototype pollution, and DOM clobbering confirmation).
Uses Playwright when installed; anything that must not be automated
(login/consent/CAPTCHA) is handed to the Operator instead.

Scope gate applies to every navigation.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import struct
import time
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import yaml

from core.models import FlowRecord
from core.scope import ScopeError  # noqa: F401  (re-exported for callers/tests)

try:
    from playwright.sync_api import sync_playwright
    _HAVE = True
except Exception:
    _HAVE = False

_MUTATION_INIT_JS = """
(() => {
  window.__arDomStats = { addedElements: 0, addedAttrs: 0 };
  const obs = new MutationObserver((muts) => {
    for (const m of muts) {
      if (m.type === 'childList') {
        for (const n of m.addedNodes) {
          if (n && n.nodeType === 1) window.__arDomStats.addedElements += 1;
        }
      } else if (m.type === 'attributes') {
        window.__arDomStats.addedAttrs += 1;
      }
    }
  });
  document.addEventListener('DOMContentLoaded', () => {
    if (document.documentElement) {
      obs.observe(document.documentElement, { childList: true, subtree: true, attributes: true });
    }
  });
})();
"""


class BrowserVerify:
    def __init__(self, ctx, proxy_port: int | None = None, storage_state_path: str | None = None):
        self.ctx = ctx
        self.proxy_port = proxy_port
        self.storage_state_path = storage_state_path
        self._pw = None
        self._browser = None
        self._context = None
        self._page = None

    def available(self) -> bool:
        return _HAVE

    def _ensure(self):
        if self._page:
            return
        self._pw = sync_playwright().start()
        launch = {}
        if self.proxy_port:
            launch["proxy"] = {"server": f"http://localhost:{self.proxy_port}"}
        self._browser = self._pw.firefox.launch(headless=True, **launch)
        ctx_kw: dict[str, Any] = {"ignore_https_errors": True}
        if self.storage_state_path and os.path.isfile(self.storage_state_path):
            ctx_kw["storage_state"] = self.storage_state_path
        self._context = self._browser.new_context(**ctx_kw)
        self._page = self._context.new_page()

    def export_storage_state(self, path: str) -> dict[str, Any]:
        """Persist current Playwright cookies + localStorage (`storage_state.json`) cleanly."""
        if not self._context and not self._page:
            return {"saved": False, "error": "no active browser context"}
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        if self._context and hasattr(self._context, "storage_state"):
            state = self._context.storage_state(path=path)
            return {"saved": True, "path": path, "cookies": len((state or {}).get("cookies") or [])}
        return {"saved": False, "error": "storage_state unsupported"}

    def extract_browser_auth_state(self) -> dict[str, Any]:
        """Read runtime cookies, localStorage, and sessionStorage JWTs/tokens from active page."""
        if not self._page:
            return {"cookies": [], "localStorage": {}, "sessionStorage": {}}
        storage = self._page.evaluate(
            """() => {
              const dump = (st) => {
                const out = {};
                try {
                  for (let i = 0; i < st.length; i++) {
                    const k = st.key(i);
                    out[k] = String(st.getItem(k) || '').slice(0, 1000);
                  }
                } catch (_) {}
                return out;
              };
              return { localStorage: dump(window.localStorage), sessionStorage: dump(window.sessionStorage) };
            }"""
        ) or {}
        cookies = self._context.cookies() if (self._context and hasattr(self._context, "cookies")) else []
        return {
            "cookies": cookies,
            "localStorage": storage.get("localStorage") or {},
            "sessionStorage": storage.get("sessionStorage") or {},
        }

    def check(self, url: str) -> dict[str, Any]:
        self.ctx.scope.check(url)      # raises ScopeError if out of scope
        if not _HAVE:
            return {"error": "playwright not installed"}
        self._ensure()
        self._page.goto(url, wait_until="domcontentloaded", timeout=15000)
        return {"url": self._page.url, "title": self._page.title(),
                "content_sample": self._page.content()[:3000]}

    @staticmethod
    def _detach_listeners(page: Any, listeners: list[tuple[str, Any]]) -> None:
        if hasattr(page, "remove_listener"):
            for ev_name, cb in listeners:
                try:
                    page.remove_listener(ev_name, cb)
                except Exception:
                    pass

    def _apply_auth(self, headers: dict[str, str] | None, cookies: list[dict[str, Any]] | None) -> None:
        if headers and hasattr(self._page, "set_extra_http_headers"):
            clean_h = {
                k: v for k, v in headers.items()
                if str(k).lower() not in ("host", "content-length", "connection")
            }
            if clean_h:
                self._page.set_extra_http_headers(clean_h)
        if cookies and hasattr(self._context, "add_cookies"):
            try:
                self._context.add_cookies(cookies)
            except Exception:
                pass

    def _goto_settled(self, target_url: str, wait_ms: int = 250) -> None:
        try:
            self._page.goto(target_url, wait_until="networkidle", timeout=15000)
        except Exception:
            self._page.goto(target_url, wait_until="domcontentloaded", timeout=15000)
        if wait_ms > 0 and hasattr(self._page, "wait_for_timeout"):
            try:
                self._page.wait_for_timeout(wait_ms)
            except Exception:
                pass

    def _inspect_dom_probe(self, canary_prefix: str, console_errors: list[str]) -> dict[str, Any]:
        probe_res = self._page.evaluate(
            """(prefix) => {
              const inert = Boolean(document.querySelector('[data-ar], ar-probe'));
              const html = document.documentElement ? document.documentElement.innerHTML : '';
              const canaryInDom = html.includes(prefix);
              const stats = window.__arDomStats || { addedElements: 0, addedAttrs: 0 };
              const tt = typeof window.trustedTypes !== 'undefined';
              return {
                inert_tag_parsed: inert,
                canary_in_dom: canaryInDom,
                mutated_nodes: Number(stats.addedElements || 0),
                mutated_attrs: Number(stats.addedAttrs || 0),
                trusted_types_active: tt
              };
            }""",
            canary_prefix,
        )
        inert = bool((probe_res or {}).get("inert_tag_parsed"))
        canary_in_dom = bool((probe_res or {}).get("canary_in_dom"))
        classification = (
            "confirmed_unsafe_flow" if inert
            else ("potential_reflection" if canary_in_dom else "not_reflected")
        )
        return {
            "url": self._page.url,
            "inert_tag_parsed": inert,
            "canary_in_dom": canary_in_dom,
            "mutated_nodes": int((probe_res or {}).get("mutated_nodes", 0)),
            "mutated_attrs": int((probe_res or {}).get("mutated_attrs", 0)),
            "trusted_types_active": bool((probe_res or {}).get("trusted_types_active", False)),
            "console_errors": console_errors[:10],
            "classification": classification,
        }

    def verify_dom_xss(self, url: str, canary_prefix: str = "ar7k9z", fragment_probe: str = "") -> dict[str, Any]:
        """Navigate to `url` (optionally with `#fragment_probe`) and observe benign DOM mutation."""
        target_url = f"{url.split('#', 1)[0]}#{fragment_probe}" if fragment_probe else url
        self.ctx.scope.check(target_url)      # raises ScopeError if out of scope
        if not _HAVE:
            return {"error": "playwright not installed", "classification": "unverified"}
        self._ensure()
        console_errors: list[str] = []

        def _on_pageerror(err):
            console_errors.append(str(err)[:200])

        def _on_console(msg):
            if getattr(msg, "type", "") == "error":
                console_errors.append(str(getattr(msg, "text", ""))[:200])

        if hasattr(self._page, "add_init_script"):
            self._page.add_init_script(_MUTATION_INIT_JS)
        if hasattr(self._page, "on"):
            self._page.on("pageerror", _on_pageerror)
            self._page.on("console", _on_console)

        try:
            self._page.goto(target_url, wait_until="domcontentloaded", timeout=15000)
            return self._inspect_dom_probe(canary_prefix, console_errors)
        finally:
            self._detach_listeners(self._page, [("pageerror", _on_pageerror), ("console", _on_console)])

    def verify_postmessage_dom(self, url: str, canary_prefix: str = "ar7k9z") -> dict[str, Any]:
        """Send benign non-executing postMessage probes to `url` and observe DOM sinks."""
        self.ctx.scope.check(url)
        if not _HAVE:
            return {"error": "playwright not installed", "classification": "unverified"}
        self._ensure()
        console_errors: list[str] = []

        def _on_pageerror(err):
            console_errors.append(str(err)[:200])

        if hasattr(self._page, "add_init_script"):
            self._page.add_init_script(_MUTATION_INIT_JS)
        if hasattr(self._page, "on"):
            self._page.on("pageerror", _on_pageerror)
        try:
            self._page.goto(url, wait_until="domcontentloaded", timeout=15000)
            inert_msg = f'{canary_prefix}<ar-probe data-ar="1"></ar-probe>'
            self._page.evaluate(
                """(msg) => {
                  window.postMessage(msg, '*');
                  window.postMessage({ message: msg, html: msg, data: msg }, '*');
                }""",
                inert_msg,
            )
            return self._inspect_dom_probe(canary_prefix, console_errors)
        finally:
            self._detach_listeners(self._page, [("pageerror", _on_pageerror)])

    def verify_reflected_url(self, url: str, canary_prefix: str = "ar7k9z") -> dict[str, Any]:
        """Visit a reflected URL in headless browser to observe whether inert tags parse cleanly."""
        return self.verify_dom_xss(url, canary_prefix=canary_prefix, fragment_probe="")

    def verify_cspt(
        self,
        url: str,
        *,
        param: str = "",
        canary: str = "ar7k9z_cspt",
        probe_value: str = "",
        fragment_probe: str = "",
        headers: dict[str, str] | None = None,
        cookies: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Load `url` (or mutated query/fragment CSPT URL) in Playwright and watch
        `page.on('request')` for browser-initiated fetch/XHR/navigation requests
        carrying `canary` inside a resolved URL path (works through minified bundles)."""
        target_url = url
        if fragment_probe:
            target_url = f"{url.split('#', 1)[0]}#{fragment_probe}"
        elif param:
            p = urlparse(url)
            qs = parse_qsl(p.query, keep_blank_values=True)
            val = probe_value or f"../{canary}"
            replaced = False
            new_qs = []
            for k, v in qs:
                if k == param and not replaced:
                    new_qs.append((k, val))
                    replaced = True
                else:
                    new_qs.append((k, v))
            if not replaced:
                new_qs.append((param, val))
            target_url = urlunparse(p._replace(query=urlencode(new_qs)))

        self.ctx.scope.check(target_url)
        if not _HAVE:
            return {
                "error": "playwright not installed",
                "url": target_url,
                "cspt_triggered": False,
                "matched_requests": [],
                "classification": "unverified",
            }
        self._ensure()
        self._apply_auth(headers, cookies)

        captured_reqs: list[dict[str, str]] = []

        def _on_req(req):
            try:
                u = getattr(req, "url", "") or ""
                if not u or not self.ctx.scope.allowed(u):
                    return
                captured_reqs.append({
                    "method": str(getattr(req, "method", "GET") or "GET").upper(),
                    "url": u,
                    "path": urlparse(u).path or "/",
                    "resource_type": str(getattr(req, "resource_type", "xhr") or "xhr").lower(),
                })
            except Exception:
                pass

        if hasattr(self._page, "on"):
            self._page.on("request", _on_req)
        try:
            self._goto_settled(target_url)
        finally:
            self._detach_listeners(self._page, [("request", _on_req)])

        target_base = target_url.split("#", 1)[0].split("?", 1)[0]
        matched: list[dict[str, str]] = []
        canary_low = canary.lower()
        for req in captured_reqs:
            req_path_low = req["path"].lower()
            req_base = req["url"].split("#", 1)[0].split("?", 1)[0]
            is_subreq = req["resource_type"] in ("xhr", "fetch", "other") or req_base != target_base
            if is_subreq and canary_low in req_path_low:
                matched.append(req)

        return {
            "url": getattr(self._page, "url", target_url),
            "target_url": target_url,
            "canary": canary,
            "cspt_triggered": bool(matched),
            "matched_requests": matched[:10],
            "total_requests": len(captured_reqs),
            "classification": "confirmed_cspt_request" if matched else "no_cspt_request",
        }

    def verify_client_prototype_pollution(
        self,
        url: str,
        *,
        prop: str = "ar_pp",
        val: str = "ar7k9z_pp",
        headers: dict[str, str] | None = None,
        cookies: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Navigate to `url` with query and hash prototype-pollution gadgets and inspect
        `Object.prototype` in the live browser DOM."""
        self.ctx.scope.check(url)
        if not _HAVE:
            return {
                "error": "playwright not installed",
                "url": url,
                "polluted": False,
                "classification": "unverified",
            }
        self._ensure()
        self._apply_auth(headers, cookies)

        p = urlparse(url)
        base_no_frag = urlunparse(p._replace(fragment=""))
        qs = parse_qsl(p.query, keep_blank_values=True)
        variants = [
            ("query_proto", urlunparse(p._replace(query=urlencode(qs + [(f"__proto__[{prop}]", val)]), fragment=""))),
            ("query_constructor", urlunparse(p._replace(query=urlencode(qs + [(f"constructor[prototype][{prop}]", val)]), fragment=""))),
            ("hash_proto", f"{base_no_frag}#__proto__[{prop}]={val}"),
        ]

        for vec_name, probe_url in variants:
            self.ctx.scope.check(probe_url)
            self._goto_settled(probe_url, wait_ms=150)
            res = self._page.evaluate(
                """([k, expected]) => {
                  const obj = {};
                  const own = Object.prototype.hasOwnProperty.call(Object.prototype, k);
                  const val = obj[k];
                  return {
                    polluted: val === expected || (own && Object.prototype[k] === expected),
                    observed: val === undefined ? null : String(val),
                    own_on_proto: Boolean(own),
                  };
                }""",
                [prop, val],
            )
            if isinstance(res, dict) and res.get("polluted"):
                return {
                    "url": getattr(self._page, "url", probe_url),
                    "probe_url": probe_url,
                    "vector": vec_name,
                    "prop": prop,
                    "polluted": True,
                    "own_on_proto": bool(res.get("own_on_proto")),
                    "classification": "confirmed_client_prototype_pollution",
                }
        return {
            "url": getattr(self._page, "url", url),
            "probe_url": variants[0][1],
            "prop": prop,
            "polluted": False,
            "classification": "not_polluted",
        }

    def verify_dom_clobbering(
        self,
        url: str,
        *,
        canary_id: str = "arClobber",
        fragment_probe: str = "",
        headers: dict[str, str] | None = None,
        cookies: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Load `url` with a benign named HTML element probe (`<a id=arClobber>`) in fragment
        or existing URL and verify whether global `window[canary_id]` was clobbered."""
        probe = fragment_probe or f'<a id="{canary_id}" href="https://ar7k9z.invalid"></a>'
        target_url = f"{url.split('#', 1)[0]}#{probe}"
        self.ctx.scope.check(target_url)
        if not _HAVE:
            return {
                "error": "playwright not installed",
                "url": target_url,
                "clobbered": False,
                "classification": "unverified",
            }
        self._ensure()
        self._apply_auth(headers, cookies)
        self._goto_settled(target_url, wait_ms=150)
        res = self._page.evaluate(
            """(cid) => {
              const ref = window[cid];
              const isDom = Boolean(ref && (ref instanceof Element || ref instanceof HTMLCollection || ref.tagName || (ref.length && ref[0] && ref[0].tagName)));
              return { clobbered: isDom, tag: ref && ref.tagName ? String(ref.tagName) : "" };
            }""",
            canary_id,
        )
        clobbered = bool(isinstance(res, dict) and res.get("clobbered"))
        return {
            "url": getattr(self._page, "url", target_url),
            "target_url": target_url,
            "canary_id": canary_id,
            "clobbered": clobbered,
            "tag": (res or {}).get("tag", "") if isinstance(res, dict) else "",
            "classification": "confirmed_dom_clobbering" if clobbered else "not_clobbered",
        }

    def discover_spa_surface(
        self,
        url: str,
        *,
        max_clicks: int = 8,
        headers: dict[str, str] | None = None,
        cookies: list[dict[str, Any]] | None = None,
        save_storage_path: str | None = None,
    ) -> dict[str, Any]:
        """Navigate an SPA with Playwright, capture XHR/fetch + WebSocket traffic,
        explore non-destructive UI controls/routes/tabs, extract storage tokens, and
        optionally persist Playwright `storage_state.json`."""
        self.ctx.scope.check(url)
        if not _HAVE:
            return {"error": "playwright not installed", "requests": [], "websockets": [], "links": [], "routes": []}
        self._ensure()
        self._apply_auth(headers, cookies)

        captured_reqs: list[dict[str, Any]] = []
        captured_ws: list[str] = []
        visited_routes: list[str] = []

        def _on_req(req):
            try:
                u = getattr(req, "url", "")
                if u and self.ctx.scope.allowed(u):
                    req_hdrs = {}
                    if hasattr(req, "headers") and isinstance(req.headers, dict):
                        req_hdrs = {str(k): str(v) for k, v in req.headers.items()}
                    captured_reqs.append({
                        "method": getattr(req, "method", "GET"),
                        "url": u,
                        "resource_type": getattr(req, "resource_type", "xhr"),
                        "post_data": (getattr(req, "post_data", "") or "")[:1000],
                        "headers": req_hdrs,
                    })
            except Exception:
                pass

        def _on_ws(ws):
            u = getattr(ws, "url", "")
            if u and u not in captured_ws:
                captured_ws.append(u)

        if hasattr(self._page, "on"):
            self._page.on("request", _on_req)
            self._page.on("websocket", _on_ws)

        links: list[str] = []
        auth_state: dict[str, Any] = {}
        try:
            self._goto_settled(url, wait_ms=200)
            cur_u = getattr(self._page, "url", url)
            if cur_u:
                visited_routes.append(cur_u)
            # Safely click benign navigation / tab / accordion controls (never click logout/delete/pay)
            if hasattr(self._page, "locator"):
                clicked = 0
                elems = self._page.locator("a[href], button, [role='tab'], [role='menuitem']")
                total = min(elems.count(), max_clicks * 3) if hasattr(elems, "count") else 0
                for idx in range(total):
                    if clicked >= max_clicks:
                        break
                    try:
                        el = elems.nth(idx)
                        label = ((el.inner_text() or "") + " " + (el.get_attribute("href") or "")).lower()
                        if any(bad in label for bad in ("logout", "signout", "delete", "remove", "destroy", "pay", "checkout")):
                            continue
                        href = el.get_attribute("href")
                        if href and href.startswith(("http://", "https://", "/", "#")):
                            links.append(href)
                        el.click(timeout=1500)
                        if hasattr(self._page, "wait_for_timeout"):
                            self._page.wait_for_timeout(100)
                        after_u = getattr(self._page, "url", "")
                        if after_u and after_u not in visited_routes:
                            visited_routes.append(after_u)
                        clicked += 1
                    except Exception:
                        continue
            dom_links = self._page.evaluate(
                "() => Array.from(document.querySelectorAll('a[href], form[action]'))"
                ".map(e => e.getAttribute('href') || e.getAttribute('action')).filter(Boolean)"
            )
            if isinstance(dom_links, list):
                links.extend(str(x) for x in dom_links if x)
            try:
                auth_state = self.extract_browser_auth_state()
            except Exception:
                auth_state = {}
            if save_storage_path:
                try:
                    self.export_storage_state(save_storage_path)
                except Exception:
                    pass
        finally:
            self._detach_listeners(self._page, [("request", _on_req), ("websocket", _on_ws)])
        return {
            "url": url,
            "requests": captured_reqs,
            "websockets": sorted(set(captured_ws)),
            "links": sorted(set(links)),
            "routes": visited_routes,
            "storage_state_tokens": auth_state,
        }

    def close(self):
        try:
            if self._browser:
                self._browser.close()
            if self._pw:
                self._pw.stop()
        except Exception:
            pass


_CAPTCHA_SIGNALS_RE = re.compile(
    r"(?i)(verify\s+you\s+are\s+human|just\s+a\s+moment\.\.\.|g-recaptcha|h-captcha|cf-turnstile)"
)
_TOKEN_KEY_HINT_RE = re.compile(r"(?i)(access_?token|auth_?token|id_?token|jwt|bearer|token)")
_JWT_EXTRACT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*")


def generate_totp(secret_b32: str, *, for_time: int | None = None, step: int = 30, digits: int = 6) -> str:
    """Pure-Python RFC 6238 TOTP generator from a Base32 shared secret."""
    clean = re.sub(r"[\s=-]+", "", (secret_b32 or "").strip()).upper()
    if not clean:
        raise ValueError("Empty TOTP secret")
    pad = (-len(clean)) % 8
    key = base64.b32decode(clean + ("=" * pad), casefold=True)
    counter = int((time.time() if for_time is None else for_time) // step)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10 ** digits)).zfill(digits)


def load_auth_macro(macro_or_path: str | dict[str, Any]) -> dict[str, Any]:
    if isinstance(macro_or_path, dict):
        return dict(macro_or_path)
    with open(macro_or_path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if not isinstance(data, dict):
        raise ValueError(f"Auth macro must be a YAML mapping: {macro_or_path}")
    return data


def _extract_auth_headers_from_state(auth_state: dict[str, Any]) -> tuple[dict[str, str], dict[str, str]]:
    """Convert extracted Playwright cookies + web storage into HTTP `headers` and `tokens`."""
    headers: dict[str, str] = {}
    tokens: dict[str, str] = {}
    cookies = auth_state.get("cookies") or []
    cookie_parts = [
        f"{c.get('name')}={c.get('value', '')}"
        for c in cookies
        if isinstance(c, dict) and c.get("name")
    ]
    if cookie_parts:
        headers["Cookie"] = "; ".join(cookie_parts)

    for store_name in ("localStorage", "sessionStorage"):
        st = auth_state.get(store_name) or {}
        if not isinstance(st, dict):
            continue
        for k, v in st.items():
            sval = str(v or "").strip()
            if not sval:
                continue
            if _JWT_EXTRACT_RE.search(sval) or _TOKEN_KEY_HINT_RE.search(str(k)):
                tokens[f"{store_name}.{k}"] = sval
                if "Authorization" not in headers:
                    tok = sval
                    if tok.startswith("{"):
                        try:
                            parsed = json.loads(tok)
                            if isinstance(parsed, dict):
                                tok = str(parsed.get("access_token") or parsed.get("token") or parsed.get("id_token") or "")
                        except Exception:
                            tok = ""
                    if tok:
                        headers["Authorization"] = tok if tok.lower().startswith("bearer ") else f"Bearer {tok}"
    return headers, tokens


def _check_captcha_on_page(page: Any) -> str:
    try:
        content = page.content() if hasattr(page, "content") else ""
    except Exception:
        content = ""
    if content:
        m = _CAPTCHA_SIGNALS_RE.search(content[:12000])
        if m:
            return m.group(1)
    if hasattr(page, "locator"):
        for sel in (
            "iframe[src*='recaptcha']",
            "iframe[src*='hcaptcha']",
            "iframe[src*='turnstile']",
        ):
            try:
                if page.locator(sel).count() > 0:
                    return sel
            except Exception:
                continue
    return ""


def _resolve_macro_credentials(macro: dict[str, Any], user_label: str) -> dict[str, str]:
    users = macro.get("users") or {}
    ucfg = users.get(user_label) or users.get(user_label.upper()) or users.get(user_label.lower()) or {}
    if not isinstance(ucfg, dict):
        ucfg = {}

    def _get_val(direct_key: str, env_key: str, default_env: str = "") -> str:
        env_name = str(ucfg.get(env_key) or macro.get(env_key) or default_env or "").strip()
        if env_name and env_name in os.environ:
            return os.environ[env_name]
        if ucfg.get(direct_key):
            return str(ucfg[direct_key])
        if macro.get(direct_key):
            return str(macro[direct_key])
        return ""

    username = _get_val("username", "username_env")
    password = _get_val("password", "password_env")
    totp_secret = _get_val("totp_secret", "totp_secret_env")
    totp_code = generate_totp(totp_secret) if totp_secret else ""
    return {
        "username": username,
        "password": password,
        "totp": totp_code,
    }


def run_auth_macro(
    ctx: Any,
    macro_or_path: str | dict[str, Any],
    *,
    user_label: str = "A",
    save_storage_path: str | None = None,
    write_flows: bool = True,
    browser_factory: Any = None,
) -> dict[str, Any]:
    """Execute a declarative Playwright login macro for `user_label` (A/B), export
    `storage_state_<user>.json`, extract cookies/storage tokens, and optionally record
    baseline authenticated flows into `ctx.run_dir`. Never bypasses CAPTCHAs."""
    macro = load_auth_macro(macro_or_path)
    login_url = str(macro.get("login_url") or "").strip()
    if not login_url:
        raise ValueError("Auth macro missing 'login_url'")
    ctx.scope.check(login_url)

    creds = _resolve_macro_credentials(macro, user_label)
    bv = browser_factory(ctx) if callable(browser_factory) else BrowserVerify(ctx)
    if hasattr(bv, "available") and not bv.available():
        return {"ok": False, "user": user_label, "error": "playwright not installed"}

    captured_reqs: list[dict[str, Any]] = []
    storage_path = save_storage_path or os.path.join(ctx.run_dir, f"storage_state_{user_label}.json")

    def _on_req(req):
        try:
            u = getattr(req, "url", "")
            if u and ctx.scope.allowed(u):
                req_hdrs = {}
                if hasattr(req, "headers") and isinstance(req.headers, dict):
                    req_hdrs = {str(k): str(v) for k, v in req.headers.items()}
                captured_reqs.append({
                    "method": getattr(req, "method", "GET"),
                    "url": u,
                    "post_data": (getattr(req, "post_data", "") or "")[:4000],
                    "headers": req_hdrs,
                })
        except Exception:
            pass

    try:
        bv._ensure()
        page = bv._page
        if hasattr(page, "on"):
            page.on("request", _on_req)
        bv._goto_settled(login_url, wait_ms=200)

        captcha_hit = _check_captcha_on_page(page)
        if captcha_hit:
            ctx.audit.record("auth_macro_captcha_stop", login_url, user=user_label, signal=captcha_hit)
            return {
                "ok": False,
                "user": user_label,
                "captcha_detected": True,
                "error": f"CAPTCHA/anti-bot gate ({captcha_hit}) detected — hand off to manual operator login",
            }

        steps = macro.get("steps")
        if isinstance(steps, list) and steps:
            for st in steps:
                if not isinstance(st, dict):
                    continue
                act = str(st.get("action") or "").lower()
                if act == "goto":
                    u = str(st.get("url") or "").strip()
                    if u:
                        ctx.scope.check(u)
                        bv._goto_settled(u, wait_ms=int(st.get("wait_ms", 150)))
                elif act == "fill":
                    sel = str(st.get("selector") or "")
                    val = str(st.get("value") or "")
                    v_env = str(st.get("value_env") or "")
                    if v_env in ("username_env", "username"):
                        val = creds["username"]
                    elif v_env in ("password_env", "password"):
                        val = creds["password"]
                    elif v_env in ("totp_secret_env", "totp"):
                        val = creds["totp"]
                    elif v_env and v_env in os.environ:
                        val = os.environ[v_env]
                    if sel and hasattr(page, "fill"):
                        page.fill(sel, val)
                elif act == "click":
                    sel = str(st.get("selector") or "")
                    if sel and hasattr(page, "click"):
                        page.click(sel)
                elif act == "wait_for_selector":
                    sel = str(st.get("selector") or "")
                    if sel and hasattr(page, "wait_for_selector"):
                        page.wait_for_selector(sel, timeout=int(st.get("timeout_ms", 10000)))
        else:
            user_sel = str(macro.get("username_selector") or "input[name='email'], input[name='username'], input[type='email']")
            pass_sel = str(macro.get("password_selector") or "input[name='password'], input[type='password']")
            sub_sel = str(macro.get("submit_selector") or "button[type='submit'], input[type='submit']")
            if creds["username"] and hasattr(page, "fill"):
                page.fill(user_sel, creds["username"])
            if creds["password"] and hasattr(page, "fill"):
                page.fill(pass_sel, creds["password"])
            if hasattr(page, "click"):
                page.click(sub_sel)
            if creds["totp"] and macro.get("totp_selector") and hasattr(page, "fill"):
                if hasattr(page, "wait_for_selector"):
                    try:
                        page.wait_for_selector(str(macro["totp_selector"]), timeout=5000)
                    except Exception:
                        pass
                page.fill(str(macro["totp_selector"]), creds["totp"])
                totp_sub = str(macro.get("totp_submit_selector") or sub_sel)
                if hasattr(page, "click"):
                    page.click(totp_sub)

        wait_ms = int(macro.get("wait_after_submit_ms", 1000))
        if wait_ms > 0 and hasattr(page, "wait_for_timeout"):
            try:
                page.wait_for_timeout(wait_ms)
            except Exception:
                pass
        if macro.get("success_selector") and hasattr(page, "wait_for_selector"):
            try:
                page.wait_for_selector(str(macro["success_selector"]), timeout=10000)
            except Exception:
                pass
        post_url = str(macro.get("post_login_url") or "").strip()
        if post_url:
            ctx.scope.check(post_url)
            bv._goto_settled(post_url, wait_ms=250)

        captcha_after = _check_captcha_on_page(page)
        if captcha_after:
            ctx.audit.record("auth_macro_captcha_stop", getattr(page, "url", login_url), user=user_label, signal=captcha_after)
            return {
                "ok": False,
                "user": user_label,
                "captcha_detected": True,
                "error": f"CAPTCHA/anti-bot gate ({captcha_after}) detected after submit — manual login required",
            }

        auth_state = bv.extract_browser_auth_state()
        storage_res = bv.export_storage_state(storage_path)
        headers, tokens = _extract_auth_headers_from_state(auth_state)
        if isinstance(macro.get("extra_headers"), dict):
            for hk, hv in macro["extra_headers"].items():
                headers[str(hk)] = str(hv)

        flows_written = 0
        if write_flows:
            flows_path = os.path.join(ctx.run_dir, f"flows_{user_label}.jsonl")
            seen_urls: set[tuple[str, str]] = set()
            to_write: list[FlowRecord] = []
            for cr in captured_reqs:
                m = str(cr.get("method") or "GET").upper()
                u = str(cr.get("url") or "")
                if not u or (m, u) in seen_urls:
                    continue
                seen_urls.add((m, u))
                p = urlparse(u)
                hdrs = dict(headers)
                hdrs.update(cr.get("headers") or {})
                to_write.append(FlowRecord(
                    user=user_label,
                    method=m,
                    url=u,
                    host=p.hostname or "",
                    path=(p.path or "/") + (f"?{p.query}" if p.query else ""),
                    req_headers=hdrs,
                    req_body=str(cr.get("post_data") or ""),
                    status=200,
                ))
            cur_url = str(getattr(page, "url", "") or post_url or login_url)
            if cur_url.startswith(("http://", "https://")) and ctx.scope.allowed(cur_url) and ("GET", cur_url) not in seen_urls:
                p = urlparse(cur_url)
                body_sample = ""
                try:
                    body_sample = (page.content() or "")[:4000] if hasattr(page, "content") else ""
                except Exception:
                    body_sample = ""
                to_write.append(FlowRecord(
                    user=user_label,
                    method="GET",
                    url=cur_url,
                    host=p.hostname or "",
                    path=(p.path or "/") + (f"?{p.query}" if p.query else ""),
                    req_headers=dict(headers),
                    status=200,
                    resp_body=body_sample,
                ))
            if to_write:
                with open(flows_path, "a", encoding="utf-8") as fh:
                    for fr in to_write:
                        fh.write(json.dumps(fr.to_dict()) + "\n")
                flows_written = len(to_write)

        ctx.audit.record("auth_macro_ok", login_url, user=user_label, headers=sorted(headers.keys()))
        return {
            "ok": bool(headers or storage_res.get("saved")),
            "user": user_label,
            "headers": headers,
            "cookies": auth_state.get("cookies") or [],
            "tokens": tokens,
            "storage_state_path": storage_path if storage_res.get("saved") else "",
            "flows_written": flows_written,
            "current_url": str(getattr(page, "url", "") or login_url),
        }
    finally:
        if hasattr(bv, "_page") and bv._page is not None:
            bv._detach_listeners(bv._page, [("request", _on_req)])
        bv.close()
