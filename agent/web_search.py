"""Web search capability for Janus agent.

Supports official Google Custom Search JSON API (`GOOGLE_SEARCH_API_KEY` +
`GOOGLE_CSE_ID`) and Serper Google Search API (`SERPER_API_KEY`), with
automatic fallback to DuckDuckGo (`ddgs` / built-in `httpx` HTML+IA) and OSV
advisory lookup — never scrapes Google HTML or bypasses anti-bot/CAPTCHA gates.
"""
from __future__ import annotations

import html as _html
import logging
import os
import re
import warnings as _w
from dataclasses import dataclass
from typing import Optional
from urllib.parse import parse_qs, unquote, urlparse

log = logging.getLogger(__name__)

try:
    with _w.catch_warnings():
        _w.simplefilter("ignore")
        from duckduckgo_search import DDGS
    _HAS_DDG = True
except ImportError:
    try:
        from ddgs import DDGS
        _HAS_DDG = True
    except ImportError:
        _HAS_DDG = False

try:
    import httpx
    _HAS_HTTPX = True
except ImportError:
    _HAS_HTTPX = False

_DDG_LINK_RE = re.compile(
    r'<a[^>]+class="[^"]*result__a[^"]*"[^>]+href="([^"]+)"[^>]*>(.*?)</a>',
    re.I | re.S,
)
_DDG_SNIPPET_RE = re.compile(
    r'class="[^"]*result__snippet[^"]*"[^>]*>(.*?)</(?:a|div|span)>',
    re.I | re.S,
)
_TAG_RE = re.compile(r"<[^>]+>")


@dataclass
class SearchResult:
    title: str
    url: str
    snippet: str


def available() -> bool:
    has_google = bool(
        (os.environ.get("GOOGLE_SEARCH_API_KEY") and os.environ.get("GOOGLE_CSE_ID"))
        or os.environ.get("SERPER_API_KEY")
    )
    return bool(has_google or _HAS_DDG or _HAS_HTTPX)


def search_google(query: str, max_results: int = 5) -> list[SearchResult]:
    """Query Google via official Custom Search JSON API or Serper API when configured."""
    if not _HAS_HTTPX:
        return []
    g_key = (os.environ.get("GOOGLE_SEARCH_API_KEY") or "").strip()
    g_cse = (os.environ.get("GOOGLE_CSE_ID") or "").strip()
    if g_key and g_cse:
        try:
            r = httpx.get(
                "https://www.googleapis.com/customsearch/v1",
                params={"key": g_key, "cx": g_cse, "q": query, "num": min(max(1, int(max_results)), 10)},
                timeout=8.0,
            )
            r.raise_for_status()
            items = (r.json() or {}).get("items") or []
            out = [
                SearchResult(
                    title=str(it.get("title") or ""),
                    url=str(it.get("link") or ""),
                    snippet=str(it.get("snippet") or ""),
                )
                for it in items[:max_results]
                if isinstance(it, dict) and it.get("link")
            ]
            if out:
                return out
        except Exception as exc:
            log.debug("google cse search failed: %s", exc)

    serper_key = (os.environ.get("SERPER_API_KEY") or "").strip()
    if serper_key:
        try:
            r = httpx.post(
                "https://google.serper.dev/search",
                headers={"X-API-KEY": serper_key, "Content-Type": "application/json"},
                json={"q": query, "num": min(max(1, int(max_results)), 10)},
                timeout=8.0,
            )
            r.raise_for_status()
            organic = (r.json() or {}).get("organic") or []
            out = [
                SearchResult(
                    title=str(it.get("title") or ""),
                    url=str(it.get("link") or ""),
                    snippet=str(it.get("snippet") or ""),
                )
                for it in organic[:max_results]
                if isinstance(it, dict) and it.get("link")
            ]
            if out:
                return out
        except Exception as exc:
            log.debug("serper google search failed: %s", exc)
    return []


def _strip_html(raw: str) -> str:
    txt = _TAG_RE.sub("", raw or "")
    return " ".join(_html.unescape(txt).split())


def _decode_ddg_href(href: str) -> str:
    u = _html.unescape(href or "")
    if "uddg=" in u:
        qs = parse_qs(urlparse(u).query)
        if qs.get("uddg"):
            return unquote(qs["uddg"][0])
    if u.startswith("//"):
        return "https:" + u
    return u


def _http_ddg_fallback(query: str, max_results: int = 5) -> list[SearchResult]:
    """Query DuckDuckGo HTML + Instant Answer JSON without external ddgs packages."""
    if not _HAS_HTTPX:
        return []
    headers = {"User-Agent": "Mozilla/5.0 (compatible; Janus/0.1)"}
    results: list[SearchResult] = []
    try:
        resp = httpx.post(
            "https://html.duckduckgo.com/html/",
            data={"q": query},
            headers=headers,
            timeout=6.0,
            follow_redirects=True,
        )
        if resp.status_code == 200 and resp.text:
            links = _DDG_LINK_RE.findall(resp.text)
            snippets = [_strip_html(s) for s in _DDG_SNIPPET_RE.findall(resp.text)]
            for idx, (href, raw_title) in enumerate(links[:max_results]):
                title = _strip_html(raw_title)
                url = _decode_ddg_href(href)
                snip = snippets[idx] if idx < len(snippets) else ""
                if title and url:
                    results.append(SearchResult(title=title, url=url, snippet=snip))
            if results:
                return results
    except Exception as exc:
        log.debug("ddg html fallback failed: %s", exc)

    try:
        ia = httpx.get(
            "https://api.duckduckgo.com/",
            params={"q": query, "format": "json", "no_html": "1", "skip_disambig": "1"},
            headers=headers,
            timeout=5.0,
        )
        if ia.status_code == 200:
            data = ia.json() or {}
            if data.get("AbstractText") and data.get("AbstractURL"):
                results.append(SearchResult(
                    title=str(data.get("Heading") or query),
                    url=str(data["AbstractURL"]),
                    snippet=str(data["AbstractText"])[:300],
                ))
            for item in data.get("RelatedTopics") or []:
                if len(results) >= max_results:
                    break
                if isinstance(item, dict) and item.get("FirstURL") and item.get("Text"):
                    txt = str(item["Text"])
                    results.append(SearchResult(
                        title=txt.split(" - ", 1)[0][:120],
                        url=str(item["FirstURL"]),
                        snippet=txt[:300],
                    ))
    except Exception as exc:
        log.debug("ddg instant answer fallback failed: %s", exc)
    return results[:max_results]


def search(query: str, max_results: int = 5) -> list[SearchResult]:
    """Run web search (Google CSE/Serper when configured, else DuckDuckGo/httpx)."""
    g_res = search_google(query, max_results=max_results)
    if g_res:
        return g_res
    if _HAS_DDG:
        try:
            with _w.catch_warnings():
                _w.simplefilter("ignore")
                ddgs = DDGS()
                raw = list(ddgs.text(query, max_results=max_results))
            if raw:
                return [
                    SearchResult(title=r.get("title", ""), url=r.get("href", ""), snippet=r.get("body", ""))
                    for r in raw
                ]
        except Exception as exc:
            log.warning("ddgs search failed, trying HTTP fallback: %s", exc)
    return _http_ddg_fallback(query, max_results=max_results)


def search_techniques(category: str, target_sig: str = "", failed_methods: list[str] | None = None) -> list[SearchResult]:
    """Search for attack techniques relevant to a vulnerability category."""
    parts = [f"{category} security testing technique"]
    if target_sig:
        toks = [t.strip() for t in target_sig.split(",") if t.strip()][:3]
        parts.append(" ".join(toks))
    if failed_methods:
        parts.append("new method 2025 2026")
    query = " ".join(parts) + " appsec writeup"
    return search(query, max_results=5)


def search_cves(technology: str, year: str = "2025 2026") -> list[SearchResult]:
    """Search for recent CVEs related to a technology (with OSV advisory API fallback)."""
    query = f"{technology} CVE {year} security advisory"
    res = search(query, max_results=5)
    if res or not _HAS_HTTPX:
        return res
    try:
        pkg = re.sub(r"[^a-zA-Z0-9._-]", "", (technology or "").lower())
        if not pkg:
            return []
        osv = httpx.post("https://api.osv.dev/v1/query", json={"package": {"name": pkg}}, timeout=5.0)
        if osv.status_code == 200:
            vulns = (osv.json() or {}).get("vulns") or []
            out: list[SearchResult] = []
            for v in vulns[:5]:
                vid = str(v.get("id") or "")
                aliases = [a for a in (v.get("aliases") or []) if str(a).startswith("CVE-")]
                title = f"{aliases[0] if aliases else vid}: {v.get('summary') or pkg}"[:140]
                refs = v.get("references") or []
                url = str(refs[0].get("url")) if refs and isinstance(refs[0], dict) else f"https://osv.dev/vulnerability/{vid}"
                out.append(SearchResult(title=title, url=url, snippet=str(v.get("details") or "")[:240]))
            return out
    except Exception as exc:
        log.debug("osv fallback failed: %s", exc)
    return []


def search_bypasses(waf_or_filter: str, attack_type: str = "") -> list[SearchResult]:
    """Search for WAF/filter bypass techniques."""
    query = f"{waf_or_filter} bypass {attack_type} payload 2025".strip()
    return search(query, max_results=5)


def research_for_strategy(category: str, target_sig: str, failed_methods: list[str],
                          llm: Optional[object] = None) -> list[str]:
    """Search the web and extract actionable new methods for the strategy engine.

    Returns a list of new method name strings that can be added to the ladder.
    """
    results = search_techniques(category, target_sig, failed_methods)
    methods: list[str] = []
    if results:
        if llm and hasattr(llm, "json") and llm.available():
            snippets = "\n".join(f"- {r.title}: {r.snippet}" for r in results[:5])
            extracted = llm.json(
                "You are a security researcher. Extract NEW concrete attack method names "
                "from these web search results. Each method should be a short snake_case slug. "
                "Respond ONLY as JSON: {\"methods\":[\"method_name_1\",\"method_name_2\"]}",
                f"Category: {category}\nTarget: {target_sig}\n"
                f"Already tried: {(failed_methods or [])[:5]}\n\nSearch results:\n{snippets}",
                max_tokens=300,
            )
            if isinstance(extracted, dict):
                methods = [str(m).strip() for m in (extracted.get("methods") or []) if str(m).strip()][:5]
        if not methods:
            methods = [r.title[:60] for r in results[:3]]

    # CVE-aware: pull recent CVEs for the target's real framework/tech tokens.
    # Skip generic surface tags and waf:/jwt markers. Offline (no API/network) -> no-op.
    _GENERIC = {
        "generic", "html", "post", "ab", "js", "dom", "cookie", "oauth", "jwt",
        "saml", "webauthn", "mfa", "reset", "upload", "admin", "idor", "ssrf",
        "sqli", "graphql", "cache", "takeover", "ws", "xml", "traversal",
        "commerce", "deser", "style", "xsleak", "h2", "cspt", "dpop",
    }
    for tech in [t.strip() for t in (target_sig or "").split(",") if t.strip()][:3]:
        if tech in _GENERIC or ":" in tech or tech.startswith(("jwt", "bearer_jwt")):
            continue
        for cve in search_cves(tech)[:2]:
            slug = (cve.title.split(":", 1)[0].strip())[:60]
            if slug and slug not in methods:
                methods.append(slug)

    return methods[:8]
