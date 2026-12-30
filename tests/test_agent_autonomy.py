"""Autonomy additions: ffuf content-discovery (directories.txt) + CVE-aware research.

All offline — no network, no external binaries required.
"""
from __future__ import annotations

from urllib.parse import urlparse

from agent import cli_expert
from agent import web_search


class _Scope:
    """Minimal Scope stub matching the surface sanitize_cli_argv uses."""

    def __init__(self, host: str):
        self.host = host

    def check(self, url: str) -> None:
        if urlparse(url).hostname != self.host:
            raise ValueError(f"out of scope: {url}")

    def allowed(self, host: str) -> bool:
        return host == self.host or host.endswith("." + self.host)


def test_content_discovery_builder_uses_directories_wordlist_and_passes_sanitize():
    cmds = cli_expert.build_content_discovery_commands("https://app.example.com")
    argv = cmds["ffuf_content_discovery"]
    assert argv[0] == "ffuf"
    assert "config/payloads/directories.txt" in argv
    assert any("FUZZ" in a for a in argv)
    assert "-o" not in argv  # never writes files
    ok, clean, why = cli_expert.sanitize_cli_argv(argv, _Scope("app.example.com"))
    assert ok, why
    assert clean[0] == "ffuf"


def test_content_discovery_rejected_when_out_of_scope():
    argv = cli_expert.build_content_discovery_commands("https://evil.example")["ffuf_content_discovery"]
    ok, _clean, _why = cli_expert.sanitize_cli_argv(argv, _Scope("app.example.com"))
    assert not ok


def test_research_for_strategy_offline_returns_empty(monkeypatch):
    # No technique results and no CVEs -> graceful empty list (keeps the ladder safe offline).
    monkeypatch.setattr(web_search, "search_techniques", lambda c, t="", f=None: [])
    monkeypatch.setattr(web_search, "search_cves", lambda tech, year="2025 2026": [])
    out = web_search.research_for_strategy("jwt", "jwt,express", [], llm=None)
    assert isinstance(out, list)
    assert out == []


def test_research_for_strategy_includes_cve_hints_for_frameworks(monkeypatch):
    monkeypatch.setattr(web_search, "search_techniques", lambda c, t="", f=None: [])

    def fake_cves(tech, year="2025 2026"):
        if tech == "express":
            return [web_search.SearchResult(title="CVE-2025-1234: express path traversal", url="u", snippet="s")]
        return []

    monkeypatch.setattr(web_search, "search_cves", fake_cves)
    out = web_search.research_for_strategy("access-control", "express,html", [], llm=None)
    assert any("CVE-2025-1234" in m for m in out)
    # generic surface tags (html) must not trigger CVE lookups / noise
    assert all("html" != m for m in out)
