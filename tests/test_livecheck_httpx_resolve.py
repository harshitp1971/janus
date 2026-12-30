"""Tests for ProjectDiscovery httpx identity resolution in recon.livecheck.

Guards against a shadowing Python `httpx` CLI (pip install httpx[cli]) being used
with ProjectDiscovery flags, which silently kills live-check.
"""
from __future__ import annotations

import recon.livecheck as lc


class _Completed:
    def __init__(self, stdout="", stderr=""):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = 0


_PD_VERSION = _Completed(stderr="projectdiscovery.io\n[INF] Current httpx version v1.6.0")
_PY_HTTPX = _Completed(stderr="The httpx command line client could not run because the "
                              "required dependencies were not installed.\n"
                              "Make sure you've installed everything with: pip install 'httpx[cli]'")


def _reset_cache():
    lc._httpx_bin_cache = None


def test_identifies_projectdiscovery_httpx(monkeypatch):
    monkeypatch.setattr(lc.subprocess, "run", lambda *a, **k: _PD_VERSION)
    assert lc._looks_like_projectdiscovery("/any/httpx") is True


def test_rejects_python_httpx_cli(monkeypatch):
    monkeypatch.setattr(lc.subprocess, "run", lambda *a, **k: _PY_HTTPX)
    assert lc._looks_like_projectdiscovery("/venv/bin/httpx") is False


def test_resolve_prefers_verified_pd_binary(monkeypatch):
    _reset_cache()
    monkeypatch.setattr(lc.os.path, "isfile", lambda p: p.endswith("/go/bin/httpx"))
    monkeypatch.setattr(lc.shutil, "which", lambda n: None)
    monkeypatch.setattr(lc.subprocess, "run", lambda *a, **k: _PD_VERSION)
    resolved = lc.resolve_httpx_bin()
    assert resolved is not None and resolved.endswith("/go/bin/httpx")
    _reset_cache()


def test_resolve_returns_none_when_only_python_httpx_on_path(monkeypatch):
    _reset_cache()
    monkeypatch.setattr(lc.os.path, "isfile", lambda p: p == "/venv/bin/httpx")
    monkeypatch.setattr(lc.shutil, "which", lambda n: "/venv/bin/httpx")
    monkeypatch.setattr(lc.subprocess, "run", lambda *a, **k: _PY_HTTPX)
    assert lc.resolve_httpx_bin() is None
    _reset_cache()


def test_probe_falls_back_to_safeclient_without_pd_httpx(monkeypatch):
    _reset_cache()
    monkeypatch.setattr(lc, "resolve_httpx_bin", lambda: None)
    called = {"safeclient": False}
    monkeypatch.setattr(lc, "_probe_safeclient", lambda ctx, urls: called.__setitem__("safeclient", True) or [])

    class _Ctx:
        settings = {"recon": {"drop_extensions": []}}
    lc.probe(_Ctx(), ["https://t.ex/a"])
    assert called["safeclient"] is True
    _reset_cache()
