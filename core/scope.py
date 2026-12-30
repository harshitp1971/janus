"""Scope gate — the single source of truth for 'is this host allowed?'

Imported by capture, recon, engine, checks. Every outbound request must pass
Scope.check(host) first. Out-of-scope => ScopeError (caller drops + logs it).
"""
from __future__ import annotations

import re
from urllib.parse import urlparse


class ScopeError(Exception):
    """Raised when a request targets an out-of-scope host."""


class Scope:
    def __init__(self, hosts: list[str] | None = None, regexes: list[re.Pattern] | None = None,
                 suffixes: list[str] | None = None):
        self.hosts = set(hosts or [])
        self.regexes = regexes or []
        self.suffixes = suffixes or []       # ".example.com" => any subdomain

    @classmethod
    def from_file(cls, path: str) -> "Scope":
        hosts: list[str] = []
        regexes: list[re.Pattern] = []
        suffixes: list[str] = []
        try:
            with open(path) as f:
                lines = f.readlines()
        except FileNotFoundError:
            raise ScopeError(f"Scope file not found: {path}. Fill it before running.")
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("/") and line.endswith("/") and len(line) > 2:
                regexes.append(re.compile(line[1:-1]))
            elif line.startswith("."):
                clean = line.split(":", 1)[0].lower()
                suffixes.append(clean)
            else:
                if "://" in line:
                    clean = urlparse(line).hostname or line
                elif not line.startswith("["):
                    clean = line.split(":", 1)[0]
                else:
                    clean = line
                hosts.append(clean.lower())
        if not (hosts or regexes or suffixes):
            raise ScopeError(f"Scope file {path} is empty — refusing to run with no scope.")
        return cls(hosts, regexes, suffixes)

    def _host_of(self, host_or_url: str) -> str:
        if "://" in host_or_url:
            host = urlparse(host_or_url).hostname or ""
        else:
            host = host_or_url.split(":")[0]
        return host.lower()

    def allowed(self, host_or_url: str) -> bool:
        host = self._host_of(host_or_url)
        if not host:
            return False
        if host in self.hosts:
            return True
        for suf in self.suffixes:
            if host == suf[1:] or host.endswith(suf):
                return True
        for rx in self.regexes:
            if rx.search(host):
                return True
        return False

    def check(self, host_or_url: str) -> None:
        """Raise ScopeError if not allowed. Use before every outbound request."""
        if not self.allowed(host_or_url):
            raise ScopeError(f"Out of scope: {self._host_of(host_or_url)}")
