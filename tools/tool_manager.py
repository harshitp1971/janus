"""Detect and install external security tools used across recon and deep testing.

Supports Go tools (`go install`), Python CLI tools (`pipx` / `pip`), and
git-cloned utilities (cloned neatly under `tools/_installed/<name>`), with
safe PATH resolution for `~/go/bin` and `~/.local/bin`.

Installation is always consent-gated (`auto=True` or explicit Operator confirmation).
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Any

_INSTALL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_installed")


@dataclass
class Tool:
    name: str
    check_bin: str                                   # binary name or path relative to PATH / _installed
    install_cmd: list[str]                           # primary install command
    note: str = ""
    fallback_cmds: list[list[str]] = field(default_factory=list)
    vuln_classes: list[str] = field(default_factory=list)


REGISTRY: dict[str, Tool] = {
    "subfinder": Tool(
        "subfinder", "subfinder",
        ["go", "install", "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"],
        "passive subdomain discovery",
        vuln_classes=["recon", "subdomain-takeover"],
    ),
    "amass": Tool(
        "amass", "amass",
        ["go", "install", "github.com/owasp-amass/amass/v4/...@master"],
        "deep subdomain/attack-surface mapping",
        vuln_classes=["recon", "subdomain-takeover"],
    ),
    "gau": Tool(
        "gau", "gau",
        ["go", "install", "github.com/lc/gau/v2/cmd/gau@latest"],
        "historical URLs (wayback/commoncrawl/otx)",
        vuln_classes=["recon", "xss", "open-redirect", "idor"],
    ),
    "waybackurls": Tool(
        "waybackurls", "waybackurls",
        ["go", "install", "github.com/tomnomnom/waybackurls@latest"],
        "wayback URLs",
        vuln_classes=["recon", "xss", "open-redirect"],
    ),
    "httpx": Tool(
        "httpx", "httpx",
        ["go", "install", "github.com/projectdiscovery/httpx/cmd/httpx@latest"],
        "liveness, header & tech probing",
        vuln_classes=["recon", "subdomain-takeover", "cors", "headers", "security-headers-clickjacking"],
    ),
    "dnsx": Tool(
        "dnsx", "dnsx",
        ["go", "install", "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"],
        "DNS & dangling CNAME resolution",
        vuln_classes=["recon", "subdomain-takeover"],
    ),
    "katana": Tool(
        "katana", "katana",
        ["go", "install", "github.com/projectdiscovery/katana/cmd/katana@latest"],
        "JS-aware deep crawling & endpoint extraction",
        vuln_classes=["recon", "xss", "idor"],
    ),
    "nuclei": Tool(
        "nuclei", "nuclei",
        ["go", "install", "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"],
        "CVE, takeover, OAuth & misconfiguration templates",
        vuln_classes=["cve", "subdomain-takeover", "cors", "ssrf", "oauth", "api-auth"],
    ),
    "ffuf": Tool(
        "ffuf", "ffuf",
        ["go", "install", "github.com/ffuf/ffuf/v2@latest"],
        "fast content, API & parameter fuzzing",
        vuln_classes=["recon", "idor", "access-control"],
    ),
    "arjun": Tool(
        "arjun", "arjun",
        ["pipx", "install", "arjun"],
        "HTTP hidden parameter discovery",
        fallback_cmds=[[sys.executable, "-m", "pip", "install", "arjun"]],
        vuln_classes=["xss", "idor", "ssrf", "injection-sqli-nosqli", "recon"],
    ),
    "paramspider": Tool(
        "paramspider", "paramspider",
        ["pipx", "install", "git+https://github.com/devanshbatham/paramspider"],
        "archive parameter miner",
        fallback_cmds=[[sys.executable, "-m", "pip", "install", "git+https://github.com/devanshbatham/paramspider"]],
        vuln_classes=["xss", "idor", "ssrf", "open-redirect", "recon"],
    ),
    "dalfox": Tool(
        "dalfox", "dalfox",
        ["go", "install", "github.com/hahwul/dalfox/v2@latest"],
        "DOM/parameter-aware XSS analyzer",
        vuln_classes=["xss"],
    ),
    "kxss": Tool(
        "kxss", "kxss",
        ["go", "install", "github.com/Emoe/kxss@latest"],
        "unfiltered reflected XSS character scanner",
        vuln_classes=["xss"],
    ),
    "sqlmap": Tool(
        "sqlmap", "sqlmap",
        ["pipx", "install", "sqlmap"],
        "deep SQL injection testing",
        fallback_cmds=[[sys.executable, "-m", "pip", "install", "sqlmap"]],
        vuln_classes=["injection-sqli-nosqli", "sqli"],
    ),
    "nosqlmap": Tool(
        "nosqlmap", "nosqlmap.py",
        ["git", "clone", "https://github.com/codingo/NoSQLMap.git"],
        "NoSQL injection automation",
        vuln_classes=["nosqli", "injection-sqli-nosqli"],
    ),
    "jwt_tool": Tool(
        "jwt_tool", "jwt_tool.py",
        ["git", "clone", "https://github.com/ticarpi/jwt_tool.git"],
        "JWT attack automation",
        vuln_classes=["jwt"],
    ),
    "nomore403": Tool(
        "nomore403", "nomore403",
        ["go", "install", "github.com/devploit/nomore403@latest"],
        "401/403 authorization bypass techniques",
        vuln_classes=["403-and-401-bypasses", "access-control"],
    ),
    "tlsx": Tool(
        "tlsx", "tlsx",
        ["go", "install", "github.com/projectdiscovery/tlsx/cmd/tlsx@latest"],
        "TLS / SAN subdomain & misconfig probe",
        vuln_classes=["recon", "misconfig"],
    ),
    "hashcat": Tool(
        "hashcat", "hashcat",
        ["brew", "install", "hashcat"],
        "offline JWT HMAC secret cracking",
        fallback_cmds=[["apt-get", "install", "-y", "hashcat"]],
        vuln_classes=["jwt"],
    ),
}


def _append_bin_dirs_to_path() -> None:
    """Ensure Go/user-local bin directories are visible on PATH after installation."""
    extra_dirs = [
        os.path.expanduser("~/go/bin"),
        os.path.expanduser("~/.local/bin"),
        _INSTALL_DIR,
    ]
    if os.path.isdir(_INSTALL_DIR):
        for sub in os.listdir(_INSTALL_DIR):
            sub_dir = os.path.join(_INSTALL_DIR, sub)
            if os.path.isdir(sub_dir):
                extra_dirs.append(sub_dir)
    cur = os.environ.get("PATH", "")
    parts = [p for p in cur.split(os.pathsep) if p]
    for d in extra_dirs:
        if os.path.isdir(d) and d not in parts:
            parts.append(d)
    os.environ["PATH"] = os.pathsep.join(parts)


def is_installed(tool: Tool) -> bool:
    if shutil.which(tool.check_bin) is not None:
        return True
    if tool.name == "jwt_tool" and shutil.which("jwt_tool") is not None:
        return True
    cloned_script = os.path.join(_INSTALL_DIR, tool.name, tool.check_bin)
    return os.path.isfile(cloned_script)


def missing_for(names_or_classes: list[str]) -> list[Tool]:
    """Return missing Tools matching either explicit tool names or vulnerability class names."""
    matched: list[Tool] = []
    seen: set[str] = set()
    wanted = {x.strip().lower() for x in names_or_classes if x}
    for name, tool in REGISTRY.items():
        if name.lower() in wanted or any(vc.lower() in wanted for vc in tool.vuln_classes):
            if name not in seen and not is_installed(tool):
                seen.add(name)
                matched.append(tool)
    return matched


def install_tool(
    name: str,
    *,
    audit=None,
    timeout: int = 300,
    custom_cmd: list[str] | None = None,
) -> dict[str, Any]:
    """Install a registered tool (trying primary + fallback installers) safely."""
    tool = REGISTRY.get(name)
    if tool is None and not custom_cmd:
        return {"ok": False, "name": name, "error": f"unknown tool '{name}'"}

    if tool is not None and is_installed(tool):
        return {"ok": True, "name": name, "already_installed": True, "path": shutil.which(tool.check_bin)}

    cmds = [list(custom_cmd)] if custom_cmd else ([list(tool.install_cmd)] + [list(c) for c in tool.fallback_cmds])
    errors: list[str] = []

    for cmd in cmds:
        if not cmd:
            continue
        installer_bin = cmd[0]
        if not shutil.which(installer_bin):
            errors.append(f"installer '{installer_bin}' not found on PATH")
            continue

        run_cmd = list(cmd)
        target_clone_dir = ""
        if installer_bin == "git" and len(run_cmd) >= 3 and run_cmd[1] == "clone":
            os.makedirs(_INSTALL_DIR, exist_ok=True)
            target_clone_dir = os.path.join(_INSTALL_DIR, name)
            if os.path.isdir(target_clone_dir):
                _append_bin_dirs_to_path()
                if tool is not None and is_installed(tool):
                    return {"ok": True, "name": name, "already_installed": True, "path": target_clone_dir}
            run_cmd = run_cmd[:3] + [target_clone_dir]

        if audit is not None:
            audit.record("tool_install_attempt", name, cmd=" ".join(run_cmd))
        try:
            subprocess.run(run_cmd, check=True, capture_output=True, text=True, timeout=timeout)
            if target_clone_dir:
                req = os.path.join(target_clone_dir, "requirements.txt")
                if os.path.isfile(req):
                    subprocess.run(
                        [sys.executable, "-m", "pip", "install", "-q", "-r", req],
                        check=False, capture_output=True, text=True, timeout=timeout,
                    )
            _append_bin_dirs_to_path()
            ok = is_installed(tool) if tool is not None else True
            if ok:
                if audit is not None:
                    audit.record("tool_install_success", name, cmd=" ".join(run_cmd))
                return {
                    "ok": True,
                    "name": name,
                    "cmd": run_cmd,
                    "path": (shutil.which(tool.check_bin) if tool else None) or target_clone_dir,
                }
            errors.append(f"command succeeded but binary '{tool.check_bin if tool else name}' still missing on PATH")
        except Exception as exc:
            errors.append(f"{' '.join(run_cmd)}: {exc}")

    err_msg = "; ".join(errors) or "no install strategy available"
    if audit is not None:
        audit.record("tool_install_failed", name, reason=err_msg[:300])
    return {"ok": False, "name": name, "error": err_msg}


def ensure(names: list[str], auto: bool = False, *, audit=None) -> dict[str, bool]:
    """Return {name: available}. If auto=True, try to install missing ones."""
    result: dict[str, bool] = {}
    for name in names:
        tool = REGISTRY.get(name)
        if tool is None:
            result[name] = False
            continue
        if is_installed(tool):
            result[name] = True
            continue
        if not auto:
            result[name] = False
            continue
        res = install_tool(name, audit=audit)
        result[name] = bool(res.get("ok"))
    return result


def status() -> dict[str, bool]:
    return {name: is_installed(t) for name, t in REGISTRY.items()}
