"""Launch dedicated Chrome instances for live capture (macOS/Linux).

Opens a throwaway Chrome profile pointed at the mitmproxy port, so you don't
have to touch system proxy settings or install the CA into Keychain. Two
instances (A on 8080, B on 8081) keep the users cleanly separated by port.

`--ignore-certificate-errors` + `--test-type` is used ONLY for these isolated
testing profiles so the proxy's cert is accepted. This is not detection evasion —
it is your own testing browser trusting your own proxy.
"""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile

_MAC = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
_MAC_CANARY = "/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary"


def find_chrome() -> str | None:
    if platform.system() == "Darwin":
        for p in (_MAC, _MAC_CANARY):
            if os.path.exists(p):
                return p
    for name in ("google-chrome", "chrome", "chromium", "chromium-browser"):
        p = shutil.which(name)
        if p:
            return p
    return None


class ChromeLauncher:
    def __init__(self):
        self.binary = find_chrome()
        self.procs: list[subprocess.Popen] = []

    def available(self) -> bool:
        return self.binary is not None

    def launch(self, label: str, port: int, target: str = "about:blank") -> subprocess.Popen:
        if not self.binary:
            raise RuntimeError("Google Chrome not found. Install it or use FoxyProxy manually.")
        profile = os.path.join(tempfile.gettempdir(), f"janus-chrome-{label}")
        args = [
            self.binary,
            f"--user-data-dir={profile}",
            f"--proxy-server=http://127.0.0.1:{port}",
            "--ignore-certificate-errors",
            "--test-type",
            "--no-first-run",
            "--no-default-browser-check",
            "--new-window",
            target or "about:blank",
        ]
        p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.procs.append(p)
        return p

    def close(self):
        for p in self.procs:
            try:
                p.terminate()
            except Exception:
                pass
        self.procs = []
