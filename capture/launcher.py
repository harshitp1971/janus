"""Start/stop the two mitmdump capture processes and drive the operator prompts.

The operator logs in manually (A then B) in real browser profiles pointed at
ports 8080/8081; Janus only observes.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys


class CaptureSession:
    def __init__(self, run_dir: str, port_a: int = 8080, port_b: int = 8081):
        self.run_dir = run_dir
        self.port_a = port_a
        self.port_b = port_b
        self.procs: list[subprocess.Popen] = []

    def _start_one(self, label: str, port: int) -> subprocess.Popen:
        addon = os.path.join(os.path.dirname(__file__), "mitm_addon.py")
        cmd = [
            "mitmdump", "-s", addon, "-p", str(port), "-q",
            "--set", f"user_label={label}", "--set", f"run_dir={self.run_dir}",
        ]
        return subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def start(self) -> None:
        if not shutil.which("mitmdump"):
            raise RuntimeError("mitmdump not found. Install: pip install mitmproxy")
        self.procs = [
            self._start_one("A", self.port_a),
            self._start_one("B", self.port_b),
        ]

    def prompt_logins(self, interactive: bool = True) -> None:
        """Turn-taking capture. Operator logs in A, then B."""
        if not interactive:
            return
        print(f"\n[A] Proxy up on :{self.port_a}. In Profile A, log in and browse "
              f"key pages (profile, settings, orders).")
        input("    Press ENTER when User A is done... ")
        print(f"\n[B] Proxy up on :{self.port_b}. In Profile B, log in and do the SAME actions.")
        input("    Press ENTER when User B is done... ")

    def stop(self) -> None:
        for p in self.procs:
            try:
                p.terminate()
                p.wait(timeout=5)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        self.procs = []
