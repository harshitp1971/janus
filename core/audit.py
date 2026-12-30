"""Append-only audit log of every outbound request, for accountability and
report accuracy. One JSON line per entry."""
from __future__ import annotations

import json
import os
import threading
import time


class AuditLog:
    def __init__(self, path: str):
        self.path = path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self._lock = threading.Lock()

    def record(self, action: str, target: str, reason: str = "", **extra) -> None:
        entry = {
            "ts": time.time(),
            "iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "action": action,       # e.g. "request", "replay", "scope_drop", "mail_read"
            "target": target,
            "reason": reason,
        }
        entry.update(extra)
        with self._lock:
            with open(self.path, "a") as f:
                f.write(json.dumps(entry) + "\n")
