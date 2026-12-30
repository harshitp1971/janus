"""Load settings.yaml and build shared objects (Scope, RateLimiter, AuditLog)."""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Any

import yaml

from core.audit import AuditLog
from core.engagement import Engagement
from core.oob import OOBManager
from core.ratelimit import RateLimiter
from core.scope import Scope


@dataclass
class RunContext:
    settings: dict[str, Any]
    scope: Scope
    ratelimit: RateLimiter
    audit: AuditLog
    run_dir: str
    engagement: Engagement
    oob: OOBManager = None  # type: ignore[assignment]
    session_refresher: Any = None
    http_telemetry: dict[int, int] = field(default_factory=dict)

    def __post_init__(self):
        if self.oob is None:
            self.oob = OOBManager.from_settings(self.settings)


def load_settings(path: str = "config/settings.yaml") -> dict[str, Any]:
    with open(path) as f:
        return yaml.safe_load(f)


def build_context(settings_path: str = "config/settings.yaml",
                  run_dir: str | None = None) -> RunContext:
    settings = load_settings(settings_path)

    scope = Scope.from_file(settings["scope"]["file"])

    eng_file = settings.get("engagement", {}).get("file", "config/engagement.yaml")
    engagement = Engagement.from_file(eng_file)

    rl = settings.get("ratelimit", {})
    ratelimit = RateLimiter(
        rps=rl.get("requests_per_second", 2.0),
        max_retries=rl.get("max_retries", 3),
        backoff=rl.get("backoff_seconds", 5.0),
    )

    if run_dir is None:
        run_dir = os.path.join(settings["capture"]["flows_dir"],
                               time.strftime("%Y%m%d-%H%M%S"))
    os.makedirs(run_dir, exist_ok=True)

    audit = AuditLog(os.path.join(run_dir, "audit.jsonl"))
    oob = OOBManager.from_settings(settings)
    return RunContext(settings=settings, scope=scope, ratelimit=ratelimit,
                      audit=audit, run_dir=run_dir, engagement=engagement, oob=oob)
