"""Polite pacing + backoff. Never bypasses WAF — slows down on block signals."""
from __future__ import annotations

import threading
import time


class RateLimiter:
    def __init__(self, rps: float = 2.0, max_retries: int = 3, backoff: float = 5.0):
        self.rps = rps
        self.min_interval = 1.0 / rps if rps > 0 else 0.0
        self.max_retries = max_retries
        self.backoff = backoff
        self._lock = threading.Lock()
        self._last = 0.0
        self.block_events = 0

    def wait(self) -> None:
        """Block until the next request is allowed."""
        with self._lock:
            now = time.monotonic()
            delta = now - self._last
            if delta < self.min_interval:
                time.sleep(self.min_interval - delta)
            self._last = time.monotonic()

    def reduce_rps(self, factor: float = 0.5, floor: float = 0.5) -> float:
        """Polite adaptive pacing reduction when repeated rate-limit signals occur."""
        with self._lock:
            if self.rps > 0:
                self.rps = max(floor, self.rps * factor)
                self.min_interval = 1.0 / self.rps
            return self.rps

    def on_block(self, attempt: int, retry_after: float | None = None) -> bool:
        """Called after confirmed rate-limit/WAF challenge signals. Returns True if
        we should retry (slower), else give up. Never evades WAFs."""
        if attempt >= self.max_retries:
            return False
        self.block_events += 1
        delay = self.backoff * (attempt + 1)
        if retry_after is not None and retry_after > 0:
            cap = max(self.backoff * 4, 30.0) if self.backoff > 0 else 0.0
            delay = min(max(delay, float(retry_after)), cap) if cap > 0 else 0.0
        if delay > 0:
            time.sleep(delay)
        return True
