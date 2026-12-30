"""Engagement guardrail — enforces the program's test-entity rules.

Many modern stacks identify users/objects with 24-char hex Mongo ObjectIds.
A program rule is often strict: only specific allowlisted entity ids (e.g. one
consumer user_id and one tenant/object id you own) may be touched. So any
outbound request carrying a 24-hex ObjectId that is not on the allowlist is
almost certainly reaching someone else's data.

Loaded from config/engagement.yaml, attached to RunContext, and consulted by
SafeClient before every outbound request.

Modes:
  block (default) — raise EngagementError on a non-allowlisted ObjectId.
  warn            — record to audit + return the offending ids, never raise.
"""
from __future__ import annotations

import re
from typing import Any

import yaml

# 24-char hex, not part of a longer hex run (ObjectId shape).
_OBJECTID = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{24}(?![0-9a-fA-F])")


class EngagementError(Exception):
    """Raised when a request would touch a non-allowlisted entity id."""


class Engagement:
    def __init__(self, allowed_ids: set[str] | None = None,
                 ignore_ids: set[str] | None = None,
                 mode: str = "block", raw: dict[str, Any] | None = None):
        # normalise to lowercase; ObjectIds are case-insensitive hex
        self.allowed_ids = {i.lower() for i in (allowed_ids or set())}
        self.ignore_ids = {i.lower() for i in (ignore_ids or set())}
        self.mode = mode
        self.raw = raw or {}

    @classmethod
    def from_file(cls, path: str) -> "Engagement":
        try:
            with open(path) as f:
                data = yaml.safe_load(f) or {}
        except FileNotFoundError:
            # No engagement file => no entity restriction (labs, local).
            return cls(mode="off")
        allowed: set[str] = set()
        te = data.get("test_entities", {}) or {}
        for ent in te.values():
            if not isinstance(ent, dict):
                continue
            for k, v in ent.items():
                if k.endswith("_id") and isinstance(v, str):
                    allowed.add(v)
        allowed |= set(data.get("allowed_ids", []) or [])
        ignore = set(data.get("ignore_ids", []) or [])
        mode = (data.get("enforce") or "block").lower()
        return cls(allowed_ids=allowed, ignore_ids=ignore, mode=mode, raw=data)

    def offending(self, url: str, body: str | None = None) -> list[str]:
        """Return ObjectId-shaped tokens in the request that are not allowed."""
        if self.mode == "off":
            return []
        blob = url + " " + (body or "")
        found = {m.group(0).lower() for m in _OBJECTID.finditer(blob)}
        return sorted(found - self.allowed_ids - self.ignore_ids)

    def check(self, url: str, body: str | None = None) -> list[str]:
        """block mode: raise on a non-allowlisted id. warn mode: return them."""
        bad = self.offending(url, body)
        if bad and self.mode == "block":
            raise EngagementError(
                f"Non-allowlisted entity id(s) {bad} in request to {url}. "
                f"Only {sorted(self.allowed_ids)} may be touched. "
                f"If this id is a safe non-user object (order/session), add it to "
                f"ignore_ids in config/engagement.yaml.")
        return bad
