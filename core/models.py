"""Core data models — the contracts between modules.

Plain dataclasses, JSON-serializable, no heavy deps.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Optional


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def weight(self) -> int:
        return {"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0}[self.value]


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class FlowRecord:
    """One captured HTTP request/response. Raw material for replay."""
    user: Optional[str]                 # "A" | "B" | None
    method: str
    url: str
    host: str
    path: str
    req_headers: dict[str, str] = field(default_factory=dict)
    req_body: str = ""
    status: int = 0
    resp_headers: dict[str, str] = field(default_factory=dict)
    resp_body: str = ""
    raw_ref: str = ""                   # path/offset into the raw .mitm store
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "FlowRecord":
        return cls(**{k: d.get(k) for k in cls.__dataclass_fields__})  # type: ignore


@dataclass
class Endpoint:
    """One row of master_endpoints.json."""
    method: str
    url_template: str                   # /api/user/{id}/profile
    source: str                         # captured | openapi | robots | sitemap | js | sourcemap | wayback | crawl
    confidence: str = Confidence.LOW.value
    alive: Optional[bool] = None
    status: Optional[int] = None
    id_params: list[str] = field(default_factory=list)
    query_params: list[str] = field(default_factory=list)
    body_params: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    priority: int = 0
    auth_required: Optional[bool] = None
    seen_values: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Endpoint":
        return cls(**{k: d[k] for k in cls.__dataclass_fields__ if k in d})


@dataclass
class Identity:
    """Per-user identifiers learned from A/B response diffing."""
    user: str                           # "A" | "B"
    user_id: Optional[str] = None
    email: Optional[str] = None
    account_id: Optional[str] = None
    cookies: dict[str, str] = field(default_factory=dict)
    tokens: dict[str, str] = field(default_factory=dict)   # access_token, id_token...
    jwt_claims: dict[str, Any] = field(default_factory=dict)
    emails: list[str] = field(default_factory=list)
    user_ids: list[str] = field(default_factory=list)
    resource_ids: list[str] = field(default_factory=list)
    bearer_tokens: list[str] = field(default_factory=list)
    extra_auth_headers: dict[str, str] = field(default_factory=dict)
    csrf_headers: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    """A detected (or candidate) vulnerability."""
    id: str
    title: str
    category: str
    severity: str = Severity.MEDIUM.value
    confidence: str = Confidence.MEDIUM.value
    endpoint: str = ""
    rfc9700_ref: str = ""
    cve_examples: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)   # baseline vs mutated
    poc: str = ""
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def dump_json(path: str, obj: Any) -> None:
    def _default(o):
        if hasattr(o, "to_dict"):
            return o.to_dict()
        if isinstance(o, Enum):
            return o.value
        return str(o)
    with open(path, "w") as f:
        json.dump(obj, f, indent=2, default=_default)
