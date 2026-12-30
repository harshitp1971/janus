"""Shared input object passed to every detector."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from core.config import RunContext
from core.models import Identity
from capture.flow_store import FlowStore
from parser.oauth_flow import OAuthFlow


@dataclass
class CheckInput:
    ctx: RunContext
    store: FlowStore
    oauth_a: OAuthFlow
    oauth_b: Optional[OAuthFlow]
    identities: dict[str, Identity]
    endpoints: list = field(default_factory=list)
    signature: dict[str, Any] = field(default_factory=dict)   # the knowledge YAML
    base_url: Optional[str] = None
