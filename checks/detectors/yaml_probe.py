"""Detector wrapper for declarative YAML probes."""
from __future__ import annotations

from checks.base import CheckInput
from core.models import Finding
from engine.yaml_probe import execute_probe


def run(ci: CheckInput) -> list[Finding]:
    flows = list(ci.store.iter_flows("A"))
    return execute_probe(ci.ctx, ci.signature, flows, ci.identities, ci.base_url)

