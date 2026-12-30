"""Turn a confirmed new finding into a reusable knowledge signature.

Low-risk learning: when Janus (or the operator) confirms a bug that no
existing signature covered, we distill it into a *candidate* YAML in
checks/knowledge/_candidates/. Candidates are NOT auto-loaded by the runner —
the operator reviews and moves an approved one into checks/knowledge/. This is
how the detection library grows without blindly trusting generated logic.
"""
from __future__ import annotations

import os
import re
import time

import yaml

CAND_DIR = os.path.join(os.path.dirname(__file__), "..", "checks", "knowledge", "_candidates")


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")[:40] or "candidate"


def propose_signature(*, title: str, category: str, severity: str, detector: str,
                      detector_fn: str = "", applies_when: str = "",
                      rfc_ref: str = "", cve_examples: list[str] | None = None,
                      rationale: str = "", probe: dict | None = None,
                      active: bool = False) -> str:
    """Write a candidate signature YAML. Returns its path. Needs operator approval
    before it becomes active (move into checks/knowledge/)."""
    os.makedirs(CAND_DIR, exist_ok=True)
    sig = {
        "id": _slug(title),
        "title": title,
        "category": category,
        "severity": severity,
        "rfc9700_ref": rfc_ref,
        "cve_examples": cve_examples or [],
        "applies_when": applies_when,
        "detector": detector,
        "_candidate": True,
        "_proposed": time.strftime("%Y-%m-%d"),
        "_rationale": rationale,
        "_status": "PENDING_OPERATOR_REVIEW",
    }
    if detector_fn:
        sig["detector_fn"] = detector_fn
    if active:
        sig["active"] = True
    if probe:
        sig["probe"] = probe
    path = os.path.join(CAND_DIR, f"{sig['id']}.yaml")
    with open(path, "w") as f:
        yaml.safe_dump(sig, f, sort_keys=False)
    return os.path.abspath(path)


def list_candidates() -> list[str]:
    if not os.path.isdir(CAND_DIR):
        return []
    return sorted(os.path.join(CAND_DIR, f) for f in os.listdir(CAND_DIR) if f.endswith(".yaml"))


def approve_candidate(candidate_path_or_id: str, knowledge_dir: str | None = None) -> str:
    """Promote a reviewed candidate YAML from _candidates/ into checks/knowledge/."""
    target_dir = knowledge_dir or os.path.dirname(CAND_DIR)
    if os.path.isfile(candidate_path_or_id):
        src = candidate_path_or_id
    else:
        slug = candidate_path_or_id if candidate_path_or_id.endswith(".yaml") else f"{candidate_path_or_id}.yaml"
        src = os.path.join(CAND_DIR, slug)
    if not os.path.isfile(src):
        raise FileNotFoundError(f"Candidate not found: {candidate_path_or_id}")
    with open(src) as f:
        sig = yaml.safe_load(f) or {}
    for k in ("_candidate", "_proposed", "_rationale", "_status"):
        sig.pop(k, None)
    os.makedirs(target_dir, exist_ok=True)
    dst = os.path.join(target_dir, os.path.basename(src))
    with open(dst, "w") as f:
        yaml.safe_dump(sig, f, sort_keys=False)
    os.remove(src)
    return os.path.abspath(dst)
