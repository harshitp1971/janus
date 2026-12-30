"""Research-to-Methodology pipeline.

Transforms public advisory / HackerOne / PortSwigger writeup notes (inline text,
markdown files, or plain text HTTP docs) into structured methodology playbooks
(`methodology/*.md`) and human-reviewed candidate YAML probes (`learning/promote`).
Never executes external scripts or untrusted code.
"""
from __future__ import annotations

import os
import re
from typing import Any

from learning import promote
from learning.methodology import ingest_methodology
from learning.methodology_rag import METHODOLOGY_DIR

_HEADER_RE = re.compile(r"\b(X-[A-Za-z0-9-]+|Origin|Host|Transfer-Encoding|Content-Type)\b")
_PARAM_RE = re.compile(r"\b([a-z_]{2,20})=")


def _fetch_text_source(source: str) -> str:
    if os.path.isfile(source):
        with open(source, "r", errors="replace") as fh:
            return fh.read()
    if source.startswith(("http://", "https://")):
        import httpx
        resp = httpx.get(source, timeout=10.0, follow_redirects=False)
        resp.raise_for_status()
        txt = resp.text or ""
        # Strip HTML tags safely to plain text only; never execute content
        clean = re.sub(r"<script[^>]*>.*?</script>", " ", txt, flags=re.I | re.S)
        clean = re.sub(r"<style[^>]*>.*?</style>", " ", clean, flags=re.I | re.S)
        clean = re.sub(r"<[^>]+>", " ", clean)
        return re.sub(r"\s+", " ", clean).strip()[:12000]
    return source


def research_to_playbook(
    vuln_class: str,
    source: str,
    *,
    title: str = "",
    methodology_dir: str = METHODOLOGY_DIR,
    candidate_dir: str | None = None,
) -> dict[str, Any]:
    """Ingest external security writeup notes into a playbook + staged YAML probe candidate."""
    notes = _fetch_text_source(source)
    headers_seen = sorted(set(_HEADER_RE.findall(notes)))[:8]
    params_seen = sorted(set(_PARAM_RE.findall(notes)))[:8]
    prefix = f"# {title}\n" if title else ""
    header_hint = f"\nExtracted headers: {', '.join(headers_seen)}" if headers_seen else ""
    param_hint = f"\nExtracted params: {', '.join(params_seen)}" if params_seen else ""
    enriched = f"{prefix}{notes[:4000]}{header_hint}{param_hint}"

    orig_cand_dir = promote.CAND_DIR
    if candidate_dir:
        promote.CAND_DIR = candidate_dir
    try:
        res = ingest_methodology(
            enriched,
            vuln_class,
            methodology_dir=methodology_dir,
        )
    finally:
        promote.CAND_DIR = orig_cand_dir

    res["extracted_headers"] = headers_seen
    res["extracted_params"] = params_seen
    return res
