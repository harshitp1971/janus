"""Smart methodology layer — the reasoning that DISCOVERS new methodologies and
LEARNS from bugs found a different way.

Two abilities:
  1. discover_new_methods()  — reason about NEW approaches not yet tried for a
     class (the 'smart thinking' when standard methods fail).
  2. synthesize_methodology() — when a bug is found via a novel method, generalize
     that method into a reusable methodology entry + propose a signature, so the
     tool tests it automatically next time.

LLM-backed when ANTHROPIC_API_KEY is set; heuristic fallback otherwise. Everything
it writes is a CANDIDATE the operator reviews (discovered_methods.md + candidate
YAML) — generated methodology never auto-activates.
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field

from llm.client import LLM
from learning import promote

LOG = os.path.join(os.path.dirname(__file__), "discovered_methods.md")

# Seed mutation vocabulary for the heuristic (no-LLM) fallback: generic ways to
# derive a NEW technique variant from a known one.
_MUTATORS = [
    "encode the payload (URL/double-URL/unicode)",
    "move the parameter (body <-> query <-> header <-> cookie)",
    "change the HTTP method / content-type",
    "duplicate / pollute the parameter",
    "swap the identifier format (int <-> UUID <-> email <-> hash)",
    "chain through an allowed host / open redirect",
    "downgrade a protection (drop PKCE/state/signature)",
    "race / replay the request",
    "nest or wrap the value (array, JSON, JWT)",
    "target an alternate endpoint (mobile/api/legacy/.well-known)",
]

DISCOVER_SYSTEM = """You are a senior application-security researcher. For the given
vulnerability CLASS, the listed methods were already TRIED and FAILED on a target.
Propose genuinely NEW, different methodologies/techniques NOT in that list. Be
concrete and technique-level. Respond ONLY as JSON:
{"methods":[{"name":"short_slug","steps":"how to do it","signal":"what confirms it"}]}"""

SYNTH_SYSTEM = """A vulnerability was found using a method that is NOT in our standard
methodology. Generalize it into a REUSABLE methodology entry so a tool can test it
again. Respond ONLY as JSON:
{"name":"short_slug","category":"...","steps":"...","signal":"...","detector_hint":"one line on how to detect it automatically"}"""


@dataclass
class DiscoveredMethod:
    category: str
    name: str
    steps: str = ""
    signal: str = ""
    source: str = "reasoning"
    detector_hint: str = ""


def discover_new_methods(category: str, tried: list[str], target_sig: str = "",
                         llm: LLM | None = None) -> list[DiscoveredMethod]:
    """Reason about NEW approaches for a class (smart thinking when stuck)."""
    llm = llm or LLM()
    if llm.available():
        res = llm.json(DISCOVER_SYSTEM,
                       f"Class: {category}\nTarget: {target_sig}\nTried: {tried}", max_tokens=800)
        if res and res.get("methods"):
            return [DiscoveredMethod(category=category, name=m.get("name", "method"),
                                     steps=m.get("steps", ""), signal=m.get("signal", ""),
                                     source="llm-reasoning")
                    for m in res["methods"] if m.get("name") not in tried]
    # heuristic: derive variants from the tried methods + mutators
    out = []
    base = tried[0] if tried else category
    for mut in _MUTATORS:
        name = f"{base}__{mut.split()[0].lower()}"
        if name in tried:
            continue
        out.append(DiscoveredMethod(category=category, name=name,
                                    steps=f"Take '{base}' and {mut}.",
                                    signal="compare response vs baseline", source="heuristic"))
    return out[:6]


def synthesize_methodology(category: str, method: str, detail: str,
                           llm: LLM | None = None) -> DiscoveredMethod:
    """Generalize a successful novel method into a reusable methodology."""
    llm = llm or LLM()
    if llm.available():
        res = llm.json(SYNTH_SYSTEM, f"Class: {category}\nMethod: {method}\nDetail: {detail}",
                       max_tokens=600)
        if res:
            return DiscoveredMethod(category=res.get("category", category),
                                    name=res.get("name", method), steps=res.get("steps", ""),
                                    signal=res.get("signal", ""), source="llm-synthesis",
                                    detector_hint=res.get("detector_hint", ""))
    return DiscoveredMethod(category=category, name=method, steps=detail,
                            signal="result differs from baseline", source="synthesis",
                            detector_hint=f"flag when {category} endpoint behaves like: {detail[:80]}")


def record_methodology(dm: DiscoveredMethod, probe: dict | None = None) -> str:
    """Append to the discovered-methods log (additive, safe) and propose a candidate
    signature. Operator reviews before it enters METHODOLOGY.md / knowledge/."""
    with open(LOG, "a") as f:
        f.write(f"\n## {dm.name}  ({dm.category})  — {time.strftime('%Y-%m-%d')} [{dm.source}]\n")
        f.write(f"- **Steps:** {dm.steps}\n- **Signal:** {dm.signal}\n")
        if dm.detector_hint:
            f.write(f"- **Detector hint:** {dm.detector_hint}\n")
    cand = ""
    try:
        cand = promote.propose_signature(
            title=f"{dm.category} via {dm.name}", category=dm.category, severity="medium",
            detector="yaml_probe" if probe else "",
            rationale=f"auto-discovered: {dm.steps[:120]}",
            probe=probe, active=bool(probe))
    except Exception:
        pass
    return cand


INGEST_SYSTEM = """Extract a structured Janus playbook + optional declarative YAML HTTP probe
from raw security notes or a bug writeup. Respond ONLY as JSON:
{"title":"...","what":"...","where":"...","steps":["..."],"signal":"...","fix":"...",
 "probe":{"target":"flows","methods":["GET"],"inject_headers":[],"inject_params":[],"path_variants":[],"expect":{"status_in":[200]}}}"""


def _extract_probe_heuristically(text: str, vuln_class: str) -> dict | None:
    import re
    headers = re.findall(r"(X-[A-Za-z0-9\-]+)\s*:\s*([^\s,\n]+)", text)
    paths = re.findall(r"(/[\w./%\-;{}]+)", text)
    if headers:
        return {
            "target": "flows",
            "methods": ["GET", "HEAD"],
            "inject_headers": [{h: v} for h, v in headers[:3]],
            "expect": {"status_in": [200]},
        }
    if any(p for p in paths if ".." in p or "//" in p or "%2e" in p.lower()):
        norm_paths = [p for p in paths if ".." in p or "//" in p or "%2e" in p.lower()][:3]
        return {
            "target": "flows",
            "methods": ["GET", "HEAD"],
            "path_variants": norm_paths,
            "expect": {"status_in": [200]},
        }
    if "redirect_uri" in text.lower():
        return {
            "target": "authorize",
            "methods": ["GET"],
            "inject_params": [{"redirect_uri": "https://evil.example/cb"}],
            "expect": {"status_in": [301, 302, 303, 307], "header_contains": {"location": "evil.example"}},
        }
    return None


def ingest_methodology(source_text_or_path: str, vuln_class: str,
                       llm: LLM | None = None,
                       methodology_dir: str | None = None) -> dict[str, str]:
    """Ingest new methodology notes/writeup into methodology/<vuln_class>.md
    and propose a runnable candidate YAML probe in checks/knowledge/_candidates/."""
    import re
    raw = open(source_text_or_path).read() if os.path.isfile(source_text_or_path) else source_text_or_path
    slug = re.sub(r"[^a-z0-9\-]+", "-", vuln_class.lower()).strip("-") or "custom-auth"
    mdir = methodology_dir or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "methodology")
    os.makedirs(mdir, exist_ok=True)
    pb_path = os.path.join(mdir, f"{slug}.md")

    llm = llm or LLM()
    probe = None
    if llm.available():
        res = llm.json(INGEST_SYSTEM, f"Class: {slug}\nNotes:\n{raw[:4000]}", max_tokens=1000)
        if res and res.get("steps"):
            title = res.get("title", slug)
            what = res.get("what", raw[:240])
            where = res.get("where", "Auth/OAuth/API endpoints")
            steps = res.get("steps", [])
            signal = res.get("signal", "Unexpected 200 OK or identity/token leak")
            fix = res.get("fix", "Enforce strict server-side validation")
            probe = res.get("probe")
            md_block = (
                f"# {title}\n\n"
                f"> Sources: Operator-ingested methodology ({time.strftime('%Y-%m-%d')}). "
                f"Janus: `yaml_probe`.\n\n"
                f"## What\n{what}\n\n"
                f"## Where to look\n- {where}\n\n"
                f"## Methodology\n" + "\n".join(f"{i+1}. {s}" for i, s in enumerate(steps)) + "\n\n"
                f"## Signals\n{signal}\n\n"
                f"## Fix\n{fix}\n"
            )
            mode = "a" if os.path.exists(pb_path) else "w"
            with open(pb_path, mode) as f:
                if mode == "a":
                    f.write("\n---\n\n")
                f.write(md_block)
            cand = promote.propose_signature(
                title=f"learned_{slug}", category=slug, severity="medium",
                detector="yaml_probe" if probe else "",
                rationale=f"ingested into {os.path.basename(pb_path)}",
                probe=probe, active=bool(probe),
            )
            return {"playbook": os.path.abspath(pb_path), "candidate": cand}

    # Heuristic fallback (zero LLM needed)
    lines = [l.strip("-* \t") for l in raw.splitlines() if l.strip()]
    probe = _extract_probe_heuristically(raw, slug)
    if os.path.exists(pb_path):
        with open(pb_path, "a") as f:
            f.write(f"\n### Learned update ({time.strftime('%Y-%m-%d')})\n")
            for i, ln in enumerate(lines[:8], 1):
                f.write(f"{i}. {ln}\n")
    else:
        with open(pb_path, "w") as f:
            f.write(
                f"# {slug} — custom playbook\n\n"
                f"> Sources: Operator-ingested ({time.strftime('%Y-%m-%d')}). Janus: `yaml_probe`.\n\n"
                f"## What\n{lines[0] if lines else slug}\n\n"
                f"## Methodology\n" + "\n".join(f"{i}. {ln}" for i, ln in enumerate(lines[:10], 1)) + "\n\n"
                f"## Signals\nCompare response status/body vs baseline.\n\n"
                f"## Fix\nApply strict server-side validation.\n"
            )
    cand = promote.propose_signature(
        title=f"learned_{slug}", category=slug, severity="medium",
        detector="yaml_probe" if probe else "",
        rationale=f"ingested from notes ({len(lines)} lines)",
        probe=probe, active=bool(probe),
    )
    return {"playbook": os.path.abspath(pb_path), "candidate": cand}
