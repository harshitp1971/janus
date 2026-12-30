"""Methodology RAG — parse methodology/*.md into actionable rules.

Each methodology file follows a predictable shape (seed from the deep playbooks
we wrote):

    # <Title> (deep)
    > Sources: ...  Tools: <bold tools>, <plain tools>. Janus: <detector hint>.
    ## What
    ## Where to look
    ## Methodology (numbered steps)
    ## Signals
    ## Fix

This module extracts:
  * the vuln class (slug from filename)
  * the toolchain the playbook recommends
  * the numbered methodology steps (ordered techniques)
  * the signals that would confirm a hit
  * surface hints ("where to look": param names, endpoint patterns)
  * the Janus detector hint, if present

The result is a dict-of-rules the strategy can read without ever touching the raw
markdown. Think of it as a shallow RAG over a curated corpus the user controls.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Optional


METHODOLOGY_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                               "methodology")


@dataclass
class Playbook:
    vuln_class: str                       # slug from filename
    title: str                            # H1 line
    tools: list[str] = field(default_factory=list)   # CLI tools the playbook recommends
    detector_hint: str = ""               # the "Janus: xxx" fragment
    steps: list[str] = field(default_factory=list)   # numbered methodology lines
    signals: list[str] = field(default_factory=list) # what confirms a hit
    surfaces: list[str] = field(default_factory=list)# param/endpoint hints
    sources: list[str] = field(default_factory=list) # research refs
    fix_summary: str = ""                 # one-line fix guidance
    path: str = ""                        # file path, for traceability

    def mentions_tool(self, name: str) -> bool:
        n = name.lower()
        return any(t.lower() == n for t in self.tools)


# ----- parsing ---------------------------------------------------------------

_SECTION_RE = re.compile(r"^#{1,3}\s+(.+?)\s*$", re.MULTILINE)
_H1_RE = re.compile(r"^#\s+(.+?)\s*$", re.MULTILINE)
_BOLD_RE = re.compile(r"\*\*([^*]+)\*\*")
_BACKTICK_RE = re.compile(r"`([^`]+)`")
_NUMBERED_LINE_RE = re.compile(r"^\s*(\d+)\.\s+(.+?)\s*$")
_BULLET_LINE_RE = re.compile(r"^\s*[-*]\s+(.+?)\s*$")

# Words that frequently appear as CLI tool names in the methodology quote block.
_TOOL_HINT_WORDS = {
    "ffuf", "arjun", "paramspider", "subfinder", "amass", "gau", "waybackurls",
    "katana", "httpx", "dnsx", "nuclei", "dalfox", "kxss", "gxss", "sqlmap",
    "jwt_tool", "hashcat", "tlsx", "nmap", "ssrfmap", "gopherus",
    "interactsh", "xsstrike", "turbo", "intruder", "repeater", "burp",
    "dom invader", "auth analyzer", "autorize", "authmatrix", "ysoserial",
    "wfuzz", "feroxbuster", "gobuster", "sslyze", "testssl",
}

# Treat these PortSwigger/Burp-ism words as context, not CLI tools.
_TOOL_NON_CLI = {"burp", "intruder", "repeater", "dom invader", "turbo",
                 "autorize", "authmatrix", "auth analyzer", "jwt editor"}


def _extract_sources_and_tools(header_block: str) -> tuple[list[str], list[str], str]:
    """Pull '> Sources: ... Tools: ... Janus: ...' from the header blockquote."""
    sources: list[str] = []
    tools: list[str] = []
    detector_hint = ""
    # the quote block is the lines starting with '>'
    quote_lines = [l.lstrip("> ").strip() for l in header_block.splitlines()
                   if l.strip().startswith(">")]
    joined = " ".join(quote_lines)

    # Sources
    m = re.search(r"Sources?:\s*(.+?)(?:Tools?:|Janus:|$)", joined, re.IGNORECASE)
    if m:
        src = m.group(1).strip().rstrip(".")
        sources = [s.strip() for s in re.split(r"[,;]", src) if s.strip()]

    # Tools: bold words + known tool-hint words
    m = re.search(r"Tools?:\s*(.+?)(?:Janus:|$)", joined, re.IGNORECASE)
    tool_blob = m.group(1) if m else ""
    for b in _BOLD_RE.findall(tool_blob):
        for part in re.split(r"[/,+]", b):
            w = part.strip().lower()
            if w and w not in _TOOL_NON_CLI:
                tools.append(w.split()[0])
    for w in _TOOL_HINT_WORDS:
        if re.search(rf"\b{re.escape(w)}\b", tool_blob, re.IGNORECASE):
            if w not in _TOOL_NON_CLI:
                tools.append(w)
    tools = sorted(set(tools))

    # Janus detector hint
    m = re.search(r"Janus:\s*(.+)$", joined, re.IGNORECASE)
    if m:
        detector_hint = m.group(1).strip().rstrip(".")

    return sources, tools, detector_hint


def _extract_numbered(block: str) -> list[str]:
    out: list[str] = []
    for line in block.splitlines():
        m = _NUMBERED_LINE_RE.match(line)
        if m:
            out.append(m.group(2).strip())
    return out


def _extract_bullets(block: str) -> list[str]:
    out: list[str] = []
    for line in block.splitlines():
        m = _BULLET_LINE_RE.match(line)
        if m:
            out.append(m.group(1).strip())
    return out


def _split_sections(text: str) -> dict[str, str]:
    """Return {section_title_lower: body}. Body is everything until the next heading."""
    sections: dict[str, str] = {}
    matches = list(re.finditer(r"^(#{1,3})\s+(.+?)\s*$", text, re.MULTILINE))
    if not matches:
        return sections
    for i, m in enumerate(matches):
        start = m.end()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        title = m.group(2).strip().lower()
        sections[title] = text[start:end].strip()
    # also expose a '__header__' holding content before the first heading
    sections["__header__"] = text[: matches[0].start()].strip()
    return sections


def parse_playbook(path: str) -> Playbook:
    slug = os.path.splitext(os.path.basename(path))[0]
    with open(path, "r") as f:
        text = f.read()

    m = _H1_RE.search(text)
    title = m.group(1).strip() if m else slug

    sections = _split_sections(text)

    # the header block (between H1 and the first H2) usually holds the quote line
    header_bits = []
    first_h2 = re.search(r"^##\s+", text, re.MULTILINE)
    if first_h2:
        header_bits.append(text[: first_h2.start()])
    else:
        header_bits.append(text)
    header_block = "\n".join(header_bits)
    sources, tools, detector_hint = _extract_sources_and_tools(header_block)

    # Methodology steps — numbered under "## Methodology" (case-insensitive)
    meth_body = ""
    for k, v in sections.items():
        if k.startswith("methodology"):
            meth_body = v
            break
    steps = _extract_numbered(meth_body) if meth_body else []
    # fall back: first numbered block anywhere
    if not steps:
        steps = _extract_numbered(text)

    # Signals — bullets or lines under "## Signals"
    sig_body = sections.get("signals", "")
    signals = _extract_bullets(sig_body) or [l.strip() for l in sig_body.splitlines() if l.strip()]
    # if no bullets, keep the body as one blob
    if not signals and sig_body:
        signals = [sig_body.strip()]

    # Surfaces — bullets/text under "## Where to look"
    surf_body = ""
    for k, v in sections.items():
        if k.startswith("where to look") or k.startswith("find the surface"):
            surf_body = v
            break
    surfaces = _extract_bullets(surf_body) or [
        s.strip() for s in _BACKTICK_RE.findall(surf_body)
    ]

    # Fix — first line of "## Fix"
    fix_body = sections.get("fix", "")
    fix_summary = ""
    if fix_body:
        # take the first non-empty line
        for ln in fix_body.splitlines():
            if ln.strip():
                fix_summary = ln.strip()
                break

    return Playbook(
        vuln_class=slug,
        title=title,
        tools=tools,
        detector_hint=detector_hint,
        steps=steps,
        signals=signals,
        surfaces=surfaces,
        sources=sources,
        fix_summary=fix_summary,
        path=path,
    )


# ----- library ---------------------------------------------------------------

class PlaybookLibrary:
    """Lazy-loaded library of playbooks parsed from METHODOLOGY_DIR."""

    def __init__(self, directory: Optional[str] = None):
        self.directory = directory or METHODOLOGY_DIR
        self._cache: dict[str, Playbook] = {}
        self._loaded = False

    def _load(self) -> None:
        if self._loaded:
            return
        if not os.path.isdir(self.directory):
            self._loaded = True
            return
        for fn in os.listdir(self.directory):
            if not fn.endswith(".md"):
                continue
            path = os.path.join(self.directory, fn)
            try:
                pb = parse_playbook(path)
                self._cache[pb.vuln_class] = pb
            except Exception as e:
                # keep the library usable even if one file is malformed
                print(f"[methodology-rag] skip {fn}: {e}")
        self._loaded = True

    def get(self, vuln_class: str) -> Optional[Playbook]:
        self._load()
        return self._cache.get(vuln_class)

    def all(self) -> dict[str, Playbook]:
        self._load()
        return dict(self._cache)

    def classes(self) -> list[str]:
        self._load()
        return sorted(self._cache.keys())

    def tools_for(self, vuln_class: str) -> list[str]:
        pb = self.get(vuln_class)
        return list(pb.tools) if pb else []

    def steps_for(self, vuln_class: str) -> list[str]:
        pb = self.get(vuln_class)
        return list(pb.steps) if pb else []

    def surfaces_for(self, vuln_class: str) -> list[str]:
        pb = self.get(vuln_class)
        return list(pb.surfaces) if pb else []

    def search(self, needle: str) -> list[Playbook]:
        """Case-insensitive substring search across title / steps / surfaces."""
        self._load()
        n = needle.lower()
        out = []
        for pb in self._cache.values():
            hay = " ".join([pb.title, " ".join(pb.steps), " ".join(pb.surfaces),
                            " ".join(pb.signals)]).lower()
            if n in hay:
                out.append(pb)
        return out

    def rules_for(self, vuln_class: str) -> list[dict]:
        """Return a list of {method, hint, signal} triples suitable for feeding
        the Strategy ladder. Each numbered methodology step becomes one rule;
        the matching signal (by index, else first) is attached."""
        pb = self.get(vuln_class)
        if not pb:
            return []
        rules = []
        for i, step in enumerate(pb.steps):
            # derive a short slug from the first few meaningful words
            slug = "_".join(re.findall(r"[a-z0-9]+", step.lower())[:4]) or f"step_{i + 1}"
            signal = pb.signals[i] if i < len(pb.signals) else (pb.signals[0] if pb.signals else "")
            rules.append({
                "method": slug,
                "hint": step,
                "signal": signal,
                "tools": pb.tools,
                "surfaces": pb.surfaces,
            })
        return rules


# Module-level default library.
LIBRARY = PlaybookLibrary()


def rules_for(vuln_class: str) -> list[dict]:
    return LIBRARY.rules_for(vuln_class)


def tools_for(vuln_class: str) -> list[str]:
    return LIBRARY.tools_for(vuln_class)


def playbook(vuln_class: str) -> Optional[Playbook]:
    return LIBRARY.get(vuln_class)
