"""Compare baseline vs manipulated responses to produce a trustworthy signal.
Supports semantic JSON structural diffing and 3-way A/B/B-as-A verification
instead of relying on status code or raw byte length alone.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any, Optional

import httpx

_VOLATILE_KEYS = {
    "timestamp", "ts", "time", "created_at", "updated_at", "request_id",
    "req_id", "trace_id", "correlation_id", "nonce", "csrf_token", "iat", "exp",
}
_ERROR_RE = re.compile(r"(?i)\b(unauthorized|forbidden|access denied|invalid token|not allowed|login required)\b")


class _DomSkeletonParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.tokens: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        keep_attrs = sorted(
            f"{k}={(v or '')[:24]}" if k in ("id", "type", "name", "role") else k
            for k, v in attrs
            if k not in ("nonce", "data-nonce", "value", "href", "src", "style")
        )
        self.tokens.append(f"<{tag}:{'|'.join(keep_attrs)}>")

    def handle_endtag(self, tag: str) -> None:
        self.tokens.append(f"</{tag}>")


def dom_skeleton_signature(html_text: str) -> str:
    """Return a stable structural hash of an HTML document's DOM tag hierarchy,
    ignoring dynamic text, CSRF nonces, and volatile attributes."""
    raw = (html_text or "").strip()
    if "<" not in raw:
        return ""
    parser = _DomSkeletonParser()
    try:
        parser.feed(raw[:80000])
        parser.close()
    except Exception:
        return ""
    if not parser.tokens:
        return ""
    joined = "".join(parser.tokens)
    return hashlib.sha256(joined.encode("utf-8", "ignore")).hexdigest()[:16]


def json_structural_diff(base_text: str, mut_text: str) -> dict[str, Any]:
    """Compare two JSON payloads recursively at key-path level (ignoring volatile keys)."""
    bj = _try_json(base_text)
    mj = _try_json(mut_text)
    if bj is None or mj is None:
        return {"is_json": False, "added_keys": [], "removed_keys": [], "changed_keys": [], "schema_equal": False, "normalized_equal": False}

    added: list[str] = []
    removed: list[str] = []
    changed: list[str] = []

    def _walk(a: Any, b: Any, prefix: str = "") -> None:
        if isinstance(a, dict) and isinstance(b, dict):
            ak = {k for k in a if str(k).lower() not in _VOLATILE_KEYS}
            bk = {k for k in b if str(k).lower() not in _VOLATILE_KEYS}
            for k in sorted(bk - ak):
                added.append(f"{prefix}.{k}" if prefix else str(k))
            for k in sorted(ak - bk):
                removed.append(f"{prefix}.{k}" if prefix else str(k))
            for k in sorted(ak & bk):
                kp = f"{prefix}.{k}" if prefix else str(k)
                _walk(a[k], b[k], kp)
        elif isinstance(a, list) and isinstance(b, list):
            for idx in range(min(len(a), len(b), 10)):
                _walk(a[idx], b[idx], f"{prefix}[{idx}]")
            if len(b) > len(a):
                added.append(f"{prefix}[{len(a)}..{len(b)-1}]")
            elif len(a) > len(b):
                removed.append(f"{prefix}[{len(b)}..{len(a)-1}]")
        elif a != b:
            changed.append(prefix or "root")

    _walk(bj, mj)
    return {
        "is_json": True,
        "added_keys": added[:30],
        "removed_keys": removed[:30],
        "changed_keys": changed[:30],
        "schema_equal": _json_structure(bj) == _json_structure(mj),
        "normalized_equal": _normalize_json(bj) == _normalize_json(mj),
    }


@dataclass
class DiffResult:
    same_status: bool
    len_delta: int
    shared_markers: list[str]       # identity markers present in BOTH
    verdict: str                    # "match" | "blocked" | "different"
    detail: str = ""


def response_markers(body: str, markers: list[str]) -> list[str]:
    body_l = (body or "").lower()
    return [m for m in markers if m and m.lower() in body_l]


def _normalize_json(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {
            k: _normalize_json(v)
            for k, v in sorted(obj.items())
            if k.lower() not in _VOLATILE_KEYS
        }
    if isinstance(obj, list):
        return [_normalize_json(x) for x in obj[:20]]
    return obj


def _json_structure(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _json_structure(v) for k, v in sorted(obj.items()) if k.lower() not in _VOLATILE_KEYS}
    if isinstance(obj, list):
        return [_json_structure(obj[0])] if obj else []
    return type(obj).__name__


def _try_json(text: str) -> Any:
    try:
        return json.loads(text)
    except Exception:
        return None


def _is_error_body(text: str) -> bool:
    if not text:
        return False
    j = _try_json(text)
    if isinstance(j, dict):
        kl = {str(k).lower() for k in j.keys()}
        if kl & {"error", "errors"} and len(j) <= 3:
            return True
        if "detail" in kl and len(j) <= 2 and not (kl & {"id", "email", "user", "username", "account", "data", "items"}):
            return True
    return bool(_ERROR_RE.search(text[:500]))


def compare(baseline: Optional[httpx.Response],
            mutated: Optional[httpx.Response],
            victim_markers: list[str]) -> DiffResult:
    """victim_markers = the OTHER user's identity values (email/id). If the
    mutated response (attacker session, victim resource) contains them => leak."""
    if mutated is None:
        return DiffResult(False, 0, [], "blocked", "no response")

    b_text = baseline.text if baseline is not None else ""
    m_text = mutated.text or ""
    b_len = len(b_text)
    m_len = len(m_text)
    hits = response_markers(m_text, victim_markers)

    if mutated.status_code in (401, 403):
        return DiffResult(False, m_len - b_len, hits, "blocked",
                          f"access denied ({mutated.status_code})")

    if mutated.status_code in (200, 201, 202, 206) and hits:
        return DiffResult(True, m_len - b_len, hits, "match",
                          f"victim data present: {hits}")

    if _is_error_body(m_text):
        return DiffResult(False, m_len - b_len, hits, "blocked", "error payload in response")

    if baseline is not None and mutated.status_code == baseline.status_code:
        bj = _try_json(b_text)
        mj = _try_json(m_text)
        if bj is not None and mj is not None:
            if _normalize_json(bj) == _normalize_json(mj):
                return DiffResult(True, m_len - b_len, hits, "match",
                                  "normalized JSON identical to baseline")
            if _json_structure(bj) == _json_structure(mj) and not _is_error_body(m_text):
                return DiffResult(True, m_len - b_len, hits, "match",
                                  "JSON schema matches baseline")
        elif abs(m_len - b_len) < max(20, int(0.05 * (b_len + 1))):
            return DiffResult(True, m_len - b_len, hits, "match",
                              "responses near-identical (possible unauth access)")
        else:
            sb = dom_skeleton_signature(b_text)
            sm = dom_skeleton_signature(m_text)
            if sb and sb == sm:
                return DiffResult(True, m_len - b_len, hits, "match",
                                  "HTML DOM skeleton identical to baseline")

    return DiffResult(False, m_len - b_len, hits, "different", "no clear leak")


def compare_three_way(a_own: Optional[httpx.Response],
                      b_own: Optional[httpx.Response],
                      b_as_a: Optional[httpx.Response],
                      victim_markers: list[str],
                      attacker_markers: Optional[list[str]] = None) -> DiffResult:
    """Three-way IDOR/BOLA verdict: A-own vs B-own vs B-as-A.
    Catches false positives where the endpoint ignores the ID and returns B's own data.
    """
    if b_as_a is None:
        return DiffResult(False, 0, [], "blocked", "no response")
    if b_as_a.status_code in (401, 403, 404):
        return DiffResult(False, 0, [], "blocked", f"access denied ({b_as_a.status_code})")

    m_text = b_as_a.text or ""
    if _is_error_body(m_text):
        return DiffResult(False, 0, [], "blocked", "error body in B-as-A response")

    # If B-as-A actually contains B's own identity (and not A's), endpoint ignored ID param
    a_hits = response_markers(m_text, victim_markers)
    b_hits = response_markers(m_text, attacker_markers or [])
    if b_hits and not a_hits:
        return DiffResult(False, 0, [], "blocked", "returned attacker's own record (safe)")

    if b_own is not None and b_own.status_code == b_as_a.status_code:
        bj = _try_json(b_own.text or "")
        mj = _try_json(m_text)
        if bj is not None and mj is not None and _normalize_json(bj) == _normalize_json(mj):
            return DiffResult(False, 0, [], "blocked", "identical to B's own response")

    return compare(a_own, b_as_a, victim_markers)
