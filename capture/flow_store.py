"""Load, query and iterate captured flows. Reads mitmproxy native .mitm files
so replay is byte-faithful; falls back to the JSONL index for quick summaries."""
from __future__ import annotations

import glob
import json
import os
import threading
from typing import Iterator, Optional

from core.models import FlowRecord

try:
    from mitmproxy.io import FlowReader
    from mitmproxy import http
    _HAVE_MITM = True
except Exception:          # mitmproxy optional at analysis time
    _HAVE_MITM = False


class FlowStore:
    def __init__(self, run_dir: str):
        self.run_dir = run_dir
        self._cache: dict[Optional[str], tuple[tuple[tuple[str, int, int], ...], list[FlowRecord]]] = {}
        self._lock = threading.Lock()

    def clear_cache(self) -> None:
        """Drop any cached FlowRecords so the next iteration re-reads disk."""
        with self._lock:
            self._cache.clear()

    def _source_signature(self, user: Optional[str]) -> tuple[tuple[str, int, int], ...]:
        pat_u = user if user else "*"
        files = (
            sorted(glob.glob(os.path.join(self.run_dir, f"flows_{pat_u}.mitm")))
            + sorted(glob.glob(os.path.join(self.run_dir, f"flows_{pat_u}.jsonl")))
            + sorted(glob.glob(os.path.join(self.run_dir, f"index_{pat_u}.jsonl")))
            + sorted(glob.glob(os.path.join(self.run_dir, f"*.flow")))
            + sorted(glob.glob(os.path.join(self.run_dir, "mitm_logs", "*.flow")))
        )
        sig: list[tuple[str, int, int]] = []
        for fp in files:
            try:
                st = os.stat(fp)
                sig.append((fp, st.st_size, st.st_mtime_ns))
            except OSError:
                continue
        return tuple(sig)

    # ---- raw flows (preferred: faithful) -----------------------------------
    def _mitm_files(self, user: Optional[str] = None) -> list[str]:
        pat = f"flows_{user}.mitm" if user else "flows_*.mitm"
        files = sorted(glob.glob(os.path.join(self.run_dir, pat)))
        if not files:
            pat2 = f"*_{user}.flow" if user else "*.flow"
            files = sorted(glob.glob(os.path.join(self.run_dir, pat2)))
        if not files:
            sub = os.path.join(self.run_dir, "mitm_logs")
            if os.path.isdir(sub):
                files = sorted(glob.glob(os.path.join(sub, "*.flow")))
        return files

    def _full_jsonl_files(self, user: Optional[str] = None) -> list[str]:
        pat = f"flows_{user}.jsonl" if user else "flows_*.jsonl"
        return sorted(glob.glob(os.path.join(self.run_dir, pat)))

    def _iter_full_jsonl(self, user: Optional[str] = None) -> Iterator[FlowRecord]:
        for path in self._full_jsonl_files(user):
            with open(path) as fh:
                for line in fh:
                    if line.strip():
                        yield FlowRecord.from_dict(json.loads(line))

    def iter_flows(self, user: Optional[str] = None) -> Iterator[FlowRecord]:
        # Prefer native .mitm (faithful). Else full-flow JSONL (headers+body).
        # Else thin index (summary only). Cache in memory keyed by file stat signature
        # so multi-detector scans avoid re-parsing the same capture 60+ times.
        sig = self._source_signature(user)
        with self._lock:
            cached = self._cache.get(user)
        if cached is not None and cached[0] == sig:
            yield from cached[1]
            return

        if _HAVE_MITM and self._mitm_files(user):
            records = list(self._iter_mitm(user))
        elif self._full_jsonl_files(user):
            records = list(self._iter_full_jsonl(user))
        else:
            records = list(self._iter_index(user))
        with self._lock:
            self._cache[user] = (sig, records)
        yield from records

    # content types we never need to text-analyze (keeps parsing fast)
    _BINARY_CT = ("image/", "font/", "video/", "audio/", "application/octet-stream",
                  "application/pdf", "application/zip")
    _MAX_BODY = 500_000      # cap text body size

    def _text_body(self, resp) -> str:
        ct = (resp.headers.get("content-type", "") or "").lower()
        if any(ct.startswith(b) or b in ct for b in self._BINARY_CT):
            return ""
        body = resp.get_text(strict=False) or ""
        return body[:self._MAX_BODY]

    def _headers_to_dict(self, hdrs) -> dict[str, str]:
        """Preserve duplicate headers (especially multi-Set-Cookie) joined by newline."""
        out: dict[str, str] = {}
        try:
            for k, v in hdrs.items(multi=True):
                kl = str(k)
                if kl in out:
                    out[kl] = out[kl] + "\n" + str(v)
                else:
                    out[kl] = str(v)
            return out
        except Exception:
            return dict(hdrs)

    def _iter_mitm(self, user: Optional[str] = None) -> Iterator[FlowRecord]:
        for path in self._mitm_files(user):
            label = os.path.basename(path).replace("flows_", "").replace(".mitm", "")
            with open(path, "rb") as fh:
                for flow in FlowReader(fh).stream():
                    if not isinstance(flow, http.HTTPFlow) or flow.response is None:
                        continue
                    yield FlowRecord(
                        user=label,
                        method=flow.request.method,
                        url=flow.request.pretty_url,
                        host=flow.request.pretty_host,
                        path=flow.request.path,
                        req_headers=self._headers_to_dict(flow.request.headers),
                        req_body=(flow.request.get_text(strict=False) or "")[:self._MAX_BODY],
                        status=flow.response.status_code,
                        resp_headers=self._headers_to_dict(flow.response.headers),
                        resp_body=self._text_body(flow.response),
                        raw_ref=path,
                        timestamp=flow.request.timestamp_start or 0.0,
                    )

    def raw_flow(self, user: str, index: int):
        """Return the native mitmproxy flow object (for faithful replay)."""
        if not _HAVE_MITM:
            raise RuntimeError("mitmproxy not available for raw replay")
        path = os.path.join(self.run_dir, f"flows_{user}.mitm")
        with open(path, "rb") as fh:
            for i, flow in enumerate(FlowReader(fh).stream()):
                if i == index:
                    return flow
        raise IndexError(index)

    # ---- index fallback ----------------------------------------------------
    def _iter_index(self, user: Optional[str] = None) -> Iterator[FlowRecord]:
        pat = f"index_{user}.jsonl" if user else "index_*.jsonl"
        for path in sorted(glob.glob(os.path.join(self.run_dir, pat))):
            with open(path) as fh:
                for line in fh:
                    d = json.loads(line)
                    yield FlowRecord(
                        user=d.get("user"), method=d.get("method", ""),
                        url=d.get("url", ""), host=d.get("host", ""),
                        path=d.get("path", ""), status=d.get("status", 0),
                    )

    def find(self, *, url_contains: str = "", user: Optional[str] = None) -> list[FlowRecord]:
        out = []
        for fr in self.iter_flows(user):
            if url_contains and url_contains.lower() not in fr.url.lower():
                continue
            out.append(fr)
        return out

    def iter_ws_messages(self, user: Optional[str] = None) -> Iterator[dict]:
        """Yield captured WebSocket frame records from `ws_<user>.jsonl`."""
        pat = f"ws_{user}.jsonl" if user else "ws_*.jsonl"
        for path in sorted(glob.glob(os.path.join(self.run_dir, pat))):
            try:
                with open(path) as fh:
                    for line in fh:
                        if line.strip():
                            obj = json.loads(line)
                            if isinstance(obj, dict):
                                yield obj
            except Exception:
                continue
