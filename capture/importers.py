"""Proxy-free HTTP traffic importers (HAR 1.2, Burp Suite XML, Postman v2.0/v2.1).

Writes byte-compatible `flows_<USER>.jsonl` and `index_<USER>.jsonl` artifacts into
`<run_dir>` so all Janus passive/active detectors work without mitmproxy setup.
"""
from __future__ import annotations

import base64
import json
import os
import re
import time
import xml.etree.ElementTree as ET
from datetime import datetime
from typing import Any, Optional
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from core.models import FlowRecord

_VAR_RE = re.compile(r"\{\{([A-Za-z0-9_.-]+)\}\}")
_MAX_BODY = 500_000


def _join_headers(pairs: list[tuple[str, str]]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in pairs:
        ks = str(k or "").strip()
        if not ks or ks.startswith(":"):
            continue
        vs = str(v or "")
        if ks in out:
            out[ks] = out[ks] + "\n" + vs
        else:
            out[ks] = vs
    return out


def _parse_iso_ts(raw: str | None) -> float:
    if not raw:
        return time.time()
    s = str(raw).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(s).timestamp()
    except Exception:
        return time.time()


def _subst_vars(text: str, variables: dict[str, str]) -> str:
    if not text or "{{" not in text:
        return text
    return _VAR_RE.sub(lambda m: str(variables.get(m.group(1), m.group(0))), text)


def _record_from_parts(
    user: str,
    method: str,
    url: str,
    req_headers: dict[str, str],
    req_body: str,
    status: int,
    resp_headers: dict[str, str],
    resp_body: str,
    raw_ref: str,
    timestamp: float,
) -> FlowRecord:
    p = urlparse(url)
    path = p.path or "/"
    if p.query:
        path = f"{path}?{p.query}"
    return FlowRecord(
        user=user,
        method=(method or "GET").upper(),
        url=url,
        host=p.hostname or "",
        path=path,
        req_headers=req_headers,
        req_body=(req_body or "")[:_MAX_BODY],
        status=int(status or 0),
        resp_headers=resp_headers,
        resp_body=(resp_body or "")[:_MAX_BODY],
        raw_ref=raw_ref,
        timestamp=float(timestamp or time.time()),
    )


def detect_format(path: str) -> str:
    """Detect capture archive format: `har`, `burp`, or `postman`."""
    low = path.lower()
    if low.endswith(".har"):
        return "har"
    if low.endswith(".xml"):
        return "burp"
    with open(path, "rb") as fh:
        head = fh.read(4096).lstrip()
    if head.startswith(b"<"):
        return "burp"
    with open(path, encoding="utf-8", errors="replace") as fh:
        obj = json.load(fh)
    if isinstance(obj, dict):
        if isinstance(obj.get("log"), dict) and isinstance(obj["log"].get("entries"), list):
            return "har"
        if "item" in obj and ("info" in obj or "variable" in obj):
            return "postman"
    raise ValueError(f"Unable to detect archive format for {path}")


def parse_har(path: str, user: str = "A") -> list[FlowRecord]:
    """Parse HTTP Archive (HAR 1.2) JSON into FlowRecords."""
    with open(path, encoding="utf-8", errors="replace") as fh:
        data = json.load(fh)
    entries = ((data or {}).get("log") or {}).get("entries") or []
    records: list[FlowRecord] = []
    abs_path = os.path.abspath(path)

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        url = str(req.get("url") or "").strip()
        if not url.startswith(("http://", "https://")):
            continue

        req_pairs: list[tuple[str, str]] = [
            (str(h.get("name", "")), str(h.get("value", "")))
            for h in (req.get("headers") or [])
            if isinstance(h, dict)
        ]
        req_hdrs = _join_headers(req_pairs)
        if not any(k.lower() == "cookie" for k in req_hdrs) and isinstance(req.get("cookies"), list):
            ck_str = "; ".join(
                f"{c.get('name')}={c.get('value', '')}"
                for c in req["cookies"]
                if isinstance(c, dict) and c.get("name")
            )
            if ck_str:
                req_hdrs["Cookie"] = ck_str

        post_data = req.get("postData") or {}
        req_body = str(post_data.get("text") or "")
        if not req_body and isinstance(post_data.get("params"), list):
            req_body = urlencode([
                (str(p.get("name", "")), str(p.get("value", "")))
                for p in post_data["params"]
                if isinstance(p, dict) and p.get("name")
            ])

        resp_hdrs = _join_headers([
            (str(h.get("name", "")), str(h.get("value", "")))
            for h in (resp.get("headers") or [])
            if isinstance(h, dict)
        ])
        content = resp.get("content") or {}
        resp_body = str(content.get("text") or "")
        if content.get("encoding") == "base64" and resp_body:
            try:
                resp_body = base64.b64decode(resp_body).decode("utf-8", errors="replace")
            except Exception:
                resp_body = ""

        records.append(_record_from_parts(
            user=user,
            method=str(req.get("method") or "GET"),
            url=url,
            req_headers=req_hdrs,
            req_body=req_body,
            status=int(resp.get("status") or 0),
            resp_headers=resp_hdrs,
            resp_body=resp_body,
            raw_ref=abs_path,
            timestamp=_parse_iso_ts(entry.get("startedDateTime")),
        ))
    return records


def _parse_raw_http_message(raw_bytes: bytes, *, is_request: bool) -> tuple[str, dict[str, str], str, int]:
    """Parse raw HTTP/1.x request or response bytes into `(first_line, headers, body, status)`."""
    sep = b"\r\n\r\n" if b"\r\n\r\n" in raw_bytes else (b"\n\n" if b"\n\n" in raw_bytes else None)
    if sep is not None:
        head_b, body_b = raw_bytes.split(sep, 1)
    else:
        head_b, body_b = raw_bytes, b""
    head_txt = head_b.decode("iso-8859-1", errors="replace")
    lines = [ln for ln in head_txt.splitlines()]
    first = lines[0].strip() if lines else ""
    pairs: list[tuple[str, str]] = []
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            pairs.append((k.strip(), v.strip()))
    hdrs = _join_headers(pairs)
    status = 0
    if not is_request and first:
        parts = first.split()
        if len(parts) >= 2 and parts[1].isdigit():
            status = int(parts[1])
    body = body_b.decode("utf-8", errors="replace")
    return first, hdrs, body, status


def parse_burp_xml(path: str, user: str = "A") -> list[FlowRecord]:
    """Parse Burp Suite HTTP history XML export (`<items><item>...`) into FlowRecords."""
    with open(path, encoding="utf-8", errors="replace") as fh:
        xml_txt = fh.read()
    # Guard against external DTD / entity declarations in untrusted XML exports
    xml_clean = re.sub(r"<!DOCTYPE[^>]*>", "", xml_txt, count=1, flags=re.I)
    root = ET.fromstring(xml_clean)
    records: list[FlowRecord] = []
    abs_path = os.path.abspath(path)

    for item in root.findall(".//item"):
        url = (item.findtext("url") or "").strip()
        method = (item.findtext("method") or "GET").strip().upper()
        status = int((item.findtext("status") or "0").strip() or 0)
        if not url:
            host = (item.findtext("host") or "").strip()
            port = (item.findtext("port") or "").strip()
            proto = (item.findtext("protocol") or "https").strip()
            ipath = (item.findtext("path") or "/").strip()
            if host:
                port_part = f":{port}" if port and port not in ("80", "443") else ""
                url = f"{proto}://{host}{port_part}{ipath}"
        if not url.startswith(("http://", "https://")):
            continue

        req_el = item.find("request")
        req_hdrs: dict[str, str] = {}
        req_body = ""
        if req_el is not None and req_el.text:
            is_b64 = (req_el.attrib.get("base64") or "").lower() == "true"
            raw_req = base64.b64decode(req_el.text) if is_b64 else req_el.text.encode("utf-8", errors="replace")
            first_line, req_hdrs, req_body, _ = _parse_raw_http_message(raw_req, is_request=True)
            if first_line and " " in first_line:
                method = first_line.split(" ", 1)[0].strip().upper() or method

        resp_el = item.find("response")
        resp_hdrs: dict[str, str] = {}
        resp_body = ""
        if resp_el is not None and resp_el.text:
            is_b64 = (resp_el.attrib.get("base64") or "").lower() == "true"
            raw_resp = base64.b64decode(resp_el.text) if is_b64 else resp_el.text.encode("utf-8", errors="replace")
            _, resp_hdrs, resp_body, parsed_st = _parse_raw_http_message(raw_resp, is_request=False)
            if parsed_st:
                status = parsed_st

        records.append(_record_from_parts(
            user=user,
            method=method,
            url=url,
            req_headers=req_hdrs,
            req_body=req_body,
            status=status,
            resp_headers=resp_hdrs,
            resp_body=resp_body,
            raw_ref=abs_path,
            timestamp=time.time(),
        ))
    return records


def _postman_url(raw_url: Any, variables: dict[str, str]) -> str:
    if isinstance(raw_url, str):
        return _subst_vars(raw_url.strip(), variables)
    if not isinstance(raw_url, dict):
        return ""
    raw = str(raw_url.get("raw") or "").strip()
    if raw:
        return _subst_vars(raw, variables)
    proto = _subst_vars(str(raw_url.get("protocol") or "https"), variables)
    host_parts = raw_url.get("host") or []
    host = ".".join(_subst_vars(str(p), variables) for p in host_parts) if isinstance(host_parts, list) else _subst_vars(str(host_parts), variables)
    path_parts = raw_url.get("path") or []
    path = "/" + "/".join(_subst_vars(str(p).lstrip("/"), variables) for p in path_parts) if isinstance(path_parts, list) else _subst_vars(str(path_parts), variables)
    port = str(raw_url.get("port") or "").strip()
    port_part = f":{port}" if port else ""
    q_pairs = []
    for q in raw_url.get("query") or []:
        if isinstance(q, dict) and not q.get("disabled"):
            q_pairs.append((_subst_vars(str(q.get("key") or ""), variables), _subst_vars(str(q.get("value") or ""), variables)))
    query = urlencode(q_pairs)
    return urlunparse((proto, f"{host}{port_part}", path, "", query, ""))


def _apply_postman_auth(auth: Any, req_hdrs: dict[str, str], url: str, variables: dict[str, str]) -> tuple[dict[str, str], str]:
    if not isinstance(auth, dict):
        return req_hdrs, url
    atype = str(auth.get("type") or "").lower()
    entries = auth.get(atype) or []
    kv: dict[str, str] = {}
    if isinstance(entries, list):
        for e in entries:
            if isinstance(e, dict) and e.get("key"):
                kv[str(e["key"])] = _subst_vars(str(e.get("value") or ""), variables)
    if atype == "bearer" and kv.get("token") and "Authorization" not in req_hdrs:
        req_hdrs["Authorization"] = f"Bearer {kv['token']}"
    elif atype == "apikey" and kv.get("key") and kv.get("value"):
        if kv.get("in", "header") == "query":
            p = urlparse(url)
            qs = parse_qsl(p.query, keep_blank_values=True)
            qs.append((kv["key"], kv["value"]))
            url = urlunparse(p._replace(query=urlencode(qs)))
        else:
            req_hdrs[kv["key"]] = kv["value"]
    elif atype == "basic" and kv.get("username") is not None:
        raw_creds = f"{kv.get('username', '')}:{kv.get('password', '')}".encode("utf-8")
        req_hdrs.setdefault("Authorization", "Basic " + base64.b64encode(raw_creds).decode("ascii"))
    return req_hdrs, url


def parse_postman(path: str, user: str = "A", *, variables: dict[str, str] | None = None) -> list[FlowRecord]:
    """Parse Postman Collection v2.0 / v2.1 JSON into FlowRecords."""
    with open(path, encoding="utf-8", errors="replace") as fh:
        data = json.load(fh)
    var_map: dict[str, str] = {}
    for v in (data or {}).get("variable") or []:
        if isinstance(v, dict) and v.get("key"):
            var_map[str(v["key"])] = str(v.get("value") or "")
    if variables:
        var_map.update({str(k): str(v) for k, v in variables.items()})
    col_auth = (data or {}).get("auth")

    records: list[FlowRecord] = []
    abs_path = os.path.abspath(path)

    def _walk(items: list[Any]) -> None:
        for item in items or []:
            if not isinstance(item, dict):
                continue
            if isinstance(item.get("item"), list):
                _walk(item["item"])
                continue
            req = item.get("request")
            if not isinstance(req, dict):
                continue
            method = str(req.get("method") or "GET").upper()
            url = _postman_url(req.get("url"), var_map)
            if not url.startswith(("http://", "https://")):
                continue

            req_hdrs = _join_headers([
                (str(h.get("key", "")), _subst_vars(str(h.get("value", "")), var_map))
                for h in (req.get("header") or [])
                if isinstance(h, dict) and not h.get("disabled") and h.get("key")
            ])
            req_hdrs, url = _apply_postman_auth(req.get("auth") or col_auth, req_hdrs, url, var_map)

            body_spec = req.get("body") or {}
            req_body = ""
            if isinstance(body_spec, dict):
                mode = str(body_spec.get("mode") or "")
                if mode == "raw":
                    req_body = _subst_vars(str(body_spec.get("raw") or ""), var_map)
                elif mode == "urlencoded":
                    req_body = urlencode([
                        (str(p.get("key", "")), _subst_vars(str(p.get("value", "")), var_map))
                        for p in (body_spec.get("urlencoded") or [])
                        if isinstance(p, dict) and not p.get("disabled") and p.get("key")
                    ])
                    req_hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
                elif mode == "formdata":
                    parts = [
                        (str(p.get("key", "")), _subst_vars(str(p.get("value", "")), var_map))
                        for p in (body_spec.get("formdata") or [])
                        if isinstance(p, dict) and not p.get("disabled") and p.get("key")
                    ]
                    req_body = urlencode(parts)

            status = 200
            resp_hdrs: dict[str, str] = {}
            resp_body = ""
            saved_resps = item.get("response") or []
            if isinstance(saved_resps, list) and saved_resps and isinstance(saved_resps[0], dict):
                sr = saved_resps[0]
                status = int(sr.get("code") or 200)
                resp_hdrs = _join_headers([
                    (str(h.get("key", "")), str(h.get("value", "")))
                    for h in (sr.get("header") or [])
                    if isinstance(h, dict) and h.get("key")
                ])
                resp_body = str(sr.get("body") or "")

            records.append(_record_from_parts(
                user=user,
                method=method,
                url=url,
                req_headers=req_hdrs,
                req_body=req_body,
                status=status,
                resp_headers=resp_hdrs,
                resp_body=resp_body,
                raw_ref=abs_path,
                timestamp=time.time(),
            ))

    _walk((data or {}).get("item") or [])
    return records


def import_flows(
    archive_path: str,
    run_dir: str,
    user: str = "A",
    *,
    fmt: str = "auto",
    scope: Any = None,
    variables: dict[str, str] | None = None,
    append: bool = True,
) -> dict[str, Any]:
    """Parse HAR, Burp XML, or Postman archive and persist into `<run_dir>/flows_<user>.jsonl`."""
    resolved_fmt = detect_format(archive_path) if fmt == "auto" else fmt.lower()
    if resolved_fmt == "har":
        parsed = parse_har(archive_path, user=user)
    elif resolved_fmt == "burp":
        parsed = parse_burp_xml(archive_path, user=user)
    elif resolved_fmt == "postman":
        parsed = parse_postman(archive_path, user=user, variables=variables)
    else:
        raise ValueError(f"Unsupported import format: {resolved_fmt}")

    kept: list[FlowRecord] = []
    skipped = 0
    for fr in parsed:
        if scope is not None:
            try:
                if not scope.allowed(fr.url):
                    skipped += 1
                    continue
            except Exception:
                skipped += 1
                continue
        kept.append(fr)

    os.makedirs(run_dir, exist_ok=True)
    flows_path = os.path.join(run_dir, f"flows_{user}.jsonl")
    index_path = os.path.join(run_dir, f"index_{user}.jsonl")
    mode = "a" if append else "w"
    with open(flows_path, mode, encoding="utf-8") as ff, open(index_path, mode, encoding="utf-8") as ix:
        for fr in kept:
            ff.write(json.dumps(fr.to_dict()) + "\n")
            reqh_low = {k.lower(): v for k, v in (fr.req_headers or {}).items()}
            resph_low = {k.lower(): v for k, v in (fr.resp_headers or {}).items()}
            idx_row = {
                "user": user,
                "method": fr.method,
                "url": fr.url,
                "host": fr.host,
                "path": fr.path,
                "status": fr.status,
                "req_ct": reqh_low.get("content-type", ""),
                "resp_ct": resph_low.get("content-type", ""),
                "has_auth": bool(reqh_low.get("authorization")),
                "set_cookie": bool(resph_low.get("set-cookie")),
            }
            ix.write(json.dumps(idx_row) + "\n")

    return {
        "format": resolved_fmt,
        "user": user,
        "imported": len(kept),
        "skipped_out_of_scope": skipped,
        "run_dir": os.path.abspath(run_dir),
        "flows_path": os.path.abspath(flows_path),
    }

