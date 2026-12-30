"""Discovery and parsing for OpenAPI/Swagger, OIDC/JWKS, assetlinks, AASA, robots.txt, and sitemaps.

Supports passive parsing from captured FlowRecords as well as bounded,
soft-404-filtered active discovery against well-known metadata paths via SafeClient.
"""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urljoin, urlparse

from core.config import RunContext
from core.http import SafeClient
from core.models import FlowRecord

_WELL_KNOWN_PATHS: tuple[str, ...] = (
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server",
    "/.well-known/jwks.json",
    "/.well-known/security.txt",
    "/.well-known/assetlinks.json",
    "/.well-known/apple-app-site-association",
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/v2/api-docs",
    "/swagger/v1/swagger.json",
    "/api/openapi.json",
)
_SITEMAP_LOC_RE = re.compile(r"(?i)<loc>\s*([^<\s]+)\s*</loc>")
_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})


def _looks_soft_404(resp, soft404_sig: tuple[int, int, str] | None) -> bool:
    if resp is None:
        return True
    if resp.status_code in (0, 404, 410):
        return True
    if soft404_sig is None:
        return False
    s_code, s_len, s_head = soft404_sig
    txt = resp.text or ""
    if resp.status_code == s_code and abs(len(txt) - s_len) <= 40 and txt[:120] == s_head:
        return True
    return False


def _soft_404_probe(client: SafeClient, base_url: str) -> tuple[int, int, str] | None:
    probe_url = base_url.rstrip("/") + "/ar7k9z_nonexistent_spec_probe_404"
    try:
        r = client.get(probe_url, reason="recon:soft404_baseline")
    except Exception:
        return None
    if r is None or r.status_code in (404, 410):
        return None
    txt = r.text or ""
    return (r.status_code, len(txt), txt[:120])


def parse_robots_txt(text: str, base_url: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Extract path routes (`Allow`/`Disallow`) and `Sitemap:` URLs from robots.txt."""
    routes: list[dict[str, Any]] = []
    sitemaps: list[str] = []
    seen: set[str] = set()
    for raw_line in (text or "").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        directive, val = [x.strip() for x in line.split(":", 1)]
        low_dir = directive.lower()
        if low_dir in ("disallow", "allow"):
            if not val or val == "/":
                continue
            clean_path = val.split("*", 1)[0].rstrip("$")
            if not clean_path.startswith("/"):
                clean_path = "/" + clean_path
            full = urljoin(base_url.rstrip("/") + "/", clean_path.lstrip("/"))
            if full not in seen:
                seen.add(full)
                routes.append({
                    "method": "GET",
                    "url": full,
                    "source": "robots",
                    "tags": ["robots_disallow"] if low_dir == "disallow" else [],
                })
        elif low_dir == "sitemap" and val.startswith(("http://", "https://")):
            sitemaps.append(val)
    return routes, sitemaps


def parse_sitemap_xml(xml_text: str) -> list[dict[str, Any]]:
    """Extract `<loc>` URLs from sitemap XML."""
    routes: list[dict[str, Any]] = []
    seen: set[str] = set()
    for m in _SITEMAP_LOC_RE.finditer(xml_text or ""):
        u = m.group(1).strip()
        if u.startswith(("http://", "https://")) and u not in seen:
            seen.add(u)
            routes.append({"method": "GET", "url": u, "source": "sitemap"})
    return routes


def _resolve_openapi_schema_props(spec: dict[str, Any], schema: Any, depth: int = 0) -> list[str]:
    if not isinstance(schema, dict) or depth > 3:
        return []
    if "$ref" in schema and isinstance(schema["$ref"], str):
        ref = schema["$ref"]
        if ref.startswith("#/"):
            node: Any = spec
            for part in ref[2:].split("/"):
                if isinstance(node, dict):
                    node = node.get(part)
                else:
                    node = None
                    break
            if isinstance(node, dict):
                schema = node
    found: list[str] = []
    props = schema.get("properties")
    if isinstance(props, dict):
        found.extend(str(k) for k in list(props.keys())[:25])
    if isinstance(schema.get("items"), dict):
        found.extend(_resolve_openapi_schema_props(spec, schema["items"], depth + 1))
    for comb in ("allOf", "oneOf", "anyOf"):
        if isinstance(schema.get(comb), list):
            for sub in schema[comb][:4]:
                found.extend(_resolve_openapi_schema_props(spec, sub, depth + 1))
    return sorted(set(found))


def parse_openapi_spec(spec: dict[str, Any], base_url: str) -> list[dict[str, Any]]:
    """Extract endpoints, HTTP methods, query/body params, and auth metadata from OpenAPI/Swagger JSON."""
    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
        return []

    root = base_url.rstrip("/")
    servers = spec.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        srv_url = servers[0].get("url", "")
        if isinstance(srv_url, str) and srv_url.startswith("/"):
            root = root + srv_url.rstrip("/")
    elif isinstance(spec.get("basePath"), str) and spec["basePath"].startswith("/"):
        root = root + spec["basePath"].rstrip("/")

    global_sec = bool(spec.get("security"))
    routes: list[dict[str, Any]] = []
    for raw_path, path_item in spec.get("paths", {}).items():
        if not isinstance(path_item, dict) or not isinstance(raw_path, str):
            continue
        path_params = path_item.get("parameters") or []
        for method_key, op in path_item.items():
            m_up = str(method_key).upper()
            if m_up not in _HTTP_METHODS or not isinstance(op, dict):
                continue

            query_params: list[str] = []
            body_params: list[str] = []
            all_params = list(path_params) + list(op.get("parameters") or [])
            for prm in all_params:
                if not isinstance(prm, dict):
                    continue
                pname = str(prm.get("name") or "").strip()
                pin = str(prm.get("in") or "").lower()
                if not pname:
                    continue
                if pin == "query":
                    query_params.append(pname)
                elif pin in ("formdata", "body"):
                    if pin == "body" and isinstance(prm.get("schema"), dict):
                        body_params.extend(_resolve_openapi_schema_props(spec, prm["schema"]))
                    else:
                        body_params.append(pname)

            rb = op.get("requestBody")
            if isinstance(rb, dict) and isinstance(rb.get("content"), dict):
                for _mt, mobj in rb["content"].items():
                    if isinstance(mobj, dict) and isinstance(mobj.get("schema"), dict):
                        body_params.extend(_resolve_openapi_schema_props(spec, mobj["schema"]))

            auth_req = bool(op.get("security")) if "security" in op else global_sec
            full_url = root + (raw_path if raw_path.startswith("/") else "/" + raw_path)
            routes.append({
                "method": m_up,
                "url": full_url,
                "source": "openapi",
                "query_params": sorted(set(query_params)),
                "body_params": sorted(set(body_params)),
                "auth_required": auth_req,
            })
    return routes


def parse_oidc_metadata(meta: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract OAuth2 / OIDC endpoint URLs from discovery JSON."""
    if not isinstance(meta, dict):
        return []
    routes: list[dict[str, Any]] = []
    for key, method in (
        ("authorization_endpoint", "GET"),
        ("token_endpoint", "POST"),
        ("userinfo_endpoint", "GET"),
        ("jwks_uri", "GET"),
        ("registration_endpoint", "POST"),
        ("pushed_authorization_request_endpoint", "POST"),
        ("introspection_endpoint", "POST"),
        ("revocation_endpoint", "POST"),
        ("device_authorization_endpoint", "POST"),
        ("end_session_endpoint", "GET"),
    ):
        u = meta.get(key)
        if isinstance(u, str) and u.startswith(("http://", "https://")):
            routes.append({
                "method": method,
                "url": u,
                "source": "wellknown",
                "tags": ["oauth"],
            })
    return routes


def _parse_spec_payload(url: str, body: str, content_type: str, base_url: str) -> tuple[list[dict[str, Any]], dict[str, Any], list[str]]:
    """Dispatch captured or live metadata text into parsed endpoints & spec descriptors."""
    path = urlparse(url).path.lower()
    routes: list[dict[str, Any]] = []
    specs_found: dict[str, Any] = {}
    extra_sitemaps: list[str] = []

    if path.endswith("/robots.txt") or path == "/robots.txt":
        if "disallow:" in body.lower() or "allow:" in body.lower() or "user-agent:" in body.lower():
            r_routes, sitemaps = parse_robots_txt(body, base_url)
            routes.extend(r_routes)
            extra_sitemaps.extend(sitemaps)
            specs_found["robots_txt"] = url
    elif path.endswith("/security.txt"):
        if "contact:" in body.lower() or "policy:" in body.lower():
            specs_found["security_txt"] = url
    elif path.endswith(".xml") and "<urlset" in body.lower():
        routes.extend(parse_sitemap_xml(body))
        specs_found["sitemap_xml"] = url
    elif "json" in content_type.lower() or body.lstrip().startswith(("{", "[")):
        try:
            data = json.loads(body)
        except Exception:
            data = None
        if isinstance(data, list) and "assetlinks.json" in path:
            pkgs = [
                d.get("target", {}).get("package_name")
                for d in data if isinstance(d, dict) and isinstance(d.get("target"), dict)
            ]
            pkgs = [p for p in pkgs if p]
            if pkgs:
                specs_found["assetlinks"] = {"url": url, "packages": pkgs[:10]}
        elif isinstance(data, dict):
            if "paths" in data and ("openapi" in data or "swagger" in data):
                o_routes = parse_openapi_spec(data, base_url)
                routes.extend(o_routes)
                specs_found["openapi"] = {"url": url, "routes": len(o_routes), "version": data.get("openapi") or data.get("swagger")}
            elif any(k in data for k in ("authorization_endpoint", "token_endpoint", "jwks_uri")):
                oidc_routes = parse_oidc_metadata(data)
                routes.extend(oidc_routes)
                specs_found["oidc_discovery"] = {
                    "url": url,
                    "issuer": data.get("issuer", ""),
                    "grant_types": data.get("grant_types_supported", []),
                    "response_types": data.get("response_types_supported", []),
                }
            elif isinstance(data.get("keys"), list) and "jwks" in path:
                algs = sorted({str(k.get("alg") or k.get("kty") or "") for k in data["keys"] if isinstance(k, dict)})
                specs_found["jwks"] = {"url": url, "key_count": len(data["keys"]), "kty_algs": [a for a in algs if a]}
            elif isinstance(data.get("applinks"), dict) and "apple-app-site-association" in path:
                details = data["applinks"].get("details") or []
                app_paths: list[str] = []
                for det in details:
                    if isinstance(det, dict):
                        for dp in det.get("paths") or []:
                            clean_p = str(dp).replace("*", "").strip()
                            if clean_p.startswith("/") and len(clean_p) > 1:
                                app_paths.append(clean_p)
                                routes.append({
                                    "method": "GET",
                                    "url": urljoin(base_url.rstrip("/") + "/", clean_p.lstrip("/")),
                                    "source": "wellknown",
                                    "tags": ["mobile_deeplink", "oauth"],
                                })
                specs_found["apple_aasa"] = {"url": url, "paths": app_paths[:20]}
    return routes, specs_found, extra_sitemaps


def discover_from_flows(flows: list[FlowRecord], base_url: str = "") -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Passively parse any robots.txt, sitemaps, OpenAPI, JWKS, assetlinks, or OIDC docs already in FlowStore."""
    routes: list[dict[str, Any]] = []
    specs: dict[str, Any] = {}
    for fr in flows:
        if fr.status != 200 or not fr.resp_body:
            continue
        root = base_url or f"{urlparse(fr.url).scheme}://{urlparse(fr.url).netloc}"
        ct = ((fr.resp_headers or {}).get("content-type") or (fr.resp_headers or {}).get("Content-Type") or "")
        r, s, _ = _parse_spec_payload(fr.url, fr.resp_body, ct, root)
        routes.extend(r)
        specs.update(s)
    return routes, specs


def discover_live(ctx: RunContext, base_url: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Actively probe bounded well-known, OpenAPI, JWKS, assetlinks, robots, and sitemap URLs via SafeClient."""
    if not base_url or not ctx.scope.allowed(base_url):
        return [], {}
    routes: list[dict[str, Any]] = []
    specs: dict[str, Any] = {}
    client = SafeClient(ctx)
    sitemaps_to_fetch: list[str] = []

    try:
        soft404 = _soft_404_probe(client, base_url)
        root = base_url.rstrip("/")
        for suffix in _WELL_KNOWN_PATHS:
            target = root + suffix
            try:
                r = client.get(target, reason=f"recon:spec:{suffix}")
            except Exception:
                continue
            if _looks_soft_404(r, soft404) or r.status_code != 200:
                continue
            ct = r.headers.get("content-type", "")
            found_routes, found_specs, sitemaps = _parse_spec_payload(target, r.text or "", ct, root)
            routes.extend(found_routes)
            specs.update(found_specs)
            for sm in sitemaps:
                if ctx.scope.allowed(urlparse(sm).hostname or ""):
                    sitemaps_to_fetch.append(sm)

        for sm_url in sitemaps_to_fetch[:3]:
            try:
                rs = client.get(sm_url, reason="recon:sitemap")
            except Exception:
                continue
            if rs is not None and rs.status_code == 200 and "<loc>" in (rs.text or "").lower():
                routes.extend(parse_sitemap_xml(rs.text or ""))
                specs.setdefault("sitemap_xml", sm_url)
    finally:
        client.close()

    return routes, specs
