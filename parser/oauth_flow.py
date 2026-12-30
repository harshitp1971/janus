"""Extract OAuth/OIDC parameters from captured flows."""
from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import parse_qs, urlparse

from capture.flow_store import FlowStore


def decode_jwt(token: str) -> Optional[dict]:
    try:
        parts = token.split(".")
        if len(parts) < 2:
            return None
        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except Exception:
        return None


def jwt_header(token: str) -> Optional[dict]:
    try:
        h = token.split(".")[0] + "=" * (-len(token.split(".")[0]) % 4)
        return json.loads(base64.urlsafe_b64decode(h))
    except Exception:
        return None


def _q(url: str, key: str) -> Optional[str]:
    vals = parse_qs(urlparse(url).query).get(key)
    return vals[0] if vals else None


_JWT_RE = re.compile(r"(eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*)")


def _hdr(headers: dict[str, str], name: str) -> Optional[str]:
    nl = name.lower()
    for k, v in (headers or {}).items():
        if k.lower() == nl:
            return v
    return None


@dataclass
class OAuthFlow:
    authorize_url: Optional[str] = None
    token_url: Optional[str] = None
    userinfo_url: Optional[str] = None
    client_id: Optional[str] = None
    redirect_uri: Optional[str] = None
    scope: Optional[str] = None
    state: Optional[str] = None
    nonce: Optional[str] = None
    code: Optional[str] = None
    response_type: Optional[str] = None
    code_challenge: Optional[str] = None          # PKCE
    code_challenge_method: Optional[str] = None
    response_mode: Optional[str] = None
    request_jwt: Optional[str] = None             # JAR (RFC 9101)
    request_uri: Optional[str] = None             # PAR (RFC 9126) / JAR
    par_url: Optional[str] = None
    device_auth_url: Optional[str] = None         # Device Grant (RFC 8628)
    discovery_url: Optional[str] = None
    refresh_token: Optional[str] = None
    access_token: Optional[str] = None
    id_token: Optional[str] = None
    id_token_header: dict = field(default_factory=dict)
    id_token_claims: dict = field(default_factory=dict)
    issuer: Optional[str] = None
    dpop_proofs: list[str] = field(default_factory=list)
    bearer_jwts: list[dict[str, Any]] = field(default_factory=list)
    all_authorize_urls: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        return d


def _record_jwt(flow: OAuthFlow, token: str, url: str, source: str,
                seen_tokens: set[str]) -> None:
    if not token or token in seen_tokens:
        return
    hdr = jwt_header(token)
    claims = decode_jwt(token)
    if hdr is None or claims is None:
        return
    seen_tokens.add(token)
    flow.bearer_jwts.append({
        "token": token,
        "header": hdr,
        "claims": claims,
        "url": url,
        "source": source,
    })


def parse(store: FlowStore, user: Optional[str] = None) -> OAuthFlow:
    flow = OAuthFlow()
    seen_jwts: set[str] = set()
    for fr in store.iter_flows(user):
        url = fr.url
        low = url.lower()

        if "authorize" in low:
            if url not in flow.all_authorize_urls:
                flow.all_authorize_urls.append(url)
            if flow.authorize_url is None:
                flow.authorize_url = url
                flow.client_id = _q(url, "client_id")
                flow.redirect_uri = _q(url, "redirect_uri")
                flow.scope = _q(url, "scope")
                flow.state = _q(url, "state")
                flow.nonce = _q(url, "nonce")
                flow.response_type = _q(url, "response_type")
                flow.code_challenge = _q(url, "code_challenge")
                flow.code_challenge_method = _q(url, "code_challenge_method")
                flow.response_mode = _q(url, "response_mode")
                flow.request_jwt = _q(url, "request")
                flow.request_uri = _q(url, "request_uri")

        if "/par" in low or "pushed" in low:
            if flow.par_url is None:
                flow.par_url = url
            if fr.resp_body:
                try:
                    pb = json.loads(fr.resp_body)
                    if pb.get("request_uri") and not flow.request_uri:
                        flow.request_uri = pb.get("request_uri")
                except Exception:
                    pass

        if "device_authorization" in low or "/device/code" in low:
            if flow.device_auth_url is None:
                flow.device_auth_url = url

        if ".well-known/openid-configuration" in low or ".well-known/oauth-authorization-server" in low:
            if flow.discovery_url is None:
                flow.discovery_url = url

        if "/token" in low and (fr.method == "POST" or "access_token" in (fr.resp_body or "")):
            flow.token_url = url
            body = fr.resp_body or ""
            try:
                tok = json.loads(body)
                flow.access_token = tok.get("access_token") or flow.access_token
                flow.id_token = tok.get("id_token") or flow.id_token
                flow.refresh_token = tok.get("refresh_token") or flow.refresh_token
                if flow.id_token:
                    flow.id_token_header = jwt_header(flow.id_token) or {}
                    flow.id_token_claims = decode_jwt(flow.id_token) or {}
                    flow.issuer = flow.id_token_claims.get("iss")
            except Exception:
                pass
            # code / refresh_token may be in request body
            m = re.search(r"code=([^&]+)", fr.req_body or "")
            if m:
                flow.code = m.group(1)
            rm = re.search(r"refresh_token=([^&]+)", fr.req_body or "")
            if rm and not flow.refresh_token:
                flow.refresh_token = rm.group(1)

        if "userinfo" in low and flow.userinfo_url is None:
            flow.userinfo_url = url

        # DPoP proof header (RFC 9449)
        dpop = _hdr(fr.req_headers, "DPoP")
        if dpop and dpop not in flow.dpop_proofs:
            flow.dpop_proofs.append(dpop)

        # Bearer JWTs + Cookie JWTs across all flows
        auth = _hdr(fr.req_headers, "Authorization")
        if auth and auth.lower().startswith("bearer "):
            _record_jwt(flow, auth.split(" ", 1)[1].strip(), url, "authorization_header", seen_jwts)
        ck = _hdr(fr.req_headers, "Cookie")
        if ck:
            for pair in ck.split(";"):
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    if _JWT_RE.fullmatch(v.strip()):
                        _record_jwt(flow, v.strip(), url, f"cookie:{k.strip()}", seen_jwts)
        if flow.access_token and _JWT_RE.fullmatch(flow.access_token):
            _record_jwt(flow, flow.access_token, url, "token_response", seen_jwts)

    return flow
