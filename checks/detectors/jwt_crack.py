"""JWT weak-secret verification (passive — zero target requests).

Supports HS256, HS384, and HS512 across OIDC id_token, Bearer JWTs,
Cookie-delivered JWTs, URL query JWTs, and JSON body JWT strings, plus
target/issuer-derived secret variations.
"""
from __future__ import annotations

import base64
from functools import lru_cache
import hashlib
import hmac
import json
import os
from urllib.parse import parse_qsl, urlparse

from checks.base import CheckInput
from checks.common import build_evidence, collect_flows, flatten_json_strings, hdr_map, make_finding, parse_cookie_pairs
from core.models import Confidence, Severity

_BUILTIN = [
    "", "secret", "password", "changeme", "changethis", "changeit", "key", "jwt", "admin", "test",
    "your-256-bit-secret", "your_jwt_secret", "your-secret-key", "your-secret-string",
    "supersecret", "super_secret", "super-secret-key", "s3cr3t", "secretkey", "secret-key",
    "mysecret", "my_secret_key", "my_jwt_secret", "secret_key", "secret_token", "jwt_secret_key",
    "token", "private", "default", "qwerty", "123456", "1234567890", "secret123",
    "jwtsecret", "jwt-secret", "jwt-secret-key", "signingkey", "signing-secret",
    "0000", "none", "null", "shhhhh", "secret1", "password123", "passw0rd", "topsecret",
    "development", "dev-secret", "dev_secret_key", "flask-secret", "django-insecure",
    "rails_secret", "laravel_secret", "nestjs_secret", "auth-secret", "hasura-secret",
    "supabase-jwt-secret", "super-secret-jwt-token-with-at-least-32-characters-long",
    "keyboardcat", "letmein", "masterkey", "app-secret",
]

_ALG_HASH = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}


@lru_cache(maxsize=1)
def _load_wordlist_cached() -> tuple[tuple[str, ...], frozenset[str]]:
    path = os.path.join("config", "payloads", "jwt_secrets.txt")
    words: list[str] = list(_BUILTIN)
    seen: set[str] = set(_BUILTIN)
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                w = line.strip()
                if w and not w.startswith("#") and w not in seen:
                    seen.add(w)
                    words.append(w)
    except Exception:
        pass
    return tuple(words), frozenset(seen)


def _wordlist() -> list[str]:
    words, _ = _load_wordlist_cached()
    return list(words)


def _verify_hmac(token: str, secret: str, alg: str) -> bool:
    hfn = _ALG_HASH.get(alg.upper())
    if not hfn:
        return False
    try:
        signing_input, sig = token.rsplit(".", 1)
        target_digest = base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4))
        digest = hmac.new(secret.encode("utf-8"), signing_input.encode("utf-8"), hfn).digest()
        return hmac.compare_digest(digest, target_digest)
    except Exception:
        return False


def _crack_hmac_token(token: str, alg: str, search_space: tuple[str, ...] | list[str], extra: list[str]) -> str | None:
    hfn = _ALG_HASH.get(alg.upper())
    if not hfn:
        return None
    try:
        signing_input, sig = token.rsplit(".", 1)
        signing_bytes = signing_input.encode("utf-8")
        target_digest = base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4))
    except Exception:
        return None
    for secret in search_space:
        try:
            digest = hmac.new(secret.encode("utf-8"), signing_bytes, hfn).digest()
            if hmac.compare_digest(digest, target_digest):
                return secret
        except Exception:
            continue
    for secret in extra:
        try:
            digest = hmac.new(secret.encode("utf-8"), signing_bytes, hfn).digest()
            if hmac.compare_digest(digest, target_digest):
                return secret
        except Exception:
            continue
    return None


def _decode_header_claims(tok: str) -> tuple[str, dict]:
    if not tok or tok.count(".") != 2:
        return "", {}
    try:
        h_b64, p_b64, _ = tok.split(".", 2)
        hdr = json.loads(base64.urlsafe_b64decode(h_b64 + "=" * (-len(h_b64) % 4)))
        claims = json.loads(base64.urlsafe_b64decode(p_b64 + "=" * (-len(p_b64) % 4)))
        return str((hdr or {}).get("alg") or ""), claims if isinstance(claims, dict) else {}
    except Exception:
        return "", {}


def _target_derived_secrets(ci: CheckInput, claims: dict) -> list[str]:
    """Generate plausible target/issuer/client-derived HMAC secret guesses."""
    seeds: list[str] = []
    host = (urlparse(getattr(ci, "base_url", "") or "").hostname or "").lower()
    if host and host not in ("127.0.0.1", "localhost"):
        stem = host.split(".")[0]
        seeds.extend([host, stem])
    for src_val in (claims.get("iss"), claims.get("aud"), getattr(ci.oauth_a, "client_id", "")):
        if isinstance(src_val, str) and src_val.strip():
            raw = src_val.strip()
            p = urlparse(raw)
            val = (p.hostname or raw).lower()
            seeds.append(val)
            for lbl in val.split("."):
                if len(lbl) >= 3 and lbl not in ("com", "org", "net", "io", "dev", "app", "example", "local", "www", "auth", "api", "portal"):
                    seeds.append(lbl)
    out: list[str] = []
    for s in seeds:
        if len(s) < 2:
            continue
        for cand in (s, f"{s}secret", f"{s}-secret", f"{s}_secret", f"{s}123", f"{s}-jwt"):
            if cand not in out:
                out.append(cand)
    return out[:24]


def run(ci: CheckInput) -> list:
    f = ci.oauth_a
    candidates: list[tuple[str, str, str, dict]] = []
    if f.id_token:
        candidates.append((f.id_token, (f.id_token_header or {}).get("alg", ""), "id_token", f.id_token_claims or {}))
    for item in getattr(f, "bearer_jwts", []) or []:
        src_url = item.get("url") or ""
        src_kind = item.get("source") or "bearer"
        src = f"{src_kind}@{src_url}" if (src_url and src_kind and src_kind not in src_url) else (src_url or src_kind)
        candidates.append((
            item.get("token", ""),
            (item.get("header") or {}).get("alg", ""),
            src,
            item.get("claims") or {},
        ))

    # Extract Cookie, Query param, and JSON-body JWTs from captured flows too
    for fr in collect_flows(ci, include_b=True):
        rh = hdr_map(fr.req_headers)
        if rh.get("cookie"):
            for ck, cv in parse_cookie_pairs(rh["cookie"]):
                if cv.count(".") == 2 and cv.startswith("eyJ"):
                    alg, cls = _decode_header_claims(cv)
                    candidates.append((cv, alg, f"cookie:{ck}@{fr.path}", cls))
        p = urlparse(fr.url or "")
        for qk, qv in parse_qsl(p.query, keep_blank_values=True):
            if qv.count(".") == 2 and qv.startswith("eyJ"):
                alg, cls = _decode_header_claims(qv)
                candidates.append((qv, alg, f"query:{qk}@{fr.path}", cls))
        for body_txt in (fr.req_body, fr.resp_body):
            if body_txt and "eyJ" in body_txt and "{" in body_txt:
                try:
                    parsed = json.loads(body_txt)
                    for k, val in flatten_json_strings(parsed):
                        if val.count(".") == 2 and val.startswith("eyJ"):
                            alg, cls = _decode_header_claims(val)
                            candidates.append((val, alg, f"json:{k}@{fr.path}", cls))
                except Exception:
                    pass

    words, word_set = _load_wordlist_cached()
    out = []
    seen_tokens: set[str] = set()
    for token, alg, src, claims in candidates:
        alg_u = (alg or "").upper()
        if not token or token in seen_tokens or alg_u not in _ALG_HASH:
            continue
        seen_tokens.add(token)
        derived = [d for d in _target_derived_secrets(ci, claims) if d not in word_set]
        secret = _crack_hmac_token(token, alg_u, words, derived)
        if secret is not None:
            secret_label = "<empty-string>" if secret == "" else secret
            ev = build_evidence(
                classification=f"Weak JWT Signing Secret ({alg_u})",
                methodology="passive_hmac_wordlist_and_target_derived_verification",
                target=src,
                remediation="Replace short/guessable HMAC signing secrets with a >=256-bit CSPRNG secret or asymmetric ES256/RS256 key rotation.",
                extra={"secret": secret_label, "alg": alg_u, "source": src},
            )
            out.append(make_finding(
                ci.signature,
                fid=ci.signature.get("id", "jwt_crack"),
                title=f"JWT signed with a weak, guessable {alg_u} secret",
                category="jwt",
                severity=Severity.CRITICAL.value,
                confidence=Confidence.HIGH.value,
                endpoint=src,
                default_ref="RFC 8725 (JWT BCP)",
                evidence=ev,
                poc=f"Offline HMAC verification succeeded using {alg_u} key material on {src}.",
                notes="Weak HMAC secret allows forging arbitrary claims for any user.",
            ))
    return out
