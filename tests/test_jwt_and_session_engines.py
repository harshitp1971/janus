"""Regression tests for upgraded JWT and Session Management security engines."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from types import SimpleNamespace

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from checks.base import CheckInput
from core.models import FlowRecord, Identity
from parser.identity import learn
from parser.oauth_flow import parse as parse_oauth
from tests.conftest import BASE, FakeStore


def _ci(ctx, store, sig=None, identities=None):
    oa = parse_oauth(store, "A")
    ob = parse_oauth(store, "B")
    ids = identities if identities is not None else learn(store)
    return CheckInput(ctx, store, oa, ob, ids, [], sig or {}, BASE)


def _resp(status=200, text="", headers=None):
    return SimpleNamespace(status_code=status, text=text, headers=headers or {})


def _b64(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).rstrip(b"=").decode()


def _b64_bytes(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _b64_int(val: int) -> str:
    length = max(1, (val.bit_length() + 7) // 8)
    return _b64_bytes(val.to_bytes(length, "big"))


def _extract_token(headers: dict[str, str], cookie_name: str = "") -> str:
    h = {k.lower(): v for k, v in (headers or {}).items()}
    if cookie_name:
        for part in h.get("cookie", "").split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                if k == cookie_name:
                    return v
        return ""
    auth = h.get("authorization", "")
    return auth.split(" ", 1)[1].strip() if auth.lower().startswith("bearer ") else ""


def test_jwt_active_rs_to_hs_jwks_confusion_embedded_jwk_cookie_jwt_and_expired_replay(ctx, monkeypatch):
    from checks.detectors import jwt_checks, jwt_crack
    import checks.detectors.jwt_checks as jc

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_nums = priv.public_key().public_numbers()
    spki_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    jwks_json = json.dumps({"keys": [{"kty": "RSA", "use": "sig", "n": _b64_int(pub_nums.n), "e": _b64_int(pub_nums.e)}]})

    def sign_rs256(hdr: dict, claims: dict) -> str:
        si = f"{_b64(hdr)}.{_b64(claims)}"
        sig = priv.sign(si.encode(), padding.PKCS1v15(), hashes.SHA256())
        return f"{si}.{_b64_bytes(sig)}"

    def sign_hs256(hdr: dict, claims: dict, secret: bytes) -> str:
        si = f"{_b64(hdr)}.{_b64(claims)}"
        sig = hmac.new(secret, si.encode(), hashlib.sha256).digest()
        return f"{si}.{_b64_bytes(sig)}"

    rs_tok = sign_rs256({"alg": "RS256", "typ": "JWT"}, {"sub": "alice", "exp": int(time.time()) + 600})
    expired_hs_tok = sign_hs256({"alg": "HS256", "typ": "JWT"}, {"sub": "alice", "exp": int(time.time()) - 3600}, b"changeme")

    class JwtLabClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            if url.endswith("/.well-known/jwks.json"):
                return _resp(200, jwks_json)
            return _resp(404, "not found")

        def request(self, method, url, headers=None, **kw):
            if "/api/rs_conf" in url:
                tok = _extract_token(headers or {})
                try:
                    p0, p1, p2 = tok.split(".")
                    h = json.loads(base64.urlsafe_b64decode(p0 + "=" * (-len(p0) % 4)))
                    if h.get("alg") == "HS256":
                        exp_sig = base64.urlsafe_b64encode(
                            hmac.new(spki_pem, f"{p0}.{p1}".encode(), hashlib.sha256).digest()
                        ).rstrip(b"=").decode()
                        if hmac.compare_digest(exp_sig, p2):
                            return _resp(200, '{"admin":true}')
                except Exception:
                    pass
                return _resp(401, '{"error":"invalid signature"}')

            if "/api/jwk_trust" in url:
                tok = _extract_token(headers or {})
                try:
                    p0, p1, p2 = tok.split(".")
                    h = json.loads(base64.urlsafe_b64decode(p0 + "=" * (-len(p0) % 4)))
                    jwk = h.get("jwk")
                    if isinstance(jwk, dict) and jwk.get("n") and jwk.get("e") and len(p2) > 10:
                        return _resp(200, '{"trusted_embedded_jwk":true}')
                except Exception:
                    pass
                return _resp(401, '{"error":"invalid signature"}')

            if "/api/cookie_jwt" in url:
                tok = _extract_token(headers or {}, cookie_name="access_token")
                if tok == expired_hs_tok:
                    return _resp(200, '{"user":"alice"}')
                if tok.startswith("eyJ") and tok.endswith("."):
                    p0 = tok.split(".")[0]
                    h = json.loads(base64.urlsafe_b64decode(p0 + "=" * (-len(p0) % 4)))
                    if str(h.get("alg", "")).lower() == "none":
                        return _resp(200, '{"user":"alice"}')
                return _resp(401, '{"error":"unauthorized"}')

            return _resp(404, "not found")

        def close(self):
            pass

    monkeypatch.setattr(jc, "SafeClient", JwtLabClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/api/rs_conf", "127.0.0.1", "/api/rs_conf",
                       req_headers={"Authorization": f"Bearer {rs_tok}"}, status=200),
            FlowRecord("A", "GET", f"{BASE}/api/jwk_trust", "127.0.0.1", "/api/jwk_trust",
                       req_headers={"Authorization": f"Bearer {rs_tok}"}, status=200),
            FlowRecord("A", "GET", f"{BASE}/api/cookie_jwt", "127.0.0.1", "/api/cookie_jwt",
                       req_headers={"Cookie": f"access_token={expired_hs_tok}"}, status=200),
        ],
        "B": [],
    })

    # Cookie JWT cracked offline by jwt_crack
    crack_out = jwt_crack.run(_ci(ctx, store, {"id": "jwt_crack", "category": "jwt"}))
    assert any(f.evidence["secret"] == "changeme" and "cookie:access_token" in f.endpoint for f in crack_out)

    # Active confirms RS->HS PEM confusion, CVE-2018-0114 embedded JWK, expired replay & cookie alg:none
    act_out = jwt_checks.run(_ci(ctx, store, {"id": "jwt_active", "category": "jwt", "detector_fn": "active"}))
    titles = "\n".join(f.title for f in act_out)
    assert "algorithm confusion confirmed (spki_pem)" in titles
    assert "CVE-2018-0114" in titles
    assert "Expired JWT accepted on live endpoint" in titles
    assert "alg:none accepted on live API endpoint" in titles


def test_session_mgmt_broad_domain_b64_sequential_location_and_echoed_fixation(ctx):
    from checks.detectors import session_mgmt

    b64_tok = base64.b64encode(b"alice:1700000000").decode()
    store = FakeStore({
        "A": [
            FlowRecord(
                "A", "GET", "https://app.example/home", "app.example", "/home",
                status=302,
                resp_headers={
                    "Set-Cookie": f"sid={b64_tok}; Domain=.app.example; SameSite=None",
                    "Location": "https://app.example/done?auth_code=secretcode123",
                },
            ),
            FlowRecord(
                "A", "GET", "https://app.example/init", "app.example", "/init",
                status=200,
                resp_headers={"Set-Cookie": "sid=1001; HttpOnly; SameSite=Lax; Secure"},
            ),
            FlowRecord(
                "A", "POST", "https://app.example/api/login", "app.example", "/api/login",
                req_headers={"Cookie": "sid=preFixed999"},
                status=200,
                resp_headers={"Set-Cookie": "sid=preFixed999; HttpOnly; SameSite=Lax; Secure"},
            ),
        ],
        "B": [
            FlowRecord(
                "B", "GET", "https://app.example/init", "app.example", "/init",
                status=200,
                resp_headers={"Set-Cookie": "sid=1003; HttpOnly; SameSite=Lax; Secure"},
            ),
        ],
    })
    out = session_mgmt.run(_ci(ctx, store, {"id": "session", "category": "session"}))
    titles = "\n".join(f.title for f in out)
    assert any(f.evidence.get("broad_domain") == ".app.example" and f.evidence.get("samesite_none_no_secure") is True for f in out)
    assert "redirect_location" in str([f.evidence.get("surface") for f in out])
    assert any(f.evidence.get("decoded_structured_prefix") is True for f in out)
    assert "small sequential integers" in titles
    assert any(f.evidence.get("echoed_same_value") is True for f in out)


def test_session_invalidation_marker_and_failed_logout_guard(ctx, monkeypatch):
    from checks.detectors import session_invalidation
    import engine.replay as rep

    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/api/me", "127.0.0.1", "/api/me",
                       req_headers={"Cookie": "sid=A"}, status=200, resp_body='{"email":"alice@example.com"}'),
            FlowRecord("A", "POST", f"{BASE}/auth/logout", "127.0.0.1", "/auth/logout",
                       req_headers={"Cookie": "sid=A"}, status=200),
        ],
        "B": [],
    })
    ids_map = {"A": Identity(user="A", email="alice@example.com", cookies={"sid": "A"})}

    # Case 1: logout returns 200, /api/me stays 200 -> confirmed non-invalidation
    monkeypatch.setattr(rep, "SafeClient", lambda _c: SimpleNamespace(
        request=lambda m, u, **kw: _resp(200, '{"email":"alice@example.com"}') if "/api/me" in u else _resp(200, '{"logged_out":true}'),
        close=lambda: None,
    ))
    out1 = session_invalidation.run(_ci(ctx, store, {"id": "session_invalidation", "category": "session"}, identities=ids_map))
    assert out1 and out1[0].id == "session_invalidation"

    # Case 2: logout itself failed (403 CSRF) -> suppressed cleanly!
    monkeypatch.setattr(rep, "SafeClient", lambda _c: SimpleNamespace(
        request=lambda m, u, **kw: _resp(200, '{"email":"alice@example.com"}') if "/api/me" in u else _resp(403, '{"error":"csrf"}'),
        close=lambda: None,
    ))
    out2 = session_invalidation.run(_ci(ctx, store, {"id": "session_invalidation", "category": "session"}, identities=ids_map))
    assert out2 == []



def test_jwt_passive_audit_extended_headers_claims_query_and_jwe_and_target_crack(ctx):
    from checks.detectors import jwt_checks, jwt_crack

    now = int(time.time())
    hdr = {"alg": "RS256", "crit": ["b64"], "b64": False}
    claims = {
        "sub": "alice",
        "iat": now,
        "exp": now + 86400 * 60,
        "nbf": now + 3600,
        "api_key": "plaintext-leak",
        "act": {"sub": "svc"},
    }
    tok_ext = f"{_b64(hdr)}.{_b64(claims)}.sigplaceholder"

    # Target/issuer-derived secret in URL query param (`?token=...`)
    iss_claims = {"sub": "alice", "iss": "https://portal.acme.example", "exp": now + 600}
    si_q = f"{_b64({'alg': 'HS256', 'typ': 'JWT'})}.{_b64(iss_claims)}"
    sig_q = _b64_bytes(hmac.new(b"acmesecret", si_q.encode(), hashlib.sha256).digest())
    q_tok = f"{si_q}.{sig_q}"

    # 5-part JWE using weak RSA1_5 + zip=DEF
    jwe_hdr = _b64({"alg": "RSA1_5", "enc": "A128CBC-HS256", "zip": "DEF"})
    jwe_tok = f"{jwe_hdr}.eck.ivval.ctval.tagval"

    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/api/profile", "127.0.0.1", "/api/profile",
                       req_headers={"Authorization": f"Bearer {tok_ext}"}, status=200),
            FlowRecord("A", "GET", f"{BASE}/callback?token={q_tok}", "127.0.0.1", f"/callback?token={q_tok}", status=200),
            FlowRecord("A", "GET", f"{BASE}/api/jwe", "127.0.0.1", "/api/jwe",
                       req_headers={"Authorization": f"Bearer {jwe_tok}"}, status=200),
        ],
        "B": [],
    })
    ci = _ci(ctx, store, {"id": "jwt_checks", "category": "jwt"})
    out = jwt_checks.run(ci)
    titles = "\n".join(f.title for f in out)

    assert "'crit' header extension" in titles
    assert "b64:false" in titles
    assert "excessive lifetime" in titles
    assert "future 'nbf'" in titles
    assert "api_key" in titles
    assert "`act` proof/delegation" in titles
    assert "JWT transmitted in URL query parameter `token`" in titles
    assert "RSA1_5" in titles
    assert "JWE compression enabled" in titles

    crack_out = jwt_crack.run(_ci(ctx, store, {"id": "jwt_crack", "category": "jwt"}))
    assert any(f.evidence.get("secret") == "acmesecret" and "query:token" in f.endpoint for f in crack_out)


def test_jwt_active_kid_sqli_empty_key_x5c_ec_jwk_future_nbf_jwe_and_jku_at_bypass(ctx, monkeypatch):
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    from checks.detectors import jwt_checks
    import checks.detectors.jwt_checks as jc
    from core.oob import OOBManager

    # EC P-256 keypair + ES256 baseline token
    ec_priv = ec.generate_private_key(ec.SECP256R1())
    ec_pub = ec_priv.public_key()
    ec_nums = ec_pub.public_numbers()
    ec_spki_pem = ec_pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    ec_jwks = json.dumps({
        "keys": [{"kty": "EC", "crv": "P-256", "x": _b64_bytes(ec_nums.x.to_bytes(32, "big")), "y": _b64_bytes(ec_nums.y.to_bytes(32, "big"))}],
    })

    # RSA key + self-signed x5c cert for /api/x5c_conf
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now_dt = datetime.now(timezone.utc)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "server.example")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subj).issuer_name(subj).public_key(rsa_priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now_dt - timedelta(minutes=1))
        .not_valid_after(now_dt + timedelta(days=1))
        .sign(rsa_priv, hashes.SHA256())
    )
    cert_b64 = base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()
    rsa_spki = rsa_priv.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    now = int(time.time())
    valid_claims = {"sub": "alice", "exp": now + 600}
    future_claims = {"sub": "alice", "exp": now + 600, "nbf": now + 3600}

    es_hdr = {"alg": "ES256", "kid": "k1"}
    es_tok = f"{_b64(es_hdr)}.{_b64(valid_claims)}.sigreal"
    es_future_tok = f"{_b64({'alg': 'ES256'})}.{_b64(future_claims)}.sigreal"
    x5c_tok = f"{_b64({'alg': 'RS256', 'x5c': [cert_b64]})}.{_b64(valid_claims)}.sigreal"
    jwe_tok = f"{_b64({'alg': 'RSA-OAEP', 'enc': 'A128GCM'})}.enckey.ivval.ctval.tagval"

    oob = OOBManager()
    oob.bind_in_process_base("http://127.0.0.1:5998")
    ctx.oob = oob
    jku_tok = f"{_b64({'alg': 'RS256', 'jku': 'https://trusted.example/jwks.json'})}.{_b64(valid_claims)}.sigreal"

    def _hs_ok(tok: str, secret: bytes) -> bool:
        try:
            p0, p1, p2 = tok.split(".")
            h = json.loads(base64.urlsafe_b64decode(p0 + "=" * (-len(p0) % 4)))
            if h.get("alg") != "HS256":
                return False
            exp_sig = _b64_bytes(hmac.new(secret, f"{p0}.{p1}".encode(), hashlib.sha256).digest())
            return hmac.compare_digest(exp_sig, p2)
        except Exception:
            return False

    class AdvJwtClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            if url.endswith("/oauth/jwks"):
                return _resp(200, ec_jwks)
            return _resp(404, "not found")

        def request(self, method, url, headers=None, **kw):
            tok = _extract_token(headers or {})
            if not tok:
                return _resp(401, "missing")
            parts = tok.split(".")
            hdr = json.loads(base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4))) if parts else {}

            if "/api/kid_sqli" in url:
                if "UNION SELECT" in str(hdr.get("kid", "")) and _hs_ok(tok, b"janus_sqli_key"):
                    return _resp(200, '{"admin":true}')
                return _resp(401, "bad sig")

            if "/api/empty_key" in url:
                if _hs_ok(tok, b""):
                    return _resp(200, '{"empty_key_accepted":true}')
                return _resp(401, "bad sig")

            if "/api/future_nbf" in url:
                if tok == es_future_tok:
                    return _resp(200, '{"early_ok":true}')
                return _resp(401, "bad sig")

            if "/api/x5c_conf" in url:
                if "x5c" not in hdr and _hs_ok(tok, rsa_spki):
                    return _resp(200, '{"x5c_pem_hs":true}')
                if isinstance(hdr.get("x5c"), list) and hdr["x5c"] and hdr["x5c"][0] != cert_b64 and len(parts[2]) > 20:
                    return _resp(200, '{"self_signed_x5c":true}')
                return _resp(401, "bad sig")

            if "/api/ec_jwk_and_conf" in url:
                jwk = hdr.get("jwk")
                if isinstance(jwk, dict) and jwk.get("kty") == "EC" and len(parts[2]) == 86:
                    return _resp(200, '{"ec_jwk_ok":true}')
                if _hs_ok(tok, ec_spki_pem):
                    return _resp(200, '{"ec_pem_hs":true}')
                return _resp(401, "bad sig")

            if "/api/jku_at" in url:
                jku = str(hdr.get("jku") or "")
                # Simulate allowlist requiring "trusted.example" substring -> `@` bypass fires OOB hit
                if "trusted.example@" in jku:
                    oob.record_hit(jku.replace("trusted.example@", ""), method="GET")
                return _resp(401, "bad key")

            if "/api/jwe_ep" in url:
                if len(parts) == 3 and str(hdr.get("alg", "")).lower() == "none":
                    return _resp(200, '{"downgraded":true}')
                return _resp(401, "bad jwe")

            return _resp(401, "unauthorized")

        def close(self):
            pass

    monkeypatch.setattr(jc, "SafeClient", AdvJwtClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/api/kid_sqli", "127.0.0.1", "/api/kid_sqli",
                       req_headers={"Authorization": f"Bearer {es_tok}"}, status=200),
            FlowRecord("A", "GET", f"{BASE}/api/empty_key", "127.0.0.1", "/api/empty_key",
                       req_headers={"Authorization": f"Bearer {es_tok}"}, status=200),
            FlowRecord("A", "GET", f"{BASE}/api/future_nbf", "127.0.0.1", "/api/future_nbf",
                       req_headers={"Authorization": f"Bearer {es_future_tok}"}, status=200),
            FlowRecord("A", "GET", f"{BASE}/api/x5c_conf", "127.0.0.1", "/api/x5c_conf",
                       req_headers={"Authorization": f"Bearer {x5c_tok}"}, status=200),
            FlowRecord("A", "GET", f"{BASE}/api/ec_jwk_and_conf", "127.0.0.1", "/api/ec_jwk_and_conf",
                       req_headers={"Authorization": f"Bearer {es_tok}"}, status=200),
            FlowRecord("A", "GET", f"{BASE}/api/jku_at", "127.0.0.1", "/api/jku_at",
                       req_headers={"Authorization": f"Bearer {jku_tok}"}, status=200),
            FlowRecord("A", "GET", f"{BASE}/api/jwe_ep", "127.0.0.1", "/api/jwe_ep",
                       req_headers={"Authorization": f"Bearer {jwe_tok}"}, status=200),
        ],
        "B": [],
    })
    out = jwt_checks.run(_ci(ctx, store, {"id": "jwt_active", "category": "jwt", "detector_fn": "active"}))
    titles = "\n".join(f.title for f in out)

    assert "kid SQL Injection key override confirmed" in titles
    assert "empty/blank secret key" in titles
    assert "prior to `nbf`" in titles
    assert "self-signed `x5c` certificate header trusted" in titles
    assert "algorithm confusion confirmed via x5c PEM (x5c_spki_pem)" in titles
    assert "JWT embedded JWK header trusted (CVE-2018-0114)" in titles
    assert "algorithm confusion confirmed (ec_spki_pem)" in titles
    assert "JWT 'jku' triggered Out-of-Band HTTP fetch" in titles
    assert "JWE endpoint accepted unencrypted `alg:none` JWS downgrade" in titles


def test_jwt_eddsa_oidc_jwks_material_audit_crit_query_post_and_cli_wordlist(ctx, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from checks.detectors import jwt_checks, jwt_crack
    import checks.detectors.jwt_checks as jc
    from core.oob import OOBManager
    from agent import cli_expert as ce

    ed_priv = ed25519.Ed25519PrivateKey.generate()
    ed_pub = ed_priv.public_key()
    ed_raw = ed_pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ed_spki_pem = ed_pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    rsa_1024 = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    rsa_1024_pub = rsa_1024.public_key().public_numbers()

    custom_jwks = json.dumps({
        "keys": [
            {"kty": "OKP", "crv": "Ed25519", "x": _b64_bytes(ed_raw)},
            {"kty": "oct", "kid": "hmac-leak", "k": _b64_bytes(b"exposedsecret")},
            {"kty": "RSA", "kid": "weak-rsa", "n": _b64_int(rsa_1024_pub.n), "e": _b64_int(rsa_1024_pub.e), "d": "cHJpdmF0ZQ"},
        ],
    })

    now = int(time.time())
    valid_claims = {"sub": "alice", "exp": now + 600}
    ed_tok = f"{_b64({'alg': 'EdDSA'})}.{_b64(valid_claims)}.realsig"
    rs_crit_tok = f"{_b64({'alg': 'RS256', 'kid': 'k1'})}.{_b64(valid_claims)}.realsig"
    hs_supa_si = f"{_b64({'alg': 'HS256', 'typ': 'JWT'})}.{_b64(valid_claims)}"
    hs_supa = f"{hs_supa_si}.{_b64_bytes(hmac.new(b'supabase-jwt-secret', hs_supa_si.encode(), hashlib.sha256).digest())}"

    oob = OOBManager()
    oob.bind_in_process_base("http://127.0.0.1:5997")
    ctx.oob = oob

    class CompleteJwtClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            if url.endswith("/.well-known/openid-configuration"):
                return _resp(200, json.dumps({"jwks_uri": f"{BASE}/custom/certs"}))
            if url.endswith("/custom/certs"):
                return _resp(200, custom_jwks)
            return _resp(404, "not found")

        def request(self, method, url, headers=None, data=None, **kw):
            if "/api/login" in url:
                raise AssertionError("unsafe auth POST must never be probed actively by jwt_checks")
            tok = _extract_token(headers or {})
            if not tok and "token=" in url:
                from urllib.parse import parse_qs, urlparse
                tok = parse_qs(urlparse(url).query).get("token", [""])[0]
            if not tok:
                return _resp(401, "missing")
            if tok == "invalid.invalid.invalid":   # reject detector's negative control
                return _resp(401, "unauthorized")
            parts = tok.split(".")
            hdr = json.loads(base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4)))

            if "/api/eddsa_ep" in url:
                jwk = hdr.get("jwk")
                if isinstance(jwk, dict) and jwk.get("kty") == "OKP" and len(parts[2]) > 20:
                    return _resp(200, '{"okp_jwk":true}')
                if hdr.get("alg") == "HS256":
                    exp_s = _b64_bytes(hmac.new(ed_spki_pem, f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest())
                    if hmac.compare_digest(exp_s, parts[2]):
                        return _resp(200, '{"eddsa_pem_hs":true}')
                return _resp(401, "bad sig")

            if "/api/crit_and_kid" in url:
                if hdr.get("kid", "").startswith("http://127.0.0.1:5997"):
                    oob.record_hit(hdr["kid"], method="GET")
                if isinstance(hdr.get("jwk"), dict) and hdr.get("jwk", {}).get("kty") == "RSA":
                    return _resp(200, '{"crit_ignored_too":true}')
                return _resp(401, "bad sig")

            if "/api/query_or_gql" in url:
                if str(hdr.get("alg", "")).lower() == "none":
                    return _resp(200, '{"data":{"viewer":"alice"}}')
                return _resp(401, "bad sig")

            return _resp(401, "unauthorized")

        def close(self):
            pass

    monkeypatch.setattr(jc, "SafeClient", CompleteJwtClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/api/eddsa_ep", "127.0.0.1", "/api/eddsa_ep",
                       req_headers={"Authorization": f"Bearer {ed_tok}"}, status=200),
            FlowRecord("A", "GET", f"{BASE}/api/crit_and_kid", "127.0.0.1", "/api/crit_and_kid",
                       req_headers={"Authorization": f"Bearer {rs_crit_tok}"}, status=200),
            FlowRecord("A", "POST", f"{BASE}/api/query_or_gql?token={hs_supa}", "127.0.0.1",
                       f"/api/query_or_gql?token={hs_supa}",
                       req_headers={"Authorization": f"Bearer {hs_supa}"},
                       req_body='{"query":"{ viewer }"}', status=200),
            FlowRecord("A", "POST", f"{BASE}/api/login", "127.0.0.1", "/api/login",
                       req_headers={"Authorization": f"Bearer {rs_crit_tok}"},
                       req_body='{"username":"alice","password":"pw"}', status=200),
        ],
        "B": [],
    })

    passive_out = jwt_checks.run(_ci(ctx, store, {"id": "jwt_checks", "category": "jwt"}))
    assert any("JWT EdDSA" in f.title for f in passive_out)

    active_out = jwt_checks.run(_ci(ctx, store, {"id": "jwt_active", "category": "jwt", "detector_fn": "active"}))
    titles = "\n".join(f.title for f in active_out)

    assert "algorithm confusion confirmed (ed25519_spki_pem)" in titles
    assert "JWKS exposed private key scalar (`d`)" in titles
    assert "JWKS exposed symmetric HMAC secret (`kty=oct`)" in titles
    assert "weak 1024-bit RSA key" in titles
    assert "RFC 7515 `crit` unsupported extension ignored" in titles
    assert "JWT 'kid' triggered Out-of-Band HTTP fetch (SSRF)" in titles
    assert any(f.endpoint.startswith("/api/query_or_gql") and "alg:none" in f.title for f in active_out)

    # Expanded jwt_secrets.txt covers supabase-jwt-secret
    crack_out = jwt_crack.run(_ci(ctx, store, {"id": "jwt_crack", "category": "jwt"}))
    assert any(f.evidence.get("secret") == "supabase-jwt-secret" for f in crack_out)

    # CLI expert exposes extended JWT tooling recipes
    cmds = ce.build_jwt_commands(ed_tok, f"{BASE}/api/eddsa_ep")
    assert "jwt_tool_psychic_sig" in cmds and "jwt_tool_kid_sqli" in cmds
