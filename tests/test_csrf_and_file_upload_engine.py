"""Regression tests for upgraded CSRF and File Upload security engines."""
from __future__ import annotations

import json
import re
from types import SimpleNamespace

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


def _resp(status=200, text="", headers=None, url=BASE, content=None):
    raw = content if content is not None else text.encode()
    return SimpleNamespace(
        status_code=status,
        text=text,
        content=raw,
        headers=headers or {},
        url=url,
    )


def test_csrf_passive_token_entropy_url_leak_double_submit_and_login(ctx):
    from checks.detectors import csrf_check

    store = FakeStore({
        "A": [
            FlowRecord(
                "A", "POST", f"{BASE}/api/prefs?csrf_token=12345", "127.0.0.1", "/api/prefs?csrf_token=12345",
                req_headers={
                    "Cookie": "sid=sessA; xsrf_cookie=sameval12345",
                    "X-CSRF-Token": "sameval12345",
                    "Content-Type": "application/json",
                },
                req_body='{"theme":"dark"}',
                status=200,
                resp_headers={"Set-Cookie": "sid=sessA; Path=/"},
                resp_body='{"ok":true}',
            ),
            FlowRecord(
                "A", "POST", f"{BASE}/login", "127.0.0.1", "/login",
                req_headers={"Content-Type": "application/x-www-form-urlencoded"},
                req_body="user=alice&pass=secret",
                status=302,
                resp_headers={"Set-Cookie": "sid=freshA; Path=/; HttpOnly"},
            ),
            FlowRecord(
                "A", "POST", f"{BASE}/api/login", "127.0.0.1", "/api/login",
                req_headers={"Content-Type": "application/json"},
                req_body='{"user":"alice","pass":"secret"}',
                status=200,
                resp_headers={"Content-Type": "application/json"},
                resp_body='{"access_token":"jwt.tok.here"}',
            ),
        ],
        "B": [
            FlowRecord(
                "B", "POST", f"{BASE}/api/prefs", "127.0.0.1", "/api/prefs",
                req_headers={"Cookie": "sid=sessB", "X-CSRF-Token": "sameval12345"},
                status=200,
            ),
        ],
    })
    ids_map = {"A": Identity(user="A", cookies={"sid": "sessA"}), "B": Identity(user="B", cookies={"sid": "sessB"})}
    out = csrf_check.run(_ci(ctx, store, {"detector_fn": "passive"}, identities=ids_map))
    fids = {f.id for f in out}
    assert "csrf_weak_or_static_token" in fids
    assert "csrf_double_submit_cookie_weakness" in fids
    assert "csrf_samesite_implicit_lax_window" in fids
    assert "csrf_login_form_unprotected" in fids
    assert not any(f.id == "csrf_login_form_unprotected" and f.endpoint == "/api/login" for f in out)


def test_csrf_active_validation_binding_override_text_plain_and_fp_suppression(ctx, monkeypatch):
    from checks.detectors import csrf_check
    import checks.detectors.csrf_check as cmod

    class CsrfLabClient:
        def __init__(self, _ctx):
            pass

        def request(self, method, url, headers=None, content=None, **kw):
            h = {k.lower(): v for k, v in (headers or {}).items()}
            body = (content or b"").decode()
            if "cookie" not in h or "sid=sessA" not in h["cookie"]:
                if "/api/public_ping" in url:
                    return _resp(200, '{"pong":true}')
                return _resp(401, '{"error":"unauthorized"}')

            if "/api/profile" in url:
                # Ignores CSRF token entirely
                return _resp(200, '{"updated":true}')

            if "/api/notification_prefs" in url:
                tok = ""
                if body:
                    try:
                        tok = json.loads(body).get("_csrf", "")
                    except Exception:
                        pass
                # Accepts User A or User B token, rejects stripped/invalid
                if tok in ("tokA_strong_998877", "tokB_strong_112233"):
                    return _resp(200, '{"saved":true}')
                return _resp(403, '{"error":"invalid csrf"}')

            if "/api/address" in url:
                if method.upper() == "POST" and "_method=PUT" in url:
                    # Framework _method override skips PUT CSRF middleware
                    return _resp(200, '{"address":"ok"}')
                if h.get("x-csrf-token") == "tokA_strong_998877":
                    return _resp(200, '{"address":"ok"}')
                return _resp(403, '{"error":"csrf required"}')

            if "/api/json_prefs" in url:
                return _resp(200, '{"prefs":"saved"}')

            if "/api/public_ping" in url:
                return _resp(200, '{"pong":true}')

            return _resp(404, '{"error":"not found"}')

        def close(self):
            pass

    monkeypatch.setattr(cmod, "SafeClient", CsrfLabClient)

    store = FakeStore({
        "A": [
            FlowRecord(
                "A", "POST", f"{BASE}/api/profile", "127.0.0.1", "/api/profile",
                req_headers={"Cookie": "sid=sessA", "X-CSRF-Token": "tokA_strong_998877", "Content-Type": "application/json"},
                req_body='{"bio":"hi"}', status=200,
            ),
            FlowRecord(
                "A", "POST", f"{BASE}/api/notification_prefs", "127.0.0.1", "/api/notification_prefs",
                req_headers={"Cookie": "sid=sessA", "Content-Type": "application/json"},
                req_body='{"mode":"email","_csrf":"tokA_strong_998877"}', status=200,
            ),
            FlowRecord(
                "A", "PUT", f"{BASE}/api/address", "127.0.0.1", "/api/address",
                req_headers={"Cookie": "sid=sessA", "X-CSRF-Token": "tokA_strong_998877", "Content-Type": "application/json"},
                req_body='{"city":"NYC"}', status=200,
            ),
            FlowRecord(
                "A", "POST", f"{BASE}/api/json_prefs", "127.0.0.1", "/api/json_prefs",
                req_headers={"Cookie": "sid=sessA", "Content-Type": "application/json"},
                req_body='{"lang":"en"}', status=200,
            ),
            FlowRecord(
                "A", "POST", f"{BASE}/api/public_ping", "127.0.0.1", "/api/public_ping",
                req_headers={"Cookie": "sid=sessA", "X-CSRF-Token": "tokA_strong_998877", "Content-Type": "application/json"},
                req_body='{}', status=200,
            ),
        ],
        "B": [
            FlowRecord(
                "B", "POST", f"{BASE}/api/notification_prefs", "127.0.0.1", "/api/notification_prefs",
                req_headers={"Cookie": "sid=sessB"},
                req_body='{"mode":"sms","_csrf":"tokB_strong_112233"}', status=200,
            ),
        ],
    })
    ids_map = {"A": Identity(user="A", cookies={"sid": "sessA"}), "B": Identity(user="B", cookies={"sid": "sessB"})}
    out = csrf_check.run(_ci(ctx, store, {"detector_fn": "active", "active": True}, identities=ids_map))
    fids = {f.id for f in out}
    assert "csrf_token_not_validated" in fids
    assert "csrf_token_not_bound_to_session" in fids
    assert "csrf_method_override_bypass" in fids
    assert "csrf_content_type_text_plain" in fids
    assert "csrf_cross_origin_accepted" in fids
    assert not any(f.endpoint == "/api/public_ping" for f in out)


def test_file_upload_passive_traversal_unauth_and_isolation(ctx):
    from checks.detectors import file_upload

    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/api/me", "127.0.0.1", "/api/me", req_headers={"Cookie": "sid=A"}, status=200),
            FlowRecord(
                "A", "POST", f"{BASE}/api/avatar", "127.0.0.1", "/api/avatar",
                req_headers={"Content-Type": "multipart/form-data; boundary=x"},
                req_body='Content-Disposition: form-data; name="file"; filename="../evil.txt"',
                status=201,
                resp_body='{"path":"/uploads/../evil.txt"}',
            ),
            FlowRecord(
                "A", "GET", f"{BASE}/uploads/doc.pdf", "127.0.0.1", "/uploads/doc.pdf",
                status=200,
                resp_headers={"Content-Type": "application/pdf", "X-Content-Type-Options": "nosniff"},
            ),
            FlowRecord(
                "A", "GET", f"{BASE}/uploads/safe.svg", "127.0.0.1", "/uploads/safe.svg",
                status=200,
                resp_headers={
                    "Content-Type": "image/svg+xml",
                    "Content-Disposition": "attachment; filename=safe.svg",
                    "Content-Security-Policy": "default-src 'none'; sandbox",
                    "X-Content-Type-Options": "nosniff",
                },
            ),
        ],
        "B": [],
    })
    out = file_upload.run(_ci(ctx, store, {"detector_fn": "passive"}))
    fids = {f.id for f in out}
    assert "file_upload_traversal_filename_reflected" in fids
    assert "file_upload_unauthenticated_surface" in fids
    assert "file_upload_missing_origin_isolation" in fids
    assert not any(f.endpoint == "/uploads/safe.svg" for f in out)


def test_file_upload_active_magic_bytes_polyglot_double_ext_svg_and_traversal(ctx, monkeypatch):
    from checks.detectors import file_upload
    import checks.detectors.file_upload as fumod

    # Endpoint 1 (/api/upload_loose): lacks magic bytes, preserves traversal, serves inert SVG inline
    # Endpoint 2 (/api/upload_poly): rejects .txt & non-PNG bytes, accepts .png.txt + polyglot PNG without re-encoding
    class UploadLabClient:
        def __init__(self, _ctx):
            self.stored: dict[str, tuple[bytes, str]] = {}

        def post(self, url, content=b"", **kw):
            raw = content or b""
            m_fn = re.search(rb'filename="([^"]+)"', raw)
            fname = m_fn.group(1).decode(errors="replace") if m_fn else "f.bin"
            hdr_end = raw.find(b"\r\n\r\n")
            part_bytes = raw[hdr_end + 4:].rsplit(b"\r\n--", 1)[0] if hdr_end != -1 else raw

            if "/api/upload_loose" in url:
                served_path = f"/uploads/{fname}"
                ct = "image/svg+xml" if fname.endswith(".svg") else "text/plain"
                self.stored[served_path] = (part_bytes, ct)
                return _resp(201, json.dumps({"url": served_path}), url=url)

            if "/api/upload_poly" in url:
                if fname == "ar7k9z_check.txt":
                    return _resp(415, '{"error":"txt disallowed"}', url=url)
                if fname == "ar7k9z_rawtext.png":
                    return _resp(415, '{"error":"invalid png header"}', url=url)
                if fname == "ar7k9z_benign.png.txt":
                    return _resp(201, '{"url":"/uploads/dbl_bypass.bin"}', url=url)
                if fname == "ar7k9z_poly.png":
                    self.stored["/uploads/poly_kept.png"] = (part_bytes, "image/png")
                    return _resp(201, '{"url":"/uploads/poly_kept.png"}', url=url)
                return _resp(415, '{"error":"rejected"}', url=url)

            return _resp(404, "not found", url=url)

        def get(self, url, **kw):
            for sp, (data, ct) in self.stored.items():
                if url.endswith(sp):
                    return _resp(200, data.decode(errors="replace"), headers={"Content-Type": ct}, url=url, content=data)
            return _resp(404, "not found", url=url)

        def close(self):
            pass

    monkeypatch.setattr(fumod, "SafeClient", UploadLabClient)
    store = FakeStore({
        "A": [
            FlowRecord(
                "A", "POST", f"{BASE}/api/upload_loose", "127.0.0.1", "/api/upload_loose",
                req_headers={"Content-Type": "multipart/form-data; boundary=abc", "Cookie": "sid=A"},
                req_body='name="doc"; filename="a.png"', status=201,
            ),
            FlowRecord(
                "A", "POST", f"{BASE}/api/upload_poly", "127.0.0.1", "/api/upload_poly",
                req_headers={"Content-Type": "multipart/form-data; boundary=abc", "Cookie": "sid=A"},
                req_body='name="img"; filename="b.png"', status=201,
            ),
        ],
        "B": [],
    })
    out = file_upload.run(_ci(ctx, store, {"detector_fn": "active", "active": True}, identities={}))
    fids_by_ep = {(f.endpoint, f.id) for f in out}

    assert ("/api/upload_loose", "file_upload_ct_mismatch_accepted") in fids_by_ep
    assert ("/api/upload_loose", "file_upload_no_magic_bytes") in fids_by_ep
    assert ("/uploads/ar7k9z_inert.svg", "file_upload_inline_svg_risk") in fids_by_ep
    assert ("/api/upload_loose", "file_upload_traversal_filename") in fids_by_ep

    assert ("/api/upload_poly", "file_upload_double_ext_accepted") in fids_by_ep
    assert ("/api/upload_poly", "file_upload_magic_header_only_no_reencode") in fids_by_ep
    assert ("/api/upload_poly", "file_upload_ct_mismatch_accepted") not in fids_by_ep
    assert ("/api/upload_poly", "file_upload_no_magic_bytes") not in fids_by_ep
