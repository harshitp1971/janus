"""Regression tests for upgraded SQLi, NoSQLi, and SSTI engines."""
from __future__ import annotations

import json
from types import SimpleNamespace
from urllib.parse import parse_qs, unquote, unquote_plus, urlparse

from checks.base import CheckInput
from core.models import FlowRecord
from parser.identity import learn
from parser.oauth_flow import parse as parse_oauth
from tests.conftest import BASE, FakeStore


def _ci(ctx, store, sig=None):
    oa = parse_oauth(store, "A")
    ob = parse_oauth(store, "B")
    ids = learn(store)
    return CheckInput(ctx, store, oa, ob, ids, [], sig or {}, BASE)


def _resp(status=200, text="", headers=None):
    return SimpleNamespace(status_code=status, text=text, headers=headers or {})


def test_sqli_numeric_arith_string_concat_boolean_json_post_and_fp_suppression(ctx, monkeypatch):
    from checks.detectors import sqli
    import checks.detectors.sqli as smod

    class SqlLabClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            qs = parse_qs(urlparse(url).query, keep_blank_values=True)
            if "/items_num" in url:
                v = (qs.get("id") or [""])[0]
                if v in ("5", "6-1"):
                    return _resp(200, '{"item":"widget-5","price":99}')
                return _resp(200, '{"item":null}')

            if "/items_concat" in url:
                v = (qs.get("cat") or [""])[0]
                if v in ("books", "bo'||'oks"):
                    return _resp(200, '{"category":"books","count":12}')
                return _resp(200, '{"category":"books","count":0}')

            if "/items_bool" in url:
                v = (qs.get("user") or [""])[0]
                if v in ("alice", "alice' AND '1'='1"):
                    return _resp(200, '{"profile":{"name":"alice","bio":"very long verified bio data"}}')
                return _resp(200, '{"profile":null}')

            if "/static_ignore" in url:
                # Ignores parameter completely -> identical response to invalid control!
                return _resp(200, '{"status":"constant"}')

            return _resp(200, "ok")

        def post(self, url, content=b"", **kw):
            body = (content or b"").decode()
            if "/api/filter" in url and "'" in body:
                return _resp(500, "PostgreSQL ERROR: syntax error at or near \"'\"")
            return _resp(200, '{"rows":[]}')

        def close(self):
            pass

    monkeypatch.setattr(smod, "SafeClient", SqlLabClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/items_num?id=5", "127.0.0.1", "/items_num?id=5", status=200),
            FlowRecord("A", "GET", f"{BASE}/items_concat?cat=books", "127.0.0.1", "/items_concat?cat=books", status=200),
            FlowRecord("A", "GET", f"{BASE}/items_bool?user=alice", "127.0.0.1", "/items_bool?user=alice", status=200),
            FlowRecord("A", "GET", f"{BASE}/static_ignore?id=5", "127.0.0.1", "/static_ignore?id=5", status=200),
            FlowRecord(
                "A", "POST", f"{BASE}/api/filter", "127.0.0.1", "/api/filter",
                req_headers={"Content-Type": "application/json"}, req_body='{"q":"admin"}', status=200,
            ),
        ],
        "B": [],
    })
    out = sqli.run(_ci(ctx, store, {"detector_fn": "active", "active": True}))
    by_ep = {(f.endpoint, f.id): f for f in out}

    assert ("/items_num", "sqli_numeric_arithmetic_diff") in by_ep
    assert ("/items_concat", "sqli_string_concat_diff") in by_ep
    assert ("/items_bool", "sqli_boolean_differential") in by_ep
    assert ("/api/filter", "sqli_error_based") in by_ep
    assert by_ep[("/api/filter", "sqli_error_based")].evidence["dbms_hint"] == "postgresql"
    assert not any(f.endpoint == "/static_ignore" for f in out)


def test_nosqli_gt_fallback_json_diff_regex_bracket_form_and_double_quote_where(ctx, monkeypatch):
    from checks.detectors import nosqli
    import checks.detectors.nosqli as nmod

    class NoSqlLabClient:
        def __init__(self, _ctx):
            pass

        def post(self, url, content=b"", **kw):
            body = (content or b"").decode()
            if "/api/login_gt" in url:
                data = json.loads(body)
                if isinstance(data.get("username"), dict) and "$gt" in data["username"]:
                    return _resp(200, '{"access_token":"tok_gt"}')
                return _resp(401, '{"error":"bad"}')

            if "/api/search_json" in url:
                data = json.loads(body)
                if isinstance(data.get("q"), dict) and "$ne" in data["q"]:
                    return _resp(200, '{"results":["alpha","beta","gamma","delta","epsilon"]}')
                return _resp(200, '{"results":[]}')

            if "/api/form_login" in url:
                if "user%5B%24ne%5D=" in body or "user[$ne]=" in unquote(body):
                    return _resp(200, '{"access_token":"tok_form_bracket"}')
                return _resp(401, '{"error":"denied"}')

            return _resp(200, "{}")

        def get(self, url, **kw):
            dec = unquote_plus(url)
            if "/api/regex_q" in url:
                if "name[$regex]=^$" in dec or "name[$regex]=^&" in dec or dec.endswith("name[$regex]=^"):
                    return _resp(200, '{"matches":["u1","u2","u3","u4","u5","u6","u7"]}')
                return _resp(200, '{"matches":[]}')

            if "/api/where_dq" in url:
                if '" || "1"=="1' in dec:
                    return _resp(200, '{"rows":["secret_row_1","secret_row_2","secret_row_3","secret_row_4"]}')
                return _resp(200, '{"rows":[]}')

            return _resp(200, "{}")

        def close(self):
            pass

    monkeypatch.setattr(nmod, "SafeClient", NoSqlLabClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "POST", f"{BASE}/api/login_gt", "127.0.0.1", "/api/login_gt",
                       req_body='{"username":"alice","password":"pw"}', status=200),
            FlowRecord("A", "POST", f"{BASE}/api/search_json", "127.0.0.1", "/api/search_json",
                       req_body='{"q":"laptop"}', status=200),
            FlowRecord("A", "POST", f"{BASE}/api/form_login", "127.0.0.1", "/api/form_login",
                       req_headers={"Content-Type": "application/x-www-form-urlencoded"},
                       req_body="user=alice&password=pw", status=200),
            FlowRecord("A", "GET", f"{BASE}/api/regex_q?name=alice", "127.0.0.1", "/api/regex_q?name=alice", status=200),
            FlowRecord("A", "GET", f"{BASE}/api/where_dq?q=alice", "127.0.0.1", "/api/where_dq?q=alice", status=200),
        ],
        "B": [],
    })
    out = nosqli.run(_ci(ctx, store, {"detector_fn": "active", "active": True}))
    by_ep = {(f.endpoint, f.id) for f in out}

    assert ("/api/login_gt", "nosqli_auth_bypass") in by_ep
    assert ("/api/search_json", "nosqli_json_boolean_diff") in by_ep
    assert ("/api/form_login", "nosqli_bracket_operator") in by_ep
    assert ("/api/regex_q", "nosqli_bracket_operator") in by_ep
    assert ("/api/where_dq", "nosqli_where_js_injection") in by_ep


def test_ssti_disambiguation_thymeleaf_post_json_and_polyglot_error(ctx, monkeypatch):
    from checks.detectors import ssti
    import checks.detectors.ssti as tmod

    class SstiLabClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, **kw):
            dec = unquote_plus(url)
            if "/jinja_view" in url:
                if "ar7{{1337*3}}z" in dec:
                    return _resp(200, "hi ar74011z")
                if "ar7{{7*'7'}}z" in dec:
                    return _resp(200, "hi ar77777777z")

            if "/twig_view" in url:
                if "ar7{{1337*3}}z" in dec:
                    return _resp(200, "hi ar74011z")
                if "ar7{{7*'7'}}z" in dec:
                    return _resp(200, "hi ar749z")
                if "ar7{{'a'~'b'}}z" in dec:
                    return _resp(200, "hi ar7abz")

            if "/spring_view" in url and "ar7[[${1337*3}]]z" in dec:
                return _resp(200, "out ar74011z")

            if "/poly_err" in url and "${<%[%" in dec:
                return _resp(500, "PebbleException: unexpected token at line 1")

            return _resp(200, "ok")

        def post(self, url, content=b"", **kw):
            body = (content or b"").decode()
            if "/api/render" in url and "ar7<%= 1337*3 %>z" in body:
                return _resp(200, '{"rendered":"ar74011z"}')
            return _resp(200, "{}")

        def close(self):
            pass

    monkeypatch.setattr(tmod, "SafeClient", SstiLabClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/jinja_view?name=a", "127.0.0.1", "/jinja_view?name=a", status=200),
            FlowRecord("A", "GET", f"{BASE}/twig_view?name=a", "127.0.0.1", "/twig_view?name=a", status=200),
            FlowRecord("A", "GET", f"{BASE}/spring_view?msg=hi", "127.0.0.1", "/spring_view?msg=hi", status=200),
            FlowRecord("A", "GET", f"{BASE}/poly_err?q=hi", "127.0.0.1", "/poly_err?q=hi", status=200),
            FlowRecord(
                "A", "POST", f"{BASE}/api/render", "127.0.0.1", "/api/render",
                req_headers={"Content-Type": "application/json"}, req_body='{"tpl":"hello"}', status=200,
            ),
        ],
        "B": [],
    })
    out = ssti.run(_ci(ctx, store, {"detector_fn": "active", "active": True}))
    by_ep = {(f.endpoint, f.id): f for f in out}

    assert by_ep[("/jinja_view", "ssti_confirmed")].evidence["engine_disambiguated"] == "jinja2"
    assert by_ep[("/twig_view", "ssti_confirmed")].evidence["engine_disambiguated"] == "twig"
    assert by_ep[("/spring_view", "ssti_confirmed")].evidence["engine_hint"] == "thymeleaf_inline"
    assert by_ep[("/api/render", "ssti_confirmed")].evidence["engine_hint"] == "erb"
    assert ("/poly_err", "ssti_template_error") in by_ep


def test_sqli_order_by_waf_comment_nested_json_xml_header_time_and_oob(ctx, monkeypatch):
    from checks.detectors import sqli
    import checks.detectors.sqli as smod
    from core.oob import OOBManager
    from agent import cli_expert as ce

    oob = OOBManager()
    oob.bind_in_process_base("http://127.0.0.1:5996")
    ctx.oob = oob

    clock = [0.0]
    monkeypatch.setattr(smod, "_now", lambda: clock[0])

    class AdvSqlClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, headers=None, **kw):
            h = {k.lower(): v for k, v in (headers or {}).items()}
            qs = parse_qs(urlparse(url).query, keep_blank_values=True)

            if h.get("x-forwarded-for", "").endswith("'") and "/api/header_log" in url:
                return _resp(500, "SQLite3::SQLException: unrecognized token")

            if "/api/sort_items" in url:
                v = (qs.get("sort_by") or [""])[0]
                if "1=1" in v:
                    return _resp(200, '{"rows":[{"id":1},{"id":2},{"id":3}]}')
                if "1=2" in v or "badcol" in v:
                    return _resp(500, "division by zero")
                if v == "name":
                    return _resp(200, '{"rows":[{"id":1},{"id":2},{"id":3}]}')
                return _resp(200, '{"rows":[]}')

            if "/api/waf_q" in url:
                v = (qs.get("item") or [""])[0]
                if "'" in v and "/**/" not in v:
                    return _resp(403, "Blocked by WAF")
                if v in ("shoe", "shoe'/**/AND/**/'1'='1"):
                    return _resp(200, '{"product":"running-shoe","in_stock":true,"sku":"SH-991"}')
                return _resp(200, '{"product":null}')

            if "/api/time_q" in url:
                v = (qs.get("id") or [""])[0]
                if "SLEEP(2)" in v:
                    clock[0] += 2.2
                else:
                    clock[0] += 0.05
                if v == "7":
                    return _resp(200, '{"user":"alice","bio":"verified long user bio text"}')
                return _resp(200, '{"user":null}')

            if "/api/oob_q" in url:
                v = (qs.get("k") or [""])[0]
                if "HTTPURIType('" in v:
                    u = v.split("HTTPURIType('", 1)[1].split("'", 1)[0]
                    oob.record_hit(u, method="GET")
                if v == "abc":
                    return _resp(200, '{"record":"valid long secret record abc"}')
                return _resp(200, '{"record":null}')

            return _resp(200, "ok")

        def post(self, url, content=b"", headers=None, **kw):
            body = (content or b"").decode()
            if "/api/nested_json_sql" in url:
                data = json.loads(body)
                st = (data.get("filter") or {}).get("status", "")
                if st in ("open", "open' AND '1'='1"):
                    return _resp(200, '{"tickets":[{"id":10,"summary":"long verified ticket list"}]}')
                return _resp(200, '{"tickets":[]}')
            if "/api/xml_sql" in url and "<id>5'</id>" in body:
                return _resp(500, "PrismaClientKnownRequestError: raw query error")
            return _resp(200, "{}")

        def close(self):
            pass

    monkeypatch.setattr(smod, "SafeClient", AdvSqlClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/api/sort_items?sort_by=name", "127.0.0.1", "/api/sort_items?sort_by=name", status=200),
            FlowRecord("A", "GET", f"{BASE}/api/waf_q?item=shoe", "127.0.0.1", "/api/waf_q?item=shoe", status=200),
            FlowRecord("A", "GET", f"{BASE}/api/time_q?id=7", "127.0.0.1", "/api/time_q?id=7", status=200),
            FlowRecord("A", "GET", f"{BASE}/api/oob_q?k=abc", "127.0.0.1", "/api/oob_q?k=abc", status=200),
            FlowRecord("A", "GET", f"{BASE}/api/header_log", "127.0.0.1", "/api/header_log", status=200),
            FlowRecord(
                "A", "POST", f"{BASE}/api/nested_json_sql", "127.0.0.1", "/api/nested_json_sql",
                req_headers={"Content-Type": "application/json"},
                req_body='{"filter":{"status":"open"}}', status=200,
            ),
            FlowRecord(
                "A", "POST", f"{BASE}/api/xml_sql", "127.0.0.1", "/api/xml_sql",
                req_headers={"Content-Type": "application/xml"},
                req_body="<req><id>5</id></req>", status=200,
                resp_body="<res>ok</res>",
            ),
            FlowRecord(
                "A", "GET", f"{BASE}/api/orm_leak_passive", "127.0.0.1", "/api/orm_leak_passive",
                status=500, resp_body="SequelizeDatabaseError: leak",
            ),
        ],
        "B": [],
    })

    passive = sqli.run(_ci(ctx, store, {"detector_fn": "passive"}))
    p_ids = {f.id for f in passive}
    assert "sqli_error_leak" in p_ids
    assert "sqli_sort_order_surface" in p_ids

    out = sqli.run(_ci(ctx, store, {"detector_fn": "active", "active": True}))
    by_ep = {(f.endpoint, f.id): f for f in out}

    assert ("/api/sort_items", "sqli_order_by_case") in by_ep
    assert ("/api/waf_q", "sqli_waf_bypass_boolean") in by_ep
    assert ("/api/time_q", "sqli_time_based_blind") in by_ep
    assert ("/api/oob_q", "sqli_oob_callback") in by_ep
    assert ("/api/header_log", "sqli_header_error_based") in by_ep
    assert ("/api/nested_json_sql", "sqli_boolean_differential") in by_ep
    assert ("/api/xml_sql", "sqli_xml_error_based") in by_ep

    sq_cmds = ce.build_sqli_commands(f"{BASE}/api/sort_items")
    assert "curl_order_by_case" in sq_cmds and "sqlmap_json" in sq_cmds


def test_nosqli_nin_expr_orm_nested_json_form_ct_upgrade_bracket_exists_and_sleep(ctx, monkeypatch):
    from checks.detectors import nosqli
    import checks.detectors.nosqli as nmod
    from agent import cli_expert as ce

    clock = [0.0]
    monkeypatch.setattr(nmod, "_now", lambda: clock[0])

    class AdvNoSqlClient:
        def __init__(self, _ctx):
            pass

        def post(self, url, content=b"", headers=None, **kw):
            body = (content or b"").decode()
            h = {k.lower(): v for k, v in (headers or {}).items()}
            if "/api/login_nin" in url:
                data = json.loads(body)
                if isinstance(data.get("username"), dict) and "$nin" in data["username"]:
                    return _resp(200, '{"access_token":"tok_nin"}')
                return _resp(401, '{"error":"nope"}')

            if "/api/agg_reports" in url:
                data = json.loads(body)
                if data.get("$expr") == {"$eq": [1, 1]}:
                    return _resp(200, '{"rows":["confidential_report_1","confidential_report_2"]}')
                return _resp(200, '{"rows":[]}')

            if "/api/where_json" in url:
                data = json.loads(body)
                if data.get("$where") == "1==1":
                    return _resp(200, '{"docs":["admin_doc_alpha","admin_doc_beta"]}')
                return _resp(200, '{"docs":[]}')

            if "/api/prisma_filter" in url:
                data = json.loads(body)
                st = (data.get("filter") or {}).get("tier")
                if isinstance(st, dict) and "not" in st:
                    return _resp(200, '{"accounts":["pro","enterprise","internal_vip"]}')
                return _resp(200, '{"accounts":[]}')

            if "/api/form_json_login" in url:
                if "application/json" in h.get("content-type", ""):
                    data = json.loads(body)
                    if isinstance(data.get("user"), dict) and "$ne" in data["user"]:
                        return _resp(200, '{"access_token":"ct_json_bypass"}')
                return _resp(401, '{"error":"denied"}')

            return _resp(200, "{}")

        def get(self, url, **kw):
            dec = unquote_plus(url)
            if "/api/exists_q" in url:
                if "tag[$exists]=true" in dec:
                    return _resp(200, '{"hits":["h1","h2","h3","h4","h5","h6"]}')
                return _resp(200, '{"hits":[]}')

            if "/api/sleep_q" in url:
                if "sleep(2000)" in dec:
                    clock[0] += 2.15
                else:
                    clock[0] += 0.04
                return _resp(200, '{"items":[]}')

            return _resp(200, "{}")

        def close(self):
            pass

    monkeypatch.setattr(nmod, "SafeClient", AdvNoSqlClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "POST", f"{BASE}/api/login_nin", "127.0.0.1", "/api/login_nin",
                       req_body='{"username":"alice","password":"pw"}', status=200),
            FlowRecord("A", "POST", f"{BASE}/api/agg_reports", "127.0.0.1", "/api/agg_reports",
                       req_body='{"dept":"finance"}', status=200,
                       resp_body="PrismaClientValidationError: bad arg"),
            FlowRecord("A", "POST", f"{BASE}/api/where_json", "127.0.0.1", "/api/where_json",
                       req_body='{"topic":"audit","populate":"owner"}', status=200),
            FlowRecord("A", "POST", f"{BASE}/api/prisma_filter", "127.0.0.1", "/api/prisma_filter",
                       req_body='{"filter":{"tier":"free"}}', status=200),
            FlowRecord("A", "POST", f"{BASE}/api/form_json_login", "127.0.0.1", "/api/form_json_login",
                       req_headers={"Content-Type": "application/x-www-form-urlencoded"},
                       req_body="user=alice&password=pw", status=200),
            FlowRecord("A", "GET", f"{BASE}/api/exists_q?tag=sec", "127.0.0.1", "/api/exists_q?tag=sec", status=200),
            FlowRecord("A", "GET", f"{BASE}/api/sleep_q?q=test", "127.0.0.1", "/api/sleep_q?q=test", status=200),
        ],
        "B": [],
    })

    passive = nosqli.run(_ci(ctx, store, {"detector_fn": "passive"}))
    p_ids = {f.id for f in passive}
    assert "nosqli_error_leak" in p_ids
    assert "nosqli_orm_filter_surface" in p_ids

    out = nosqli.run(_ci(ctx, store, {"detector_fn": "active", "active": True}))
    by_ep = {(f.endpoint, f.id): f for f in out}

    assert ("/api/login_nin", "nosqli_auth_bypass") in by_ep
    assert ("/api/agg_reports", "nosqli_expr_injection") in by_ep
    assert ("/api/where_json", "nosqli_where_js_injection") in by_ep
    assert ("/api/prisma_filter", "nosqli_orm_filter_injection") in by_ep
    assert ("/api/form_json_login", "nosqli_auth_bypass") in by_ep
    assert ("/api/exists_q", "nosqli_bracket_operator") in by_ep
    assert ("/api/sleep_q", "nosqli_time_based_js") in by_ep

    nq_cmds = ce.build_nosql_commands(f"{BASE}/api/login_nin")
    assert "curl_json_expr" in nq_cmds and "curl_json_where" in nq_cmds


def test_sqli_cookie_double_url_backslash_jsonb_scientific_and_graphql(ctx, monkeypatch):
    from checks.detectors import sqli
    import checks.detectors.sqli as smod

    class DeepSqlClient:
        def __init__(self, _ctx):
            pass

        def get(self, url, headers=None, **kw):
            h = {k.lower(): v for k, v in (headers or {}).items()}
            qs = parse_qs(urlparse(url).query, keep_blank_values=True)

            ck = h.get("cookie", "")
            if "/api/ck_err" in url and "pref=dark'" in ck:
                return _resp(500, "MySQL syntax error: you have an error in your SQL syntax")
            if "/api/ck_bool" in url:
                if "lang=en' AND '1'='1" in ck or ck.endswith("lang=en"):
                    return _resp(200, '{"labels":["Welcome to English portal","Full catalog items"]}')
                return _resp(200, '{"labels":[]}')

            if "/api/dbl_url" in url:
                if "%2527%20AND%20%25271%2527=%25271" in url:
                    return _resp(200, '{"user":"alice","bio":"verified deep user profile content"}')
                if "%2527%20AND%20%25271%2527=%25272" in url:
                    return _resp(200, '{"user":null}')
                v = (qs.get("u") or [""])[0]
                if "'" in v or "/**/" in v:
                    return _resp(403, "WAF blocked")
                if v == "alice":
                    return _resp(200, '{"user":"alice","bio":"verified deep user profile content"}')
                return _resp(200, '{"user":null}')

            if "/api/sci_q" in url:
                v = (qs.get("n") or [""])[0]
                if v in ("5", "5e0"):
                    return _resp(200, '{"item":"five-scientific","note":"matched numeric parser"}')
                return _resp(200, '{"item":null}')

            if "/api/bs_q" in url:
                v = (qs.get("s") or [""])[0]
                if v == "abc\\'":
                    return _resp(500, "PostgreSQL syntax error at or near \"abc\\\"")
                if v == "abc":
                    return _resp(200, '{"row":"verified backslash baseline row"}')
                return _resp(200, '{"row":null}')

            if "/api/jsonb_q" in url:
                v = (qs.get("meta") or [""])[0]
                if "::jsonb" in v:
                    return _resp(500, "PostgreSQL ERROR: invalid input syntax for type json")
                if v == "cfg":
                    return _resp(200, '{"cfg":"verified long jsonb config data"}')
                return _resp(200, '{"cfg":null}')

            return _resp(200, "ok")

        def post(self, url, content=b"", **kw):
            body = (content or b"").decode()
            if "/graphql" in url:
                q_str = json.loads(body).get("query", "")
                if "books'" in q_str:
                    return _resp(500, "You have an error in your SQL syntax near 'books'''")
            return _resp(200, '{"data":{}}')

        def close(self):
            pass

    monkeypatch.setattr(smod, "SafeClient", DeepSqlClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "GET", f"{BASE}/api/dbl_url?u=alice", "127.0.0.1", "/api/dbl_url?u=alice", status=200),
            FlowRecord("A", "GET", f"{BASE}/api/sci_q?n=5", "127.0.0.1", "/api/sci_q?n=5", status=200),
            FlowRecord("A", "GET", f"{BASE}/api/bs_q?s=abc", "127.0.0.1", "/api/bs_q?s=abc", status=200),
            FlowRecord("A", "GET", f"{BASE}/api/jsonb_q?meta=cfg", "127.0.0.1", "/api/jsonb_q?meta=cfg", status=200),
            FlowRecord("A", "GET", f"{BASE}/api/ck_err", "127.0.0.1", "/api/ck_err",
                       req_headers={"Cookie": "pref=dark"}, status=200),
            FlowRecord("A", "GET", f"{BASE}/api/ck_bool", "127.0.0.1", "/api/ck_bool",
                       req_headers={"Cookie": "lang=en"}, status=200),
            FlowRecord("A", "POST", f"{BASE}/graphql", "127.0.0.1", "/graphql",
                       req_headers={"Content-Type": "application/json"},
                       req_body='{"query":"{ items(cat: \\"books\\") { id } }"}', status=200),
        ],
        "B": [],
    })
    out = sqli.run(_ci(ctx, store, {"detector_fn": "active", "active": True}))
    by_ep = {(f.endpoint, f.id): f for f in out}

    assert ("/api/dbl_url", "sqli_double_url_encode_bypass") in by_ep
    assert ("/api/sci_q", "sqli_scientific_notation_eval") in by_ep
    assert ("/api/bs_q", "sqli_backslash_escape_bypass") in by_ep
    assert ("/api/jsonb_q", "sqli_jsonb_cast_error") in by_ep
    assert ("/api/ck_err", "sqli_cookie_error_based") in by_ep
    assert ("/api/ck_bool", "sqli_cookie_boolean_diff") in by_ep
    assert ("/graphql", "sqli_graphql_arg_error_based") in by_ep


def test_nosqli_array_wrap_mongoose_populate_regex_bisection_couchdb_es_and_deep_thinker(ctx, monkeypatch):
    from checks.detectors import nosqli
    import checks.detectors.nosqli as nmod
    from agent import deep_thinker

    class DeepNoSqlClient:
        def __init__(self, _ctx):
            pass

        def post(self, url, content=b"", headers=None, **kw):
            body = (content or b"").decode()
            if "/api/login_arr" in url:
                data = json.loads(body)
                if isinstance(data.get("username"), list) and any(isinstance(x, dict) and "$ne" in x for x in data["username"]):
                    return _resp(200, '{"access_token":"arr_bypass"}')
                return _resp(401, '{"error":"blocked dict"}')

            if "/api/mango_search" in url:
                data = json.loads(body)
                if data.get("selector", {}).get("_id") == {"$gt": None}:
                    return _resp(200, '{"docs":[{"_id":"doc1"},{"_id":"doc2"},{"_id":"doc3"}]}')
                return _resp(200, '{"docs":[]}')

            if "/api/es_search" in url:
                data = json.loads(body)
                if (data.get("query") or {}).get("query_string"):
                    return _resp(400, '{"error":{"type":"search_phase_execution_exception","reason":"parsing_exception"}}')
                return _resp(200, '{"hits":[]}')

            return _resp(200, "{}")

        def get(self, url, **kw):
            dec = unquote_plus(url)
            if "/api/pop_get" in url:
                if "author[match][$where]=1==1" in dec:
                    return _resp(200, '{"posts":[{"author":"admin","secret":"smuggled"}]}')
                return _resp(200, '{"posts":[]}')

            if "/api/regex_oracle" in url:
                if "name[$regex]=^$" in dec or "name[$regex]=^&" in dec or dec.endswith("name[$regex]=^") or "name[$regex]=^[a-mA-M0-9]" in dec:
                    return _resp(200, '{"users":["alice","bob","charlie","dave"]}')
                return _resp(200, '{"users":[]}')

            return _resp(200, "{}")

        def close(self):
            pass

    monkeypatch.setattr(nmod, "SafeClient", DeepNoSqlClient)
    store = FakeStore({
        "A": [
            FlowRecord("A", "POST", f"{BASE}/api/login_arr", "127.0.0.1", "/api/login_arr",
                       req_body='{"username":"alice","password":"pw"}', status=200),
            FlowRecord("A", "POST", f"{BASE}/api/mango_search", "127.0.0.1", "/api/mango_search",
                       req_body='{"term":"finance"}', status=200),
            FlowRecord("A", "POST", f"{BASE}/api/es_search", "127.0.0.1", "/api/es_search",
                       req_body='{"term":"cloud"}', status=200),
            FlowRecord("A", "GET", f"{BASE}/api/pop_get?author=alice", "127.0.0.1", "/api/pop_get?author=alice", status=200),
            FlowRecord("A", "GET", f"{BASE}/api/regex_oracle?name=alice", "127.0.0.1", "/api/regex_oracle?name=alice", status=200),
        ],
        "B": [],
    })
    out = nosqli.run(_ci(ctx, store, {"detector_fn": "active", "active": True}))
    by_ep = {(f.endpoint, f.id): f for f in out}

    assert ("/api/login_arr", "nosqli_array_type_confusion") in by_ep
    assert ("/api/mango_search", "nosqli_couchdb_mango_selector") in by_ep
    assert ("/api/es_search", "nosqli_elasticsearch_dsl_injection") in by_ep
    assert ("/api/pop_get", "nosqli_mongoose_populate_smuggle") in by_ep
    assert ("/api/regex_oracle", "nosqli_bracket_operator") in by_ep
    assert by_ep[("/api/regex_oracle", "nosqli_bracket_operator")].evidence["regex_bisection_oracle"] == "left_a_m"

    hyps = deep_thinker._compile_lens_hypotheses(list(store.iter_flows("A")), set())
    hyp_texts = "\n".join(h[2] for h in hyps)
    assert "populate" in hyp_texts
    assert "$expr" in hyp_texts
    assert "X-Forwarded-For" in hyp_texts
