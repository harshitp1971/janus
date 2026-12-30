"""Learn each user's identifiers by diffing A's vs B's captured responses.

No hardcoded IDs: values that appear consistently in A's traffic but not B's
(and vice-versa) are that user's identity markers — exactly what the swap
engine needs to build IDOR/ATO tests.
"""
from __future__ import annotations

import re
from collections import Counter

from core.models import Identity
from parser.oauth_flow import parse as parse_oauth
from capture.flow_store import FlowStore

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
IDFIELD_RE = re.compile(r'"([a-z0-9_]*?(?:user_?id|account_?id|order_?id|doc_?id|org_?id|tenant_?id|id|uid|sub))"\s*:\s*"?([A-Za-z0-9\-_]{1,64})"?', re.I)
PATH_UUID_RE = re.compile(r"/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{24}|\d{2,12})(?=/|\?|$)", re.I)
_EXTRA_AUTH_HDRS = frozenset({"x-api-key", "x-auth-token", "x-session-token", "x-access-token"})
_CSRF_HDRS = frozenset({"x-csrf-token", "x-xsrf-token", "csrf-token"})


def _collect(store: FlowStore, user: str) -> tuple[Counter, Counter, Counter, dict, dict, list[str], dict, dict]:
    emails, ids, res_ids = Counter(), Counter(), Counter()
    cookies: dict[str, str] = {}
    tokens: dict[str, str] = {}
    bearers: list[str] = []
    extra_auth: dict[str, str] = {}
    csrf_hdrs: dict[str, str] = {}
    for fr in store.iter_flows(user):
        body = fr.resp_body or ""
        for e in EMAIL_RE.findall(body):
            emails[e] += 1
        for k, v in IDFIELD_RE.findall(body):
            ids[v] += 1
            if k.lower() not in ("user_id", "userid", "account_id", "accountid", "uid", "sub"):
                res_ids[v] += 1
        for m in PATH_UUID_RE.findall(fr.path or ""):
            res_ids[m] += 1
        for k, val in (fr.req_headers or {}).items():
            kl = k.lower()
            if kl == "cookie":
                for pair in str(val).split(";"):
                    if "=" in pair:
                        ck, cv = pair.split("=", 1)
                        cookies[ck.strip()] = cv.strip()
            elif kl == "authorization":
                sv = str(val).strip()
                if sv.lower().startswith("bearer "):
                    tok = sv.split(" ", 1)[1].strip()
                    tokens["access_token"] = tok
                    if tok not in bearers:
                        bearers.append(tok)
                elif sv:
                    extra_auth[k] = sv
            elif kl in _EXTRA_AUTH_HDRS and val:
                extra_auth[k] = str(val)
            elif kl in _CSRF_HDRS and val:
                csrf_hdrs[k] = str(val)
    return emails, ids, res_ids, cookies, tokens, bearers, extra_auth, csrf_hdrs


def learn(store: FlowStore) -> dict[str, Identity]:
    out: dict[str, Identity] = {}
    per_user = {u: _collect(store, u) for u in ("A", "B")}

    # distinctive = appears for this user but not (or far less) for the other
    for user in ("A", "B"):
        other = "B" if user == "A" else "A"
        emails, ids, res_ids, cookies, tokens, bearers, extra_auth, csrf_hdrs = per_user[user]
        o_emails, o_ids, o_res_ids, _, _, _, _, _ = per_user[other]

        dist_emails = [e for e, _ in emails.most_common() if e not in o_emails]
        dist_ids = [i for i, _ in ids.most_common() if i not in o_ids]
        dist_res_ids = [r for r, _ in res_ids.most_common() if r not in o_res_ids]

        email = dist_emails[0] if dist_emails else None
        uid = dist_ids[0] if dist_ids else None

        oflow = parse_oauth(store, user)
        if oflow.id_token:
            tokens["id_token"] = oflow.id_token

        out[user] = Identity(
            user=user, user_id=uid, email=email,
            cookies=cookies, tokens=tokens,
            jwt_claims=oflow.id_token_claims,
            emails=dist_emails,
            user_ids=dist_ids,
            resource_ids=dist_res_ids,
            bearer_tokens=bearers,
            extra_auth_headers=extra_auth,
            csrf_headers=csrf_hdrs,
        )
    return out
