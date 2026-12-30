import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.config import build_context
from core.models import FlowRecord


class FakeStore:
    def __init__(self, flows):
        self.flows = flows

    def iter_flows(self, user=None):
        for u, fl in self.flows.items():
            if user and u != user:
                continue
            for f in fl:
                yield f


BASE = "http://127.0.0.1:5000"


def _jwt_none(email):
    import base64
    h = base64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode()
    p = base64.urlsafe_b64encode(
        json.dumps({"email": email, "email_verified": False, "sub": "1"}).encode()
    ).rstrip(b"=").decode()
    return f"{h}.{p}."


@pytest.fixture
def ctx(tmp_path):
    return build_context(run_dir=str(tmp_path / "run"))


@pytest.fixture
def ab_store():
    flows = {
        "A": [
            FlowRecord("A", "GET",
                       f"{BASE}/authorize?client_id=x&redirect_uri={BASE}/cb&response_type=code",
                       "127.0.0.1", "/authorize", status=302),
            FlowRecord("A", "GET", f"{BASE}/token", "127.0.0.1", "/token", status=200,
                       resp_body=json.dumps({"access_token": "tok-alice",
                                             "id_token": _jwt_none("alice@example.com")})),
            FlowRecord("A", "GET", f"{BASE}/api/user/1", "127.0.0.1", "/api/user/1",
                       req_headers={"Authorization": "Bearer tok-alice"}, status=200,
                       resp_body=json.dumps({"id": "1", "email": "alice@example.com"})),
        ],
        "B": [
            FlowRecord("B", "GET", f"{BASE}/api/user/2", "127.0.0.1", "/api/user/2",
                       req_headers={"Authorization": "Bearer tok-bob"}, status=200,
                       resp_body=json.dumps({"id": "2", "email": "bob@example.com"})),
        ],
    }
    return FakeStore(flows)
