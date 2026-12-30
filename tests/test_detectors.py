from parser.oauth_flow import parse as parse_oauth
from parser.identity import learn
from checks.base import CheckInput
from checks.detectors import jwt_checks, oauth_params


def _ci(ctx, store, sig):
    oa = parse_oauth(store, "A")
    ob = parse_oauth(store, "B")
    ids = learn(store)
    return CheckInput(ctx, store, oa, ob, ids, [], sig, "http://127.0.0.1:5000")


def test_oauth_parse(ctx, ab_store):
    oa = parse_oauth(ab_store, "A")
    assert oa.authorize_url is not None
    assert oa.redirect_uri and "/cb" in oa.redirect_uri
    assert oa.state is None          # lab omits state
    assert oa.id_token is not None


def test_identity_diff(ctx, ab_store):
    ids = learn(ab_store)
    assert ids["A"].email == "alice@example.com"
    assert ids["B"].email == "bob@example.com"
    assert ids["A"].tokens.get("access_token") == "tok-alice"


def test_jwt_alg_none(ctx, ab_store):
    ci = _ci(ctx, ab_store, {"id": "jwt", "category": "jwt"})
    out = jwt_checks.run(ci)
    assert any("alg:none" in f.title for f in out)
    assert any(f.severity == "critical" for f in out)


def test_state_missing(ctx, ab_store):
    ci = _ci(ctx, ab_store, {"id": "s", "category": "oauth-csrf", "detector_fn": "state"})
    out = oauth_params.run(ci)
    assert out and out[0].category == "oauth-csrf"


def test_noauth_email_claim(ctx, ab_store):
    ci = _ci(ctx, ab_store, {"id": "n", "category": "account-linking", "detector_fn": "noauth"})
    out = oauth_params.run(ci)
    assert any("nOAuth" in f.title for f in out)
