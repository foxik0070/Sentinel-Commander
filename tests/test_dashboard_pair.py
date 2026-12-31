"""Approval of a wall display: who may sign one, what is signed, and that nothing goes to an address from the request."""
import base64
import hashlib
import hmac
import json
import os
import sys
from unittest import mock

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import auth, config, dashboard_pair, local_users, state, utils  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

PASSWORD = "Test-secret-key-42"
SECRET = "s~" * 20
URL = "https://dashboard.example.org"
FORM = {"csrf_token": "t", "code": "abcd-efgh", "name": "Office TV", "mode": "public", "password": PASSWORD}


@pytest.fixture(scope="module")
def app():
    before = state.DB_FILE
    application, tmp = _create_test_app()
    from sentinel.routes import dashboard as routes
    application.register_blueprint(routes.create_blueprint(mock.MagicMock()))
    for name, role in (("dboss", "admin"), ("dview", "viewer")):
        local_users.create(name, PASSWORD, role, "test")
    yield application
    state.DB_FILE = before
    os.unlink(tmp)


@pytest.fixture(autouse=True)
def clean(app):
    utils.security.banned_ips.clear()
    utils.security.login_attempts.clear()
    with mock.patch.object(auth, "_loopback_peer_uid", lambda addr, port: 33), \
            mock.patch.object(config, "DASHBOARD_URL", URL), mock.patch.object(config, "DASHBOARD_SECRET", SECRET):
        yield
    utils.security.banned_ips.clear()
    utils.security.login_attempts.clear()


def person(app, name="dboss", role="admin"):
    client = app.test_client()
    with client.session_transaction() as s:
        s.update(user=name, role=role, src="local", _suuid="dash-" + name, csrf_token="t")
    state.session_register("dash-" + name, name, role, "192.0.2.1", "test")
    return client


def link_of(response):
    text = response.get_data(as_text=True)
    return text.split('<a class="go" href="', 1)[1].split('"', 1)[0] if 'class="go"' in text else None


def test_signed_for_the_configured_dashboard_only(app):
    r = person(app).post("/dashboard/approve?next=https://evil.example.org", data={**FORM, "url": "https://evil.example.org"})
    assert r.status_code == 200 and "evil" not in r.get_data(as_text=True).split("<form")[0]
    link = link_of(r)
    assert link.startswith(URL + "/approve#sdp1.")
    version, payload, signature = link.split("#")[1].split(".")
    pad = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    assert hmac.compare_digest(pad(signature), hmac.new(SECRET.encode(), f"{version}.{payload}".encode(), hashlib.sha256).digest())
    signed = json.loads(pad(payload))
    assert signed["code"] == "ABCDEFGH" and signed["mode"] == "public" and signed["by"] == "dboss"
    assert signed["night"] == "22-6" and signed["sound"] is False and signed["exp"] > 0


def test_off_until_configured(app):
    with mock.patch.object(config, "DASHBOARD_URL", ""):
        assert person(app).get("/dashboard/approve").status_code == 404


def test_form_page(app):
    for lang, word in (("cs", "Vaše heslo"), ("en", "Your password")):
        r = person(app).get(f"/dashboard/approve?lang={lang}")
        assert r.status_code == 200 and word in r.get_data(as_text=True)


@pytest.mark.parametrize("change, status", [
    ({"password": "wrong~one"}, 403), ({"password": ""}, 403), ({"code": "ABC"}, 400), ({"code": "ABCD-EFG0"}, 400),
    ({"mode": ""}, 400), ({"mode": "admin"}, 400), ({"name": ""}, 400), ({"night": "25-6"}, 400), ({"csrf_token": "x"}, 403),
])
def test_refused(app, change, status):
    r = person(app).post("/dashboard/approve", data={**FORM, **change})
    assert r.status_code == status and b"sdp1." not in r.data


def test_wrong_passwords_are_counted(app):
    client = person(app)
    client.environ_base["REMOTE_ADDR"] = "198.51.100.7"           # the machine itself is never banned
    codes = [client.post("/dashboard/approve", data={**FORM, "password": "wrong~one"}).status_code for _ in range(20)]
    assert codes[0] == 403
    r = client.post("/dashboard/approve", data=FORM)
    assert r.status_code in (403, 429) and b"sdp1." not in r.data


def test_viewer_and_keys_are_refused(app):
    assert person(app, "dview", "viewer").post("/dashboard/approve", data=FORM).status_code == 403
    for scope in ("read", "admin", "read:display"):
        key = state.create_api_key("dash " + scope, scope, created_by="dboss")
        assert app.test_client().get("/dashboard/approve", headers={"X-API-Key": key}).status_code in (401, 403)
    assert app.test_client().post("/dashboard/approve", data=FORM).status_code in (302, 401, 403)      # to the sign-in


@pytest.mark.parametrize("url, ok", [
    (URL, True), ("http://localhost:5059", True), ("http://dashboard.example.org", False), ("javascript:alert(1)", False),
    ("https://user@dashboard.example.org", False), ("https://dashboard.example.org/?a=1", False), ("//example.org", False),
])
def test_address_of_the_dashboard(url, ok):
    assert dashboard_pair.address_ok(url) is ok
