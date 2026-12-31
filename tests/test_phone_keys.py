"""Superadmin actions signed by the key of a phone (docs/phone-signature.md), tried with keys made by `cryptography`."""
import base64
import json
import os
import sys
import time
from unittest import mock

import pyotp
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import auth, config, local_users, phone_keys, state, utils  # noqa: E402
from sentinel.routes import phone_keys as routes  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

PASSWORD = "Test-secret-key-42"
APPROVE, DELETE, IGNORE = "/api/agents/approve", "/api/agents/delete", "/api/agents/ignore_offline"


class Phone:
    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.id = None

    @property
    def public(self):
        return base64.b64encode(self.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()

    def enrol(self, c, user, password=PASSWORD, **more):
        r = c.post("/api/me/phone-keys", json={"username": user, "password": password, "public_key": self.public,
                                               "name": "test phone", **more})
        if r.status_code == 200:
            self.id = r.get_json()["id"]
        return r

    def headers(self, c, path, body, method="POST", nonce=None):
        got = nonce or c.post("/api/me/phone-keys/challenge", json={"key_id": self.id}).get_json()
        text = phone_keys.message(method, path, body.encode(), got["nonce"], got["expires"], self.id)
        return {"X-Phone-Key": self.id, "X-Phone-Nonce": got["nonce"], "X-Phone-Expires": str(got["expires"]),
                "X-Phone-Signature": base64.b64encode(self.key.sign(text, ec.ECDSA(hashes.SHA256()))).decode(),
                "Content-Type": "application/json"}

    def send(self, c, path, data, **more):
        body = json.dumps(data)
        return c.post(path, data=body, headers={**self.headers(c, path, body), **more})


@pytest.fixture(scope="module")
def app():
    before = state.DB_FILE
    application, tmp = _create_test_app()
    application.register_blueprint(routes.create_blueprint(application.sentinel_service))
    yield application
    state.DB_FILE = before
    os.unlink(tmp)


@pytest.fixture(autouse=True)
def clean(app):
    def _clear():
        utils.security.banned_ips.clear()
        utils.security.login_attempts.clear()
        utils.security._code_failures.clear()
        phone_keys.forget_all()
        phone_keys._query("DELETE FROM phone_keys")
    _clear()
    with mock.patch.object(auth, "_loopback_peer_uid", lambda addr, port: 33):
        yield
    _clear()


def account(name, role="superadmin", totp=False):
    if local_users.is_enabled(name) is not None:
        local_users.delete(name)
    local_users.create(name, PASSWORD, role, "test")
    if not totp:
        state.totp_disable(name)
        return None
    secret = state.totp_setup(name)
    assert state.totp_enable(name, pyotp.TOTP(secret).at(time.time() - 30))
    return secret


def machine(name="host1"):
    state.register_new_agent(name, "a" * 64)
    state.set_agent_approved(name, False)
    return {"hostname": name}


def enrolled(app, name="boss", role="superadmin"):
    account(name, role)
    c, phone = app.test_client(), Phone()
    assert phone.enrol(c, name).status_code == 200
    return c, phone


def refused(response, code, status=403):
    assert (response.status_code, response.get_json()) == (status, {"error": code})


def test_a_signed_approval_of_an_account_with_a_second_factor(app):
    secret = account("twofa", totp=True)
    c, phone = app.test_client(), Phone()
    refused(phone.enrol(c, "twofa"), "code_needed")
    refused(phone.enrol(c, "twofa", code="000000"), "code")
    assert phone.enrol(c, "twofa", code=pyotp.TOTP(secret).now()).status_code == 200
    data = machine()
    assert phone.send(c, APPROVE, data).status_code == 200
    assert state.is_agent_approved("host1")
    assert phone.send(c, IGNORE, {**data, "ignore": True}).status_code == 200
    assert phone.send(c, DELETE, data).status_code == 200
    assert state.agent_token_row("host1") is None


def test_enrolment_needs_a_full_sign_in(app):
    account("boss")
    account("low", role="operator")
    c, phone = app.test_client(), Phone()
    refused(phone.enrol(c, "boss", password="test-secret-key-wrong"), "password")
    refused(phone.enrol(c, "low"), "notallowed")
    refused(phone.enrol(c, "nobody"), "password")
    key = state.create_api_key("k-full", "admin", created_by="boss")
    refused(c.post("/api/me/phone-keys", json={"public_key": phone.public}, headers={"X-API-Key": key}), "password")
    assert c.post("/api/me/phone-keys", json={"username": "boss", "password": PASSWORD, "public_key": "AAAA"}).status_code == 400
    assert phone.enrol(c, "boss").status_code == 200
    refused(phone.enrol(c, "boss"), "registered", 409)


def test_a_signature_works_once_and_for_what_was_signed(app):
    c, phone = enrolled(app)
    data = machine()
    body = json.dumps(data)
    headers = phone.headers(c, APPROVE, body)
    refused(c.post(DELETE, data=body, headers=headers), "phone_signature")          # another route
    refused(c.post(APPROVE, data=body, headers=headers), "phone_signature")         # the number is spent
    headers = phone.headers(c, APPROVE, body)
    refused(c.post(APPROVE, data=json.dumps({"hostname": "host2"}), headers=headers), "phone_signature")
    headers = phone.headers(c, APPROVE, body)
    assert c.post(APPROVE, data=body, headers=headers).status_code == 200
    refused(c.post(APPROVE, data=body, headers=headers), "phone_signature")         # replay
    refused(c.post(APPROVE + "?x=1", data=body, headers=phone.headers(c, APPROVE, body)), "phone_route")
    stranger = Phone()
    stranger.id = phone.id
    refused(stranger.send(c, APPROVE, data), "phone_signature")


def test_only_the_listed_routes_and_never_with_something_else_instead(app):
    c, phone = enrolled(app)
    refused(phone.send(c, "/api/agents/register", {"hostname": "x1"}), "phone_route")
    refused(phone.send(c, "/api/local_users", {"username": "x", "password": PASSWORD}), "phone_route")
    key = state.create_api_key("k-full-2", "admin", created_by="boss")
    data = machine()
    body = json.dumps(data)
    headers = {**phone.headers(c, APPROVE, body), "X-API-Key": key, "X-Phone-Signature": "AAAA"}
    refused(c.post(APPROVE, data=body, headers=headers), "phone_signature")
    assert not state.is_agent_approved("host1")


def test_an_expired_number_and_a_number_of_another_key(app):
    c, phone = enrolled(app)
    body = json.dumps(machine())
    headers = phone.headers(c, APPROVE, body)
    with mock.patch.object(phone_keys.time, "time", return_value=time.time() + phone_keys.LIFETIME + 2):
        refused(c.post(APPROVE, data=body, headers=headers), "phone_signature")
    _, other = enrolled(app, "boss2")
    theirs = c.post("/api/me/phone-keys/challenge", json={"key_id": other.id}).get_json()
    refused(c.post(APPROVE, data=body, headers=phone.headers(c, APPROVE, body, nonce=theirs)), "phone_signature")


def test_the_rights_of_the_time_of_use(app):
    c, phone = enrolled(app)
    data = machine()
    state.set_user_role("boss", "admin")
    assert phone.send(c, APPROVE, data).status_code == 403
    assert not state.is_agent_approved("host1")
    assert phone.send(c, IGNORE, {**data, "ignore": True}).status_code == 200
    state.set_user_role("boss", "viewer")
    assert phone.send(c, IGNORE, {**data, "ignore": False}).status_code == 403


@pytest.mark.parametrize("change", [
    lambda: local_users.change_password("boss", "Another~secret-key-7"),
    lambda: local_users.set_enabled("boss", False),
    lambda: local_users.delete("boss"),
])
def test_revoked_with_the_account(app, change):
    c, phone = enrolled(app)
    change()
    assert phone_keys.get(phone.id) is None
    refused(c.post("/api/me/phone-keys/challenge", json={"key_id": phone.id}), "phone_key_unknown", 404)


def test_revoked_by_a_new_second_factor_and_by_a_change_made_elsewhere(app):
    c, phone = enrolled(app)
    secret = state.totp_setup("boss")
    assert state.totp_enable("boss", pyotp.TOTP(secret).now())
    assert phone_keys.get(phone.id) is None          # at once, not at its next use
    refused(c.post("/api/me/phone-keys/challenge", json={"key_id": phone.id}), "phone_key_unknown", 404)


def test_a_password_of_config_yaml_changed(app, monkeypatch):
    monkeypatch.setattr(config, "WEB_USER", "owner")
    monkeypatch.setattr(config, "WEB_PASS", PASSWORD)
    c, phone = app.test_client(), Phone()
    assert phone.enrol(c, "owner").status_code == 200
    assert phone.send(c, APPROVE, machine()).status_code == 200
    monkeypatch.setattr(config, "WEB_PASS", "Changed~in-the-file-1")
    refused(phone.send(c, APPROVE, machine()), "phone_key_unknown")


def test_listing_and_revoking(app):
    c, phone = enrolled(app)
    _, other = enrolled(app, "adm", role="admin")
    mine = state.create_api_key("k-adm", "write", created_by="adm")
    theirs = c.get("/api/me/phone-keys", headers={"X-API-Key": mine}).get_json()["keys"]
    assert [k["id"] for k in theirs] == [other.id] and "public_key" not in theirs[0]
    assert c.delete(f"/api/me/phone-keys/{phone.id}", headers={"X-API-Key": mine}).status_code == 404
    boss = state.create_api_key("k-boss", "admin", created_by="boss")
    assert len(c.get("/api/me/phone-keys", headers={"X-API-Key": boss}).get_json()["keys"]) == 2
    assert c.delete(f"/api/me/phone-keys/{other.id}", headers={"X-API-Key": boss}).status_code == 200
    refused(c.post("/api/me/phone-keys/challenge", json={"key_id": other.id}), "phone_key_unknown", 404)
    reader = state.create_api_key("k-read", "read", created_by="boss")
    assert c.delete(f"/api/me/phone-keys/{phone.id}", headers={"X-API-Key": reader}).status_code == 404
    assert c.get("/api/me/phone-keys").status_code in (302, 401)      # nobody signed in


def test_rate_limits(app):
    c, phone = enrolled(app)
    body = json.dumps(machine())
    for _ in range(phone_keys.FAILURES[0]):
        refused(c.post(APPROVE, data=body, headers={"X-Phone-Key": phone.id, "X-Phone-Signature": "AAAA"}), "phone_signature")
    refused(phone.send(c, APPROVE, {"hostname": "host1"}), "too_many", 429)
    phone_keys.forget_all()
    for _ in range(phone_keys.ASKS[0]):
        assert c.post("/api/me/phone-keys/challenge", json={"key_id": phone.id}).status_code == 200
    refused(c.post("/api/me/phone-keys/challenge", json={"key_id": phone.id}), "too_many", 429)
