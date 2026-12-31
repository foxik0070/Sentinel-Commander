"""A passkey as the second step of the sign-in, tried with an authenticator made of `cryptography`."""
import hashlib
import json
import os
import sys
from unittest import mock

import pyotp
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import auth, config, local_users, passkeys, state, utils  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

ORIGIN = "https://sentinel.example.org"
PASSWORD = "Test-secret-key-42"
XHR = {"X-CSRF-Token": "t"}


class Authenticator:
    def __init__(self, alg=-7):
        self.alg = alg
        self.key = ec.generate_private_key(ec.SECP256R1()) if alg == -7 else rsa.generate_private_key(65537, 2048)
        self.id = os.urandom(32)
        self.count = 0

    @staticmethod
    def _client(kind, challenge, origin, **more):
        return json.dumps({"type": kind, "challenge": challenge, "origin": origin, **more}).encode()

    def create(self, options, origin=ORIGIN, flags=0x45, host=None):
        auth_data = (hashlib.sha256((host or options["rp"]["id"]).encode()).digest() + bytes([flags]) + bytes(4) + bytes(16)
                     + len(self.id).to_bytes(2, "big") + self.id)
        spki = self.key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        return {"id": passkeys.b64(self.id), "publicKey": passkeys.b64(spki), "alg": self.alg,
                "clientDataJSON": passkeys.b64(self._client("webauthn.create", options["challenge"], origin)),
                "authenticatorData": passkeys.b64(auth_data)}

    def get(self, options, origin=ORIGIN, flags=0x05, host=None, kind="webauthn.get", count=None, **more):
        self.count = self.count + 1 if count is None else count
        auth_data = hashlib.sha256((host or options["rpId"]).encode()).digest() + bytes([flags]) + self.count.to_bytes(4, "big")
        client = self._client(kind, options["challenge"], origin, **more)
        how = (ec.ECDSA(hashes.SHA256()),) if self.alg == -7 else (padding.PKCS1v15(), hashes.SHA256())
        signature = self.key.sign(auth_data + hashlib.sha256(client).digest(), *how)
        return {"id": passkeys.b64(self.id), "clientDataJSON": passkeys.b64(client),
                "authenticatorData": passkeys.b64(auth_data), "signature": passkeys.b64(signature)}


@pytest.fixture(scope="module")
def app():
    before = state.DB_FILE
    application, tmp = _create_test_app()
    yield application
    state.DB_FILE = before
    os.unlink(tmp)


@pytest.fixture(autouse=True)
def clean(app):
    def _clear():
        utils.security.banned_ips.clear()
        utils.security.login_attempts.clear()
        utils.security._code_failures.clear()
        passkeys._challenges.clear()
    _clear()
    with mock.patch.object(auth, "_loopback_peer_uid", lambda addr, port: 33):
        yield
    _clear()


def account(name):
    """A local account with TOTP on; -> the TOTP secret"""
    local_users.create(name, PASSWORD, "admin", "test")
    secret = state.totp_setup(name)
    assert state.totp_enable(name, pyotp.TOTP(secret).now())
    _secrets[name] = secret
    return secret


def password_step(app, name):
    c = app.test_client()
    r = c.post("/login", data={"username": name, "password": PASSWORD})
    assert b"totp_code" in r.data
    return c, r


def signed_in(app, name):
    c, _ = password_step(app, name)
    with c.session_transaction() as s:
        pending = s.pop("_totp_pending_user")
        s.update(user=name, role=pending["role"], src=pending["src"], _suuid="s-" + name, csrf_token="t")
    state.session_register("s-" + name, name, pending["role"], "192.0.2.1", "test")
    return c


_secrets = {}


def options_to_add(c, password=PASSWORD, origin=ORIGIN, code=None):
    with c.session_transaction() as s:
        name = s.get("user")
    if code is None and name in _secrets:
        conn = state._get_conn()                        # a code is accepted once: forget the last one for the next
        conn.execute("UPDATE user_totp SET last_step=0 WHERE username=?", (name,))
        conn.commit()
        conn.close()
        code = pyotp.TOTP(_secrets[name]).now()
    return c.post("/api/2fa/passkeys/options", json={"password": password, "origin": origin, "code": code}, headers=XHR)


def register(app, name, device=None):
    c, device = signed_in(app, name), device or Authenticator()
    o = options_to_add(c).get_json()
    r = c.post("/api/2fa/passkeys", json={"name": "laptop", "credential": device.create(o)}, headers=XHR)
    assert r.status_code == 200, r.get_json()
    return c, device


def login_options(c, origin=ORIGIN):
    return c.post("/login/passkey/options", json={"origin": origin})


def finish(c, assertion):
    return c.post("/login/passkey", json=assertion)


def is_signed_in(c):
    with c.session_transaction() as s:
        return "user" in s


@pytest.mark.parametrize("name,alg", [("ecuser", -7), ("rsauser", -257)])
def test_register_and_sign_in(app, name, alg):
    account(name)
    _, device = register(app, name, Authenticator(alg))
    c, page = password_step(app, name)
    assert b"passkey-box" in page.data and ORIGIN.encode() in page.data
    r = finish(c, device.get(login_options(c).get_json()))
    assert r.status_code == 200 and r.get_json()["next"] == "/" and is_signed_in(c)
    assert state.passkey_list(name)[0]["sign_count"] == 1


def test_totp_still_works_and_a_passkey_is_not_a_password(app):
    secret = account("fallback")
    register(app, "fallback")
    c, _ = password_step(app, "fallback")
    state._get_conn().execute("UPDATE user_totp SET last_step=0").connection.commit()
    assert c.post("/login/totp", data={"totp_code": pyotp.TOTP(secret).now()}).status_code == 302 and is_signed_in(c)
    stranger = app.test_client()
    assert login_options(stranger).status_code == 401
    assert finish(stranger, {"id": "x"}).status_code == 401 and not is_signed_in(stranger)


def test_replayed_and_expired_challenge(app):
    account("replay")
    _, device = register(app, "replay", Authenticator())
    c, _ = password_step(app, "replay")
    o = login_options(c).get_json()
    with c.session_transaction() as s:
        earlier_cookie = dict(s)
    good = device.get(o)
    assert finish(c, good).status_code == 200
    again = app.test_client()
    with again.session_transaction() as s:
        s.update(earlier_cookie)                      # the cookie as it was before the challenge was used
    assert finish(again, good).status_code == 403 and not is_signed_in(again)
    c, _ = password_step(app, "replay")
    o = login_options(c).get_json()
    with mock.patch.object(passkeys.time, "time", return_value=__import__("time").time() + passkeys.LIFETIME + 1):
        with pytest.raises(passkeys.Refused):
            passkeys.take_challenge(next(iter(passkeys._challenges)), "login", "replay")
    assert finish(c, device.get(o)).status_code == 403


@pytest.mark.parametrize("why,change", [
    ("origin", {"origin": "https://sentinel.example.org.example.net"}),
    ("port", {"origin": ORIGIN + ":8443"}),
    ("rp", {"host": "example.net"}),
    ("presence", {"flags": 0x04}),
    ("verification", {"flags": 0x01}),
    ("type", {"kind": "webauthn.create"}),
    ("framed", {"crossOrigin": True}),
])
def test_refused_assertions(app, why, change):
    name = "bad-" + why
    account(name)
    _, device = register(app, name)
    c, _ = password_step(app, name)
    r = finish(c, device.get(login_options(c).get_json(), **change))
    assert r.status_code == 403 and not is_signed_in(c)
    assert len(utils.security._code_failures[name]) == 1


def test_wrong_key_other_users_key_and_counter(app):
    account("alice")
    account("bob")
    _, mine = register(app, "alice")
    _, theirs = register(app, "bob")
    c, _ = password_step(app, "alice")
    impostor = Authenticator()
    impostor.id = mine.id
    assert finish(c, impostor.get(login_options(c).get_json())).status_code == 403
    assert finish(c, theirs.get(login_options(c).get_json())).status_code == 403
    assert finish(c, mine.get(login_options(c).get_json(), count=5)).status_code == 200
    c, _ = password_step(app, "alice")
    assert finish(c, mine.get(login_options(c).get_json(), count=5)).status_code == 403 and not is_signed_in(c)


def test_same_limit_as_wrong_codes(app):
    account("limited")
    _, device = register(app, "limited")
    c, _ = password_step(app, "limited")
    for _ in range(utils.security.CODE_ATTEMPTS):
        utils.security.register_wrong_code("limited")
    state.session_remove("s-limited")
    with mock.patch.object(state, "session_from_address", return_value=False):
        assert login_options(c).status_code == 429
        assert finish(c, {"id": passkeys.b64(device.id)}).status_code == 429
    assert not is_signed_in(c)


def test_registering_needs_password_totp_and_a_usable_origin(app):
    account("careful")
    c = signed_in(app, "careful")
    assert options_to_add(c, password="test-secret-key-wrong").status_code == 403
    assert options_to_add(c, origin="http://sentinel.example.org").status_code == 400
    assert options_to_add(c, origin="https://192.0.2.10").status_code == 400
    device = Authenticator()
    # without the password step there is no challenge to register against
    fake = {"challenge": passkeys.b64(b"x" * 32), "rp": {"id": "sentinel.example.org"}}
    assert c.post("/api/2fa/passkeys", json={"credential": device.create(fake)}, headers=XHR).status_code == 400
    assert c.post("/api/2fa/passkeys/options", json={"password": PASSWORD, "origin": ORIGIN}).status_code == 403   # no CSRF token
    o = options_to_add(c).get_json()
    assert c.post("/api/2fa/passkeys", json={"credential": device.create(o, host="example.net")}, headers=XHR).status_code == 400
    assert c.post("/api/2fa/passkeys", json={"credential": device.create(o)}, headers=XHR).status_code == 400   # used up
    assert state.passkey_list("careful") == []
    local_users.create("nototp", PASSWORD, "admin", "test")
    c = app.test_client()
    with c.session_transaction() as s:
        s.update(user="nototp", role="admin", src="local", _suuid="s-nototp", csrf_token="t")
    state.session_register("s-nototp", "nototp", "admin", "192.0.2.1", "test")
    assert options_to_add(c).status_code == 409


def test_remove_needs_password_and_owner_and_2fa_off_removes_all(app):
    account("owner")
    account("other")
    c, device = register(app, "owner")
    other = signed_in(app, "other")
    cred = passkeys.b64(device.id)
    drop = "/api/2fa/passkeys/delete"
    assert other.post(drop, json={"id": cred, "password": PASSWORD}, headers=XHR).status_code == 404
    assert c.post(drop, json={"id": cred, "password": "wrong~password"}, headers=XHR).status_code == 403
    assert [p["name"] for p in c.get("/api/2fa/passkeys").get_json()["passkeys"]] == ["laptop"]
    assert c.post(drop, json={"id": cred, "password": PASSWORD}, headers=XHR).status_code == 200
    register(app, "owner")
    assert state.totp_disable("OWNER") and state.passkey_list("owner") == []


def test_api_key_cannot_touch_passkeys(app):
    with mock.patch.object(config, "CLIENT_API_KEY", "client~key~0123456789", create=True):
        r = app.test_client().get("/api/2fa/passkeys", headers={"X-API-Key": "client~key~0123456789"})
    assert r.status_code in (401, 403)


def test_adding_a_passkey_needs_a_valid_code(app):
    account("nocode")
    c = signed_in(app, "nocode")
    assert options_to_add(c, code="").status_code == 403
    assert options_to_add(c, code="000000x").status_code == 403
    assert options_to_add(c).status_code == 200
