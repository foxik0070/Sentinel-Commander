"""Phone keys, wrong codes when 2FA is changed, the end of a ban, wall displays and batch SSH (release 205)."""
import time
from unittest import mock

import pyotp
import pytest

from sentinel import actions, audit, config, local_users, phone_keys, state, utils
from tests import test_display_settings as disp
from tests.test_phone_keys import (APPROVE, PASSWORD, Phone, account, app, clean, enrolled, machine, refused)  # noqa: F401


def session_of(app, name, role="superadmin"):
    c = app.test_client()
    with c.session_transaction() as s:
        s.update(user=name, role=role, src="local", _suuid="s205-" + name, csrf_token="t")
    state.session_register("s205-" + name, name, role, "192.0.2.1", "test")
    return c


def code(secret, step=0):
    return pyotp.TOTP(secret).at(time.time() + 30 * step)


def test_a_key_is_gone_when_2fa_is_turned_on_and_off_again(app):
    c, phone = enrolled(app)
    secret = state.totp_setup("boss")
    assert state.totp_enable("boss", code(secret))
    assert phone_keys.of("boss") == []
    state.totp_disable("boss")
    assert phone_keys.get(phone.id) is None


def test_setting_up_2fa_again_ends_the_keys(app):
    account("boss", totp=True)
    phone_keys.add("boss", "local", "p", Phone().public)
    state.totp_setup("boss")
    assert phone_keys.of("boss") == []


def test_a_changed_password_of_config_yaml_ends_the_keys_for_good(app):
    with mock.patch.object(config, "WEB_USER", "cfg205"), mock.patch.object(config, "WEB_PASS", PASSWORD):
        phone_keys.add("cfg205", "config", "p", Phone().public)
        phone_keys.purge_config_accounts()
        assert len(phone_keys.of("cfg205")) == 1
        with mock.patch.object(config, "WEB_PASS", PASSWORD + "-2"):
            phone_keys.purge_config_accounts()
        assert phone_keys.of("cfg205") == []


def test_junk_from_the_same_address_does_not_lock_out_the_phone(app):
    c, phone = enrolled(app)
    junk = {"X-Phone-Key": "unknown", "X-Phone-Nonce": "n", "X-Phone-Expires": "1", "X-Phone-Signature": "AA=="}
    for _ in range(phone_keys.FAILURES[0]):
        refused(c.post(APPROVE, json={}, headers=junk), "phone_key_unknown")
    refused(c.post(APPROVE, json={}, headers=junk), "too_many", 429)
    assert phone.send(c, APPROVE, machine()).status_code == 200
    for _ in range(phone_keys.FAILURES[0]):
        refused(c.post(APPROVE, json={}, headers={**junk, "X-Phone-Key": phone.id}), "phone_signature")
    refused(phone.send(c, APPROVE, machine()), "too_many", 429)


def test_another_address_does_not_push_out_the_numbers_of_the_phone(app):
    c, phone = enrolled(app)
    mine, _ = phone_keys.challenge(phone.id, "192.0.2.5")
    for i in range(20):
        phone_keys.challenge(phone.id, "198.51.100.9")
    assert mine in phone_keys._nonces
    assert len(phone_keys._nonces) == phone_keys._OPEN_PER_KEY + 1


def test_a_full_list_is_of_addresses_that_hold_the_most(app, monkeypatch):
    c, phone = enrolled(app)
    monkeypatch.setattr(phone_keys, "_OPEN_ALL", 4)
    mine, _ = phone_keys.challenge(phone.id, "192.0.2.5")
    for _ in range(8):
        phone_keys.challenge(phone.id, "198.51.100.9")
    assert mine in phone_keys._nonces and len(phone_keys._nonces) <= 4


def test_an_application_installed_again_replaces_its_key(app):
    c, first = enrolled(app)
    others = [Phone() for _ in range(phone_keys.MAX_PER_USER - 1)]
    for p in others:
        assert p.enrol(c, "boss").status_code == 200
    phone_keys._query("UPDATE phone_keys SET last_used=datetime('now')")
    refused(Phone().enrol(c, "boss"), "too_many", 409)
    again = Phone()
    assert again.enrol(c, "boss", replaces=first.id).status_code == 200
    assert phone_keys.get(first.id) is None and len(phone_keys.of("boss")) == phone_keys.MAX_PER_USER


def test_at_the_limit_an_unused_key_makes_room(app):
    c, first = enrolled(app)
    for _ in range(phone_keys.MAX_PER_USER - 1):
        assert Phone().enrol(c, "boss").status_code == 200
    phone_keys._query("UPDATE phone_keys SET last_used=datetime('now') WHERE id=?", (first.id,))
    assert Phone().enrol(c, "boss").status_code == 200
    assert phone_keys.get(first.id) and len(phone_keys.of("boss")) == phone_keys.MAX_PER_USER


def test_replaces_does_not_reach_another_account(app):
    c, theirs = enrolled(app)
    account("boss2")
    assert Phone().enrol(c, "boss2", replaces=theirs.id).status_code == 200
    assert phone_keys.get(theirs.id)


@pytest.mark.parametrize("path", ["/api/2fa/disable", "/api/2fa/enable"])
def test_wrong_codes_when_2fa_is_changed_run_out(app, path):
    secret = account("boss", totp=True)
    if path.endswith("enable"):
        secret = state.totp_setup("boss")
    c = session_of(app, "boss")
    wrong = "000000" if code(secret) != "000000" else "111111"
    for _ in range(utils.security.CODE_ATTEMPTS):
        utils.security.login_attempts.clear()
        utils.security.banned_ips.clear()
        assert c.post(path, json={"code": wrong}, headers={"X-CSRF-Token": "t"}).status_code in (400, 403)
    utils.security.banned_ips.clear()
    assert c.post(path, json={"code": code(secret, 1)}, headers={"X-CSRF-Token": "t"}).status_code == 429


def test_a_ban_removed_between_two_reads_is_no_error(monkeypatch):
    class Vanishing(dict):
        def __contains__(self, key):
            return True

    monkeypatch.setattr(utils.security, "banned_ips", Vanishing())
    assert utils.security.is_ip_banned("192.0.2.77") is False


def test_only_the_owner_or_a_superadmin_changes_a_display(app):
    application, tmp = disp._create_test_app()
    from sentinel.routes import dashboard
    application.register_blueprint(dashboard.create_blueprint(mock.MagicMock()))
    utils.security.banned_ips.clear()
    for name, role in (("boss205", "superadmin"), ("adm205", "admin")):
        if local_users.is_enabled(name) is None:
            local_users.create(name, PASSWORD, role, "test")
    _, ident = disp.paired("boss205")
    other = disp.person(application, "adm205")
    assert other.put(f"/api/dashboard/displays/{ident}", json={"public": True}, headers=disp.CSRF).status_code == 403
    owner = disp.person(application, "boss205", "superadmin")
    assert owner.put(f"/api/dashboard/displays/{ident}", json={"public": True}, headers=disp.CSRF).status_code == 200
    assert [(r["actor"], r["target"]) for r in audit.query(q="display_settings")[1]] == [("boss205", f"#{ident}")]
