"""Settings of the wall displays: who may read and change them, what the dashboard is told, and what goes with the key."""
import os
import sys
from unittest import mock

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import display_settings, local_users, state, utils  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

PASSWORD = "Test-secret-key-42"
CSRF = {"X-CSRF-Token": "t"}


@pytest.fixture(scope="module")
def app():
    before = state.DB_FILE
    application, tmp = _create_test_app()
    from sentinel.routes import dashboard, system_reports
    application.register_blueprint(dashboard.create_blueprint(mock.MagicMock()))
    if "/api/display" not in {r.rule for r in application.url_map.iter_rules()}:
        application.register_blueprint(system_reports.create_blueprint(mock.MagicMock()))
    for name, role in (("aboss", "admin"), ("other", "admin"), ("aview", "viewer")):
        local_users.create(name, PASSWORD, role, "test")
    yield application
    state.DB_FILE = before
    os.unlink(tmp)


@pytest.fixture(autouse=True)
def clean(app):
    utils.security.banned_ips.clear()
    utils.security.login_attempts.clear()
    conn = state._get_conn()
    for table in ("api_keys", "display_settings", "dashboard_links"):
        conn.execute("DELETE FROM " + table)
    conn.commit()
    conn.close()


def person(app, name="aboss", role="admin"):
    client = app.test_client()
    with client.session_transaction() as s:
        s.update(user=name, role=role, src="local", _suuid="disp-" + name, csrf_token="t")
    state.session_register("disp-" + name, name, role, "192.0.2.1", "test")
    return client


def paired(owner="aboss"):
    key = state.create_api_key(f"dashboard wall {owner}", "read:display", None, owner)
    return key, state.verify_api_key(key)["id"]


def ask(app, key, **headers):
    return app.test_client().get("/api/display?lang=en", headers={"X-API-Key": key, **headers})


def test_the_window_lists_the_keys_of_displays_only(app):
    _, ident = paired()
    state.create_api_key("script", "read", None, "aboss")
    got = person(app).get("/api/dashboard/displays").get_json()["displays"]
    assert [(d["id"], d["removable"], d["settings"]["lang"], d["version"]) for d in got] == [(ident, True, "auto", "")]
    assert person(app, "other").get("/api/dashboard/displays").get_json()["displays"][0]["removable"] is False


def test_only_an_administrator_in_the_web_reads_and_changes(app):
    key, ident = paired()
    admin_key = state.create_api_key("robot", "admin", None, "aboss")
    for headers in ({"X-API-Key": key}, {"X-API-Key": admin_key}):
        client = app.test_client()
        assert client.get("/api/dashboard/displays", headers=headers).status_code in (401, 403)
        assert client.put(f"/api/dashboard/displays/{ident}", json={"public": True}, headers=headers).status_code in (401, 403)
    viewer = person(app, "aview", "viewer")
    assert viewer.get("/api/dashboard/displays").status_code == 403
    assert viewer.put(f"/api/dashboard/displays/{ident}", json={}, headers=CSRF).status_code == 403
    assert app.test_client().get("/api/dashboard/displays").status_code in (401, 302)
    assert person(app).put(f"/api/dashboard/displays/{ident}", json={"public": True}).status_code in (400, 403)   # no CSRF token
    assert display_settings.listing()[0]["settings"]["public"] is False


def test_what_is_saved_is_what_the_display_is_told(app):
    key, ident = paired()
    first = ask(app, key)
    assert "settings" not in first.get_json()                # nothing chosen: the display keeps what it has
    change = {"name": "Hall\n", "lang": "en", "size": "larger", "globe": False, "pulses": True, "weak": "auto",
              "hide": ["duty", "clock"], "public": True, "night": "23-7", "sound": False}
    assert person(app).put(f"/api/dashboard/displays/{ident}", json=change, headers=CSRF).status_code == 200
    later = ask(app, key, **{"If-None-Match": first.headers["ETag"]})
    assert later.status_code == 200 and later.get_json()["settings"] == {
        "lang": "en", "size": "larger", "globe": False, "hide": ["clock", "duty"], "public": True, "night": "23-7", "sound": False}
    assert ask(app, key, **{"If-None-Match": later.headers["ETag"]}).status_code == 304
    assert display_settings.listing()[0]["settings"]["name"] == "Hall"
    other_key, _ = paired()
    assert "settings" not in ask(app, other_key).get_json()
    person(app).put(f"/api/dashboard/displays/{ident}", json={}, headers=CSRF)
    assert ask(app, key).get_json()["settings"] == {}        # taken back: the display is told so


@pytest.mark.parametrize("bad", [{"mode": "full"}, {"lang": "de"}, {"public": "yes"}, {"night": "5-5"}, {"night": "25-6"},
                                 {"hide": ["everything"]}, {"sound": 1}, {"size": None}, []])
def test_wrong_values_are_refused(app, bad):
    _, ident = paired()
    assert person(app).put(f"/api/dashboard/displays/{ident}", json=bad, headers=CSRF).status_code == 400


def test_only_a_display_takes_settings_and_they_go_with_its_key(app):
    other = state.verify_api_key(state.create_api_key("script", "read", None, "aboss"))["id"]
    client = person(app)
    assert client.put(f"/api/dashboard/displays/{other}", json={}, headers=CSRF).status_code == 404
    _, ident = paired()
    client.put(f"/api/dashboard/displays/{ident}", json={"public": True}, headers=CSRF)
    state.delete_api_key(ident)
    conn = state._get_conn()
    assert conn.execute("SELECT COUNT(*) FROM display_settings").fetchone()[0] == 0
    conn.close()
    _, ident = paired("leaving")
    client.put(f"/api/dashboard/displays/{ident}", json={"public": True}, headers=CSRF)
    state.delete_api_keys_of("leaving")
    assert display_settings.listing() == []


def test_the_window_shows_what_the_display_says_about_itself(app):
    key, _ = paired()
    ask(app, key)
    assert (display_settings.listing()[0]["controls"], display_settings.listing()[0]["version"]) == (None, "")     # an older one
    ask(app, key, **{"X-Display-Controls": "0", "X-Dashboard-Version": "2026.12.003"})
    got = display_settings.listing()[0]
    assert got["controls"] is False and got["version"] == "2026.12.003" and got["last_seen"]
    ask(app, key, **{"X-Display-Controls": "1", "X-Dashboard-Version": "<b>"})
    got = display_settings.listing()[0]
    assert got["controls"] is True and got["version"] == ""


def test_settings_that_cannot_be_read_are_left_out(app):
    key, _ = paired()
    with mock.patch.object(display_settings, "_row", side_effect=OSError("disk")):
        r = ask(app, key)
    assert r.status_code == 200 and "settings" not in r.get_json()


def test_the_menu_and_the_window_are_in_the_page_of_an_administrator(app):
    with open(os.path.join(_ROOT, "sentinel", "templates", "index.html"), encoding="utf-8") as f:
        page = f.read()
    assert 'onclick="openDisplays()"' in page and 'id="displays-modal"' in page and "script-displays.min.js" in page
