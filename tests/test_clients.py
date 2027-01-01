"""The clients of the Devices window: what is listed, who sees what, and what a client may say about itself."""
import os
import sys
import time

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import clients, local_users, state, utils  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

PASSWORD = "Test-secret-key-42"
CSRF = {"X-CSRF-Token": "t"}
REPORT = {"client": "app", "version": "2027.01.002", "device_id": "dev-1", "name": "Pixel", "platform": "Android 15",
          "watches": [{"name": "Watch5", "version": "2027.01.001", "app": True}]}


@pytest.fixture(scope="module")
def app():
    before = state.DB_FILE
    application, tmp = _create_test_app()
    for name, role in (("aboss", "admin"), ("aview", "viewer"), ("zroot", "superadmin")):
        local_users.create(name, PASSWORD, role, "test")
    yield application
    state.DB_FILE = before
    os.unlink(tmp)


@pytest.fixture(autouse=True)
def clean(app):
    utils.security.banned_ips.clear()
    utils.security.login_attempts.clear()
    clients._noted.clear()
    conn = state._get_conn()
    for table in ("api_keys", "display_settings", "dashboard_links", "client_reports", "phone_keys", "user_phones"):
        conn.execute("DELETE FROM " + table)
    conn.commit()
    conn.close()


def person(app, name="aboss", role="admin"):
    client = app.test_client()
    with client.session_transaction() as s:
        s.update(user=name, role=role, src="local", _suuid="cl-" + name, csrf_token="t")
    state.session_register("cl-" + name, name, role, "192.0.2.1", "test")
    return client


def key(owner, name="mobile-dev-1", scope="write"):
    raw = state.create_api_key(name, scope, None, owner)
    return raw, state.verify_api_key(raw)["id"]


def say(app, raw, body, **headers):
    return app.test_client().post("/api/clients/self", json=body, headers={"X-API-Key": raw, **headers})


def listed(client):
    r = client.get("/api/clients")
    assert r.status_code == 200, r.get_data()
    return r.get_json()["clients"]


def test_a_phone_says_its_version_and_watch(app):
    raw, _ = key("aboss")
    assert say(app, raw, REPORT).get_json() == {"status": "ok", "again_after_s": clients.AGAIN_S}
    got = listed(person(app))
    assert [(c["type"], c["name"], c["version"], c["state"], c["owner"]) for c in got] == [
        ("phone", "Pixel", "2027.01.002", "online", "aboss"), ("watch", "Watch5", "2027.01.001", "online", "aboss")]
    assert got[1]["phone"] == "Pixel" and raw not in str(got)
    assert say(app, raw, {k: v for k, v in REPORT.items() if k != "watches"}).status_code == 200
    assert len(listed(person(app))) == 2                    # the watch could not be asked: it stays
    say(app, raw, {**REPORT, "watches": []})
    assert len(listed(person(app))) == 1


def test_everybody_sees_their_own_and_a_superadmin_all(app):
    say(app, key("aboss")[0], REPORT)
    state.create_api_key("wall", "read:display", None, "zroot")
    r = app.test_client().post("/api/clients/self", json={**REPORT, "device_id": "dev-2", "name": "Tablet", "watches": []},
                               auth=("aview", PASSWORD))
    assert r.status_code == 200, r.get_data()
    assert {c["name"] for c in listed(person(app, "aview", "viewer"))} == {"Tablet"}
    assert {c["name"] for c in listed(person(app))} == {"Pixel", "Watch5"}
    assert {c["name"] for c in listed(person(app, "zroot", "superadmin"))} == {"Pixel", "Watch5", "Tablet", "wall"}


def test_a_key_does_not_read_the_list(app):
    raw, _ = key("zroot", "robot", "admin")
    assert app.test_client().get("/api/clients", headers={"X-API-Key": raw}).status_code == 403
    assert app.test_client().get("/api/clients").status_code in (401, 302)


def test_bad_reports_are_refused(app):
    raw, _ = key("aboss")
    for bad in ([], {"client": "nope"}, {**REPORT, "version": "<img>"}, {**REPORT, "device_id": "a b"},
                {**REPORT, "watches": [1]}, {**REPORT, "watches": [{}] * 5}, {**REPORT, "name": 3}):
        assert say(app, raw, bad).status_code == 400, bad
    assert say(app, raw, {**REPORT, "name": "x" * 5000}).status_code == 413
    session = person(app)
    assert session.post("/api/clients/self", json=REPORT).status_code == 403          # CSRF
    assert session.post("/api/clients/self", json={"client": "app"}, headers=CSRF).status_code == 400


def test_text_of_a_client_is_cut_and_without_control_characters(app):
    say(app, key("aboss")[0], {**REPORT, "name": "a\x00\n<b>" + "x" * 100, "watches": []})
    name = listed(person(app))[0]["name"]
    assert name.startswith("a<b>") and len(name) == 60       # the page escapes it


def test_beacon_and_console_are_known_by_their_user_agent(app):
    raw, _ = key("aboss", "bar", "read")
    assert app.test_client().get("/api/clients", headers={"X-API-Key": raw, "User-Agent": "sentinel-beacon/2027.01.001"}).status_code == 403
    got = listed(person(app))
    assert [(c["type"], c["version"], c["name"]) for c in got] == [("beacon", "2027.01.001", "bar")]


def test_an_unused_key_is_not_a_client_and_a_used_one_is(app):
    state.create_api_key("unused", "read", None, "aboss")
    key("aboss", "script", "read")
    assert [(c["type"], c["name"]) for c in listed(person(app))] == [("api", "script")]


def test_rows_of_one_phone_are_joined_only_for_the_same_person(app):
    conn = state._get_conn()
    for ident, owner in (("n-mine", "aboss"), ("n-theirs", "zroot")):
        conn.execute("INSERT INTO user_phones VALUES (?,?,?,?,'active',?)", (ident, owner, ident, "k", time.time()))
    conn.commit()
    conn.close()
    raw, _ = key("aboss")
    say(app, raw, {**REPORT, "notify_device": "n-theirs", "watches": []})
    assert {c["name"] for c in listed(person(app, "zroot", "superadmin"))} == {"Pixel", "n-mine", "n-theirs"}
    say(app, raw, {**REPORT, "notify_device": "n-mine", "watches": []})
    assert {c["name"] for c in listed(person(app, "zroot", "superadmin"))} == {"Pixel", "n-theirs"}


def test_reports_go_with_the_key_and_are_bounded(app):
    raw, ident = key("aboss")
    say(app, raw, REPORT)
    state.delete_api_key(ident)
    assert listed(person(app)) == []
    for i in range(clients.MAX_PER_USER + 5):
        clients.report("aview", None, {"client": "app", "device_id": f"d{i}"})
    assert len(listed(person(app, "aview", "viewer"))) == clients.MAX_PER_USER
    clients.forget_user("AVIEW")
    assert listed(person(app, "aview", "viewer")) == []
