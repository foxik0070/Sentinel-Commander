"""What else the key of a phone confirms: own sessions, keys and phones, a test message, backups, wall displays."""
import json
import os
from unittest import mock

import pytest

from sentinel import backup, local_users, notify_app, phone_keys, state, user_notify
from tests.test_phone_keys import (PASSWORD, account, clean, enrolled, refused)  # noqa: F401 - clean is a fixture
from tests.test_routes import _create_test_app


@pytest.fixture(scope="module")
def app():
    before = state.DB_FILE
    application, tmp = _create_test_app()
    from sentinel.routes import dashboard, integrations, phone_keys as keys_routes
    service = mock.MagicMock()
    for module in (keys_routes, dashboard, integrations):
        application.register_blueprint(module.create_blueprint(service))
    yield application
    state.DB_FILE = before
    os.unlink(tmp)


@pytest.fixture(autouse=True)
def fresh(app, clean):  # noqa: F811
    conn = state._get_conn()
    for table in ("api_keys", "active_sessions", "display_settings"):
        conn.execute("DELETE FROM " + table)
    conn.commit()
    conn.close()


def signed(c, phone, method, path, data=None):
    body = "" if data is None else json.dumps(data)
    return c.open(path, method=method, data=body or None, headers=phone.headers(c, path, body, method=method))


def key_id(name, owner, scope="write"):
    raw = state.create_api_key(name, scope, None, owner)
    return raw, state.verify_api_key(raw)["id"]


def test_own_sessions_only(app):
    c, phone = enrolled(app)
    account("adm", "admin")
    state.session_register("uuid-boss", "boss", "superadmin", "192.0.2.1", "browser")
    state.session_register("uuid-adm", "adm", "admin", "192.0.2.2", "browser")
    got = signed(c, phone, "GET", "/api/me/sessions").get_json()["sessions"]
    assert [s["ip"] for s in got] == ["192.0.2.1"] and "session_uuid" not in got[0]
    ids = {s["username"]: s["id"] for s in state.list_sessions()}
    assert signed(c, phone, "DELETE", f"/api/me/sessions/{ids['adm']}").status_code == 404
    assert signed(c, phone, "DELETE", f"/api/me/sessions/{ids['boss']}").status_code == 200
    assert [s["username"] for s in state.list_sessions()] == ["adm"]


def test_sessions_are_not_for_a_key(app):
    enrolled(app)
    raw, _ = key_id("k", "boss", "admin")
    assert app.test_client().get("/api/me/sessions", headers={"X-API-Key": raw}).status_code == 403


def test_api_keys_as_in_the_web_and_never_made(app):
    enrolled(app)
    c, phone = enrolled(app, "adm", role="admin")
    _, theirs = key_id("boss-key", "boss")
    _, mine = key_id("adm-key", "adm")
    got = signed(c, phone, "GET", "/api/apikeys").get_json()["keys"]
    assert [k["id"] for k in got] == [mine]
    assert signed(c, phone, "DELETE", f"/api/apikeys/{theirs}").status_code == 403
    assert signed(c, phone, "DELETE", f"/api/apikeys/{mine}").status_code == 200
    refused(signed(c, phone, "POST", "/api/apikeys", {"name": "new", "scope": "read"}), "phone_route")
    refused(signed(c, phone, "PUT", f"/api/apikeys/{theirs}/messages", {"on": True}), "phone_route")
    assert [k["name"] for k in state.list_api_keys()] == ["boss-key"]


@pytest.mark.parametrize("method,path", [
    ("DELETE", "/api/backups/x.tar.gz"), ("GET", "/api/backups/x.tar.gz"), ("POST", "/api/backups/x.tar.gz/verify"),
    ("GET", "/api/sessions"), ("DELETE", "/api/sessions/1"), ("POST", "/api/me/notify"), ("POST", "/api/me/phones/pair"),
    ("DELETE", "/api/me/phones/pair"), ("DELETE", "/api/apikeys/self"), ("POST", "/api/snooze/rules"),
    ("GET", "/api/users/perms"),
])
def test_what_stays_in_the_web(app, method, path):
    c, phone = enrolled(app)
    refused(signed(c, phone, method, path, None if method in ("GET", "DELETE") else {}), "phone_route")


def test_a_chunked_body_is_not_taken_for_an_empty_one(app):
    c, phone = enrolled(app)
    headers = {**phone.headers(c, "/api/apikeys", "", method="GET"), "Transfer-Encoding": "chunked"}
    refused(c.get("/api/apikeys", headers=headers), "phone_signature")


def test_backups_are_the_superadmins(app, monkeypatch):
    monkeypatch.setattr(backup, "listing", lambda: [])
    monkeypatch.setattr(backup, "create", lambda: "made.tar.gz")
    c, phone = enrolled(app)
    assert signed(c, phone, "GET", "/api/backups").status_code == 200
    assert signed(c, phone, "POST", "/api/backups", {}).get_json()["name"] == "made.tar.gz"
    c2, adm = enrolled(app, "adm", role="admin")
    assert signed(c2, adm, "GET", "/api/backups").status_code == 403
    assert signed(c2, adm, "POST", "/api/backups", {}).status_code == 403


def test_own_phones_and_a_test_message(app, monkeypatch):
    c, phone = enrolled(app)
    seen = []
    monkeypatch.setattr(notify_app, "why_not", lambda: "")
    monkeypatch.setattr(notify_app, "may_have", lambda name: True)
    monkeypatch.setattr(notify_app, "phones_of", lambda name: seen.append(name) or [])

    def disconnect(name, phone_id):
        if (name, phone_id) != ("boss", "p1"):
            raise LookupError
        return True
    monkeypatch.setattr(notify_app, "disconnect", disconnect)
    monkeypatch.setattr(user_notify, "test", lambda name, target: f"{name} {target}")
    assert signed(c, phone, "GET", "/api/me/phones").status_code == 200 and seen == ["boss"]
    assert signed(c, phone, "DELETE", "/api/me/phones/p2").status_code == 404
    assert signed(c, phone, "DELETE", "/api/me/phones/p1").status_code == 200
    assert signed(c, phone, "POST", "/api/me/notify/test", {"target": "email"}).get_json()["reply"] == "boss email"


def test_wall_displays(app):
    c, phone = enrolled(app, "adm", role="admin")
    _, ident = key_id("dashboard wall", "adm", "read:display")
    got = signed(c, phone, "GET", "/api/dashboard/displays").get_json()["displays"]
    assert [(d["id"], d["removable"]) for d in got] == [(ident, True)]
    assert signed(c, phone, "PUT", f"/api/dashboard/displays/{ident}", {"lang": "en"}).status_code == 200
    refused(signed(c, phone, "POST", "/api/dashboard/display-key", {}), "phone_route")
    state.set_user_role("adm", "viewer")
    local_users.create("low", PASSWORD, "viewer", "test") if local_users.is_enabled("low") is None else None
    assert signed(c, phone, "GET", "/api/dashboard/displays").status_code == 403
    assert signed(c, phone, "DELETE", f"/api/apikeys/{ident}").status_code == 403


def test_a_revoked_phone_key_does_nothing(app):
    c, phone = enrolled(app)
    headers = phone.headers(c, "/api/backups", "", method="GET")
    phone_keys.delete(phone.id)
    refused(c.get("/api/backups", headers=headers), "phone_key_unknown")


def test_editing_a_maintenance_window(app):
    enrolled(app)
    raw, _ = key_id("k", "boss")
    c, H = app.test_client(), {"X-API-Key": raw}
    window = {"name": "night", "start_hour": 1, "end_hour": 3, "hosts": "node1"}
    assert c.post("/api/snooze/rules", json=window, headers=H).status_code == 200
    rule = [r for r in state.get_snooze_rules() if r["name"] == "night"][0]
    state.toggle_snooze_rule(rule["id"], False)
    changed = {**window, "name": "late night", "end_hour": 5}
    assert c.put(f"/api/snooze/rules/{rule['id']}", json=changed, headers=H).status_code == 200
    now = [r for r in state.get_snooze_rules() if r["id"] == rule["id"]][0]
    assert (now["name"], now["end_hour"], now["enabled"]) == ("late night", 5, 0)
    assert c.put(f"/api/snooze/rules/{rule['id']}", json={**changed, "end_hour": 24}, headers=H).status_code == 400
    assert c.put("/api/snooze/rules/999999", json=changed, headers=H).status_code == 404
    reader, _ = key_id("r", "boss", "read")
    assert c.put(f"/api/snooze/rules/{rule['id']}", json=changed, headers={"X-API-Key": reader}).status_code == 403


@pytest.mark.parametrize("lang,start", [("en", "You are the engineer on duty"), ("cs", "Jsi sluzebni inzenyr"),
                                        (None, "Jsi sluzebni inzenyr")])
def test_the_analysis_prompt_is_in_the_language_of_who_asks(app, monkeypatch, lang, start):
    import base64
    enrolled(app)
    raw, _ = key_id("k", "boss")
    asked = []
    monkeypatch.setattr(app.sentinel_service, "execute_ollama", lambda p, **kw: asked.append(p) or "answer", raising=False)
    monkeypatch.setattr(state, "get_problem", lambda key: {"last_line": "disk", "host": "node1"})
    monkeypatch.setattr(state, "add_issue_comment", lambda *a: True)
    path = "/api/issues/%s/analyze" % base64.urlsafe_b64encode(b"AGENT|node1|x").decode()
    r = app.test_client().post(path + (f"?lang={lang}" if lang else ""), headers={"X-API-Key": raw}, json={})
    assert r.status_code == 200 and asked[0].startswith(start)
    assert ("Uzel: node1" in asked[0]) == (lang != "en")
