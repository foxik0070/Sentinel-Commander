"""The end of sessions in Alert waits until Alert confirms it: over failures, a restart and for at most 8 hours."""
import base64
import json
import time
from unittest import mock

import pytest
import requests

from sentinel import background, config, sso, state


@pytest.fixture
def alert(tmp_path, monkeypatch):
    """The answers of Alert: `status` (None = down); `got` = payloads of the revocations."""
    a = mock.Mock(status=200, got=[])

    def post(url, json, **kw):
        a.got.append(__import__("json").loads(sso._unb64(json["ticket"].split(".")[1])))
        if a.status is None:
            raise requests.ConnectionError("down")
        return mock.Mock(status_code=a.status)
    monkeypatch.setattr(requests, "post", post)
    monkeypatch.setattr(background, "submit", lambda kind, fn, *x: fn(*x))
    for k, v in (("SSO_ENABLED", True), ("SSO_SECRET", "k" * 40), ("ALERT_URL", "https://alert.example.org")):
        monkeypatch.setattr(config, k, v)
    monkeypatch.setattr(state, "DB_FILE", str(tmp_path / "s.db"))
    state.init_db()
    monkeypatch.setattr(sso, "_ends", None)
    return a


def _at(monkeypatch, seconds):
    now = time.time() + seconds
    monkeypatch.setattr(sso.time, "time", lambda: now)
    sso.tick(now)
    return now


def test_repeated_after_a_restart_with_the_time_of_the_removal(alert, monkeypatch):
    alert.status = None
    sso.end_alert_sessions("anna", "apikey:7:phone")
    assert len(alert.got) == 1                                 # no answer: the second one does not wait for a timeout too
    sso.tick(time.time())
    assert len(alert.got) == 1                                 # the pause
    sso._ends = None                                           # a restart
    alert.status = 200
    real = time.time()
    now = _at(monkeypatch, 3600)
    assert [z["u"] for z in alert.got[1:]] == ["anna", "apikey:7:phone"]
    first, again = alert.got[0], alert.got[1]
    assert first["jti"] != again["jti"] and first["iat"] == again["iat"] <= real
    assert again["exp"] >= int(now) + 59 and 3598 <= again["ago"] <= 3601 and again["aud"] == sso.REVOKE_AUDIENCE
    assert json.loads(state.get_setting(sso.ENDS)) == {}
    sso.tick(now + 9999)
    assert len(alert.got) == 3


def test_the_pauses_grow_and_it_ends_after_8_hours(alert, monkeypatch):
    alert.status = 503
    sso.end_alert_sessions("anna")
    pauses, base = [], time.time()
    for _ in range(6):
        pauses.append(round(sso._ends["anna"]["next"] - sso.time.time()))
        after = sso._ends["anna"]["next"] + 1
        monkeypatch.setattr(sso.time, "time", lambda t=after: t)
        sso.tick(after)
    assert pauses == [30, 60, 120, 300, 900, 900] and len(alert.got) == 7
    late = base + sso.END_FOR_S + 1
    monkeypatch.setattr(sso.time, "time", lambda: late)
    sso.tick(late)
    assert sso._ends == {} and len(alert.got) == 7


def test_one_entry_per_name_and_a_limit(alert, monkeypatch):
    alert.status = None
    monkeypatch.setattr(sso, "ENDS_MAX", 3)
    for u in ("a", "a", "b", "c", "d"):
        sso.end_alert_sessions(u)
    assert sorted(json.loads(state.get_setting(sso.ENDS))) == ["b", "c", "d"]


def test_an_alert_that_cannot_do_it_is_not_asked_again(alert):
    alert.status = 404
    sso.end_alert_sessions("anna")
    assert sso._ends == {} and len(alert.got) == 1


def test_nothing_is_kept_without_single_sign_on(alert, monkeypatch):
    monkeypatch.setattr(config, "SSO_ENABLED", False)
    sso.end_alert_sessions("anna")
    assert alert.got == [] and not state.get_setting(sso.ENDS)


def test_changed_rights_end_the_sessions_of_the_person_and_of_their_keys():
    from tests.test_routes import _create_test_app
    before = state.DB_FILE
    app, _ = _create_test_app()
    try:
        client = app.test_client()
        h = {"Authorization": "Basic " + base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()}
        for owner in ("Anna", "Anna", "petr"):
            state.create_api_key("phone", "read", None, owner)
        mine = {"anna"} | {"apikey:%d:phone" % k["id"] for k in state.list_api_keys() if k["created_by"] == "Anna"}
        assert len(mine) == 3                                  # two keys of one name are told apart
        for method, path, body in (("POST", "/api/users/perms", {"username": "anna", "perms": ["incidents.read"], "scope": ["web-1"]}),
                                   ("DELETE", "/api/users/perms/anna", None), ("POST", "/api/sessions/revoke_user", {"username": "anna"})):
            with mock.patch.object(sso, "end_alert_sessions") as end:
                r = client.open(path, method=method, json=body, headers=h)
            assert r.status_code == 200, (path, r.get_data(as_text=True))
            assert set(end.call_args.args) == mine, path
    finally:
        state.DB_FILE = before
