"""Findings about the network sensor itself, and the end of Alert sessions together with the account."""
import pytest

from sentinel import aegis_health as h
from sentinel import config, finding_text, sso, state, state_aegis


@pytest.fixture
def seen(monkeypatch):
    log, clock = [], [1000.0]
    monkeypatch.setattr(h, "_since", {})
    monkeypatch.setattr(h, "_raised", {})
    monkeypatch.setattr(h.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(state, "save_problem", lambda k, d, **kw: log.append(("open", k, d["last_line"])))
    monkeypatch.setattr(state, "resolve_problem", lambda k, **kw: log.append(("close", k)))
    return log, clock


OK = {"suricata": "active", "eve": {"age": 3, "error": ""}}


@pytest.mark.parametrize("status,kind", [
    (dict(OK, suricata="failed"), "suricata"),
    (dict(OK, eve={"age": 7200, "error": ""}), "blind"),
    (dict(OK, eve={"age": None, "error": "missing"}), "blind"),
    (dict(OK, eve={"age": 5, "error": "unreadable"}), "blind")])
def test_a_blind_sensor_is_a_finding_once_and_closes(seen, status, kind):
    log, clock = seen
    h.on_report("s1", status)
    assert not [x for x in log if x[0] == "open"]
    for _ in range(5):
        clock[0] += 100
        h.on_report("s1", status)
    opened = [x for x in log if x[0] == "open"]
    assert [x[1] for x in opened] == ["AEGIS|s1|sensor:" + kind]
    assert "s1" in opened[0][2]
    h.on_report("s1", OK)
    assert log[-1] == ("close", "AEGIS|s1|sensor:" + kind)


@pytest.mark.parametrize("status", [OK, {"suricata": "active"}, {}, dict(OK, suricata="inactive", rules_updating=True)])
def test_a_healthy_an_old_and_an_updating_sensor_raise_nothing(status):
    assert h.problems(status) == {}


def test_a_silent_sensor_is_a_finding(seen, monkeypatch):
    monkeypatch.setattr(state_aegis, "sensors", lambda: [
        {"host": "s1", "last_seen": "2026-01-01T00:00:00+00:00", "status": {"suricata": "active"}},
        {"host": "s2", "last_seen": "2999-01-01T00:00:00+00:00", "status": {"suricata": "active"}},
        {"host": "unconfirmed", "last_seen": "2026-01-01T00:00:00+00:00", "status": {}}])
    h.check_silent()
    h.check_silent()
    assert [x[1] for x in seen[0]] == ["AEGIS|s1|sensor:silent"]


def test_texts_in_both_languages():
    for kind in h.KINDS:
        p = {"host": "s1", "kind": kind, "since": "x", "state": "failed", "minutes": 40}
        assert finding_text.aegis_sensor(p, "cs") != finding_text.aegis_sensor(p, "en")


def test_the_sessions_in_alert_end_with_the_account(monkeypatch):
    import requests
    posts = []
    monkeypatch.setattr(config, "SSO_ENABLED", True)
    monkeypatch.setattr(config, "SSO_SECRET", "k" * 40)
    monkeypatch.setattr(requests, "post", lambda url, json, **kw: posts.append((url, json)) or type("R", (), {"status_code": 200})())
    sso._end_alert_sessions("anna")
    url, body = posts[0]
    assert url.endswith("/api/sso/revoke")
    assert sso.verify(body["ticket"], "k" * 40) is None          # it opens no session
