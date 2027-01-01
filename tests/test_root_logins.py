"""Logins of root over SSH without a terminal: all are recorded, only an unknown address with a key is a finding."""
import json
import os
import time

import pytest

from sentinel import config, finding_text, root_logins, state
from tests.test_routes import _create_test_app

KEY, OTHER = "SHA256:" + "b" * 43, "SHA256:" + "c" * 43
DAY = 86400
NOON = int(time.time() // DAY) * DAY - DAY // 2


def login(ip="192.0.2.10", key=KEY, at=NOON, count=1, **more):
    out = dict({"ip": ip, "auth": "publickey", "key_type": "ED25519", "key_fp": key, "count": count, "first": at, "last": at}, **more)
    return {k: v for k, v in out.items() if v is not None}


@pytest.fixture
def client(monkeypatch):
    before = state.DB_FILE
    app, path = _create_test_app()
    root_logins._started.clear()
    monkeypatch.setattr(config, "DEPLOYMENT_LOGINS", [])
    monkeypatch.setattr(config, "ROOT_LOGIN_LEARN_DAYS", 7)
    yield app.test_client()
    state.DB_FILE = before
    os.unlink(path)


def rows(sql, *a):
    conn = state._get_conn()
    try:
        return [tuple(r) for r in conn.execute(sql, a).fetchall()]
    finally:
        conn.close()


def report(host, *logins, now=NOON):
    return [z["ip"] for z in root_logins.save(host, {"logins": list(logins), "more": 0}, now=now)]


def findings():
    return sorted(r[0] for r in rows("SELECT key FROM problems WHERE key LIKE 'ROOT_LOGIN|%' AND status='active'"))


def test_the_first_days_only_learn_and_then_a_new_pair_is_one_finding(client):
    assert report("a.example.org", login()) == []
    late = NOON + 8 * DAY
    assert report("a.example.org", login(at=late), now=late) == []                       # learned
    assert report("a.example.org", login("198.51.100.4", at=late), now=late) == ["198.51.100.4"]   # the known key, elsewhere
    assert report("a.example.org", login(key=OTHER, at=late), now=late) == ["192.0.2.10"]          # another key, known address
    assert findings() == ["ROOT_LOGIN|192.0.2.10|" + OTHER, "ROOT_LOGIN|198.51.100.4|" + KEY]
    z = json.loads(rows("SELECT details FROM problems WHERE key=?", "ROOT_LOGIN|198.51.100.4|" + KEY)[0][0])
    cs, en = (finding_text.text("", lang, "root_login_unknown", z["details"]["params"]) for lang in ("cs", "en"))
    assert "198.51.100.4" in cs and "a.example.org" in cs and KEY in cs and cs != en and "Unknown login" in en


def test_a_machine_upgraded_later_learns_by_itself_and_what_one_learned_all_know(client):
    report("a.example.org", login())
    late = NOON + 30 * DAY
    assert report("b.example.org", login("192.0.2.20", at=late), now=late) == []         # its own first days
    assert report("a.example.org", login("192.0.2.20", at=late), now=late) == []         # known from the other one
    assert findings() == []


def test_one_new_pair_on_many_machines_is_one_finding(client):
    late = NOON + 8 * DAY
    for n in range(5):
        report("m%d.example.org" % n)
    for n in range(5):
        report("m%d.example.org" % n, login("203.0.113.9", OTHER, late), now=late)
    assert findings() == ["ROOT_LOGIN|203.0.113.9|" + OTHER]
    assert rows("SELECT host FROM problems WHERE key=?", findings()[0]) == [("m0.example.org",)]


def test_a_first_report_without_logins_starts_the_learning(client):
    report("a.example.org")
    late = NOON + 8 * DAY
    assert report("a.example.org", login(at=late), now=late) == ["192.0.2.10"]


def test_configured_or_ignored_ones_are_silent_but_recorded(client, monkeypatch):
    late = NOON + 8 * DAY
    report("a.example.org")
    monkeypatch.setattr(config, "DEPLOYMENT_LOGINS", [{"from": "192.0.2.10", "key": KEY}])
    assert report("a.example.org", login(at=late), now=late) == []
    report("a.example.org", login("192.0.2.30", at=late), now=late)
    state.add_ignored("ROOT_LOGIN|192.0.2.30|" + KEY)
    state.mark_resolved("ROOT_LOGIN|192.0.2.30|" + KEY, reason="test")
    report("b.example.org")
    report("a.example.org", login("192.0.2.30", at=late), now=late)
    assert findings() == []
    assert len(rows("SELECT 1 FROM root_audit WHERE origin='journal'")) == 2


def test_hundreds_a_day_are_one_row_a_day(client):
    for n in range(200):
        report("a.example.org", login(at=NOON - 200 + n, count=2, key_owner="automation"))
    report("a.example.org", login(at=NOON + DAY), now=NOON + DAY)
    got = rows("SELECT logins, is_active, key_owner, connected_at < disconnected_at FROM root_audit WHERE origin='journal' ORDER BY id")
    assert got == [(400, 0, "automation", 1), (1, 0, None, 0)]


@pytest.mark.parametrize("bad", [None, [], "x", {"logins": "x"}, {"logins": [None, 1, {}, login("not an ip"), login(count=-1),
                                 login(key="SHA256:<b>"), login(at=NOON - 90 * DAY), login(at="nan"), login(auth="<script>")]}])
def test_nonsense_is_left_out(client, bad):
    assert root_logins.save("a.example.org", bad, now=NOON) == []
    assert rows("SELECT 1 FROM root_audit") == []


def test_a_flood_of_unknown_ones_is_a_few_findings(client):
    late = NOON + 8 * DAY
    report("a.example.org")
    report("a.example.org", *[login("198.51.100.%d" % n, at=late) for n in range(1, 101)], now=late)
    assert len(findings()) == root_logins.FINDINGS + 1 and "ROOT_LOGIN|more|a.example.org" in findings()


def test_maintenance_tells_later(client):
    late = NOON + 8 * DAY
    report("a.example.org")
    assert root_logins.save("a.example.org", {"logins": [login(at=late)]}, quiet=True, now=late) == []
    assert findings() == []
    assert report("a.example.org", login(at=late), now=late) == ["192.0.2.10"]


def test_the_window_keeps_the_sessions(client):
    key = {"X-API-Key": state.create_api_key("rl-admin", "write", None, "tester")}
    conn = state._get_conn()
    conn.execute("INSERT INTO root_audit (server, ip, tty, connected_at, is_active, origin) VALUES "
                 "('a.example.org', '192.0.2.7', 'pts/0', '2026-01-01T00:00:00', 0, 'agent')")
    conn.close()
    report("a.example.org", *[login("198.51.100.%d" % n, count=3) for n in range(1, 101)])
    got = client.get("/api/root_audit?format=v2", headers=key).get_json()["rows"]
    assert [r["tty"] for r in got if r["origin"] == "agent"] == ["pts/0"]
    assert {r["logins"] for r in got if r["origin"] == "journal"} == {3}


def test_the_report_of_an_agent_is_taken(client):
    state.register_new_agent("a.example.org", "c" * 64)
    answer = client.post("/api/v1/agent/ingest", headers={"Authorization": "Bearer " + "c" * 64}, json={
        "hostname": "a.example.org", "events": [], "root_logins": {"logins": [login(at=int(time.time()) - 60)], "more": 0}})
    assert answer.status_code == 200
    assert rows("SELECT server, ip, key_fp, logins FROM root_audit") == [("a.example.org", "192.0.2.10", KEY, 1)]
    assert rows("SELECT ip, who FROM root_login_known") == [("192.0.2.10", KEY)]


def test_messages_of_the_agent_are_translated():
    blind = ("The decoy file cannot work on this host: /root/.recovery-api.conf is on a file system mounted with noatime, which keeps "
             "no access times, and there is no running auditd with a watch of the file (installing it is enough). A read will not be "
             "noticed. Set checks.decoy.path to a file system without noatime, or switch the decoy off (checks.decoy.enabled: false).")
    unread = ("Changes of /etc/shadow, /etc/sudoers are not watched: the agent cannot read them. Check the root helper "
              "(journalctl -u 'sentinel-agent-root@*') and the rights of the files.")
    for message, word in ((blind, "Návnada"), (unread, "nehlídají")):
        assert word in finding_text.text(message, "cs") and finding_text.text(message, "en") == message


def key(scope="admin"):
    return {"X-API-Key": state.create_api_key("rl-" + scope, scope, None, "tester")}


def test_a_learned_pair_can_be_rejected(client):
    """A key stolen before Sentinel came is learned like any other: a person must see it and be able to say no."""
    report("a.example.org", login(key_owner="admin@example.org"))
    seen = client.get("/api/root_audit/learned", headers=key()).get_json()["rows"]
    assert [(r["ip"], r["who"], r["owner"], r["hosts"], r["logins"], r["rejected"]) for r in seen] == [
        ("192.0.2.10", KEY, "admin@example.org", ["a.example.org"], 1, False)]
    send = lambda **d: client.post("/api/root_audit/learned", headers=key(), json=d).status_code
    assert send(ip="192.0.2.99", who=KEY) == 404 and send() == 404
    assert send(ip="192.0.2.10", who=KEY) == 200
    soon = NOON + DAY                                                    # still learning
    assert report("a.example.org", login(at=soon), now=soon) == ["192.0.2.10"]
    assert findings() == ["ROOT_LOGIN|192.0.2.10|" + KEY]
    assert send(ip="192.0.2.10", who=KEY, rejected=False) == 200
    assert report("a.example.org", login(at=soon + 60), now=soon + 60) == []


def test_who_may_not_reject(client):
    report("a.example.org", login())
    r = client.post("/api/root_audit/learned", headers=key("read"), json={"ip": "192.0.2.10", "who": KEY})
    assert r.status_code == 403
    assert rows("SELECT rejected FROM root_login_known") == [(0,)]
