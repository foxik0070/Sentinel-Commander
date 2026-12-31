"""Limits of a user (2026.12.198): what the editor saves, the preview, and attempts of a limited person to get around them."""
import base64
import json
import os
import re
from datetime import datetime, timedelta, timezone
from unittest import mock

import pytest

from sentinel import config, correlate, notifier, permissions, scope_policy, state, user_notify
from tests.test_scope_policy import _full_app

PW = "a~viewer~password~1"
ALL = list(permissions.PERMS)


def key(k):
    return base64.urlsafe_b64encode(k.encode()).decode().rstrip("=")


@pytest.fixture(scope="module")
def app():
    orig = state.DB_FILE
    app, tmp = _full_app()
    yield app
    state.DB_FILE = orig
    os.unlink(tmp)


@pytest.fixture
def who(app, monkeypatch):
    """call(method, url, json=None, boss=False): as the limited administrator `viewer`, or as the superadmin. The config says nothing."""
    monkeypatch.setattr(config, "USER_SCOPE", {})
    monkeypatch.setattr(config, "WEB_VIEWER_USER", "viewer"); monkeypatch.setattr(config, "WEB_VIEWER_PASS", PW)
    monkeypatch.setattr(config, "HOST_CLUSTER_RULES", [{"pattern": "web", "cluster": "ALPHA"}, {"pattern": "db", "cluster": "BETA"}])
    c = state._get_conn()
    for t in ("agents", "user_perms", "user_roles", "problems", "issue_history", "telemetry", "user_notify", "notify_digest"):
        try:
            c.execute("DELETE FROM " + t)
        except Exception:
            pass
    c.execute("INSERT INTO user_roles (username, role) VALUES ('viewer', 'admin')")
    for h in ("web1", "web10", "db1"):
        c.execute("INSERT INTO agents (hostname, token, status, agent_group) VALUES (?, 't', 'ONLINE', ?)", (h, "group-" + h))
    c.commit(); c.close()
    with mock.patch("sentinel.notifier.notify"):
        for h in ("web1", "web10", "db1"):
            state.save_problem("AGENT|%s|agent_x" % h, {"status": "active", "channel_type": "agent", "host": h, "plugin_name": "agent_x", "last_line": "problem MARKER-%s" % h})
        state.save_problem("AGENT|web1|agent_r", {"status": "active", "channel_type": "root", "host": "web1", "plugin_name": "agent_r", "last_line": "ROOT-MARKER"})
    client = app.test_client()

    def call(method, url, body=None, boss=False):
        name, pw = (config.WEB_USER, config.WEB_PASS) if boss else ("viewer", PW)
        return client.open(url, method=method, json=body, headers={"Authorization": "Basic " + base64.b64encode(f"{name}:{pw}".encode()).decode()})
    return call


def limit(scope, perms=None):
    permissions.put("viewer", perms, scope)


# ── the editor ──────────────────────────────────────────────────────────────
def test_the_api_keeps_all_and_none_apart(who):
    def save(**body):
        return who("POST", "/api/users/perms", {"username": "viewer", **body}, boss=True)
    assert save(perms=None, scope=["cluster:alpha", "db1"]).status_code == 200
    row = who("GET", "/api/users/perms", boss=True).get_json()["rows"]["viewer"]
    assert (row["perms"], row["scope"], row["in_force"]) == (None, ["cluster:alpha", "db1"], True)
    assert save(perms=None, scope=[]).get_json()["scope"] == [] and permissions.resolve("viewer", "admin").scope == []
    assert save(perms=["overview"], scope=None).get_json()["scope"] is None and permissions.resolve("viewer", "viewer").allows_host("db1")
    assert save(perms=None, scope=None).status_code == 200 and permissions.get("viewer") is None          # nothing limited = no row
    for bad in ({"perms": None}, {"scope": None}, {"perms": None, "scope": "web*"}, {"perms": [1], "scope": None}, {"perms": None, "scope": ["h%d" % i for i in range(501)]},
                {"perms": None, "scope": ["x" * 121]}):
        assert save(**bad).status_code == 400, str(bad)[:60]                                                # never cut silently
    assert save(perms=None, scope=["h%d" % i for i in range(300)]).status_code == 200 and len(permissions.get("viewer")["scope"]) == 300


def test_everybody_sees_everything_until_limited(who):
    assert len(who("GET", "/api/agents/list").get_json()["agents"]) == 3
    page = who("GET", "/").get_data(as_text=True)
    assert "my-access" not in page and '"restricted": false' in page
    limit(["cluster:alpha"])
    page = who("GET", "/").get_data(as_text=True)
    assert 'id="my-access"' in page and '"scope": ["cluster:alpha"]' in page
    assert len(who("GET", "/api/agents/list").get_json()["agents"]) == 2


def test_the_preview_says_what_is_enforced(who):
    for scope in (["cluster:alpha"], ["web1"], ["web*", "db1"], ["nothing*"], [], None):
        p = who("POST", "/api/users/perms/preview", {"scope": scope}, boss=True).get_json()
        permissions.delete("viewer")
        if scope is not None:
            limit(scope)
        assert p["hosts"] == sorted(a["hostname"] for a in who("GET", "/api/agents/list").get_json()["agents"]), scope
        assert (p["count"], p["of"]) == (len(p["hosts"]), 3)
        assert p["without_machine"] == (["nothing*"] if scope == ["nothing*"] else [])
    d = who("GET", "/api/users/perms", boss=True).get_json()
    assert d["machines"] == ["db1", "web1", "web10"] and {"name": "ALPHA", "machines": 2} in d["clusters"]
    assert "export" in d["whole_only"] and "incidents.read" not in d["whole_only"]
    limit(["web1"])
    for method, url in (("POST", "/api/users/perms/preview"), ("GET", "/api/users/perms"), ("POST", "/api/users/perms"), ("DELETE", "/api/users/perms/viewer")):
        assert who(method, url, {"scope": None, "perms": None, "username": "viewer"}).status_code == 403


# ── ways around ─────────────────────────────────────────────────────────────
def test_no_changing_route_takes_the_other_machine(who, app):
    limit(["web1"])
    tried, open_ = 0, []
    for r in app.url_map.iter_rules():
        for m in r.methods - {"GET", "HEAD", "OPTIONS"}:
            sc = scope_policy.classify(r.rule, m)[1]
            if sc in ("T", "N"):
                continue
            url = re.sub(r"<(?:[a-z]+:)?([a-z_0-9]+)>", lambda x: {"key_b64": key("AGENT|db1|agent_x"), "hostname": "db1", "host": "db1"}.get(x[1], "1"), r.rule)
            code = who(m, url, {"hostname": "db1", "host": "db1", "key": "AGENT|db1|agent_x"}).status_code
            tried += 1
            if code not in (403, 404):
                open_.append((m, r.rule, code))
    assert tried > 100 and open_ == []


def test_answers_prepared_for_a_superadmin_do_not_reach_a_limited_person(who):
    urls = ["/api/overview", "/api/dashboard", "/api/status_check", "/api/get_status_html", "/api/modal_issues/all", "/api/v1/status", "/api/v1/issues", "/api/incidents",
            "/api/security_center", "/api/vulns/overview", "/api/digest/changes?hours=720"]
    for u in urls:
        assert who("GET", u, boss=True).status_code == 200
    limit(["web1"])
    for u in urls:
        r = who("GET", u)
        assert r.status_code == 200 and "db1" not in r.get_data(as_text=True) and "web10" not in r.get_data(as_text=True), u


def test_the_root_channel_needs_its_permission_for_an_administrator_too(who):
    assert "ROOT-MARKER" in who("GET", "/api/modal_issues/root").get_data(as_text=True)
    limit(None, [p for p in ALL if p != "root"])
    for u in ("/api/modal_issues/root", "/api/modal_issues/all", "/api/v1/issues", "/api/issues/history?days=30", "/api/overview", "/api/agents/web1/detail", "/api/agents/web1/issues"):
        assert "ROOT-MARKER" not in who("GET", u).get_data(as_text=True), u
    assert who("GET", "/api/issues/%s/detail" % key("AGENT|web1|agent_r")).status_code == 404
    assert who("GET", "/api/status_check").get_json()["root_issues"] == 0


def test_windows_that_were_not_given_are_closed(who):
    limit(None, ["overview", "incidents.read"])
    k = key("AGENT|web1|agent_x")
    for m, u in (("GET", "/api/logs/list"), ("GET", "/api/audit"), ("GET", "/api/config/view"), ("GET", "/api/ignored"), ("POST", "/api/issues/bulk_resolve"), ("POST", "/api/issues/export_csv"), ("GET", "/api/issues/planned_changes"), ("POST", "/api/issues/planned_changes"),
                 ("POST", f"/api/issues/{k}/resolve"), ("POST", f"/api/issues/{k}/ignore"), ("POST", f"/api/issues/{k}/diagnose"), ("POST", "/api/agents/web1/notes"), ("POST", "/api/agents/delete")):
        assert who(m, u, {}).status_code == 403, u
    assert who("GET", f"/api/issues/{k}/detail").status_code == 200


def test_counts_and_limits_do_not_tell_about_other_machines(who):
    state.snooze_problem("AGENT|db1|agent_x", 5); state.snooze_problem("AGENT|web1|agent_x", 5)
    limit(["web1"])
    assert who("GET", "/api/modal_issues/all").get_json()["snoozed_count"] == 1
    found = who("GET", "/api/me/notify/detectors").get_json()
    assert found["agent"][0]["count"] == 1
    # the newest rows belong to db1: a limit counted before the filter would come back empty
    c = state._get_conn()
    for h, day in (("web1", 1), ("db1", 0), ("db1", 0)):
        c.execute("INSERT INTO issue_history (key, channel_type, host, plugin_name, last_line, last_seen, resolved_at) VALUES (?, 'agent', ?, 'agent_old', 'old one', ?, ?)",
                  ("AGENT|%s|agent_old" % h, h, *[(datetime.now(timezone.utc) - timedelta(days=day)).isoformat()] * 2))
    c.commit(); c.close()
    rows = who("GET", "/api/issues/history?q=old+one&limit=1").get_json()["items"]
    assert [r["host"] for r in rows] == ["web1"]
    assert len(who("GET", "/api/issues/history?q=old+one&limit=2", boss=True).get_json()["items"]) == 2


def test_findings_cannot_be_tied_to_those_of_other_machines(who):
    mine, theirs = "AGENT|web1|agent_x", "AGENT|db1|agent_x"
    assert who("POST", f"/api/issues/{key(mine)}/depends", {"depends_on_key": theirs}, boss=True).get_json()["depends_on"] == [theirs]
    limit(["web1"])
    assert who("POST", f"/api/issues/{key(mine)}/depends", {"depends_on_key": theirs}).status_code == 404
    r = who("POST", f"/api/issues/{key(mine)}/depends", {"depends_on_key": "AGENT|web1|agent_r"})
    assert r.get_json()["depends_on"] == ["AGENT|web1|agent_r"]                                    # the stored one is not named
    assert who("POST", f"/api/issues/{key(mine)}/merge", {"target_key_b64": key(theirs)}).status_code == 404
    assert state.get_problem(theirs)["status"] == "active"
    assert who("POST", f"/api/issues/{key(mine)}/fix_attempt", {"command": "true", "host": "db1"}).status_code == 404


def test_a_similar_name_is_another_machine(who):
    now = datetime.now(timezone.utc)
    c = state._get_conn()
    for h, v in (("web1", 1.0), ("web10", 77.0)):
        for i in range(10):
            c.execute("INSERT INTO telemetry (timestamp, category, metric, value) VALUES (?, 'cpu', ?, ?)", ((now - timedelta(minutes=i)).strftime("%Y-%m-%d %H:%M:%S"), "temp." + h, v))
    c.commit(); c.close()
    assert state.metric_of_host("sensor.disk_web1_a", "web1") is True and state.metric_of_host("temp.web10", "web1") is False and state.metric_of_host("temp.my-web1", "web1") is False
    limit(["web1"])
    for u in (f"/api/issues/{key('AGENT|web1|agent_x')}/telemetry_context", "/api/hosts/web1/profile", "/api/agents/web1/telemetry", "/api/agents/web1/detail"):
        body = who("GET", u)
        assert body.status_code == 200 and "web10" not in body.get_data(as_text=True), u


def test_commands_logs_and_knowledge_of_other_machines_stay_out(who, app):
    issue = {"key": "AGENT|web1|agent_x", "host": "web1", "first_seen": datetime.now(timezone.utc).isoformat()}
    fake = mock.Mock(get_config_history=lambda limit: [], get_fix_attempts=lambda limit: [], get_active_issues=lambda: [],
                     list_actions=lambda limit: [{"executed_at": issue["first_seen"], "node": None, "command": "cat db1.conf"}, {"executed_at": issue["first_seen"], "node": "web1", "command": "uptime"}])
    from flask import g
    from sentinel.auth import can_read_logs
    with app.test_request_context():
        g.user_role, g.access = "admin", permissions.Access(scope=["web1"], role="admin")
        assert [c["detail"] for c in correlate.collect_changes(fake, issue)] == ["uptime"]
        assert can_read_logs() is False
        g.access = permissions.Access(perms=frozenset({"overview"}), role="admin")
        assert can_read_logs() is False
        g.access = permissions.FULL
        assert can_read_logs() is True and len(correlate.collect_changes(fake, issue)) == 2
    limit(["web1"])
    svc = app.sentinel_service
    with mock.patch.object(svc, "call_ai_knowledge_base", create=True, return_value="KB about db1") as kb, mock.patch.object(svc, "execute_ollama", create=True, return_value="fine") as ai:
        assert who("POST", f"/api/issues/{key('AGENT|web1|agent_x')}/reanalyze").status_code == 200
    kb.assert_not_called()
    assert "db1" not in ai.call_args[0][0]
    with mock.patch.object(config, "LOG_GROUPS", {"beta": ["db1.log"]}):
        assert "db1.log" not in who("GET", "/").get_data(as_text=True)
        assert "db1.log" in who("GET", "/", boss=True).get_data(as_text=True)


def test_related_reports_on_a_card_name_only_their_machines(who):
    limit(["web1"])
    related = [{"host": "db1", "msg": "DB-SECRET", "source": "agent"}, {"host": "web1", "msg": "OWN", "source": "agent"}]
    issues = [dict(state.get_problem("AGENT|web1|agent_x"), key="RT|q|12", correlated_issues=related)]
    with mock.patch.object(state, "get_active_issues", return_value=issues):
        body = who("GET", "/api/modal_issues/rt").get_data(as_text=True)
        assert "DB-SECRET" in who("GET", "/api/modal_issues/rt", boss=True).get_data(as_text=True)
    assert "OWN" in body and "DB-SECRET" not in body and "(1)" in body and "(2)" not in body


# ── messages ────────────────────────────────────────────────────────────────
def people(*names):
    c = user_notify._conn()
    for n in names:
        c.execute("INSERT OR REPLACE INTO user_notify (username, role, settings) VALUES (?, 'admin', ?)", (n, json.dumps({"email_on": True, "email": n + "@example.org", "reports": ["weekly"]})))
    c.commit(); c.close()


def test_one_message_about_several_machines(who):
    allowed = lambda host: user_notify._scope_allows("viewer", "admin", "security", host)
    limit(["web*"])
    assert allowed("web1, web10") and not allowed("web1, db1")
    assert notifier.several_hosts(["web1", "web1", "web2"]) == "web1, web2"
    many = notifier.several_hosts(["web%d" % i for i in range(6)])
    assert many.endswith(", …") and not allowed(many)                            # a machine that is not named may not be theirs
    with mock.patch.object(notifier, "notify") as sent:
        notifier._resolved_summary[:] = [("security", "web1", "agent_x"), ("security", "db1", "agent_x")]
        notifier.send_resolved_summary()
    assert not allowed(sent.call_args[0][2])


def test_what_waited_is_checked_against_the_limits_of_now(who):
    people("viewer", "free")
    user_notify.queue_digest([(u, "agent_x", "t", "text of " + h, h) for u in ("viewer", "free") for h in ("web1", "db1")])
    limit(["web1"])
    with mock.patch.object(user_notify, "_send_logged", return_value=True) as send:
        user_notify.send_digests()
    said = {c[0][0]: c[0][4] for c in send.call_args_list}
    assert "db1" not in said["viewer"] and "web1" in said["viewer"] and "db1" in said["free"]
    assert user_notify.still_allowed("free", "report", "", "report:weekly") and not user_notify.still_allowed("viewer", "report", "", "report:weekly")
    limit(None, ["overview", "incidents.read"])                                   # no reports
    assert [r[0] for r in user_notify.recipients("report:weekly", "", "", "")] == ["free"]


def test_a_key_of_a_limited_person_is_limited_the_same(who, app):
    token = state.create_api_key("phone", "read", None, "viewer")
    limit(["web1"])
    client = app.test_client()
    names = [a["hostname"] for a in client.get("/api/agents/list", headers={"X-API-Key": token}).get_json()["agents"]]
    assert names == ["web1"]
    assert client.get("/api/issues/%s/detail" % key("AGENT|db1|agent_x"), headers={"X-API-Key": token}).status_code == 404
    limit([])
    assert client.get("/api/agents/list", headers={"X-API-Key": token}).get_json()["agents"] == []


def test_an_error_of_the_check_closes_only_for_the_limited(who, caplog):
    import sqlite3
    people("viewer", "free")
    limit(["web1"])
    allowed = lambda u: user_notify._scope_allows(u, "admin", "security", "web1")
    assert allowed("viewer") and allowed("free")
    user_notify.queue_digest([("viewer", "agent_x", "t", "text", "web1"), ("free", "agent_x", "t", "text", "web1")])
    broken = mock.patch.object(permissions, "stored", side_effect=sqlite3.OperationalError("database is locked"))
    with broken, caplog.at_level("WARNING", logger="sentinel.user_notify"):
        assert not allowed("viewer") and allowed("free")                          # free had no limits when they were read the last time
        assert len([r for r in caplog.records if "limits of" in r.message]) == 1
        assert user_notify._scope_allows("viewer", "superadmin", "security", "db1")
        assert not user_notify.still_allowed("viewer", "", "") and user_notify.still_allowed("free", "", "")
        assert user_notify.still_allowed("viewer", "security", "web1") is False
        with mock.patch.object(user_notify, "_send_logged", return_value=True) as send:
            user_notify.send_digests()
        assert [c[0][0] for c in send.call_args_list] == ["free"]
        user_notify._known_rights.clear()
        assert not allowed("free")                                                # nothing known at all
    with mock.patch.object(user_notify, "_send_logged", return_value=True) as send:
        user_notify.send_digests()
    assert [c[0][0] for c in send.call_args_list] == ["viewer"]                   # it waited


def test_a_waiting_message_of_several_findings_is_checked_by_machine(who):
    from sentinel import notify_log
    people("viewer")
    limit(["web1", "db1"])

    def fail(title, body):
        raise OSError("no answer")
    hosts = user_notify.all_hosts(["web1", "db1", "web1"])
    assert hosts == "web1, db1"
    fn = notify_log.wrap_logged(fail, "viewer", "email", "duty_start", "agent", "critical", hosts=hosts)
    assert fn.outbox[5] == hosts
    row = dict(zip(notify_log.OUTBOX_META, fn.outbox))
    assert user_notify.still_allowed("viewer", row["channel"], row["host"], row["kind"])
    limit(["web1"])
    assert not user_notify.still_allowed("viewer", row["channel"], row["host"], row["kind"])
    stored = dict(row, id=1, title="t", body="db1", created=0, attempts=1, sent_as="")
    with mock.patch.object(notifier, "_outbox_sender") as send:
        assert notifier._send_waiting([stored], 1.0) == 0
    send.assert_not_called()


def test_machines_alone_show_no_findings(who):
    limit(None, ["overview", "agents"])
    d = who("GET", "/api/agents/web1/detail").get_json()
    assert (d["active_issues"], d["resolved_7d"], d["recent_issues"]) == (None, None, []) and d["agent"]["hostname"] == "web1"
    assert who("GET", "/api/agents/web1/issues").get_json()["issues"] == []
    assert who("GET", "/api/agents/web1/health_history").get_json()["history"] == []
    assert who("GET", "/api/agents/web1/health_score").get_json()["active_issues"] is None
    assert {a["issues"]["count"] for a in who("GET", "/api/agents/list").get_json()["agents"]} == {None}
    assert {a["alerts_24h"] for a in who("GET", "/api/agents/health").get_json()["agents"]} == {None}
    card = who("GET", "/api/host/web1").get_json()
    assert card["issues"] == [] and card["issues_hidden"] is True
    limit(None, ["agents", "incidents.read"])
    assert who("GET", "/api/agents/web1/detail").get_json()["active_issues"] == 1
    assert "MARKER-web1" in who("GET", "/api/host/web1").get_data(as_text=True)


def test_everything_that_asks_the_ai_needs_its_permission(who, app):
    k = key("AGENT|web1|agent_x")
    limit(None, [p for p in ALL if p != "ai"])
    with mock.patch.object(app.sentinel_service, "execute_ollama", create=True, return_value="AI-TEXT") as ai:
        r = who("GET", f"/api/issues/{k}/postmortem")
        assert r.status_code == 200 and "Postmortem" in r.get_json()["postmortem"] and "AI-TEXT" not in r.get_data(as_text=True)
        assert who("POST", f"/api/issues/{k}/recheck", {"ai": True}).get_json()["ai_opinion"] is None
        for u in ("/api/security_center/host/web1/analyze", "/api/aegis/alerts/1/explain", "/api/runbooks/generate", "/api/reports/capacity_plan"):
            assert who("POST", u, {}).status_code == 403, u
        ai.assert_not_called()
        permissions.delete("viewer")
        assert "AI-TEXT" in who("GET", f"/api/issues/{k}/postmortem").get_data(as_text=True)


# ── messages between people ─────────────────────────────────────────────────
def test_discussions_follow_the_limits(who):
    mine, theirs, root = "AGENT|web1|agent_x", "AGENT|db1|agent_x", "AGENT|web1|agent_r"
    for k in (mine, theirs, root):
        assert who("POST", f"/api/issues/{key(k)}/comments", {"text": "@viewer SECRET " + k}, boss=True).get_json()["mentions"] == ["viewer"]
    before = who("GET", "/api/messages").get_json()
    assert before["unread"] == 3
    limit(["web1"], [p for p in ALL if p != "root"])
    seen = who("GET", "/api/messages").get_json()
    assert [t["host"] for t in seen["talks"] if t["kind"] == "finding"] == ["web1"] and seen["unread"] == 1
    assert who("GET", "/api/messages/unread").get_json()["unread"] == 1
    for u in ("/api/messages", "/api/messages/export", "/api/messages/talks/channel"):
        text = who("GET", u).get_data(as_text=True)
        assert "db1" not in text and "agent_r" not in text, u
    for k in (theirs, root):
        r = who("POST", f"/api/issues/{key(k)}/comments", {"text": "@viewer again"}, boss=True).get_json()
        assert r["mentions"] == []
        assert who("GET", f"/api/issues/{key(k)}/comments").status_code == 404
        assert who("POST", f"/api/issues/{key(k)}/comments", {"text": "hello"}).status_code == 404
        assert who("DELETE", f"/api/issues/comments/{r['id']}").status_code == 404
        assert who("POST", "/api/messages/read", {"talk": "f:" + key(k), "id": r["id"]}).status_code == 404
    from sentinel import people_notify
    waiting = people_notify._waiting("viewer", "".join("#c%d" % i[0] for i in state._get_conn().execute("SELECT id FROM issue_comments")))
    assert {w["key"] for w in waiting} == {mine}
    limit(None, ["overview", "agents"])                                           # no findings at all; the channel stays
    d = who("GET", "/api/messages").get_json()
    assert [t["kind"] for t in d["talks"]] == ["channel"] and d["unread"] == 0
    assert who("POST", "/api/messages/talks/channel", {"text": "hello"}).status_code == 200
