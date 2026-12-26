"""2026.12.170: the file change finding keeps its evidence, ROOT events stay with root, a wildcard is one word,
/metrics makes no session."""
import inspect
import json

import pytest

from sentinel import notifier, state_agents, state_issues_lifecycle as sl


def _z(path, n=0, **extra):
    return dict({"path": path, "added": [f"line {n}"]}, **extra)


def test_first_and_system_changes_survive_a_flood():
    files = [_z("/home/u/.ssh/authorized_keys", n) for n in range(15)]
    files += [_z("/root/.ssh/authorized_keys", "ATTACKERKEY")]
    files += [_z("/home/u/.ssh/authorized_keys", n) for n in range(100, 300)]
    kept, dropped = sl._kept_files(files)
    assert kept[0] == files[0] and files[15] in kept and kept[-1] == files[-1]
    assert dropped == len(files) - len(kept) and len(kept) == 31


def test_user_crontab_is_not_a_system_file():
    assert not sl.is_system_change(_z("/var/spool/cron/crontabs/u"))
    assert sl.is_system_change(_z("/var/spool/cron/crontabs/root"))


def test_notifications_are_limited_and_say_what_was_left_out(monkeypatch):
    monkeypatch.setattr(notifier, "_file_change_sent", {})
    now = [1000.0]
    monkeypatch.setattr(notifier.time, "time", lambda: now[0])
    assert [notifier._file_change_slot("k|other", 1) for _ in range(5)] == [(0, False), (0, False), (0, True), None, None]
    assert notifier._file_change_slot("k|system", 1) == (0, False)
    now[0] += 3601
    assert notifier._file_change_slot("k|other", 1) == (2, False)


@pytest.mark.parametrize("command", [
    "systemctl restart -H root@198.51.100.7 x.service",
    "systemctl restart --no-block poweroff.target x.service",
    "systemctl restart other.socket x.service",
    "systemctl restart a.service --now",
    "systemctl restart -q.service",
])
def test_wildcard_is_one_word_and_no_option(command):
    for rule in ("systemctl restart *.service", "systemctl restart *"):
        assert not state_agents.command_matches(command, rule), (rule, command)


@pytest.mark.parametrize("rule, command", [
    ("systemctl restart *.service", "systemctl restart nginx.service"),
    ("systemctl restart *.service", "systemctl restart a.service getty@tty1.service"),
    ("systemctl restart *", "systemctl restart my-app"),
    ("systemctl status *.service", "systemctl status sshd.service"),
    ("ls -*", "ls -la"),
    ("tool --name=*", "tool --name=-x"),
])
def test_legitimate_commands_still_match(rule, command):
    assert state_agents.command_matches(command, rule)


def test_one_unit_rule_does_not_cover_a_second_unit():
    assert not state_agents.command_matches("systemctl restart a.service b.service", "systemctl restart a.service")
    assert not state_agents.command_matches("systemctl restart a.service b.service", "systemctl restart a*")


def test_root_events_go_to_root_only_and_metrics_makes_no_session(monkeypatch):
    import os
    from sentinel import socket_scope, state
    from tests.test_routes import _create_test_app
    original = state.DB_FILE
    app, tmp = _create_test_app()
    try:
        host, token = "root-host-01", "e" * 64
        state.register_new_agent(host, token)
        sent = []
        monkeypatch.setattr(socket_scope, "emit", lambda s, event, payload, **kw: sent.append((event, kw.get("root"))))
        monkeypatch.setattr(notifier, "notify", lambda *a, **kw: 0)
        client = app.test_client()
        event = {"plugin": "agent_security_root_monitor", "status": "WARNING", "message": "root login"}
        other = {"plugin": "agent_disk_usage", "status": "WARNING", "message": "disk"}
        for events in ([event, other], []):
            r = client.post("/api/v1/agent/ingest", json={"hostname": host, "events": events},
                            headers={"Authorization": "Bearer " + token})
            assert r.status_code == 200, r.get_data(as_text=True)
            for _ in range(3):              # a finding is resolved after several reports without it
                if not events:
                    client.post("/api/v1/agent/ingest", json={"hostname": host, "events": []},
                                headers={"Authorization": "Bearer " + token})
        assert ("new_alert", True) in sent and ("new_alert", False) in sent
        assert ("issue_resolved", True) in sent and ("issue_resolved", False) in sent

        sessions = app.sentinel_service.user_sessions
        before = len(sessions)
        r = app.test_client().get("/metrics")
        assert r.status_code == 401 and len(sessions) == before and "Set-Cookie" not in r.headers
    finally:
        state.DB_FILE = original
        os.unlink(tmp)


def test_own_password_and_shell_changes_use_neither_system_slots_nor_messages():
    own = [{"path": "/etc/shadow", "changed": ["u"]}, {"path": "/etc/passwd", "changed": ["u (1000:/bin/sh -> 1000:/bin/zsh)"]},
           {"path": "/etc/passwd", "changed": []}]
    assert not any(sl.is_system_change(z) for z in own)
    assert sl.is_system_change({"path": "/etc/shadow", "changed": ["root"]})
    assert sl.is_system_change({"path": "/etc/passwd", "changed": ["u (1000:/bin/sh -> 0:/bin/sh)"]})
    assert sl.is_system_change({"path": "/etc/passwd", "added": ["eve"]})


def test_a_root_key_is_kept_after_any_flood():
    key = _z("/root/.ssh/authorized_keys", "ATTACKERKEY")
    files, _ = sl._kept_files([_z("/etc/cron.d/x", n) for n in range(80)])
    files, _ = sl._kept_files(files + [key])
    for n in range(100):
        files, _ = sl._kept_files(files + [_z("/etc/cron.d/x", 1000 + n)])
    assert key in files


def test_a_root_key_is_announced_when_the_limit_is_used_up(monkeypatch):
    from sentinel import state
    sent = []
    monkeypatch.setattr(notifier, "_file_change_sent", {})
    monkeypatch.setattr(notifier, "notify", lambda *a, **kw: sent.append(a) or 1)
    monkeypatch.setattr(state, "get_problem", lambda key: {})
    monkeypatch.setattr(state, "is_ignored", lambda key: False)
    monkeypatch.setattr(state, "issue_severity", lambda key: "")
    for n in range(8):
        notifier.notify_file_change("k", "security", "h", [_z("/etc/cron.d/x", n)])
    assert len(sent) == 3
    notifier.notify_file_change("k", "security", "h", [_z("/root/.ssh/authorized_keys", "K")])
    assert len(sent) == 4


def test_a_rule_naming_several_units_still_matches():
    rule = "systemctl restart nginx.service php*.service"
    assert state_agents.command_matches("systemctl restart nginx.service php8.service", rule)
    assert not state_agents.command_matches("systemctl restart nginx.service other.service", rule)
