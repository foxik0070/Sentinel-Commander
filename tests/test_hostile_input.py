"""What one machine, one person or one flood sends must not hide findings of others: the queue of messages, odd texts,
nested parts, machines nobody approved, damaged settings of one account."""
import json
import threading
import time
from unittest import mock

import pytest

from sentinel import (agentless, background, cluster_summary, config, finding_text, finding_view, metrics_daily, notifier, selfcheck,
                      state, state_issues_ignore, user_notify, utils)
from sentinel.routes.system_tools import is_private_url


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "DB_FILE", str(tmp_path / "s.db"))
    state.init_db()
    selfcheck._arrived.update(since=0.0, named=0, more=0, names=[])
    return tmp_path


# ── the queue of messages ──────────────────────────────────────────────────
@pytest.fixture
def full_queue():
    """A pool whose workers are busy and whose queue is full of ordinary messages."""
    kind, go, done = "test_%d" % time.time_ns(), threading.Event(), []
    for _ in range(background.DEFAULT_LIMIT):
        background.submit(kind, go.wait, 10)
    while background._queues[kind].qsize():
        time.sleep(0.01)
    while background.submit(kind, done.append, "ordinary"):
        pass
    yield kind, go, done
    go.set()


def test_an_urgent_message_passes_a_full_queue_and_goes_first(full_queue):
    kind, go, done = full_queue
    assert background._queues[kind].qsize() == background.QUEUE_MAX
    background.submit_urgent(kind, done.append, "critical")
    go.set()
    for _ in range(500):
        if len(done) > background.QUEUE_MAX:
            break
        time.sleep(0.01)
    assert len(done) == background.QUEUE_MAX + 1 and "critical" in done[:background.DEFAULT_LIMIT]


@pytest.mark.parametrize("plugin, severity, urgent", [("agent_raid_monitor", "critical", True), ("agent_core_updater", "low", False)])
def test_a_critical_finding_is_handed_over_as_urgent(db, plugin, severity, urgent):
    with mock.patch.object(background, "submit") as usual, mock.patch.object(background, "submit_urgent") as first:
        state.save_problem("AGENT|db-1|" + plugin, {
            "status": "active", "severity": severity, "channel_type": "infra", "plugin_name": plugin, "host": "db-1",
            "last_line": "RAID array md0 is degraded"})
    told = [c.args[1] for c in (first if urgent else usual).call_args_list]
    assert notifier.notify in told
    assert notifier.notify not in [c.args[1] for c in (usual if urgent else first).call_args_list]


# ── many new machines ──────────────────────────────────────────────────────
def test_a_flood_of_new_machines_is_one_message(db, monkeypatch):
    said = []
    monkeypatch.setattr(notifier, "notify", lambda key, channel, host, msg, **kw: said.append(msg))
    monkeypatch.setattr(background, "submit", lambda kind, fn, *a, **kw: fn(*a, **kw))
    monkeypatch.setattr(background, "submit_urgent", lambda kind, fn, *a, **kw: fn(*a, **kw))
    for i in range(40):
        state.register_new_agent("box-%02d" % i, "t%d" % i, approved=False)
        selfcheck.refresh_pending("box-%02d" % i)
    assert len(said) == selfcheck.PENDING_NAMED and "box-02" in said[-1]      # the first ones by name
    selfcheck.tell_waiting(time.time())
    assert len(said) == 3
    state.delete_agent("box-05")
    selfcheck.tell_waiting(time.time() + selfcheck.PENDING_WINDOW_S)
    assert len(said) == 4
    assert finding_text.text(said[3], "cs").startswith("Na schválení čekají další nové stroje (36): box-03, box-04, box-06, ")
    assert finding_text.text(said[3], "en").startswith("More new machines are waiting for approval (36): box-03, ")
    assert "box-12" in said[3] and "box-14" not in said[3] and "(+26)" in said[3]
    selfcheck.tell_waiting(time.time() + 9 * selfcheck.PENDING_WINDOW_S)
    assert len(said) == 4


# ── a machine nobody approved changes nothing ───────────────────────────────
def test_a_waiting_machine_has_no_influence(db):
    conf = {"enabled": True, "allowed_ranges": ["192.0.2.0/24"], "ranges": ["192.0.2.0/24"], "networks": ["192.0.2.0/24"], "hosts": ["printer=192.0.2.50", "nas=192.0.2.51"]}
    before = agentless.targets(conf)
    assert len(before) == 2
    state.register_new_agent("printer", "t1", approved=False)
    state.register_new_agent("login1.alpha", "t2", approved=False)
    with state._get_conn() as c:
        c.execute("UPDATE agents SET last_seen='2099-01-01T00:00:00+00:00', status='ONLINE', ip_addresses='[\"192.0.2.51\"]'")
    state_issues_ignore._agent_alive_cache["ts"] = metrics_daily._agent_cache["ts"] = 0.0
    try:
        assert agentless.targets(conf) == before
        assert cluster_summary.build()["clusters"] == []
        assert not state_issues_ignore._agent_alive("printer")
        with state._get_conn() as c:
            assert "printer" not in metrics_daily._agent_names(c)
        state.set_agent_approved("printer")
        assert [z["name"] for z in agentless.targets(conf)] != [z["name"] for z in before]
    finally:
        state_issues_ignore._agent_alive_cache["ts"] = metrics_daily._agent_cache["ts"] = 0.0


# ── odd texts ───────────────────────────────────────────────────────────────
def _nested(depth):
    p = {"code": "x", "message": "deep"}
    for _ in range(depth):
        p = {"code": "targets", "message": "m", "params": {"parts": [p]}}
    return p


def test_nested_parts_do_not_break_the_view():
    p = _nested(3000)
    v = finding_view.view("Disk full", "cs", p["code"], {"parts": [p, p]})
    assert v["title"] and v["raw"] == "Disk full"


def test_any_error_shows_the_plain_message(monkeypatch):
    monkeypatch.setattr(finding_view, "_view", mock.Mock(side_effect=RecursionError))
    v = finding_view.view("Disk full. Clean it.", "en")
    assert (v["title"], v["raw"]) == ("Disk full. Clean it.", "Disk full. Clean it.")
    assert set(v) == {"title", "text", "facts", "items", "items_title", "more", "advice", "group", "group_title", "raw"}


def test_bytes_of_a_file_name_that_are_no_text():
    assert utils.whole_text("/x/\udcff\ud800é😀") == "/x/\\xff\ufffdé😀"
    for s in ("/x/\udcff and \udcfe", "\\udcff written out", "😀 \\\udcff", "é"):
        sent = json.dumps({"m": s})
        assert json.loads(utils.whole_json(sent)) == {"m": utils.whole_text(s)}


def test_a_finding_with_such_a_name_is_stored_and_told(db, monkeypatch):
    sent = []
    monkeypatch.setattr(config, "NOTIFY_CHANNELS", ["security"])
    monkeypatch.setattr(notifier, "_teams_url", lambda channel: "https://hooks.example.org/x")
    monkeypatch.setattr(notifier, "_send_teams", lambda title, body, *a: sent.append((title + body).encode("utf-8")))
    monkeypatch.setattr(background, "submit", lambda kind, fn, *a, **kw: fn(*a, **kw))
    monkeypatch.setattr(background, "submit_urgent", lambda kind, fn, *a, **kw: fn(*a, **kw))
    state.save_problem("AGENT|web-1|agent_test_\udcfe", {
        "status": "CRITICAL", "severity": "critical", "channel_type": "security", "plugin_name": "agent_test", "host": "web-1",
        "last_line": "File /home/x/\udcff changed", "details": {"message": "File /home/x/\udcff changed", "params": {"f": ["\udcff"]}}})
    row = state.get_problem("AGENT|web-1|agent_test_\\xfe")
    assert row["last_line"] == "File /home/x/\\xff changed"
    json.dumps(row, ensure_ascii=False, default=str).encode("utf-8")
    assert len(sent) == 1
    notifier.notify("K|x|\udcff", "security", "web-1", "Name \udcff", severity="critical")
    assert len(sent) == 2


def test_a_finding_that_cannot_be_stored_is_in_the_log(db, monkeypatch):
    from sentinel import state_issues_problems as sp
    monkeypatch.setattr(sp, "dump_details", mock.Mock(side_effect=UnicodeEncodeError("utf-8", "x", 0, 1, "no")))
    with mock.patch.object(sp.logger, "error") as log:
        state.save_problem("AGENT|web-1|agent_x", {"status": "CRITICAL", "channel_type": "security", "plugin_name": "agent_x",
                                                   "host": "web-1", "last_line": "text"})
    assert "AGENT|web-1|agent_x" in log.call_args.args[0] and "NOT stored" in log.call_args.args[0]


def test_a_long_message_is_cut_and_its_data_are_not(db):
    files = ["/srv/%05d" % i for i in range(3000)]
    state.save_problem("SELFTEST|long", {"status": "active", "channel_type": "infra", "plugin_name": "test", "host": "web-1",
                                         "last_line": "a" * 30000, "details": {"params": {"files": files}}})
    row = state.get_problem("SELFTEST|long")
    assert len(row["last_line"]) == utils.MESSAGE_MAX and row["last_line"].endswith(" … (cut, 30000 characters)")
    det = row["details"] if isinstance(row["details"], dict) else json.loads(row["details"])
    assert (det.get("params") or det["details"]["params"])["files"] == files


@pytest.mark.parametrize("message", ["(" * utils.MESSAGE_MAX, "3 nodes in state " + "a" * utils.MESSAGE_MAX,
                                     ("Something happened on the disk of the machine; " * 200)[:utils.MESSAGE_MAX],
                                     "Repeated failed logins in the last 5m (10 attempts), most from 192.0.2.4 (" + "a" * utils.MESSAGE_MAX])
def test_the_longest_message_is_read_fast(message):
    finding_view.view("warm up", "cs")
    t = time.process_time()
    finding_view.view(message, "cs")
    assert time.process_time() - t < 0.5                      # it was 3 s


# ── one damaged account ─────────────────────────────────────────────────────
def test_damaged_settings_of_one_person_silence_nobody_else(monkeypatch):
    good = {**user_notify._normalize({}), "secrets_enc": ""}
    people = [("anna", "admin", {"damaged": True}, ""), ("petr", "admin", good, "")]
    monkeypatch.setattr(user_notify, "_all_users", lambda: people)
    monkeypatch.setattr(user_notify, "_current_role", lambda u, r: r)
    monkeypatch.setattr(user_notify, "wants_incident", lambda s, *a, **kw: bool(s["routes"]) or True)
    monkeypatch.setattr(user_notify, "_scope_allows", lambda *a: True)
    monkeypatch.setattr(user_notify, "_incident_ways", lambda *a: ["email"])
    with mock.patch.object(user_notify.logger, "warning") as log:
        got = user_notify.recipients("incident", "security", "critical", "web-1")
    assert [z[:2] for z in got] == [("petr", "email")]
    assert log.call_args.args[1:] == ("anna", "KeyError")


def test_secrets_that_are_no_object_count_as_none(monkeypatch):
    monkeypatch.setattr(user_notify, "_decrypt", lambda enc: enc)
    assert user_notify._secrets('["x"]') == {} and user_notify._secrets('{"a": 1}') == {"a": 1}


def test_obsolete_site_local_addresses_are_internal():
    assert is_private_url("http://[fec0::1]/x") and is_private_url("http://[feff::1]/x")
    assert not is_private_url("http://[2606:4700::1]/x")
