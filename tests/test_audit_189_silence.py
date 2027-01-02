"""Monitoring must not go silent: findings with several targets, notifications that wait, a full disk, failing detectors."""
import os
import shutil
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import config, issue_lifecycle, notifier, notify_log, state, state_base, user_notify  # noqa: E402
from sentinel import state_issues_problems as sip  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

PATH = "/api/v1/agent/ingest"


class Server(unittest.TestCase):
    HOST = "node-01"

    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        os.unlink(cls._tmp)

    def setUp(self):
        self.sql("DELETE FROM problems"); self.sql("DELETE FROM closed_events")
        state.register_new_agent(self.HOST, "c" * 64)
        notifier._throttle.clear();
        getattr(sip, "_notify_turns", {}).clear()
        self.told = []
        for name in ("notify", "notify_grown", "notify_flood", "notify_storage_failed"):
            p = mock.patch.object(notifier, name, lambda *a, _n=name, **k: self.told.append((_n, a, k)), create=True)
            p.start(); self.addCleanup(p.stop)
        for name in ("submit", "submit_urgent"):
            p = mock.patch("sentinel.background." + name, lambda q, fn, *a, **k: fn(*a, **k))
            p.start(); self.addCleanup(p.stop)

    def sql(self, q, *a):
        c = state._get_conn()
        try:
            return c.execute(q, a).fetchall()
        finally:
            c.close()

    def send(self, *events, code=200, **more):
        r = self.client.post(PATH, json=dict({"hostname": self.HOST, "events": list(events)}, **more),
                             headers={"Authorization": "Bearer " + "c" * 64})
        self.assertEqual(r.status_code, code, r.get_data(as_text=True))
        return r

    def ev(self, plugin, target, status, message, **more):
        return dict({"plugin": plugin, "target": target, "status": status, "message": message}, **more)

    def row(self, plugin):
        r = self.sql("SELECT status, severity, last_line, snoozed_until FROM problems WHERE key=?", f"AGENT|{self.HOST}|{plugin}")
        return r[0] if r else None

    def names(self):
        return [n for n, _a, _k in self.told]


class TestTargets(Server):
    P = "agent_storage_capacity_monitor"
    S = "agent_ai_misuse"

    def disk(self, name, status="WARNING"):
        return self.ev(self.P, name, status, f"Volume {name} exceeded critical capacity threshold")

    def test_ok_of_one_target_does_not_close_the_other(self):
        self.send(self.disk("/a"), self.disk("/b"))
        self.send(self.disk("/b"), self.ev(self.P, "/a", "OK", "fine"))
        self.assertEqual(self.row(self.P)[0], "active")
        self.assertNotIn("Volume /a", self.row(self.P)[2])
        self.assertIn("Volume /b", self.row(self.P)[2])
        self.send(self.ev(self.P, "/b", "OK", "fine"))
        self.assertIsNone(self.row(self.P))

    def test_new_critical_target_wakes_an_acknowledged_finding_and_is_announced(self):
        self.send(self.disk("/a"))
        key = f"AGENT|{self.HOST}|{self.P}"
        state.acknowledge_issue(key, "someone")
        self.told.clear()
        self.send(self.disk("/a"))
        self.assertEqual((self.names(), self.row(self.P)[0]), ([], "acknowledged"))       # the same thing says nothing
        self.send(self.disk("/a"), self.disk("/b"))
        self.assertEqual((self.names(), self.row(self.P)[0]), (["notify_grown"], "active"))
        self.assertIn("/b", self.told[0][1][3])

    def test_rise_to_critical_is_announced_once(self):
        self.send(self.ev(self.P, "/a", "WARNING", "Volume /a is filling up"))
        self.sql("UPDATE problems SET snoozed_until=?", (datetime.now(timezone.utc) + timedelta(days=1)).isoformat())
        self.told.clear()
        for _ in range(3):
            self.send(self.ev(self.P, "/a", "CRITICAL", "Volume /a is filling up", severity="critical"))
        self.assertEqual(self.names(), ["notify_grown"])
        self.assertIsNone(self.row(self.P)[3])

    def test_finding_of_an_older_version_is_neither_lost_nor_announced_again(self):
        self.send(self.disk("/a"))
        import json
        d = json.loads(self.sql("SELECT details FROM problems")[0][0]); d.pop("targets")
        self.sql("UPDATE problems SET details=?", json.dumps(d))
        self.told.clear()
        self.send(self.disk("/a"))
        self.assertEqual(self.names(), [])
        self.assertEqual(self.sql("SELECT COUNT(*) FROM problems")[0][0], 1)

    def test_a_target_no_longer_reported_ends_although_another_goes_on(self):
        self.send(self.disk("/a"), self.disk("/b"))
        for _ in range(int(config.AUTO_RESOLVE_MISSING_COUNT)):
            self.send(self.disk("/b"))
        self.assertNotIn("Volume /a", self.row(self.P)[2])

    def test_a_merged_finding_stays_merged_and_silent(self):
        self.send(self.disk("/a"))
        key = f"AGENT|{self.HOST}|{self.P}"
        state.save_problem("OTHER|x", {"status": "active", "channel_type": "infra", "plugin_name": "x", "host": "h", "last_line": "x"})
        self.sql("UPDATE problems SET status='resolved', merged_into='OTHER|x' WHERE key=?", key)
        self.told.clear()
        self.send(self.disk("/a"))
        self.assertEqual((self.names(), self.row(self.P)[0]), ([], "resolved"))


class TestIngest(Server):
    def test_severity_reaches_the_first_message(self):
        self.send(self.ev("agent_foo", "t", "WARNING", "bad thing", severity="critical"))
        self.assertEqual(self.told[0][2]["severity"], "critical")

    def test_odd_event_does_not_stop_the_others(self):
        self.send(self.ev("agent_foo", "t", None, 5), {"plugin": None, "status": 3, "message": None},
                  self.ev("agent_bar", "t", "WARNING", "bad\x00thing"))
        self.assertEqual(self.row("agent_bar")[2], "badthing")

    def test_flood_keeps_the_critical_ones(self):
        from sentinel.routes.agents import _MAX_EVENTS, _limited
        events = [{"plugin": f"p{i}", "status": "WARNING", "message": "m"} for i in range(5000)] + [{"plugin": "x", "status": "CRITICAL", "message": "m"}]
        kept = _limited(events, "h")
        self.assertEqual((len(kept), kept[-1]["plugin"]), (_MAX_EVENTS, "x"))

    def test_many_findings_of_one_machine_do_not_mean_as_many_messages(self):
        self.send(*[self.ev(f"agent_x{i}", "t", "WARNING", "m") for i in range(60)])
        self.assertEqual((self.names().count("notify"), self.names().count("notify_flood")), (sip.NOTIFY_PER_HOST, 1))

    def test_infinity_is_not_stored(self):
        with mock.patch.object(state, "save_telemetry_snapshot") as s:
            self.client.post(PATH, data='{"hostname":"%s","events":[],"metrics":{"a":Infinity,"b":1.5,"c":NaN}}' % self.HOST,
                             content_type="application/json", headers={"Authorization": "Bearer " + "c" * 64})
        self.assertEqual(s.call_args[0][1], {"b": 1.5})

    def test_full_disk_makes_the_agent_keep_its_report_and_people_are_told(self):
        import sqlite3
        state_base._write_error.update(at=0.0, told=0.0)
        self.addCleanup(state_base._write_error.update, at=0.0, told=0.0)
        with mock.patch.object(sip, "_get_conn", side_effect=sqlite3.OperationalError("database or disk is full")):
            self.send(self.ev("agent_foo", "t", "WARNING", "bad"), code=503)
        self.assertEqual(self.names(), ["notify_storage_failed"])
        self.send(self.ev("agent_foo", "t", "WARNING", "bad"))
        self.assertIsNotNone(self.row("agent_foo"))

    def test_deleted_machine_leaves_no_package_list(self):
        from sentinel import vulndb
        c = vulndb._conn()
        with c:
            c.execute("INSERT OR REPLACE INTO inventory (host, os_id, os_version, items) VALUES ('gone','debian','13','[]')")
        c.close()
        vulndb.forget("gone")
        c = vulndb._conn()
        self.assertEqual(c.execute("SELECT COUNT(*) FROM inventory WHERE host='gone'").fetchone()[0], 0)
        c.close()


class TestClock(Server):
    def old(self, key, channel="infra", severity="medium"):
        state.save_problem(key, {"status": "active", "channel_type": channel, "plugin_name": "x", "host": "h", "last_line": "x"})
        self.sql("UPDATE problems SET severity=?, last_seen=? WHERE key=?", severity,
                 (datetime.now(timezone.utc) - timedelta(days=60)).isoformat(), key)

    def test_sent_once_by_the_source_is_not_closed_by_the_clock(self):
        self.old("ZABBIX|h|1"); self.old("PLAIN|h|1")
        state.resolve_stale_problems(); issue_lifecycle.auto_recheck_pass(0); state.auto_resolve_old_problems(1)
        self.assertEqual(self.sql("SELECT key FROM problems WHERE status='active'"), [("ZABBIX|h|1",)])

    def test_expired_snooze_hides_nothing(self):
        self.old("PLAIN|h|2")
        self.sql("UPDATE problems SET snoozed_until=?", (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat())
        self.assertEqual(len(state.get_active_issues()), 1)
        self.assertEqual(state.get_snoozed_count(), 0)


class TestSerious(unittest.TestCase):
    def test_few_failures_are_announced_as_critical(self):
        f = user_notify.notify_severity
        self.assertEqual(f("infra", None, "WARNING", "agent_raid_monitor", "Array md0 is degraded"), "critical")
        self.assertNotEqual(f("infra", None, "WARNING", "agent_raid_monitor", "Array md0 is resyncing"), "critical")
        self.assertNotEqual(f("infra", None, "WARNING", "agent_foo", "degraded"), "critical")

    def test_a_person_who_muted_the_detector_keeps_the_choice(self):
        s = {"mute": ["infra:agent_raid_monitor"], "digest": []}
        self.assertEqual(user_notify._as_wanted(s, "infra", "agent_raid_monitor", "critical", "medium"), "medium")
        self.assertEqual(user_notify._as_wanted({"mute": [], "digest": []}, "infra", "agent_raid_monitor", "critical", "medium"), "critical")


class TestOutbox(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.dir, True)
        db = os.path.join(self.dir, "s.db"); open(db, "w").close()
        self.sent, self.down = [], True
        for p in (mock.patch.object(state, "DB_FILE", db), mock.patch.object(notifier.threading, "Timer"),
                  mock.patch.object(user_notify, "sender", lambda u, t: self.target),
                  mock.patch.object(user_notify, "load_settings", lambda u: {"lang": "en"})):
            p.start(); self.addCleanup(p.stop)
        notifier._groups.clear(); self.addCleanup(notifier._groups.clear)
        notify_log._outbox_used["maybe"] = True

    def target(self, title, body):
        if self.down:
            raise RuntimeError("no answer")
        self.sent.append((title, body))

    def fn(self, sev="critical", host="h1"):
        return notify_log.wrap_logged(self.target, "alice", "ha", "incident", "infra", sev, host)

    def test_outage_of_hours_and_a_restart_lose_nothing_and_repeat_nothing(self):
        now = time.time()
        notifier._with_retry(self.fn(), "T1", "body one"); notifier._with_retry(self.fn(), "T2", "body two")
        self.assertEqual(notifier._send_outbox(now + 60), 0)
        notifier._groups.clear(); notifier._retry_queue.clear()                  # the restart
        self.down = False
        self.assertEqual(notifier._send_outbox(now + 5 * 3600), 1)
        self.assertIn("T1", self.sent[0][1]); self.assertIn("T2", self.sent[0][1])
        self.assertEqual(notifier._send_outbox(now + 6 * 3600), 0)
        self.assertEqual(len(self.sent), 1)

    def test_message_waiting_in_a_group_survives_a_restart(self):
        self.down, now = False, time.time()
        for i in range(2):
            notifier._send_to_target(("alice", "ha"), self.fn("medium"), f"T{i}", "b", "medium")
        notifier._groups.clear()
        notifier._send_outbox(now + 3600)
        self.assertEqual([t for t, _ in self.sent], ["T0", "T1"])

    def test_group_that_was_sent_is_not_sent_again(self):
        self.down = False
        for i in range(4):
            notifier._send_to_target(("alice", "ha"), self.fn("medium"), f"T{i}", "b", "medium")
        notifier._flush_group(("alice", "ha"))
        self.assertEqual((len(self.sent), notifier._send_outbox(time.time() + 3600)), (2, 0))

    def test_bounded_in_age_and_size(self):
        now = time.time()
        with mock.patch.object(notify_log, "OUTBOX_MAX", 5):
            notify_log.outbox_add(("a", "ha", "incident", "infra", "critical", "h"), "crit", "b", now, now)
            for i in range(9):
                notify_log.outbox_add(("a", "ha", "incident", "infra", "medium", "h"), f"t{i}", "b", now, now)
        rows = [r["title"] for r in notify_log.outbox_rows(now)]
        self.assertEqual((len(rows), rows[0]), (5, "crit"))
        self.assertEqual(notify_log.outbox_rows(now + 25 * 3600), [])

    def test_summary_names_the_critical_one_of_another_machine(self):
        items = [(f"loud {i}", "b", "medium", "h1") for i in range(100)] + [("quiet disk", "b", "critical", "h2")]
        self.assertTrue(notifier._summary_text(items).startswith("• quiet disk"))

    def test_grown_message_has_an_hourly_limit(self):
        with mock.patch.object(notifier, "notify", return_value=1) as n:
            for i in range(30):
                notifier.notify_grown("K|limit", "infra", "h", f"new thing {i}", plugin="agent_foo")
        self.assertTrue(1 <= n.call_count < 15, n.call_count)

    def test_clock_that_ran_ahead_silences_nothing(self):
        notifier._groups[("alice", "ha")] = {"od": time.time() + 86400, "crit": 0, "fronta": [], "timer": None, "fn": None}
        self.down = False
        notifier._send_to_target(("alice", "ha"), self.fn("medium"), "T", "b", "medium")
        self.assertEqual(len(self.sent), 1)


if __name__ == "__main__":
    unittest.main()
