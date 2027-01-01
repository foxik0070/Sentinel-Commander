"""An agent that stopped reporting raises a finding; an announced stop is told apart.

Until now only the state switched to OFFLINE — without a finding and without a
notification. The stored finding text is Czech (translated for display by the
finding_text catalogue), so the assertions on it stay Czech.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import background, finding_text, notifier, state, state_agents  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

KEY = "AGENT|web-01|agent_offline"


class TestAgentOffline(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        try:
            os.unlink(cls._tmp)
        except OSError:
            pass

    def setUp(self):
        self.token = "t" * 64
        state.register_new_agent("web-01", self.token)
        if state.get_problem(KEY):
            state.mark_resolved(KEY)

    def _ingest(self, payload):
        payload = {"hostname": "web-01", "events": [], **payload}
        with patch("threading.Thread"):  # do not start notifications in the test
            return self.client.post("/api/v1/agent/ingest", json=payload,
                                    headers={"Authorization": f"Bearer {self.token}"})

    def test_reported_privilege_is_stored(self):
        def stored():
            conn = state._get_conn()
            value = conn.execute("SELECT privilege FROM agents WHERE hostname='web-01'").fetchone()[0]
            conn.close()
            return value

        for sent, kept in (({"privilege": "limited"}, "limited"), ({"privilege": "<script>"}, None),
                           ({"privilege": "root"}, "root"), ({}, None)):
            r = self._ingest(dict({"agent_version": "2026.12.095"}, **sent))
            self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
            self.assertEqual(stored(), kept, sent)

    def test_vanished_without_goodbye(self):
        with patch("threading.Thread"):
            state.report_agent_offline("web-01", "2026-12-07T10:00:00+00:00")
        p = state.get_problem(KEY)
        self.assertIsNotNone(p)
        self.assertIn("bez rozloučení", p.get("last_line") or "")

    def test_announced_stop_and_return(self):
        r = self._ingest({"stopping": {"reason": "systemctl stop"}})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        conn = state._get_conn()
        stopped, reason = conn.execute(
            "SELECT stopped_at, stop_reason FROM agents WHERE hostname='web-01'").fetchone()
        conn.close()
        self.assertTrue(stopped)
        self.assertEqual(reason, "systemctl stop")
        with patch("threading.Thread"):
            state.report_agent_offline("web-01", "2026-12-07T10:00:00+00:00", stopped, reason)
        self.assertIn("byl zastaven", state.get_problem(KEY).get("last_line"))
        # the agent returns -> the finding is resolved and the stop record disappears
        self._ingest({})
        p = state.get_problem(KEY)
        self.assertTrue(p is None or p.get("status") not in ("active", "validating", "acknowledged"))
        conn = state._get_conn()
        self.assertIsNone(conn.execute(
            "SELECT stopped_at FROM agents WHERE hostname='web-01'").fetchone()[0])
        conn.close()

    def _outage_then_return(self, **settings):
        with patch("threading.Thread"):
            state.report_agent_offline("web-01", "2026-12-07T10:00:00+00:00")
        conn = state._get_conn()
        conn.execute("UPDATE agents SET ignore_offline=?, maintenance_until=? WHERE hostname='web-01'",
                     (settings.get("ignore", 0), settings.get("maintenance")))
        conn.commit()
        conn.close()
        with patch("sentinel.background.submit") as submit:
            self._ingest({})
            self._ingest({})
        return [c.args[1:] for c in submit.call_args_list if c.args[1].__name__ == "notify_agent_back"]

    def test_recovery_is_announced_once(self):
        sent = self._outage_then_return()
        self.assertEqual([a[1:] for a in sent], [("web-01",)])
        self.assertIsNone(state.get_problem(KEY))

    def test_recovery_of_a_muted_machine_is_silent(self):
        for settings in ({"ignore": 1}, {"maintenance": "2099-01-01T00:00:00+00:00"}):
            self.assertEqual(self._outage_then_return(**settings), [], settings)
            self.assertIsNone(state.get_problem(KEY))

    def test_no_recovery_without_a_reported_outage(self):
        with patch("sentinel.background.submit") as submit:
            self._ingest({})
        self.assertFalse([c for c in submit.call_args_list if c.args[1].__name__ == "notify_agent_back"])

    def test_recovery_message_uses_the_outage_channel(self):
        from sentinel import notifier
        with patch.object(notifier, "notify", return_value=1) as notify:
            notifier.notify_agent_back("web-01")
        self.assertEqual(notify.call_args.args[1:3], ("agent", "web-01"))
        self.assertEqual(notify.call_args.kwargs["severity"], "high")
        self.assertIn("reporting again", notify.call_args.kwargs["localize"]("en")[1])

    def test_server_restart_does_not_make_everyone_offline(self):
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        old = now - timedelta(hours=2)
        self.assertFalse(state.silent_too_long(now, old, now - timedelta(seconds=60), 180))
        self.assertTrue(state.silent_too_long(now, old, now - timedelta(seconds=181), 180))

    def test_partial_report_does_not_close_findings(self):
        tok = "a" * 64
        state.register_new_agent("sentinel-alert-t", tok, category="alert")
        key = "AGENT|sentinel-alert-t|fail2ban"
        with patch("threading.Thread"):
            for _ in range(2):
                self.client.post("/api/v1/agent/ingest", headers={"Authorization": f"Bearer {tok}"},
                                 json={"hostname": "sentinel-alert-t", "events": [
                                     {"plugin": "fail2ban", "status": "WARNING", "message": "ban 192.0.2.9"}]})
            for _ in range(4):  # heartbeats without findings
                self.client.post("/api/v1/agent/ingest", headers={"Authorization": f"Bearer {tok}"},
                                 json={"hostname": "sentinel-alert-t", "events": [
                                     {"plugin": "sentinel_alert", "status": "OK", "message": "heartbeat"}]})
        p = state.get_problem(key)
        self.assertIsNotNone(p)
        self.assertIn(p.get("status"), ("active", "validating", "acknowledged"))

    def test_gzip_body(self):
        import gzip, json as _j
        body = gzip.compress(_j.dumps({"hostname": "web-01", "events": []}).encode())
        with patch("threading.Thread"):
            r = self.client.post("/api/v1/agent/ingest", data=body,
                                 headers={"Authorization": f"Bearer {self.token}",
                                          "Content-Type": "application/json",
                                          "Content-Encoding": "gzip"})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))

    def test_texts_cs_en(self):
        p = {"host": "web-01", "since": "2026-12-07 10:00", "stopped": True, "reason": "systemctl stop"}
        self.assertIn("byl zastaven", finding_text.text("", "cs", code="agent_offline", params=p))
        self.assertIn("was stopped", finding_text.text("", "en", code="agent_offline", params=p))
        self.assertEqual(finding_text.detector_name("agent_offline", "en"), "Agent not reporting")


if __name__ == "__main__":
    unittest.main()


class TestOutageAndRecoveryNotices(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        try:
            os.unlink(cls._tmp)
        except OSError:
            pass

    def setUp(self):
        state.register_new_agent("web-02", "u" * 64)
        self.sent = []
        self.clock = 1_000_000.0
        notifier._throttle.clear()
        notifier._outages.clear()
        for p in (patch.object(notifier.time, "time", lambda: self.clock),
                  patch.object(notifier.config, "NOTIFY_CHANNELS", ("agent",), create=True),
                  patch.object(notifier, "_teams_url", lambda channel: "https://hooks.example.org/x"),
                  patch.object(notifier, "_send_teams", lambda title, body, *a: self.sent.append((title, body)) or True),
                  patch.object(background, "submit", lambda _n, fn, *a, **k: fn(*a, **k)),
                  patch.object(background, "submit_urgent", lambda _n, fn, *a, **k: fn(*a, **k))):
            p.start()
            self.addCleanup(p.stop)
        state.mark_resolved("AGENT|web-02|agent_offline")

    def _set_status(self, status):
        conn = state._get_conn()
        conn.execute("UPDATE agents SET status=? WHERE hostname='web-02'", (status,))
        conn.commit()
        conn.close()

    def _outage(self, minute):
        self.clock = 1_000_000.0 + minute * 60
        self._set_status("OFFLINE")
        state.report_agent_offline("web-02", "2026-12-07T10:00:00+00:00")

    def _back(self, minute):
        self.clock = 1_000_000.0 + minute * 60
        self._set_status("ONLINE")
        self.assertTrue(state.agent_returned("web-02"))

    def test_second_outage_within_the_hour_is_told_with_its_recovery(self):
        for step, minute in ((self._outage, 0), (self._back, 5), (self._outage, 61), (self._back, 63)):
            step(minute)
        self.assertEqual(len(self.sent), 4, self.sent)

    def test_flapping_ends_with_the_instability_notice(self):
        for i in range(8):
            self._outage(i * 4)
            self._back(i * 4 + 2)
        self.assertEqual(len(self.sent), 5, self.sent)
        self.assertIn("hodinu neoznamuji", self.sent[-1][1])
        self._outage(200)                      # a quiet hour later everything is announced again
        self._back(202)
        self.assertEqual(len(self.sent), 7)

    def test_machine_dropping_regularly_keeps_getting_recoveries(self):
        for minute in range(0, 300, 25):
            self._outage(minute)
            self._back(minute + 5)
        self.assertIn("web-02", self.sent[-1][0] + self.sent[-1][1])
        later = len(self.sent)
        self._outage(400)
        self._back(405)
        self.assertEqual(len(self.sent), later + 2)
        recoveries = [t for t, _ in self.sent if "znovu" in t]
        self.assertGreater(len(recoveries), 3, self.sent)

    def test_offline_finding_survives_the_clock(self):
        self._outage(0)
        conn = state._get_conn()
        conn.execute("UPDATE problems SET last_seen='2020-01-01T00:00:00+00:00' WHERE key LIKE 'AGENT|web-02|%'")
        conn.commit()
        conn.close()
        state.resolve_stale_problems()
        with patch.object(state_agents.config, "ISSUE_EXPIRY_DAYS", {"agent": 1}, create=True):
            state.auto_resolve_old_problems()
        self.assertIsNotNone(state.get_problem("AGENT|web-02|agent_offline"))
        self.sent.clear()
        self._back(60 * 40)
        self.assertEqual(len(self.sent), 1, self.sent)
