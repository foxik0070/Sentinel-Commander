"""A machine that waits for approval is neither online nor offline anywhere, it has its own count, and people hear its name."""
import base64
import json
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import (agent_protocol, chat_digest, chat_reports, config, digest_changes, finding_text, notifier, selfcheck, overview,  # noqa: E402
                      state, state_agents, state_issues_lifecycle, state_issues_problems, state_overwatch, status_summary)
from tests.test_routes import _create_test_app  # noqa: E402

SHARED = "shared-" + "b" * 40


class Waiting(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        os.path.exists(cls._tmp) and os.unlink(cls._tmp)

    def setUp(self):
        agent_protocol.reset()
        selfcheck._arrived.update(since=0.0, named=0, more=0, names=[])
        state_issues_problems._notify_turns.clear()
        p = mock.patch.object(config, "AUTO_REGISTER_TOKEN", SHARED)
        p.start()
        self.addCleanup(p.stop)
        self.sql("DELETE FROM agents")
        self.sql("DELETE FROM problems")
        self.said = []
        for name in ("notify", "notify_grown"):
            p = mock.patch.object(notifier, name, lambda key, channel, host, msg, **k: self.said.append(finding_text.text(msg, "en")))
            p.start()
            self.addCleanup(p.stop)
        for name in ("submit", "submit_urgent"):
            p = mock.patch("sentinel.background." + name, lambda kind, fn, *a, **k: (fn(*a, **k), True)[1])
            p.start()
            self.addCleanup(p.stop)

    def sql(self, q, *a):
        c = state._get_conn()
        try:
            rows = c.execute(q, a).fetchall()
            c.commit()
            return rows
        finally:
            c.close()

    def admin(self):
        return {"Authorization": "Basic " + base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()}

    def report(self, host="new-box", token=SHARED):
        return self.client.post("/api/v1/agent/ingest", data=json.dumps({"hostname": host, "events": []}),
                                headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"}).get_json()

    def long_ago(self, host="new-box"):
        self.sql("UPDATE agents SET last_seen=? WHERE hostname=?", (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat(), host)

    def approve(self, host="new-box"):
        self.client.post("/api/agents/approve", json={"hostname": host}, headers=self.admin())

    def watchdog(self):
        """One round of the watchdog, long after its start."""
        state.shutdown_event.clear()
        with mock.patch.object(state_agents.time, "sleep", lambda s: None), \
                mock.patch.object(state_agents, "silent_too_long", lambda now, seen, since, limit: (now - seen).total_seconds() > limit), \
                mock.patch.object(state_agents, "shutdown_event") as e:
            e.is_set.side_effect = [False, True]
            state_agents.agent_watchdog_loop()

    def status(self, host="new-box"):
        return self.sql("SELECT status FROM agents WHERE hostname=?", host)[0][0]


class TestCounts(Waiting):
    def setUp(self):
        super().setUp()
        state.register_new_agent("web-1", "t" * 64)
        state.update_agent_heartbeat("web-1")
        self.report()
        self.long_ago()

    def test_the_watchdog_leaves_it_alone(self):
        self.assertEqual(self.status(), "PENDING")
        self.sql("UPDATE agents SET status='ONLINE' WHERE hostname='new-box'")        # however it got there
        self.watchdog()
        self.assertNotEqual(self.status(), "OFFLINE")
        self.assertIsNone(state.get_problem("AGENT|new-box|agent_offline"))

    def test_an_older_database_is_corrected(self):
        self.sql("UPDATE agents SET status='OFFLINE' WHERE hostname='new-box'")
        state.init_db()
        self.assertEqual(self.status(), "PENDING")

    def test_overview(self):
        a = overview.data("admin")["agenti"]
        self.assertEqual((a["celkem"], a["offline"], a["offline_hosty"], a["cekaji"], a["cekaji_hosty"]), (1, 0, [], 1, ["new-box"]))

    def test_dashboard_names_who_is_offline(self):
        a = self.client.get("/api/dashboard", headers=self.admin()).get_json()["agents"]
        self.assertEqual(a, {"online": 1, "offline": 0, "total": 1, "pending": 1, "offline_hosts": []})
        state.update_agent_heartbeat("web-1", "OFFLINE")
        a = self.client.get("/api/dashboard", headers=self.admin()).get_json()["agents"]
        self.assertEqual((a["offline"], a["offline_hosts"]), (1, ["web-1"]))

    def test_numbers_for_dashboards(self):
        m = status_summary.summary((), True, None)["machines"]
        self.assertEqual(m, {"total": 2, "online": 1, "offline": 0, "waiting": 1})
        with mock.patch.object(config, "PROMETHEUS_SCRAPE_TOKEN", "scrape~1", create=True):
            lines = self.client.get("/metrics?token=scrape~1").get_data(as_text=True)
        self.assertIn('sentinel_agent_online{host="web-1"} 1', lines)
        self.assertNotIn('host="new_box"', lines)
        self.assertIn("sentinel_agents_pending 1", lines)

    def test_the_rest(self):
        self.assertEqual(state_issues_lifecycle.silent_hosts(state._get_conn()), set())
        health = {a["hostname"]: a["health_score"] for a in state.get_agent_health()}
        self.assertEqual(health["new-box"], 100)
        self.sql("UPDATE agents SET registered_at='2020-01-01'")
        self.assertEqual(digest_changes.changes(24)["agents_quiet"], [])

    def test_a_reporter_that_waits_is_not_offline(self):
        state.register_new_agent("ow-1", "u" * 64, category="overwatch", approved=False)
        self.long_ago("ow-1")
        self.assertEqual(state_overwatch.badge([], True)["offline"], 0)

    def test_the_chat(self):
        from sentinel.routes import chat
        svc = self.app.sentinel_service
        svc.conv_append = lambda *a: None
        if "chat" not in self.app.blueprints:
            self.app._got_first_request = False          # the shared test application comes without this part
            self.app.register_blueprint(chat.create_blueprint(svc))
        r = self.client.post("/api/chat", json={"message": "agents"}, headers=self.admin())
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True)[:300])
        text = r.get_json()["reply"]
        self.assertNotIn("Offline", text)
        self.assertIn("(1/1 <span data-i18n='dash_online'>připojeno</span>)", text)
        self.assertRegex(text, "(?s)Čeká na schválení.*new-box")


class TestReports(Waiting):
    def reports(self, send):
        out = []
        me = mock.Mock(_send_notification=lambda key, ch, host, msg, **k: out.append(msg), _ai_reply_ok=lambda t: True)
        me.execute_ollama = lambda prompt, **k: out.append(prompt) or "ok"
        send(me)
        return out[0]

    def test_they_name_the_machines(self):
        for i in range(12):
            state.register_new_agent("off-%02d" % i, "%064d" % i)
        self.report()
        daily = self.reports(DAILY)
        weekly = self.reports(WEEKLY)
        ai = self.reports(DIGEST)
        for text in (daily, weekly, ai):
            line = next(x for x in text.splitlines() if "off-00" in x)
            self.assertRegex(line, r"off-00, .*a další(ch)? \d+")
            self.assertNotIn("new-box", line)
            self.assertRegex(text, "Čeká na schválení: new-box")


def _method(module, name):
    return next(getattr(c, name) for c in vars(module).values() if isinstance(c, type) and name in vars(c))


DAILY, WEEKLY, DIGEST = (_method(chat_reports, "_send_daily_report"), _method(chat_reports, "_send_weekly_report"),
                         _method(chat_digest, "_generate_ai_daily_digest"))


class TestAnnounced(Waiting):
    def test_every_new_machine_is_announced_once_by_its_name(self):
        own = self.report()["issued_token"]
        self.assertEqual(len(self.said), 1)
        self.assertIn("new-box", self.said[0])
        self.report("second-box")
        self.assertEqual(len(self.said), 2)
        self.assertIn("second-box", self.said[1])
        self.report(token=own)
        self.assertEqual(len(self.said), 2)
        self.assertIn("second-box", state.get_problem("SENTINEL|health|agent_pending")["last_line"])

    def test_the_text(self):
        self.report()
        line = state.get_problem("SENTINEL|health|agent_pending")["last_line"]
        self.assertTrue(finding_text.text(line, "cs").startswith("Nový stroj čeká na schválení: new-box. "))
        self.assertTrue(finding_text.text(line, "en").startswith("A new machine is waiting for approval: new-box. "))

    def test_an_approved_machine_that_reports_is_online_at_once(self):
        own = self.report()["issued_token"]
        self.long_ago()
        self.report(token=own)
        self.approve()
        self.assertEqual(self.status(), "ONLINE")

    def test_an_approved_machine_that_is_gone_is_offline(self):
        self.report()
        self.long_ago()
        self.approve()
        self.assertEqual(self.status(), "OFFLINE")


if __name__ == "__main__":
    unittest.main()
