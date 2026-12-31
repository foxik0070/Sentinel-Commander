"""Bans across restarts, sign-out from elsewhere, exports, gave-up notifications and smaller repairs."""
import csv
import io
import json
import logging
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import config, notify_log, selfcheck, state, utils  # noqa: E402
from sentinel import finding_text  # noqa: E402
from sentinel.routes import windows_ingest  # noqa: E402
from tests.test_audit_server2 import Base  # noqa: E402


class TestKeptBans(Base):

    def test_a_ban_survives_a_restart(self):
        before = utils.SecurityManager()
        before.restore_bans()
        for _ in range(before._get_max_login()):
            before.register_failed_login("198.51.100.7")
        after = utils.SecurityManager()
        self.assertFalse(after.is_ip_banned("198.51.100.7"))
        after.restore_bans()
        self.assertTrue(after.is_ip_banned("198.51.100.7"))

    def test_an_expired_ban_is_not_taken_over(self):
        state.set_setting("login_bans", json.dumps({"198.51.100.8": time.time() - 1}))
        sec = utils.SecurityManager()
        sec.restore_bans()
        self.assertEqual(sec.banned_ips, {})

    def test_quiet_addresses_are_forgotten(self):
        sec = utils.SecurityManager()
        for n in range(5001):
            sec.login_attempts["a%d" % n] = [time.time() - 3600]
        sec.register_failed_login("198.51.100.9")
        self.assertEqual(list(sec.login_attempts), ["198.51.100.9"])


class TestSignOut(Base):

    def test_a_link_on_another_site_signs_nobody_out(self):
        c = self.client("boss", "superadmin")
        r = c.get("/logout", headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(r.status_code, 302)
        with c.session_transaction() as s:
            self.assertEqual(s.get("user"), "boss")
        c.get("/logout", headers={"Sec-Fetch-Site": "same-origin"})
        with c.session_transaction() as s:
            self.assertNotIn("user", s)


class TestExports(Base):
    KEY = "AGENT|h1|disk"

    def setUp(self):
        super().setUp()
        state.save_problem(self.KEY, {"status": "active", "channel_type": "agent", "host": "h1", "plugin_name": "disk",
                                      "severity": "high", "last_line": "disk | full\nsecond line"})
        self.addCleanup(state.delete_problem, self.KEY)

    def rows(self, query=""):
        text = self.client("boss", "superadmin").get("/api/export/incidents.csv" + query).get_data(as_text=True)
        return list(csv.DictReader(io.StringIO(text)))

    def test_csv_has_severity_and_first_seen_after_the_old_columns(self):
        row = [r for r in self.rows() if r["key"] == self.KEY][0]
        self.assertEqual(list(row)[:7], ["key", "channel_type", "host", "last_line", "last_seen", "status", "plugin_name"])
        self.assertTrue(row["severity"])
        self.assertTrue(row["first_seen"])

    def test_resolved_ones_only_when_asked_for(self):
        state.save_problem("AGENT|h2|disk", {"status": "active", "channel_type": "agent", "host": "h2",
                                             "plugin_name": "disk", "last_line": "was full"})
        state.resolve_problem("AGENT|h2|disk", reason="fixed")
        self.assertNotIn("AGENT|h2|disk", [r["key"] for r in self.rows()])
        row = [r for r in self.rows("?resolved_days=7") if r["key"] == "AGENT|h2|disk"][0]
        self.assertEqual(row["status"], "resolved")
        self.assertTrue(row["resolved_at"])

    def test_markdown_row_stays_one_row(self):
        text = self.client("boss", "superadmin").get("/api/export/incidents.md").get_data(as_text=True)
        row = [line for line in text.split("\n") if "disk \\| full" in line]
        self.assertEqual(len(row), 1)
        self.assertIn("second line |", row[0])


class TestWindowsDropped(unittest.TestCase):

    def test_the_sender_is_told_what_was_not_taken(self):
        from flask import Flask
        app = Flask(__name__)
        app.register_blueprint(windows_ingest.create_blueprint(None))
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(windows_ingest, "_LOG_DIR_CACHE", d), \
                mock.patch.object(config, "WINDOWS_INGEST_KEY", "win~key", create=True), \
                mock.patch.object(utils.security, "check_rate_limit", return_value=True):
            r = app.test_client().post("/api/ingest/windows", headers={"Authorization": "Bearer win~key"},
                                       json={"host": "pc", "events": [{"n": n} for n in range(503)]})
            self.assertEqual(r.get_json(), {"accepted": 500, "dropped": 3})


class TestGivenUp(unittest.TestCase):

    def setUp(self):
        notify_log._given_up.clear()
        self.addCleanup(notify_log._given_up.clear)

    def test_self_check_counts_the_last_day(self):
        self.assertIsNone(selfcheck._notify_given_up())
        notify_log.give_up(5, now=time.time() - 90000)
        notify_log.give_up(2)
        severity, detail = selfcheck._notify_given_up()
        self.assertEqual(severity, "low")
        self.assertTrue(detail.startswith("2 notification"))
        czech = finding_text.text("Sentinel health [notify_given_up]: " + detail, "cs", plugin="sentinel_self_check")
        self.assertIn("nedoručeno 2 upozornění", czech)


class TestUnknownKey(unittest.TestCase):

    def test_the_nearest_key_is_suggested(self):
        config._validate_config({"securty": {}, "zzz_nothing": 1, "web": {"password": "p~w"}})
        messages = " / ".join(w["message"] for w in config.VALIDATION_WARNINGS)
        self.assertIn("did you mean 'security'", messages)
        self.assertNotIn("'zzz_nothing' — it will be ignored (did", messages)


if __name__ == "__main__":
    unittest.main()
