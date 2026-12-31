"""Fixes from the review of 2026.12.184: backup download for people only, nothing of ROOT in the weekly report,
no AI sessions button for viewers, signed approvals for AI processes, a changed host key that says so."""
import json
import os
import subprocess
import threading
from unittest import mock

from sentinel import backup, chat_loops, chat_reports, config, finding_text, state
from tests.test_audit_184 import _App, _basic


class BackupDownload(_App):
    def setUp(self):
        super().setUp()
        archive = os.path.join(os.path.dirname(state.DB_FILE), "review-backup.tar.gz")
        with open(archive, "wb") as f:
            f.write(b"archive")
        self.addCleanup(os.unlink, archive)
        p = mock.patch.object(backup, "path_of", return_value=archive)
        p.start()
        self.addCleanup(p.stop)
        self.url = "/api/backups/sentinel_backup_20260101_000000.tar.gz"

    def test_a_signed_in_superadmin_downloads(self):
        r = self.client.get(self.url, headers=self.admin)
        self.assertEqual(r.status_code, 200)
        r.close()

    def test_the_client_key_does_not(self):
        with mock.patch.object(config, "CLIENT_API_KEY", "c" * 32):
            r = self.client.get(self.url, headers={"X-API-Key": "c" * 32})
        self.assertEqual(r.status_code, 403)

    def test_an_api_key_of_a_superadmin_does_not(self):
        key = state.create_api_key("review-super", "admin", None, "tester")
        h = {"X-API-Key": key}
        self.assertEqual(self.client.get("/api/backups", headers=h).status_code, 200, "the key itself is superadmin")
        self.assertEqual(self.client.get(self.url, headers=h).status_code, 403)


class WeeklyReport(_App):
    def test_nothing_of_root_goes_out(self):
        self._root_and_infra()
        sent = []

        class Chat(chat_reports.ReportsMixin):
            def _send_notification(self, key, channel, host, msg, **kw):
                sent.append(msg)

        Chat()._send_weekly_report()
        self.assertEqual(len(sent), 1)
        self.assertIn("disk full", sent[0])
        self.assertNotIn("192.0.2.66", sent[0])
        self.assertNotIn("srv01", sent[0])
        self.assertIn(": 1 |", sent[0], "the count leaves ROOT out as well")


class AiSessionsButton(_App):
    BADGE = 'id="ai-sessions-indicator"'
    BUTTON = '<button class="tool-btn" onclick="openAiSessions()">'

    def test_viewer_has_neither_badge_nor_button(self):
        page = self.client.get("/", headers=self.viewer).get_data(as_text=True)
        self.assertNotIn(self.BADGE, page)
        self.assertNotIn(self.BUTTON, page)

    def test_admin_has_both(self):
        page = self.client.get("/", headers=self.admin).get_data(as_text=True)
        self.assertIn(self.BADGE, page)
        self.assertIn(self.BUTTON, page)


class ChangedHostKey(_App):
    def _check(self, returncode, stdout="", stderr=""):
        stop = threading.Event()

        def run(cmd, **kw):
            stop.set()
            return subprocess.CompletedProcess(cmd, returncode, stdout, stderr)

        class Loops(chat_loops.LoopsMixin):
            def log_event(self, *a, **k):
                pass

        with mock.patch.object(state, "shutdown_event", stop), \
             mock.patch.object(state, "get_all_agents", return_value=[{"hostname": "srv01", "status": "ONLINE"}]), \
             mock.patch.object(config, "SSH_UPDATE_CHECK_ENABLED", True, create=True), \
             mock.patch.object(chat_loops.time, "sleep"), \
             mock.patch.object(chat_loops.subprocess, "run", side_effect=run), \
             mock.patch.object(chat_loops.actions, "maybe_suggest_remediation") as suggest:
            Loops().ssh_update_check_loop()
        return suggest

    def test_the_old_count_is_replaced_by_the_reason(self):
        self._check(0, "7\n")
        self.assertIn("7 package(s)", state.get_problem("UPDATES|srv01")["last_line"])
        suggest = self._check(255, "", "Host key verification failed.\n")
        p = state.get_problem("UPDATES|srv01")
        self.assertEqual(p["plugin_name"], "ssh_host_key")
        self.assertNotIn("7 package", p["last_line"])
        self.assertIn("ssh-keygen -R srv01", p["last_line"])
        suggest.assert_not_called()                      # no upgrade is proposed for a machine that cannot be checked
        row = state._get_conn().execute("SELECT details FROM problems WHERE key='UPDATES|srv01'").fetchone()
        det = json.loads(row[0])
        cs = finding_text.text(p["last_line"], "cs", det["code"], det["params"], plugin=p["plugin_name"])
        self.assertIn("klíč", cs)
        self.assertIn("ssh-keygen -R srv01", cs)
        self.assertNotEqual(finding_text.detector_name("ssh_host_key", "cs"), "ssh_host_key")

    def test_a_working_check_closes_it(self):
        self._check(255, "", "Host key verification failed.\n")
        self.assertTrue(state.get_problem("UPDATES|srv01"))
        self._check(0, "0\n")
        self.assertFalse(state.get_problem("UPDATES|srv01"))


del _App                                                 # the base class is not a test of its own
