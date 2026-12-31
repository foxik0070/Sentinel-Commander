"""A change of watched files has its own finding that only a person closes (agent ingest)."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import finding_text, state  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

PATH = "/api/v1/agent/ingest"
HOST, TOKEN = "change-host-01", "f" * 64
KEY = f"AGENT|{HOST}|agent_security_file_change"
SUSPICIOUS = "agent_security_suspicious_activity"


def _change(path, status="WARNING", **extra):
    z = dict({"path": path, "added": ["SHA256:new (a@x)"], "removed": [], "changed": []}, **extra)
    return {"plugin": SUSPICIOUS, "target": "persistence_files", "status": status, "message": "changed: " + path,
            "code": "file_changed", "params": {"files": [z]}}


class TestFileChange(unittest.TestCase):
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
        state.register_new_agent(HOST, TOKEN)
        state.delete_problem(KEY)

    def _send(self, *events):
        with patch("sentinel.notifier.notify"):
            r = self.client.post(PATH, json={"hostname": HOST, "events": list(events)},
                                 headers={"Authorization": "Bearer " + TOKEN})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return state.get_problem(KEY)

    def test_it_stays_after_ok_and_silence_and_collects_further_changes(self):
        self.assertIsNotNone(self._send(_change("/a/1")))
        ok = {"plugin": SUSPICIOUS, "target": "persistence_files", "status": "OK", "message": "match"}
        for _ in range(5):
            self.assertIsNotNone(self._send(ok))
        self._send(_change("/a/2"))
        row = state._get_conn().execute("SELECT details FROM problems WHERE key=?", (KEY,)).fetchone()[0]
        self.assertIn("/a/1", row)
        self.assertIn("/a/2", row)

    def test_a_closed_one_is_not_raised_by_the_repeated_report(self):
        event = _change("/a/3")
        self._send(dict(event))
        state.mark_resolved(KEY, reason="manual", resolved_by="someone")
        self.assertIsNone(self._send(dict(event)))
        self.assertIsNotNone(self._send(_change("/a/4")))

    def test_a_reorder_does_not_lower_an_open_warning(self):
        self._send(_change("/a/5"))
        self._send(dict(_change("/a/6", status="INFO", order=True, added=[]), severity="low"))
        self.assertNotEqual(state.issue_severity(KEY), "low")

    def test_each_further_change_is_announced_with_what_was_added(self):
        from sentinel import notifier
        self._send(_change("/a/first"))
        sent = []
        with patch.object(notifier, "_teams_url", lambda channel: "https://hooks.example.org/x"), \
                patch.object(notifier, "_send_teams", lambda t, b, *a: sent.append((t, b))), \
                patch.object(notifier.config, "NOTIFY_CHANNELS", ("security",)):
            for path in ("/root/second", "/etc/third"):
                self._send_keeping_notifier(_change(path))
        self.assertEqual(len(sent), 2, sent)                  # the second is not throttled as a repeat
        for (title, body), path in zip(sent, ("/root/second", "/etc/third")):
            self.assertIn("Změna: systémové soubory — " + HOST, title)
            self.assertTrue(body.startswith("Další změna: " + path), body)
            self.assertNotIn("/a/first", body)
        with patch.object(notifier, "_teams_url", lambda channel: "https://hooks.example.org/x"), \
                patch.object(notifier, "_send_teams", lambda *a: sent.append(a)), \
                patch.object(notifier.config, "NOTIFY_CHANNELS", ("security",)):
            self._send_keeping_notifier(_change("/etc/third"))          # the agent repeating itself
        self.assertEqual(len(sent), 2)

    def test_the_title_says_what_changed(self):
        for paths, cs, en in (
                (["/root/.ssh/authorized_keys"], "Změna: SSH klíče", "Changed: SSH keys"),
                (["/etc/passwd", "/etc/shadow", "/etc/group-"], "Změna: účty a skupiny", "Changed: accounts and groups"),
                (["/etc/sudoers.d/x", "/var/spool/cron/root", "/etc/cron.d/y"], "Změna: sudo, cron", "Changed: sudo, cron"),
                (["/home/a/.ssh/authorized_keys2", "/etc/gshadow", "/etc/ld.so.preload"],
                 "Změna: SSH klíče, účty a skupiny, systémové soubory", "Changed: SSH keys, accounts and groups, system files")):
            files = [{"path": p} for p in paths]
            self.assertEqual((finding_text.file_change_name(files, "cs"), finding_text.file_change_name(files, "en")), (cs, en))
        for nothing in (None, [], [{}], "x"):
            self.assertEqual(finding_text.file_change_name(nothing, "cs"),
                             finding_text.detector_name("agent_security_file_change", "cs"))

    def _send_keeping_notifier(self, event):
        import threading
        before = set(threading.enumerate())
        r = self.client.post(PATH, json={"hostname": HOST, "events": [event]},
                             headers={"Authorization": "Bearer " + TOKEN})
        self.assertEqual(r.status_code, 200)
        for t in set(threading.enumerate()) - before:
            if not t.daemon or "notify_file_change" in t.name:
                t.join(10)

    def test_texts(self):
        z = {"path": "/p", "logins": [{"at": "10:00 UTC", "user": "root", "from": "192.0.2.5", "method": "publickey",
                                       "key": "SHA256:k"}], "ansible": ["copy (uid 0)"], "order": True}
        cs = finding_text.text("m", "cs", "file_changed", {"files": [z]})
        self.assertIn("přihlášení přes SSH v %s: root z 192.0.2.5" % finding_text.local_time("10:00 UTC", "cs"), cs)
        self.assertIn("jen pořadí", cs)
        self.assertNotIn("Ověřte", cs)
        self.assertIn("Ansible modules in the journal: copy (uid 0)",
                      finding_text.text("m", "en", "file_changed", {"files": [z]}))

    def test_deleting_no_local_account_keeps_the_role(self):
        from sentinel import local_users as lu
        state.set_user_role("ldap.someone", "operator")
        self.assertRaises(LookupError, lu.delete, "ldap.someone")
        self.assertIn("ldap.someone", [r["username"] for r in state.get_all_user_roles()])
        lu.create("local.person", "Abcdef-123456-x", "admin", "t")
        lu.delete("local.person")
        self.assertNotIn("local.person", [r["username"] for r in state.get_all_user_roles()])


if __name__ == "__main__":
    unittest.main()
