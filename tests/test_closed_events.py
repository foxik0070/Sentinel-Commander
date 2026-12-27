"""A past event a person has closed is not raised again by the next report of the same event (agent ingest)."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import finding_text, state  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

PATH = "/api/v1/agent/ingest"
HOST, TOKEN = "closed-host-01", "c" * 64


class TestClosedEvents(unittest.TestCase):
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

    def _send(self, plugin, message, ids=None, status="CRITICAL"):
        event = {"plugin": plugin, "target": "t", "status": status, "message": message}
        if ids:
            event["event_ids"] = ids
        with patch("sentinel.notifier.notify"):
            r = self.client.post(PATH, json={"hostname": HOST, "events": [event]},
                                 headers={"Authorization": "Bearer " + TOKEN})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return state.get_problem(f"AGENT|{HOST}|{plugin}")

    def test_a_closed_ban_comes_back_only_for_a_new_one(self):
        key = f"AGENT|{HOST}|agent_security_auth_ban"
        self.assertIsNotNone(self._send("agent_security_auth_ban", "banned: a", ["a@1"]))
        state.mark_resolved(key, reason="manual", resolved_by="someone")
        self.assertIsNone(self._send("agent_security_auth_ban", "banned: a, ban ended", ["a@1"]))
        self.assertIsNotNone(self._send("agent_security_auth_ban", "banned: a b", ["a@1", "b@2"]))

    def test_older_agent_by_text_and_deleted_counts_as_closed(self):
        key = f"AGENT|{HOST}|agent_self_restart"
        self.assertIsNotNone(self._send("agent_self_restart", "stopped at 10:00", status="WARNING"))
        state.delete_problem(key)
        self.assertIsNone(self._send("agent_self_restart", "stopped at 10:00", status="WARNING"))
        self.assertIsNotNone(self._send("agent_self_restart", "stopped at 11:00", status="WARNING"))

    def test_an_undated_ban_report_is_the_same_ban_for_a_day_only(self):
        key = f"AGENT|{HOST}|agent_security_auth_ban"
        self.assertIsNotNone(self._send("agent_security_auth_ban", "Blocked: z"))
        state.mark_resolved(key, reason="manual", resolved_by="someone")
        self.assertIsNone(self._send("agent_security_auth_ban", "Blocked: z"))
        c = state._get_conn()
        try:
            c.execute("UPDATE closed_events SET closed_at='2000-01-01T00:00:00+00:00' WHERE key=?", (key,))
            c.commit()
        finally:
            c.close()
        self.assertIsNotNone(self._send("agent_security_auth_ban", "Blocked: z"))

    def test_automatic_closing_and_lasting_states_come_back(self):
        for plugin, reason, who in (("agent_self_restart", "agent_report_ok", ""),
                                    ("agent_storage_capacity_monitor", "manual", "someone")):
            text = "text of " + reason + plugin
            self.assertIsNotNone(self._send(plugin, text, status="WARNING"))
            state.mark_resolved(f"AGENT|{HOST}|{plugin}", reason=reason, resolved_by=who)
            self.assertIsNotNone(self._send(plugin, text, status="WARNING"))

    def test_czech_text_of_the_ban_finding(self):
        params = {"total": 1, "active": 0, "bans": [{"ip": "203.0.113.5", "who": "203.0.113.5 (no PTR)", "at": 0,
                  "bantime": 600, "active": False, "attempts": 500, "accounts": [["root", 400]], "other": 2,
                  "keys": [["SHA256:x", ""]]}]}
        out = finding_text.text("english", "cs", "auth_ban", params)
        for part in ("zákaz už skončil", "na 10 min", "root (400)", "dalších jmen: 2", "zde není oprávněn", "bez PTR"):
            self.assertIn(part, out)
        self.assertEqual(finding_text.text("english", "en", "auth_ban", params), "english")


if __name__ == "__main__":
    unittest.main()


def test_malformed_params_of_an_agent_do_not_break_the_text():
    from sentinel import finding_text
    for code, params in (("auth_ban", {"bans": ["x"]}), ("file_changed", {"files": ["x"]})):
        assert finding_text.text("plain message", "cs", code=code, params=params) == "plain message"
