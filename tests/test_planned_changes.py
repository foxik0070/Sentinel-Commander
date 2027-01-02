"""Findings about changed files with the same SSH logins at about the same time can be confirmed together; nothing else
is offered and nothing is closed that the person did not see."""
import base64
import copy
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import config, planned_changes, state  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

KEY = "SHA256:" + "a" * 43
DEPLOY = {"at": "12:00 UTC", "user": "root", "from": "192.0.2.10", "method": "publickey", "key": KEY}
CHANGE = {"path": "/etc/systemd/system/web.service", "mtime": "2026-12-27 12:01 UTC", "added": ["User=web"],
          "logged_in": ["root (192.0.2.10, sshd)"], "logins": [DEPLOY], "checked_before": 60, "ansible": ["copy"]}


def _issue(host, *changes, **extra):
    files = [dict(copy.deepcopy(CHANGE), **c) for c in changes or [{}]]
    return dict({"key": f"AGENT|{host}|agent_security_file_change", "host": host, "status": "active",
                 "details": {"code": "file_changed", "params": {"files": files}}}, **extra)


def _hosts(groups):
    return [[f["host"] for f in g["findings"]] for g in groups]


class Groups(unittest.TestCase):
    def test_same_logins_and_time(self):
        found = planned_changes.groups([_issue("web-2"), _issue("web-1", {"mtime": "2026-12-27 12:40 UTC"})])
        self.assertEqual(_hosts(found), [["web-1", "web-2"]])
        self.assertEqual((found[0]["from"], found[0]["to"]), ("2026-12-27T12:01:00+00:00", "2026-12-27T12:40:00+00:00"))
        self.assertEqual(found[0]["modules"], ["copy"])
        self.assertEqual(found[0]["findings"][0]["files"], [CHANGE["path"]])
        self.assertFalse(found[0]["logins"][0]["deployment"])
        with mock.patch.object(config, "DEPLOYMENT_LOGINS", [{"from": "192.0.2.10", "key": KEY}]):
            self.assertTrue(planned_changes.groups([_issue("a"), _issue("b")])[0]["logins"][0]["deployment"])

    def test_other_logins_or_time_are_another_group(self):
        other = dict(DEPLOY, **{"from": "198.51.100.7"})
        found = planned_changes.groups([
            _issue("a"), _issue("b"), _issue("c", {"logins": [DEPLOY, other]}),
            _issue("d", {"mtime": "2026-12-27 18:00 UTC"}), _issue("e", {"mtime": "2026-12-27 18:00 UTC"})])
        self.assertEqual(_hosts(found), [["d", "e"], ["a", "b"]])

    def test_sessions_from_elsewhere_are_shown(self):
        found = planned_changes.groups([_issue("a", {"logged_in": ["alice (198.51.100.7, pts/0)"]}), _issue("b")])
        self.assertEqual(found[0]["findings"][0]["others"], ["alice (198.51.100.7, pts/0)"])

    def test_not_offered(self):
        for name, issue in {
                "a change without a login": _issue("x", {}, {"logins": []}),
                "no logins told": _issue("x", {"logins": None}),
                "a full list": _issue("x", {"logins": [DEPLOY] * 6}),
                "a time that cannot be trusted": _issue("x", {"checked_before": None}),
                "a key of root": _issue("x", {"path": "/root/.ssh/authorized_keys"}),
                "UID 0": _issue("x", {"path": "/etc/passwd", "changed": ["bob (uid 1000 -> 0: x)"]}),
                "a new account": _issue("x", {"path": "/etc/passwd", "added": ["toor"]}),
                "taken over": _issue("x", status="acknowledged"),
                "another finding": dict(_issue("x"), key="AGENT|x|agent_decoy_read"),
                "nonsense": dict(_issue("x"), details={"code": "file_changed", "params": {"files": ["x"]}}),
                }.items():
            with self.subTest(name):
                self.assertIsNone(planned_changes.candidate(issue))
        dropped = _issue("x")
        dropped["details"]["params"]["dropped"] = 3
        self.assertIsNone(planned_changes.candidate(dropped))


class Routes(unittest.TestCase):
    URL = "/api/issues/planned_changes"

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
        c = base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()
        self.auth = {"Authorization": "Basic " + c}
        conn = state._get_conn()
        conn.execute("DELETE FROM problems")
        conn.commit()
        conn.close()
        for host in ("web-1", "web-2"):
            self._store(_issue(host))

    def _store(self, issue):
        conn = state._get_conn()
        conn.execute("INSERT OR REPLACE INTO problems (key, channel_type, host, plugin_name, last_line, last_seen, status, details) "
                     "VALUES (?, 'SECURITY', ?, 'agent_security_file_change', 'x', datetime('now'), 'active', ?)",
                     (issue["key"], issue["host"], json.dumps({"details": issue["details"]})))
        conn.commit()
        conn.close()

    def _shown(self):
        r = self.client.get(self.URL, headers=self.auth)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return [{"key": f["key"], "rev": f["rev"]} for g in r.get_json()["groups"] for f in g["findings"]]

    def _confirm(self, findings, note="ansible run"):
        return self.client.post(self.URL, json={"findings": findings, "note": note}, headers=self.auth)

    def _open(self):
        return sorted(i["host"] for i in state.get_active_issues())

    def test_resolves_exactly_the_listed_ones_with_author_and_note(self):
        shown = self._shown()
        self._store(_issue("web-3"))                              # arrived after the person looked
        r = self._confirm(shown)
        self.assertEqual((r.get_json()["resolved"], r.get_json()["skipped"]), (2, 0))
        self.assertEqual(self._open(), ["web-3"])
        conn = state._get_conn()
        rows = conn.execute("SELECT resolve_reason, resolved_by FROM issue_history WHERE key LIKE 'AGENT|web-%'").fetchall()
        conn.close()
        self.assertEqual({tuple(r) for r in rows}, {("manual:ansible run", config.WEB_USER)})

    def test_one_that_changed_since_stays_open(self):
        shown = self._shown()
        self._store(_issue("web-2", {}, {"path": "/etc/cron.d/x", "logins": []}))
        r = self._confirm(shown + shown)
        self.assertEqual(r.get_json()["resolved"], 1)
        self.assertEqual(self._open(), ["web-2"])

    def test_refused(self):
        shown = self._shown()
        self.assertEqual(self._confirm(shown, " ").status_code, 400)
        self.assertEqual(self._confirm([]).status_code, 400)
        self.assertEqual(self._confirm(shown * 101).status_code, 400)
        self.assertEqual(self._confirm(["x", {"key": "!!", "rev": "1"}]).get_json()["resolved"], 0)
        self.assertEqual(self._open(), ["web-1", "web-2"])


if __name__ == "__main__":
    unittest.main()
