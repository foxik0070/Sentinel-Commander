"""A critical security finding that is over and waits for a person says so: the API, the list, the detail and the overview."""
import base64
import os
import sys
import unittest
from datetime import datetime
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import config, overview, state  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

OVER, ON, LOWER = ("AGENT|web-%d|agent_security_escalation" % n for n in (1, 2, 3))


class ClearedShown(unittest.TestCase):
    def setUp(self):
        orig = state.DB_FILE
        self.app, tmp = _create_test_app()
        self.addCleanup(os.unlink, tmp)
        self.addCleanup(setattr, state, "DB_FILE", orig)
        self.client = self.app.test_client()
        self.head = {"Authorization": "Basic " + base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()}
        with mock.patch("sentinel.notifier.notify"):
            for key, sev in ((LOWER, "medium"), (OVER, "critical"), (ON, "critical")):       # the one that is over is older
                state.save_problem(key, {"status": "active", "channel_type": "security", "host": key.split("|")[1], "severity": sev,
                                         "plugin_name": "agent_security_escalation", "last_line": "x",
                                         "cleared_at": "2020-01-01T00:00:00+00:00"})         # a machine cannot say it itself
        state.mark_security_cleared(OVER)

    def get(self, path):
        r = self.client.get(path, headers=self.head)
        self.assertEqual(r.status_code, 200, path)
        return r.get_json()

    def test_api(self):
        found = {i["key"]: i["cleared_at"] for i in self.get("/api/v1/issues")["issues"]}
        self.assertIsNotNone(datetime.fromisoformat(found[OVER]).tzinfo)
        self.assertEqual((found[ON], found[LOWER]), ("", ""))
        for key in (OVER, ON):
            kb = base64.urlsafe_b64encode(key.encode()).decode()
            self.assertEqual(self.get(f"/api/issues/{kb}/detail")["issue"]["cleared_at"], found[key])

    def test_who_it_is_assigned_to(self):
        with mock.patch("sentinel.notifier.notify"):        # a machine cannot say it in its report
            state.save_problem(ON, {"status": "active", "channel_type": "security", "host": ON.split("|")[1],
                                    "plugin_name": "agent_security_escalation", "last_line": "x", "assigned_to": "mallory"})
        kb = base64.urlsafe_b64encode(OVER.encode()).decode()
        r = self.client.post(f"/api/issues/{kb}/assign", headers=self.head, json={"username": config.WEB_USER})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        found = {i["key"]: i["assigned_to"] for i in self.get("/api/v1/issues")["issues"]}
        self.assertEqual((found[OVER], found[ON]), (config.WEB_USER, ""))

    def test_list(self):
        page = self.get("/api/modal_issues/all")["html"]
        self.assertEqual(page.count("data-over="), 1)
        self.assertIn("data-over='%s'" % state.get_problem(OVER)["cleared_at"], page)
        at = [page.index(base64.urlsafe_b64encode(k.encode()).decode()) for k in (ON, OVER, LOWER)]
        self.assertEqual(at, sorted(at))

    def test_overview(self):
        todo = overview.data("superadmin")["todo"]
        self.assertEqual(todo["filters"]["all"], [ON, OVER, LOWER])
        self.assertEqual([bool(i["cleared_at"]) for i in todo["items"]], [False, True, False])

    def test_reported_again(self):
        with mock.patch("sentinel.notifier.notify"):
            state.save_problem(OVER, {"status": "active", "channel_type": "security", "host": "web-1", "last_line": "y"})
        self.assertNotIn("data-over=", self.get("/api/modal_issues/all")["html"])


if __name__ == "__main__":
    unittest.main()
