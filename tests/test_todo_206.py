"""Maintenance window types, closed events in bulk reports, Retry-After and JSON 500, incoming webhooks, sentinel-cli."""
import io
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from flask import Flask

from sentinel import agent_protocol, config, state, utils
from sentinel.routes import errors, integrations
from tests.test_audit_184 import _App, _basic
from tests.test_p2a_server import _cli

ITEMS = {"items": [{"key": "a", "host": "one", "severity": "high", "channel_type": "agent", "issue_status": "active"},
                   {"key": "b", "host": "two", "severity": "low", "channel_type": "agent", "issue_status": "active"}]}


class TestAnswers(unittest.TestCase):
    def test_429_and_unexpected_500(self):
        app = Flask(__name__)
        app.after_request(errors.retry_after)
        app.register_error_handler(500, errors.unhandled)
        app.add_url_rule("/api/busy", "busy", lambda: ("", 429))
        app.add_url_rule("/api/known", "known", lambda: ("", 429, {"Retry-After": "5"}))
        app.add_url_rule("/api/boom", "boom", lambda: 1 / 0)
        app.add_url_rule("/boom", "page", lambda: 1 / 0)
        c = app.test_client()
        self.assertEqual(c.get("/api/busy").headers["Retry-After"], "60")
        self.assertEqual(c.get("/api/known").headers["Retry-After"], "5")
        r = c.get("/api/boom")
        self.assertEqual(r.status_code, 500)
        self.assertIn("code", r.get_json())
        self.assertNotIn("division", r.get_data(as_text=True))
        self.assertFalse(c.get("/boom").is_json)


class TestServer(_App):
    def test_a_window_of_a_wrong_type_is_refused(self):
        for body in ({"name": "x", "hosts": ["a"]}, {"name": 5}, ["x"]):
            r = self.client.post("/api/snooze/rules", headers=self.admin, json=body)
            self.assertEqual(r.status_code, 400, body)
        ok = self.client.post("/api/snooze/rules", headers=self.admin, json={"name": "x", "hosts": None})
        self.assertEqual(ok.get_json(), {"status": "ok"})

    def test_a_closed_event_stays_closed_in_a_bulk_report(self):
        state.register_new_agent("srv01", "t" * 64)
        event = {"plugin": "agent_security_auth_ban", "status": "active", "message": "banned 192.0.2.9"}
        key = utils.agent_issue_key("srv01", event["plugin"], None)
        body = {"alerts": [{"hostname": "srv01", "token": "t" * 64, "events": [dict(event)]}]}
        send = lambda: self.client.post("/api/v1/ingest/bulk", json=body).get_json()  # noqa: E731
        with mock.patch.object(agent_protocol, "mode", return_value="off"):
            self.assertEqual(send()["results"][0]["status"], "ok")
            self.assertIsNotNone(state.get_problem(key))
            conn = state._get_conn()
            state.remember_closed_event(conn, key)
            conn.execute("DELETE FROM problems")
            conn.commit()
            conn.close()
            send()
            self.assertIsNone(state.get_problem(key))

    def test_what_the_webhooks_received_is_listed(self):
        integrations._inbound_seen.clear()
        app = self.app
        if "integrations" not in app.blueprints:
            self.skipTest("the application has no integrations")
        with mock.patch.object(config, "INBOUND_WEBHOOK_TOKEN", "w~token", create=True):
            self.client.post("/api/inbound/grafana", json={"state": "ok"})
            self.client.post("/api/inbound/zabbix?token=w~token", json={"host": "h"})
            got = {s["source"]: s for s in
                   self.client.get("/api/inbound/status", headers=self.admin).get_json()["sources"]}
        self.assertEqual(got["grafana"]["last_error"], "unauthorized")
        self.assertEqual(got["zabbix"]["count"], 1)
        self.assertEqual(self.client.get("/api/inbound/status", headers=self.viewer).status_code, 403)


class TestCli(unittest.TestCase):
    def _run(self, *argv, lang="en_US.UTF-8"):
        cli = _cli()
        cli.LANG = lang
        out, err, code = io.StringIO(), io.StringIO(), 0
        cache = os.path.join(os.environ.get("TMPDIR", "/var/tmp"), "cli-206", "issues.json")
        with mock.patch.object(cli, "api", return_value=ITEMS), mock.patch.object(cli, "_cache_path", lambda: cache), \
                mock.patch.object(cli.sys, "argv", ["sentinel-cli", *argv]), redirect_stdout(out), redirect_stderr(err):
            try:
                cli.main()
            except SystemExit as e:
                code = e.code
        return out.getvalue(), err.getvalue(), code

    def test_filters_json_language_and_codes(self):
        import json
        out, _, _ = self._run("issues", "--host", "ONE", "--json")
        self.assertEqual([i["key"] for i in json.loads(out)], ["a"])
        out, _, _ = self._run("issues", "--severity", "low")
        self.assertIn("two", out)
        self.assertNotIn("one:", out)
        self.assertIn("1 issues", out)
        self.assertIn("nálezů: 2", self._run("issues", lang="cs_CZ.UTF-8")[0])
        self.assertEqual(self._run("nonsense")[2], 2)
        self.assertEqual(self._run("issues", "--host")[2], 2)


if __name__ == "__main__":
    unittest.main()
