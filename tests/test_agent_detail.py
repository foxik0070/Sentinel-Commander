"""Agent detail window: ping of a stored address, header buttons and charts under the CSP."""
import base64
import glob
import json
import os
import re
import sys
import unittest
from unittest.mock import MagicMock, patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import config, state  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

STATIC = os.path.join(_ROOT, "sentinel", "static")


class TestAgentPing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.c = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        os.unlink(cls._tmp)

    def _agent(self, host, addresses):
        state.register_new_agent(host, "t" * 40, approved=True)
        conn = state._get_conn()
        conn.execute("UPDATE agents SET ip_addresses=? WHERE hostname=?", (addresses, host))
        conn.close()

    def _ping(self, host):
        auth = base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()
        with patch("socket.create_connection", side_effect=OSError) as tcp, \
                patch("subprocess.run", return_value=MagicMock(returncode=0)) as icmp:
            r = self.c.post(f"/api/agents/{host}/ping", headers={"Authorization": "Basic " + auth})
        targets = {c.args[0][0] for c in tcp.call_args_list} | {c.args[0][-1] for c in icmp.call_args_list}
        return r, targets

    def test_latest_stored_address(self):
        self._agent("ping-a", json.dumps(["192.0.2.10", "192.0.2.11"]))
        r, targets = self._ping("ping-a")
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(r.get_json()["ip"], "192.0.2.11")
        self.assertEqual(targets, {"192.0.2.11"})

    def test_unusable_addresses_are_never_contacted(self):
        bad = ["-f", "example.org; id", "127.0.0.1", "::ffff:127.0.0.1", "0.0.0.0", "169.254.169.254",
               "224.0.0.1", "fe80::1", 7]
        self._agent("ping-b", json.dumps(["192.0.2.12"] + bad))
        self.assertEqual(self._ping("ping-b")[1], {"192.0.2.12"})
        self._agent("ping-c", json.dumps(bad))
        r, targets = self._ping("ping-c")
        self.assertEqual(r.status_code, 400)
        self.assertEqual(targets, set())

    def test_name_is_used_without_a_stored_address(self):
        for host, stored in (("ping-d", "[]"), ("ping-e", "not json"), ("ping-f", None)):
            self._agent(host, stored)
            self.assertEqual(self._ping(host)[1], {host}, stored)

    def test_unknown_or_invalid_host(self):
        for host, code in (("nobody.example.org", 404), ("-f", 404)):
            r, targets = self._ping(host)
            self.assertEqual(r.status_code, code, host)
            self.assertEqual(targets, set())


class TestAgentDetailScript(unittest.TestCase):
    def _read(self, name):
        with open(os.path.join(STATIC, name), encoding="utf-8") as f:
            return f.read()

    def test_no_eval_in_ui_scripts(self):
        # the CSP has no 'unsafe-eval': an evaluated string is silently dropped
        for path in glob.glob(os.path.join(STATIC, "script-*.js")):
            if not path.endswith(".min.js"):
                self.assertIsNone(re.search(r"\beval\(|new Function\(", self._read(os.path.basename(path))), path)

    def test_old_ping_button_is_removed(self):
        js = self._read("script-agents.js")
        self.assertIn("querySelectorAll('.ssh-agent-btn, .ping-agent-btn').forEach(b => b.remove())", js)


if __name__ == "__main__":
    unittest.main()


def test_host_series_does_not_take_a_longer_name():
    import sqlite3
    from sentinel.routes.agents import _HOST_SERIES, _host_series_args
    c = sqlite3.connect(":memory:")
    c.execute("CREATE TABLE telemetry (category TEXT, metric TEXT)")
    c.executemany("INSERT INTO telemetry VALUES (?,?)",
                  [("node1", "cpu"), ("node10", "cpu"), ("Hardware", "temp.node1"), ("Hardware", "temp.node10")])
    rows = c.execute("SELECT category, metric FROM telemetry WHERE " + _HOST_SERIES, _host_series_args("node1")).fetchall()
    assert rows == [("node1", "cpu"), ("Hardware", "temp.node1")]
