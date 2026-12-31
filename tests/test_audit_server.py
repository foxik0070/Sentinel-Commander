"""Access control of the reporting channels, Socket.IO identity and escaping of AI replies."""
import base64
import json
import os
import shutil
import subprocess
import sys
import unittest
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import auth, config, state, state_aegis, aegis_block, utils  # noqa: E402
from sentinel.routes import aegis as aegis_routes, overwatch as ow_routes  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

SHARED = "shared-registration-token-for-tests"
EVIL = '<img src=x onerror=alert(1)>'


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig_db = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.service = cls.app.sentinel_service
        cls.app.register_blueprint(aegis_routes.create_blueprint(mock.Mock()))
        cls.app.register_blueprint(ow_routes.create_blueprint(None))
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig_db
        try:
            os.unlink(cls._tmp)
        except OSError:
            pass

    def setUp(self):
        for p in (mock.patch("sentinel.notifier.notify"),
                  mock.patch.object(utils.security, "check_rate_limit", return_value=True)):
            p.start()
            self.addCleanup(p.stop)

    def _basic(self, user=None, password=None):
        raw = "%s:%s" % (user or config.WEB_USER, password or config.WEB_PASS)
        return {"Authorization": "Basic " + base64.b64encode(raw.encode()).decode()}

    def _problems(self, like):
        conn = state._get_conn()
        try:
            return [r[0] for r in conn.execute("SELECT key FROM problems WHERE key LIKE ?", (like,)).fetchall()]
        finally:
            conn.close()


class TestPresence(Base):
    def _ping(self, room_id):
        flask_client = self.app.test_client()
        state.session_register("suuid-presence", "watcher", "viewer", "127.0.0.1", "ua")
        with flask_client.session_transaction() as s:
            s["user"], s["role"], s["_suuid"] = "watcher", "viewer", "suuid-presence"
        sock = self.service.socketio.test_client(self.app, flask_test_client=flask_client)
        sock.emit("ping_presence", {"room_id": room_id, "user": EVIL})
        sock.disconnect()

    def test_name_comes_from_the_login_not_from_the_message(self):
        self._ping("MOB_1_2")
        self.assertEqual(auth.global_active_clients["MOB_1_2"]["user"], "watcher (Mobil)")

    def test_hostile_room_id_is_dropped(self):
        for bad in (EVIL, "a'b", "x" * 65):
            self._ping(bad)
            self.assertNotIn(bad, auth.global_active_clients)

    def test_hostile_device_header_is_replaced_by_the_address(self):
        self.client.get("/api/aegis/commands?host=x", headers=dict(self._basic(), **{"X-Device-ID": EVIL}))
        self.assertNotIn(EVIL, auth.global_active_clients)

    def test_client_list_and_chat_escape_values(self):
        if not shutil.which("node"):
            self.skipTest("node not installed")
        out = subprocess.run(["node", os.path.join(_ROOT, "tests", "client_list_escape.js"),
                              os.path.join(_ROOT, "sentinel", "static", "script-modals.js")],
                             capture_output=True, text=True, timeout=30)
        self.assertTrue(out.stdout.startswith("SAFE"), out.stdout + out.stderr)


class TestAegisTrust(Base):
    ALERT = {"sid": 2000001, "signature": "ET DROP test", "category": "Misc Attack", "severity": 2,
             "src_ip": "203.0.113.9", "dest_ip": "192.0.2.5"}

    def _sensor(self, host, approved=True):
        state.register_new_agent(host, "tok-" + host, approved=approved)

    def _post(self, host):
        body = {"host": host, "alerts": [self.ALERT], "blocklist": {"enabled": True, "rev": "old"}}
        with mock.patch.object(aegis_block, "process_async") as blocker:
            r = self.client.post("/api/aegis/ingest", json=body, headers={"X-Aegis-Token": "tok-" + host})
        return r, blocker

    def test_unapproved_machine_is_refused(self):
        self._sensor("pending-box", approved=False)
        r, blocker = self._post("pending-box")
        self.assertEqual(r.status_code, 403)
        blocker.assert_not_called()

    def test_new_sensor_reports_but_cannot_block_until_confirmed(self):
        self._sensor("new-sensor")
        cid = state_aegis.command_add("new-sensor", "rules_update", "admin")
        r, blocker = self._post("new-sensor")
        self.assertEqual(r.status_code, 200)
        blocker.assert_not_called()
        self.assertNotIn("blocklist", r.get_json())
        self.assertEqual(r.get_json()["commands"], [])
        self.assertNotIn("new-sensor", aegis_block.blocking_sensors())

        c = self.client.post("/api/aegis/sensors/trust", json={"host": "new-sensor"}, headers=self._basic())
        self.assertEqual(c.status_code, 200, c.get_data(as_text=True))
        r, blocker = self._post("new-sensor")
        blocker.assert_called_once()
        self.assertIn("blocklist", r.get_json())
        self.assertEqual([x["id"] for x in r.get_json()["commands"]], [cid])
        self.assertIn("new-sensor", aegis_block.blocking_sensors())

    def test_sensor_known_before_the_upgrade_stays_trusted(self):
        self._sensor("old-sensor")
        state_aegis.ingest("old-sensor", {})        # the same default an ALTERed table gives existing rows
        r, blocker = self._post("old-sensor")
        blocker.assert_called_once()
        self.assertIn("blocklist", r.get_json())


class TestOverwatchRegistration(Base):
    def test_new_reporter_waits_for_approval(self):
        body = {"host": "new-reporter", "cluster": "c1", "nalezy": [{"klic": "disk:x", "zprava": "m"}]}
        with mock.patch.object(config, "AUTO_REGISTER_TOKEN", SHARED):
            r = self.client.post("/api/overwatch/ingest", json=body, headers={"X-Overwatch-Token": SHARED})
        own = r.get_json()["issued_token"]
        self.assertFalse(state.is_agent_approved("new-reporter"))
        r = self.client.post("/api/overwatch/ingest", json=body, headers={"X-Overwatch-Token": own})
        self.assertEqual(r.get_json()["status"], "pending_approval")
        self.assertEqual(self._problems("OVERWATCH|c1|%"), [])

        state.set_agent_approved("new-reporter", True)
        r = self.client.post("/api/overwatch/ingest", json=body, headers={"X-Overwatch-Token": own})
        self.assertEqual(r.get_json()["status"], "ok")
        self.assertEqual(self._problems("OVERWATCH|c1|%"), ["OVERWATCH|c1|disk:x"])


class TestBulkIngest(Base):
    def _send(self, host, approved=True):
        state.register_new_agent(host, "tok-" + host, approved=approved)
        item = {"hostname": host, "token": "tok-" + host,
                "events": [{"plugin": "agent_x", "status": "CRITICAL", "message": "m"}]}
        return self.client.post("/api/v1/ingest/bulk", json={"alerts": [item]}).get_json()["results"][0]

    def test_approved_agent_still_works(self):
        self.assertEqual(self._send("bulk-ok")["status"], "ok")
        self.assertEqual(self._problems("AGENT|bulk-ok|%"), ["AGENT|bulk-ok|agent_x"])

    def test_unapproved_agent_stores_nothing(self):
        self.assertEqual(self._send("bulk-pending", approved=False)["status"], "pending_approval")
        self.assertEqual(self._problems("AGENT|bulk-pending|%"), [])

    def test_refused_when_signatures_are_required(self):
        with mock.patch.object(config, "AGENT_SIGNATURE_MODE", "require"):
            self.assertEqual(self._send("bulk-sig")["status"], "unauthorized")
        self.assertEqual(self._problems("AGENT|bulk-sig|%"), [])

    def test_maintenance_stores_nothing(self):
        state.register_new_agent("bulk-mnt", "tok-bulk-mnt")
        conn = state._get_conn()
        try:
            conn.execute("UPDATE agents SET maintenance_until='2999-01-01T00:00:00+00:00' WHERE hostname='bulk-mnt'")
            conn.commit()
        finally:
            conn.close()
        self.assertEqual(self._send("bulk-mnt")["status"], "ok")
        self.assertEqual(self._problems("AGENT|bulk-mnt|%"), [])

    def test_per_machine_limit(self):
        with mock.patch.object(utils.security, "check_rate_limit", side_effect=lambda ip, kind: kind != "ingest_host"):
            self.assertEqual(self._send("bulk-flood")["status"], "error")
        self.assertEqual(self._problems("AGENT|bulk-flood|%"), [])


class TestRemoteSenderCannotStartRemediation(Base):
    def _submitted(self, key, autonomous=False):
        with mock.patch.object(config, "AUTONOMY_ENABLED", True), \
                mock.patch("sentinel.background.submit") as submit:
            state.save_problem(key, {"status": "active", "host": "h", "last_line": "x.service failed",
                                     "plugin_name": "services_detector", "channel_type": "infra"}, autonomous=autonomous)
        return [c.args[0] for c in submit.call_args_list]

    def test_agent_finding_does_not_restart_services(self):
        self.assertNotIn("remediate", self._submitted("AGENT|h|services_detector"))

    def test_own_detector_still_does(self):
        self.assertIn("remediate", self._submitted("SERVICE_FAILED|h|x.service", autonomous=True))


class TestSocketBasicAuth(Base):
    def _connect(self, headers):
        sock = self.service.socketio.test_client(self.app, headers=headers)
        ok = sock.is_connected()
        if ok:
            sock.disconnect()
        return ok

    def test_second_factor_cannot_be_skipped(self):
        with mock.patch("sentinel.state.totp_get", return_value={"enabled": True}):
            self.assertFalse(self._connect(self._basic()))
        self.assertTrue(self._connect(self._basic()))

    def test_failed_attempts_are_counted_and_banned_address_refused(self):
        with mock.patch.object(utils.security, "register_failed_login") as failed:
            self.assertFalse(self._connect(self._basic(password="wrong")))
        failed.assert_called_once()
        with mock.patch.object(utils.security, "is_ip_banned", return_value=True), \
                mock.patch("sentinel.auth.get_real_ip", return_value="203.0.113.7"):
            self.assertFalse(self._connect(self._basic()))


class TestAiReplyEscaping(Base):
    ISSUE = {"key": "A|h|x", "host": "h", "last_line": "l", "channel_type": "infra", "plugin_name": "p",
             "status": "active", "last_seen": "2026-01-01T00:00:00+00:00"}

    def test_model_output_is_text_not_markup(self):
        self.service.execute_ollama = lambda *a, **kw: EVIL + "\nsecond"
        with mock.patch("sentinel.state.get_active_issues", return_value=[dict(self.ISSUE), dict(self.ISSUE)]):
            for url in ("/api/analyze/active_issues", "/api/analyze/trend_report", "/api/analyze/correlate"):
                reply = self.client.post(url, json={}, headers=self._basic()).get_json()["reply"]
                self.assertNotIn(EVIL, reply, url)
                self.assertIn("&lt;img", reply, url)
                self.assertIn("<br>second", reply, url)


if __name__ == "__main__":
    unittest.main()
