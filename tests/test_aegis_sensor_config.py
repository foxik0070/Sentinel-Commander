"""Settings of an Aegis sensor changed in Sentinel: validation, who may, what the sensor gets, what is logged."""
import base64
import os
import unittest
from unittest import mock

from sentinel import aegis_sensor_config as cfg
from sentinel import audit, config, local_users, state, state_aegis, utils
from tests.test_scope_policy import _full_app

URL = "/api/aegis/sensors/sensor-1/settings"
TOKEN = "e" * 64
PASSWORD = "Test-secret-key-42"


def _auth(user, password):
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}


class TestCheck(unittest.TestCase):
    def test_wide_exceptions_and_nonsense_are_refused(self):
        for data in ({"never_block": ["0.0.0.0/0"]}, {"never_block": ["::/0"]}, {"never_block": ["203.0.0.0/8"]},
                     {"home_networks": ["0.0.0.0/1"]}, {"home_networks": ["2001::/16"]}, {"home_networks": ["x"]},
                     {"home_networks": "10.0.0.0/8"}, {"never_block": ["198.51.100.1"] * 101}, {"interval": 9},
                     {"interval": 151}, {"interval": True}, {"interval": "60"}, {"ports": ["lo"]}, [], None):
            self.assertIsNone(cfg.check(data)[0], data)

    def test_accepted(self):
        self.assertEqual(cfg.check({"home_networks": ["10.1.2.3/8"], "never_block": [], "interval": None}),
                         ({"home_networks": ["10.0.0.0/8"]}, None))
        self.assertEqual(cfg.revision({}), "")


class TestRoutes(unittest.TestCase):
    def setUp(self):
        self.orig = state.DB_FILE
        self.app, self.tmp = _full_app()
        self.client = self.app.test_client()
        cfg._said.clear()
        state.register_new_agent("sensor-1", TOKEN)
        state_aegis.ingest("sensor-1", {})
        local_users.create("probe-admin", PASSWORD, "admin", "test")
        self.super = _auth(config.WEB_USER, config.WEB_PASS)
        patch = mock.patch.object(utils.security, "check_rate_limit", return_value=True)
        patch.start()
        self.addCleanup(patch.stop)

    def tearDown(self):
        state.DB_FILE = self.orig
        os.unlink(self.tmp)

    def _report(self, rev="", accepts=True, error="", **extra):
        body = {"host": "sensor-1", "settings": {"accepts": accepts, "why": "" if accepts else "local", "rev": rev,
                                                 "error": error, "local": {"interval": 60, "never_block": []}}}
        body.update(extra)
        r = self.client.post("/api/aegis/ingest", json=body, headers={"X-Aegis-Token": TOKEN})
        self.assertEqual(r.status_code, 200)
        return r.get_json()

    def test_only_a_superadmin(self):
        admin = _auth("probe-admin", PASSWORD)
        self.assertEqual(self.client.get(URL, headers=admin).status_code, 403)
        self.assertEqual(self.client.post(URL, json={"interval": 30}, headers=admin).status_code, 403)
        self.assertEqual(cfg.get("sensor-1")["settings"], {})

    def test_saved_fetched_and_cleared(self):
        self.assertNotIn("settings", self._report())
        with mock.patch.object(audit, "record") as record:
            r = self.client.post(URL, json={"interval": 30, "never_block": ["198.51.100.7"]}, headers=self.super)
        self.assertEqual(r.status_code, 200)
        self.assertIn("interval: local -> 30", record.call_args[0][3])
        rev = r.get_json()["rev"]
        self.assertEqual(self._report()["settings"],
                         {"rev": rev, "interval": 30, "never_block": ["198.51.100.7/32"]})
        self.assertNotIn("settings", self._report(rev))
        d = self.client.get(URL, headers=self.super).get_json()
        self.assertEqual((d["sensor"]["rev"], d["sensor"]["local"]["interval"]), (rev, 60))
        self.client.post(URL, json={}, headers=self.super)
        self.assertEqual(self._report(rev)["settings"], {"rev": ""})

    def test_refused_by_the_server(self):
        r = self.client.post(URL, json={"never_block": ["0.0.0.0/0"]}, headers=self.super)
        self.assertEqual((r.status_code, r.get_json()["error"]), (400, "too_wide"))
        self.assertNotIn("settings", self._report())

    def test_nothing_for_an_old_refusing_or_unconfirmed_sensor(self):
        self.client.post(URL, json={"interval": 30}, headers=self.super)
        self.assertNotIn("settings", self._report(accepts=False))
        r = self.client.post("/api/aegis/ingest", json={"host": "sensor-1"}, headers={"X-Aegis-Token": TOKEN})
        self.assertNotIn("settings", r.get_json())
        state_aegis.set_trusted("sensor-1", False)
        self.assertNotIn("settings", self._report())

    def test_the_overview_does_not_show_the_network_of_the_sensor(self):
        self._report(status={"settings": {"local": {"never_block": ["203.0.113.1"]}}})
        r = self.client.get("/api/aegis/overview", headers=self.super)
        self.assertNotIn("settings", r.get_json()["sensors"][0]["status"])

    def test_a_refusal_of_the_sensor_is_logged_once(self):
        with mock.patch.object(utils, "log_message") as log:
            self._report(error="never_block: too wide")
            self._report(error="never_block: too wide")
        self.assertEqual(sum("refused the settings" in c[0][0] for c in log.call_args_list), 1)

    def test_removed_with_the_sensor(self):
        self.client.post(URL, json={"interval": 30}, headers=self.super)
        state_aegis.remove_sensor("sensor-1")
        self.assertEqual(cfg.get("sensor-1")["settings"], {})
        self.assertEqual(self.client.get(URL, headers=self.super).status_code, 404)

    def test_a_reset_clears_the_refusal_of_the_sensor(self):
        # the sensor refused the only settings it ever got: after "back to local" its revision matches, the error stays
        self.assertEqual(self._report(error="never_block: too wide")["settings"], {"rev": ""})
        self.assertNotIn("settings", self._report())
