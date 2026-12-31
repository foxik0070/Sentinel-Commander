"""Masked server addresses and accounts in the settings and status views; telemetry index on new databases."""
import os
import unittest
from unittest import mock

from sentinel import config, state
from sentinel import state_issues_telemetry as telemetry
from sentinel.routes import system_config as config_routes
from sentinel.routes import system_monitoring as monitoring_routes
from tests.test_audit_server2 import Base, H

SECRETS = {"MQTT_HOST": "broker.example.org", "MQTT_USER": "mqttsecretuser",
           "LDAP_BIND_DN": "cn=bindsecret,dc=example,dc=org"}
AI_URL = "http://ai.example.org:8000/v1/chat/completions"
FIELDS = {"MQTT_HOST": "mqtt_host", "MQTT_USER": "mqtt_user", "LDAP_BIND_DN": "ldap_bind_dn"}
FORM = {"MQTT_HOST": "mqtt.host", "MQTT_USER": "mqtt.user", "LDAP_BIND_DN": "ldap.bind_dn"}


class TestConfigSecrets(Base):
    def setUp(self):
        super().setUp()
        import tempfile
        fd, self.path = tempfile.mkstemp(suffix=".yaml")
        os.close(fd)
        self.addCleanup(os.unlink, self.path)
        p = mock.patch.multiple(config, create=True, CONFIG_PATH=self.path, OLLAMA_URL=AI_URL, **SECRETS)
        p.start()
        self.addCleanup(p.stop)

    def test_the_settings_view(self):
        admin = self.client("a", "admin").get("/api/config/view", headers=H).get_json()
        boss = self.client("s", "superadmin").get("/api/config/view", headers=H).get_json()
        for attr, field in FIELDS.items():
            self.assertEqual(admin[field], "***", field)
            self.assertEqual(boss[field], SECRETS[attr], field)

    def test_an_unset_value_stays_empty(self):
        with mock.patch.multiple(config, MQTT_HOST="", MQTT_USER=None, LDAP_BIND_DN=""):
            admin = self.client("a", "admin").get("/api/config/view", headers=H).get_json()
        for field in FIELDS.values():
            self.assertEqual(admin[field], "", field)

    def test_saving_the_masked_form_keeps_the_values(self):
        for role in ("admin", "superadmin"):
            body = {key: "***" for key in FORM.values()}
            body["instance_name"] = "n-" + role
            with mock.patch.object(config, "INSTANCE_NAME", "old"):
                r = self.client(role, role).post("/api/config/update", json=body, headers=H)
                self.assertEqual(r.status_code, 200, (role, r.get_data(as_text=True)))
                self.assertEqual(config.INSTANCE_NAME, "n-" + role)
            for attr, value in SECRETS.items():
                self.assertEqual(getattr(config, attr), value, (role, attr))
            with open(self.path) as f:
                self.assertNotIn("***", f.read())

    def test_an_admin_still_cannot_change_them(self):
        r = self.client("a", "admin").post("/api/config/update", json={"ldap.bind_dn": "cn=other"}, headers=H)
        self.assertEqual(r.status_code, 403)

    def test_the_ai_address_in_the_connection_status(self):
        for role in ("viewer", "operator", "admin"):
            r = self.client(role, role).get("/api/connection/status", headers=H)
            self.assertEqual(r.get_json()["ai"]["url"], "***", role)
            self.assertNotIn("ai.example.org", r.get_data(as_text=True), role)
        r = self.client("s", "superadmin").get("/api/connection/status", headers=H)
        self.assertEqual(r.get_json()["ai"]["url"], AI_URL)


class TestTelemetryIndex(unittest.TestCase):
    def setUp(self):
        import tempfile
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        p = mock.patch.object(state, "DB_FILE", os.path.join(tmp.name, "t.db"))
        p.start()
        self.addCleanup(p.stop)
        state.init_db()
        state.init_db()                                   # idempotent

    def test_the_anomaly_queries_use_it(self):
        seen = []
        real = telemetry._get_conn

        def traced():
            conn = real()
            conn.set_trace_callback(seen.append)
            return conn

        conn = state._get_conn()
        with conn:
            conn.executemany("INSERT INTO telemetry (timestamp, category, metric, value) "
                             "VALUES (datetime('now', ?), 'h1', 'load', 1.0)",
                             [("-%d minutes" % i,) for i in range(1, 4)])
        # three samples are too few for the same day class, so the 24 h fallback runs as well
        with mock.patch.object(telemetry, "_get_conn", traced), \
                mock.patch.object(telemetry, "_ANOMALY_MIN_SAMPLES", 1000), mock.patch.object(telemetry, "_telemetry_buffer", []):
            telemetry.save_telemetry_snapshot("h1", {"load": 50.0})
        queries = [q for q in seen if q.startswith("SELECT value FROM telemetry WHERE category=")]
        self.assertEqual(len(queries), 2, seen)
        for query in queries:
            plan = " ".join(r[3] for r in conn.execute("EXPLAIN QUERY PLAN " + query))
            self.assertIn("idx_telemetry_cat_metric_ts (category=? AND metric=? AND timestamp>?)", plan, query)
            self.assertNotIn("TEMP B-TREE", plan, query)
        conn.close()


if __name__ == "__main__":
    unittest.main()
