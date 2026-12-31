"""Smaller fixes: Zabbix keys, open findings for sentinel-cli, a log the start could not read, a refusing AI gateway."""
import base64
import importlib.machinery
import importlib.util
import os
import sqlite3
import unittest
from datetime import datetime, timezone
from unittest import mock

from sentinel import config, finding_text, selfcheck, state
from sentinel.routes import chat
from tests.test_audit_184 import _App, _basic

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestZabbixKeys(_App):
    def _post(self, **data):
        with mock.patch.object(config, "INBOUND_WEBHOOK_TOKEN", "hook~token", create=True):
            r = self.app.test_client().post("/api/inbound/zabbix", json=data, headers={"Authorization": "Bearer hook~token"})
        self.assertEqual(r.status_code, 200, r.data)
        return r.get_json()

    def _open(self):
        return sorted(p["key"] for p in state.get_active_issues() if p["key"].startswith("ZABBIX|"))

    def test_two_events_of_a_long_id_stay_two(self):
        self._post(host="h1", trigger_name="disk full", event_id="123456781", trigger_status="PROBLEM")
        self._post(host="h1", trigger_name="disk full", event_id="123456782", trigger_status="PROBLEM")
        self.assertEqual(len(self._open()), 2)
        self._post(host="h1", trigger_name="disk full", event_id="123456781", trigger_status="OK")
        self.assertEqual(self._open(), ["ZABBIX|h1|disk full|123456782"])

    def test_a_finding_of_the_former_key_is_still_closed(self):
        state.save_problem("ZABBIX|h2|disk full|12345678", {"status": "active", "channel_type": "agent", "host": "h2",
                                                            "plugin_name": "zabbix_disk_full", "last_line": "[Zabbix] x"})
        self._post(host="h2", trigger_name="disk full", event_id="123456789", trigger_status="PROBLEM")
        self.assertEqual(self._open(), ["ZABBIX|h2|disk full|12345678"])
        self._post(host="h2", trigger_name="disk full", event_id="123456789", trigger_status="OK")
        self.assertEqual(self._open(), [])


class TestOpenFindings(_App):
    def test_newer_resolved_ones_do_not_push_the_open_ones_out(self):
        now = datetime.now(timezone.utc).isoformat()
        db = state._get_conn()
        db.execute("INSERT INTO problems (key, status, channel_type, host, last_line, last_seen) VALUES "
                   "('T|h|open','active','INFRA','h','x','2026-01-01T00:00:00+00:00')")
        db.execute("UPDATE problems SET last_seen=datetime('now','-2 days') WHERE key='T|h|open'")
        db.execute("INSERT INTO issue_history (key, channel_type, host, last_line, last_seen, resolved_at) VALUES "
                   "('T|h|done','INFRA','h','y',?,?)", (now, now))
        db.commit()
        db.close()
        boss = _basic(config.WEB_USER, config.WEB_PASS)
        c = self.app.test_client()
        keys = [i["key"] for i in c.get("/api/issues/history?status=active&limit=1", headers=boss).get_json()["items"]]
        self.assertEqual(keys, ["T|h|open"])


def _cli():
    loader = importlib.machinery.SourceFileLoader("sentinel_cli", os.path.join(ROOT, "sentinel-cli"))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader("sentinel_cli", loader))
    loader.exec_module(mod)
    return mod


class TestCli(unittest.TestCase):
    def test_a_key_goes_into_a_path(self):
        key = "T|h|??>ž"
        coded = _cli()._kb64(key)
        self.assertNotIn("/", coded)
        self.assertEqual(base64.urlsafe_b64decode(coded).decode(), key)


class TestScanAndGateway(unittest.TestCase):
    def test_a_log_the_start_could_not_read_is_a_finding(self):
        with mock.patch.dict(selfcheck._unread, clear=True):
            self.assertIsNone(selfcheck._log_unread())
            selfcheck.scan_failed("/var/log/x/a.log", PermissionError())
            severity, detail = selfcheck._log_unread()
        self.assertIn("a.log (PermissionError)", detail)
        self.assertNotIn("Sentinel health", finding_text.text("Sentinel health [log_unread]: " + detail, "cs"))

    def test_the_refusal_is_said_in_the_language_of_the_user(self):
        self.assertIn("klíč", chat._gateway_refusal(401, "cs"))
        self.assertIn("HTTP 500", chat._gateway_refusal(500, "en"))


if __name__ == "__main__":
    unittest.main()


class TestHeadersAndExport(_App):
    def test_the_page_may_talk_to_its_own_server_only(self):
        with open(os.path.join(ROOT, "sentinel", "chat_service.py"), encoding="utf-8") as f:   # set by the service itself
            source = f.read()
        for part in ("\"connect-src 'self'; \"", "object-src 'none'; base-uri 'self'; form-action 'self'; "):
            self.assertIn(part, source)

    def test_the_database_export_leaves_no_copy_behind(self):
        boss = _basic(config.WEB_USER, config.WEB_PASS)
        state.set_setting("export~marker", "was~here")
        r = self.app.test_client().get("/api/export/db_backup", headers=boss)
        self.assertEqual(r.status_code, 200, r.data[:200])
        self.assertIn("was~here", r.get_data(as_text=True))
        r.close()
        self.assertEqual([n for n in os.listdir(os.path.dirname(state.DB_FILE)) if n.startswith(".export-")], [])


class TestDetectorName(unittest.TestCase):
    def test_the_detector_is_the_module_two_calls_up(self):
        from sentinel import state_issues_problems as p
        src = "def detector(save):\n    def report():\n        data = {}\n        save('K', data)\n        return data\n    return report()"
        scope = {"__name__": "x.my_detector"}
        exec(src, scope)
        with mock.patch.object(p, "is_ignored", return_value=False), mock.patch.object(p, "_agent_duplicate", return_value=False):
            self.assertEqual(scope["detector"](p.save_problem)["plugin_name"], "my_detector")


class TestWindowsHosts(_App):
    def test_new_names_end_at_the_limit(self):
        import tempfile
        from sentinel.routes import windows_ingest as w
        with tempfile.TemporaryDirectory() as d, mock.patch.object(w, "_LOG_DIR_CACHE", d), mock.patch.object(w, "_MAX_HOSTS", 2), \
                mock.patch.object(config, "WINDOWS_INGEST_KEY", "win~key", create=True):
            def post(host):
                return self.app.test_client().post("/api/ingest/windows", json={"host": host, "events": [{"id": 1}]},
                                                   headers={"Authorization": "Bearer win~key"}).status_code
            self.assertEqual([post("a"), post("b"), post("c"), post("a")], [200, 200, 403, 200])
