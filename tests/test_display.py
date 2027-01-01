"""GET /api/display and the key scope read:display: what leaves, and that the key of a display opens nothing else."""
import json
import os
import re
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from sentinel import alert_view, config, display, permissions, state
from tests.test_scope_policy import _EndToEndBase, _full_app

FIELDS = {"id", "host", "severity", "text", "kind", "first_seen"}


class _Base(_EndToEndBase):
    """The application with every blueprint and a few findings on web1 and db1."""

    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _full_app()
        cls.socketio = cls.app.sentinel_service.socketio

    def setUp(self):
        super().setUp()
        c = state._get_conn()
        for table in ("problems", "api_keys", "telemetry", "hw_daily", "health_snapshots"):
            c.execute("DELETE FROM " + table)
        c.commit()
        c.close()
        alert_view._kept.clear()
        alert_view._down.update(code="", until=0.0)
        alert_view._paused.clear()
        self.client = self.app.test_client()
        self.key = state.create_api_key("wall", "read:display", None, "tester")

    def finding(self, host, detector, severity="critical", minutes=10, channel="agent", target="x", message="broken"):
        key = f"AGENT|{host}|{detector}|{target}"
        state.save_problem(key, {"channel_type": channel, "host": host, "plugin_name": detector, "severity": severity,
                                        "status": "CRITICAL" if severity == "critical" else "WARNING", "last_line": message})
        c = state._get_conn()
        c.execute("UPDATE problems SET first_seen=? WHERE key=?",
                  ((datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat(), key))
        c.commit()
        c.close()
        return key

    def display(self, key=None, **headers):
        return self.client.get("/api/display?lang=en", headers={"X-API-Key": key or self.key, **headers})


class TestAnswer(_Base):
    def test_findings_are_the_newest_five_critical_first_with_a_kind(self):
        self.finding("web1", "agent_storage_capacity_monitor", "high", 1)
        for n, detector in enumerate(("agent_backup_pbs", "agent_services_monitor", "agent_security_file_change", "something_new",
                                      "agent_offline", "aegis_ids")):
            self.finding("db1", detector, "critical", 10 + n)
        self.finding("db1", "agent_fan_monitor", "low", 1)
        data = self.display().get_json()
        top = data["overview"]["todo"]["items"]
        self.assertEqual([f["kind"] for f in top], ["backup", "service", "files", "other", "offline"])
        self.assertTrue(all(set(f) == FIELDS for f in top))
        self.assertEqual(data["overview"]["issues"]["podle_sev"], {"critical": 6, "high": 1, "medium": 0, "low": 1})

    def test_no_address_leaves(self):
        self.finding("192.0.2.44", "aegis_ids", message="Attack from 203.0.113.9 and 2001:db8::1 (aa:bb:cc:dd:ee:ff, jan@example.org)")
        state.register_new_agent("192.0.2.44", "tok~1" * 8)
        body = self.display().get_data(as_text=True)
        self.assertNotRegex(body, r"192\.0\.2|203\.0\.113|2001:db8|aa:bb:cc|jan@")
        self.assertEqual(display.clean("at 12:30:00 from fe80::1%eth0 and 198.51.100.0/24."), "at 12:30:00 from … and ….")
        for text in ("ip:2001:db8::1", "addr:fe80::1%eth0", "Ban:2001:db8::2"):
            self.assertNotIn("db8", display.clean(text))
            self.assertNotIn("fe80", display.clean(text))

    def test_machines_have_the_listed_fields_and_the_last_temperature(self):
        state.register_new_agent("web1", "tok~1" * 8)
        now = datetime.now(timezone.utc)
        c = state._get_conn()
        for metric, value in (("disk_used_pct:/var", 93.0), ("temp_cpu", 47.25)):
            c.execute("INSERT INTO telemetry (category, metric, value, timestamp) VALUES ('web1', ?, ?, ?)", (metric, value, now.isoformat()))
            c.execute("INSERT INTO hw_daily (host, metric, day, vmin, vmax, vsum, n, vlast) VALUES ('web1', ?, ?, ?, ?, ?, 1, ?)",
                      (metric, now.date().isoformat(), value, value, value, value))
        c.commit()
        c.close()
        web = next(a for a in self.display().get_json()["agents"] if a["hostname"] == "web1")
        self.assertEqual(set(web), {"hostname", "status", "ignore_offline", "issues", "load"})
        self.assertEqual(web["load"], {"disk": 93.0, "disk_path": "/var", "temp_cpu": 47.2})

    def test_an_old_temperature_is_not_shown(self):
        old = datetime.now(timezone.utc) - timedelta(hours=2)
        c = state._get_conn()
        c.execute("INSERT INTO telemetry (category, metric, value, timestamp) VALUES ('ct1', 'temp_cpu', 75.0, ?)", (old.isoformat(),))
        c.execute("INSERT INTO hw_daily (host, metric, day, vmin, vmax, vsum, n, vlast) VALUES ('ct1', 'temp_cpu', ?, 75, 75, 75, 1, 75)",
                  (datetime.now(timezone.utc).date().isoformat(),))
        c.commit()
        c.close()
        self.assertNotIn("temp_cpu", state.last_load().get("ct1", {}))

    def test_an_unchanged_picture_is_an_empty_304(self):
        self.finding("web1", "agent_offline")
        first = self.display()
        etag = first.headers["ETag"]
        again = self.display(**{"If-None-Match": etag})
        self.assertEqual((again.status_code, again.get_data()), (304, b""))
        self.finding("db1", "agent_offline")
        self.assertEqual(self.display(**{"If-None-Match": etag}).status_code, 200)

    def test_the_machine_limit_and_the_permissions_of_the_account(self):
        state.register_new_agent("web1", "tok~1" * 8)
        state.register_new_agent("db1", "tok~2" * 8)
        self.finding("web1", "agent_offline")
        self.finding("db1", "agent_backup_pbs")
        with mock.patch.object(config, "DUTY", {}):
            key = state.create_api_key("wall-web", "read:display", None, "tester", hosts=["web*"])
            data = self.display(key).get_json()
            self.assertNotIn("db1", json.dumps(data))
            self.assertEqual(data["overview"]["issues"]["podle_sev"]["critical"], 1)
            self.assertNotIn("history", data)                                   # counted over all machines
            permissions.put("viewer", ["overview"], None)
            key = state.create_api_key("wall-few", "read:display", None, "viewer")
            data = self.display(key).get_json()
            self.assertEqual(set(data), {"v", "overview"})
            self.assertEqual(data["overview"]["todo"]["items"], [])             # numbers only without incidents.read

    def test_alert_views_pass_only_the_listed_fields(self):
        answers = {"summary": {"attacks_today": 3, "spark_24h": [1], "top_ip": "192.0.2.1"},
                   "countries": {"rows": [{"country": "Exampleland", "n": 2, "ip": "192.0.2.1"}]},
                   "places": {"rows": [{"code": "NL", "lat": 52, "lon": 5, "n": 2}]}}

        def get(name, query=""):
            if name == "services":
                raise alert_view.Unavailable("old_alert", 60)
            return json.dumps({"data": answers[name]}).encode()
        with mock.patch("sentinel.routes.alert_app._refusal", return_value=""), \
             mock.patch("sentinel.aegis_block.router_configured", return_value=True), mock.patch.object(alert_view, "get", get):
            data = self.display().get_json()
        self.assertEqual(data["countries"], [{"country": "Exampleland", "n": 2}])
        self.assertEqual(data["places"][0]["code"], "NL")
        self.assertNotIn("services", data)
        self.assertNotIn("unread", data)
        self.assertNotIn("192.0.2.1", json.dumps(data))

    def test_a_view_that_does_not_answer_is_named(self):
        def get(name, query=""):
            raise alert_view.Unavailable("unreachable", 15)
        with mock.patch("sentinel.routes.alert_app._refusal", return_value=""), \
             mock.patch("sentinel.aegis_block.router_configured", return_value=True), mock.patch.object(alert_view, "get", get):
            self.assertEqual(self.display().get_json()["unread"], ["summary", "countries", "places", "services"])

    def test_the_duty_of_today_and_of_tomorrow_in_the_next_month(self):
        def view(username, month=""):
            day = {"day": "2027-01-01", "l1": {"name": "N. Next", "me": False}, "l2": None, "note": ""}
            return {"today": "2026-12-31", "month": month or "2026-12", "days": [day] if month == "2027-01" else [], "current": None,
                    "nobody": True, "state": "ok", "link": "https://example.org/table"}
        with mock.patch.object(config, "DUTY", {"x": 1}), mock.patch("sentinel.duty.view", view):
            data = self.display().get_json()["duty"]
        self.assertEqual(data, {"today": "2026-12-31", "current": None, "nobody": True, "state": "ok",
                                "tomorrow": {"note": "", "l1": {"name": "N. Next"}, "l2": {"name": ""}}})

    def test_an_older_alert_without_a_view_does_not_pause_the_others(self):
        def ask(path, limit):
            if path == "places":
                raise LookupError(path)
            return {"rows": []}
        with mock.patch.object(alert_view, "_ask", ask):
            self.assertRaises(alert_view.Unavailable, alert_view.get, "places")
            self.assertIn(b'"summary"', alert_view.get("summary"))


class TestTheKeyOpensNothingElse(_Base):
    """Every route of the application with the key of a display: whatever is not /api/display answers as to nobody, or refuses."""

    def fill(self, rule):
        return re.sub(r"<(?:(int):)?[^>]*>", lambda m: "1" if m.group(1) else "x", rule)

    def test_every_route(self):
        from sentinel import utils
        self.addCleanup(utils.security._key_history.clear)
        opened = []
        for rule in sorted(self.app.url_map.iter_rules(), key=lambda r: r.rule):
            if rule.rule.startswith("/static"):
                continue
            for method in sorted(rule.methods - {"HEAD", "OPTIONS"}):
                if rule.rule == "/api/display" and method == "GET":
                    continue
                url = self.fill(rule.rule)
                r = self.app.test_client().open(url, method=method, headers={"X-API-Key": self.key}, json={})
                if r.status_code == 403 and b"display only" in r.get_data():
                    continue
                # not behind the login: the same as without any key
                nobody = self.app.test_client().open(url, method=method, json={})
                if r.status_code != nobody.status_code:
                    opened.append("%s %s: %d, without a key %d" % (method, rule.rule, r.status_code, nobody.status_code))
        self.assertEqual(opened, [])

    def test_no_live_events(self):
        c = self.socketio.test_client(self.app, headers={"X-API-Key": self.key})
        self.assertFalse(c.is_connected())

    def test_a_read_key_may_ask_and_a_display_key_takes_no_messages(self):
        self.assertEqual(self.display(state.create_api_key("plain", "read", None, "tester")).status_code, 200)
        self.assertEqual(self.client.get("/api/overview", headers={"X-API-Key": self.key}).status_code, 403)
        self.assertIn(self.display("0" * 64).status_code, (302, 401))


if __name__ == "__main__":
    unittest.main()
