"""One finding has one severity: in lists, the detail, exports, counts and messages alike."""
import csv
import io
from datetime import datetime, timezone
from unittest import mock

from sentinel import background, config, digest_changes, host_card, notifier, overview, state, state_issues_problems, status_summary, user_notify
from tests.test_key_attribution import Base, b64

HOST = "sev-01"
NOTIFY = notifier.notify                       # the Base replaces it
# (plugin, channel, severity and status the source sends, text, severity expected everywhere)
FINDINGS = (
    ("agent_services_monitor", "agent", None, "WARNING", "Service nginx is in unexpected state: failed", "critical"),
    ("agent_storage_capacity_monitor", "agent", "medium", "WARNING", "critical capacity on /var: 97%", "critical"),
    ("agent_storage_capacity_monitor", "infra", "", "WARNING", "Disk /srv is filling up", "medium"),
    ("agent_kernel_oom_monitor", "infra", None, "CRITICAL", "Out of memory: Killed process 4121 (mysqld)", "critical"),
    ("agent_security_shadow_hash", "security", None, "active", "weak hash of one account", "high"),
    ("agent_security_shadow_hash", "security", "critical", "CRITICAL", "account without a password", "critical"),
    ("agent_updates", "maintenance", None, "WARNING", "4 updates are waiting", "medium"),
    ("agent_updates", "maintenance", None, "INFO", "1 update is waiting", "low"),
    ("agent_offline", "agent", "low", "WARNING", "the agent does not answer", "low"),
    ("service_monitor", "infra", "WARNING", "active", "port 443 is closed", "medium"),
)


class TestOneSeverity(Base):
    def setUp(self):
        super().setUp()
        self.keys, self.told = {}, {}

        def recipients(kind, channel, severity, host, cluster="", plugin="", **_k):
            self.told.setdefault((channel, plugin), []).append(severity)
            return []
        now = lambda _queue, fn, *a, **k: fn(*a, **k)                                                      # noqa: E731
        with mock.patch.object(user_notify, "recipients", recipients), mock.patch.object(user_notify, "add_to_digest"), \
                mock.patch.object(background, "submit", now), mock.patch.object(background, "submit_urgent", now), \
                mock.patch.object(config, "NOTIFY_CHANNELS", ()), mock.patch.object(notifier, "notify", NOTIFY):
            notifier._throttle.clear()
            state_issues_problems._notify_turns.clear()
            for i, (plugin, channel, severity, status, text, want) in enumerate(FINDINGS):
                key = "SEV|%s|%d" % (HOST, i)
                self.told.clear()
                state.save_problem(key, {"status": status, "channel_type": channel, "host": HOST, "plugin_name": plugin, "last_line": text,
                                         "last_seen": datetime.now(timezone.utc).isoformat(),
                                         **({} if severity is None else {"severity": severity})})
                self.assertEqual(self.told[(channel, plugin)], [want], "message about " + text)
                self.keys[key] = want

    def tearDown(self):
        for key in self.keys:
            state.delete_problem(key)
        super().tearDown()

    def boss(self):
        return self.person(self.account("boss_sev", "superadmin"), "superadmin")

    def everywhere(self):
        """{name of the output: {key: severity}}"""
        c, out = self.boss(), {}
        mine = lambda rows: {r["key"]: r["severity"] for r in rows if r["key"] in self.keys}               # noqa: E731
        out["findings"] = mine(state.get_active_issues())
        out["triage"] = mine(c.get("/api/issues/triage").get_json()["issues"])
        out["history"] = mine(i for i in c.get("/api/issues/history?limit=200").get_json()["items"] if i["issue_status"] == "active")
        out["changes of the day"] = mine(digest_changes.changes(24)["opened"])
        out["card of the machine"] = mine(host_card.data(HOST, "superadmin")["issues"])
        rows = c.post("/api/issues/export_csv", json={"keys": [b64(k) for k in self.keys]}, headers={"X-CSRF-Token": "T"}).get_data(as_text=True)
        out["export"] = mine(csv.DictReader(io.StringIO(rows)))
        out["detail"] = {k: c.get("/api/issues/%s/detail" % b64(k)).get_json()["issue"]["severity"] for k in self.keys}
        out["one finding"] = {k: state.get_problem(k)["severity"] for k in self.keys}
        v1 = {i["key"]: i for i in c.get("/api/v1/issues").get_json()["issues"] if i["key"] in self.keys}
        out["API"] = {k: v["db_severity"] for k, v in v1.items()}
        self.assertEqual({k: v["severity"] for k, v in v1.items()},
                         {k: "CRITICAL" if s == "critical" else "WARNING" for k, s in out["findings"].items()})
        return out

    def test_every_output_says_the_same(self):
        for name, got in self.everywhere().items():
            self.assertEqual(got, self.keys, name)

    def test_counts(self):
        wanted = {s: list(self.keys.values()).count(s) for s in ("critical", "high", "medium", "low")}
        with mock.patch.object(state, "get_active_issues", lambda *a: [state.get_problem(k) for k in self.keys]):
            self.assertEqual({s: n for s, n in overview.data("superadmin")["issues"]["podle_sev"].items() if s in wanted}, wanted)
            findings = status_summary.summary(set(), True, None)["findings"]
        self.assertEqual({s: findings[s] for s in wanted}, wanted)
        self.assertEqual(findings["unknown"], 0)
        plugins = {p["plugin"]: p for p in self.boss().get("/api/reports/plugin_efficiency").get_json()["plugins"]}
        self.assertEqual(plugins["agent_updates"]["high_severity"], 0)
        self.assertEqual(plugins["agent_services_monitor"]["high_severity"], plugins["agent_services_monitor"]["active"])

    def test_a_severity_set_by_a_person_holds(self):
        for key in self.keys:
            state.set_issue_severity(key, "low" if self.keys[key] != "low" else "high")
            self.keys[key] = "low" if self.keys[key] != "low" else "high"
        for name, got in self.everywhere().items():
            self.assertEqual(got, self.keys, name)

    def test_an_escalation_never_lowers(self):
        from sentinel.chat_reports import ReportsMixin
        with mock.patch.object(config, "ESCALATION_RULES", [{"after_hours": 0, "severity": "high", "channels": "*"}]):
            sent = mock.Mock()
            sent.execute_ollama.return_value = ""
            ReportsMixin._run_escalation_rules(sent)
        for key, before in self.keys.items():
            self.assertEqual(state.get_problem(key)["severity"], "critical" if before == "critical" else "high", key)
        told = [c.args[0] for c in sent._send_notification.call_args_list]
        self.assertIn("escalation_SEV|%s|4" % HOST, told, "nobody has set its severity: said once although it is high already")
        self.assertNotIn("escalation_SEV|%s|0" % HOST, told)
