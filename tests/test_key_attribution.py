"""What is done with an API key of a person names the person and the key; rights and stored settings stay with the key.
Also the advice, titles and lists the phone application reads."""
import base64
import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
from unittest import mock

from flask import g

from sentinel import audit, config, finding_advice, finding_text, finding_view, gdpr, security_center, state, state_aegis, state_forensics, topology, user_notify
from sentinel.routes import chat, forensics, integrations
from tests.test_key_owner import Base as KeyBase


def b64(key):
    return base64.urlsafe_b64encode(key.encode()).decode()


class Base(KeyBase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        for m in (chat, forensics, integrations):
            if m.__name__.rpartition(".")[2] not in cls.app.blueprints:
                cls.app.register_blueprint(m.create_blueprint(cls.service))


class TestAttribution(Base):
    def setUp(self):
        super().setUp()
        self.account("jan", "admin")
        self.key = state.create_api_key("telefon", "admin", None, "jan")
        self.addCleanup(state.delete_api_keys_of, "jan")

    def finding(self, key):
        state.save_problem(key, {"status": "active", "channel_type": "agent", "host": "web-01", "plugin_name": "agent_offline",
                                 "last_line": "x", "last_seen": datetime.now(timezone.utc).isoformat()})
        return key

    def test_audit_without_a_name_given(self):
        for owner, want in (("jan", "jan (telefon)"), ("", "apikey:telefon")):
            with self.app.test_request_context("/"):
                g.username, g.key_owner, g.user_role = "apikey:telefon", owner, "admin"
                audit.record("read", "attr_test_" + owner)
            row = next(r for r in audit.query(limit=50)[1] if r["action"] == "attr_test_" + owner)
            self.assertEqual(row["actor"], want)

    def test_acknowledge_resolve_and_snooze(self):
        log = self.service.log_event = mock.Mock(wraps=self.service.log_event)
        k = self.finding("AGENT|web-01|attr1")
        self.assertEqual(self.post(self.key, "/api/issues/%s/acknowledge" % b64(k), {}).status_code, 200)
        self.assertEqual(state.get_problem(k)["acknowledged_by"], "jan (telefon)")
        self.assertEqual(self.post(self.key, "/api/issues/snooze", {"key": b64(k), "hours": 2}).get_json()["status"], "ok")
        r = self.post(self.key, "/api/issues/%s/resolve" % b64(k), {"reason": "done"})
        self.assertEqual(r.get_json()["resolved_by"], "jan (telefon)")
        told = {c.args[0]: c.args[1] for c in log.call_args_list}
        for event in ("issue_snooze", "issue_resolve"):
            self.assertIn(event, audit.EVENTS)
            self.assertIn("by user jan (telefon)", told[event])

    def test_a_key_of_nobody_stays_as_it_was(self):
        for owner in ("", "@client-key"):
            k = self.finding("AGENT|web-01|attr2")
            raw = state.create_api_key("robot", "admin", None, owner)
            self.assertEqual(self.post(raw, "/api/issues/%s/resolve" % b64(k), {"reason": "x"}).get_json()["resolved_by"], "apikey:robot")
            state.delete_api_keys_of(owner)

    def test_the_rights_stay_those_of_the_key(self):
        raw = state.create_api_key("ctecka", "read", None, "jan")
        k = self.finding("AGENT|web-01|attr3")
        self.assertEqual(self.post(raw, "/api/issues/%s/resolve" % b64(k), {"reason": "x"}).status_code, 403)
        self.assertEqual(self.get(raw, "/api/me/notify").status_code, 403)
        self.assertEqual(self.get(self.key, "/api/local_users").status_code, 403)

    def test_own_notifications_are_read_for_the_owner_and_not_changed(self):
        user_notify.save_settings("jan", "admin", {"email": "jan@example.org"})
        self.assertEqual(self.get(self.key, "/api/me/notify").get_json()["email"], "jan@example.org")
        for url in ("/api/me/notify", "/api/me/notify/undo", "/api/me/notify/test"):
            r = self.post(self.key, url, {"email": "evil@example.org", "target": "email"})
            self.assertEqual((r.status_code, r.get_json()["code"]), (403, "key"), url)
        self.assertEqual(user_notify.load_settings("jan")["email"], "jan@example.org")
        self.assertEqual(user_notify.load_settings("apikey:telefon")["email"], user_notify.DEFAULTS["email"])

    def test_duty_answers_for_the_owner(self):
        with mock.patch.object(config, "DUTY", {"x": 1}), mock.patch("sentinel.duty.view", return_value={}) as view:
            self.assertEqual(self.get(self.key, "/api/duty").status_code, 200)
        self.assertEqual(view.call_args[0][0], "jan")

    def test_erasing_a_person_covers_what_their_key_did(self):
        k = self.finding("AGENT|web-01|attr4")
        state.add_issue_comment(k, "jan (telefon)", "a")
        state.add_issue_comment(k, "jana (telefon)", "b")
        self.assertIn("issue_comments", gdpr.export("jan")["tables"])
        pseudo = gdpr.erase("jan", by="root1")["pseudonym"]
        self.assertEqual(sorted(c["author"] for c in state.get_issue_comments(k)), sorted([pseudo, "jana (telefon)"]))


class TestAdvice(unittest.TestCase):
    def test_every_weak_spot(self):
        for flag in list(security_center.SPEC) + ["reboot"]:
            for lang in ("cs", "en"):
                a = finding_advice.advice("seccenter", lang, "SECCENTER|web-01|" + flag)
                self.assertTrue(a["why"] and a["steps"], flag)
                self.assertEqual(finding_advice.weak_spots([flag], lang), {flag: a["why"]})
        cs, en = finding_advice._WEAK_SPOTS["no_pw"]
        self.assertNotEqual(cs, en)
        self.assertEqual(len(cs[1]), len(en[1]))
        self.assertIsNone(finding_advice.advice("seccenter", "cs", "SECCENTER|web-01|new_one"))

    def test_nodes_of_overwatch(self):
        self.assertEqual(finding_advice.advice("overwatch_slurm_uzly_not_responding"), finding_advice.advice("overwatch_nodes"))
        self.assertIsNotNone(finding_advice.advice("overwatch_nodes"))


class TestTitles(unittest.TestCase):
    def title(self, message, lang="cs", plugin=None):
        return finding_view.view(message, lang, plugin=plugin)["title"]

    def test_firewall(self):
        m = "Firewall ruleset changed (nftables). added: tcp dport 80 accept; tcp dport 443 accept … | removed: drop"
        v = finding_view.view(m, "cs", plugin="agent_netconfig_firewall")
        self.assertEqual((v["title"], v["raw"]), ("Změnila se pravidla firewallu", m))
        self.assertEqual(v["items"][0]["detail"], {"added": ["tcp dport 80 accept", "tcp dport 443 accept"], "removed": ["drop"], "changed": []})
        self.assertEqual(self.title(m, "en"), "The firewall rules changed")
        self.assertIn("odebráno: drop", finding_text.text(m, "cs"))
        self.assertNotIn("changed", self.title("Firewall ruleset changed (nftables). "))

    def test_system_log(self):
        line = "Dec 17 21:58:02 db-01 kernel: Out of memory: Killed process 41 (mysqld) total-vm:1kB"
        for m in (line, "CRITICAL: OOM Killer invoked: " + line, "CRITICAL: OOM Killer invoked: (3x událostí) Poslední: " + line):
            self.assertEqual(self.title(m, plugin="system_detector"), "Došla paměť: jádro ukončilo proces mysqld (PID 41)")
        self.assertTrue(self.title("CRITICAL: Kernel event: Dec 17 db-01 kernel: Kernel panic").startswith("Vážná chyba jádra: "))

    def test_topology_language(self):
        agents = [{"hostname": "a", "status": "ONLINE"}]
        self.assertEqual({n["group"] for n in topology.build_topology(agents, {}, "en")["nodes"]}, {"(no group)"})
        self.assertEqual({n["group"] for n in topology.build_topology(agents, {})["nodes"]}, {"(bez skupiny)"})


class TestLists(Base):
    def boss(self):
        return self.person(self.account("boss196", "superadmin"), "superadmin")

    def test_timeline_and_log(self):
        now = datetime.now(timezone.utc).isoformat()
        conn = state._get_conn()
        try:
            conn.execute("INSERT INTO root_audit (server, ip, connected_at, is_active, tty) VALUES ('web-01','192.0.2.77',?,1,'pts/0')", (now,))
            conn.execute("INSERT INTO issue_history (key, channel_type, host, plugin_name, last_line, first_seen, last_seen, resolved_at) VALUES "
                         "('AGENT|web-01|fw','agent','web-01','agent_netconfig_firewall','Firewall ruleset changed (nftables). added: x',?,?,?)", (now,) * 3)
            conn.execute("INSERT INTO action_audit (action_id, event, actor, at, details) VALUES (99999,'created','ai',?,?)",
                         (now, json.dumps({"command": "systemctl restart nginx", "node": "web-01"})))
            conn.commit()
        finally:
            conn.close()
        c = self.boss()
        for lang, want in (("cs", {"root z 192.0.2.77, trvá", "Změnila se pravidla firewallu", "Navržený příkaz: systemctl restart nginx (web-01)"}),
                           ("en", {"root from 192.0.2.77, still signed in", "The firewall rules changed", "Proposed command: systemctl restart nginx (web-01)"})):
            got = {e["view"]["title"] for e in c.get("/api/forensics/timeline?hours=1&lang=" + lang).get_json()["events"]}
            self.assertLessEqual(want, got)
        self.assertNotIn("view", c.get("/api/forensics/timeline?hours=1").get_json()["events"][0])

    def test_security_log(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(config, "SECURITY_LOG_FILE", os.path.join(d, "s.log")):
            state.log_security_event("AGENT|web-01|x", "new", host="web-01", message="Routing table changed. added: default via 192.0.2.1")
            state.log_security_event("AGENT|web-01|x", "auto_response", host="web-01", message="zasah", extra={"user": "eva"})
            e = state_forensics.read_security_log(lang="en")["events"]
            self.assertEqual([z["view"]["title"] for z in e], ["Automatic reaction to the account eva", "The routing changed"])
            self.assertEqual(e[1]["message"], "Routing table changed. added: default via 192.0.2.1")

    def test_names_of_checks(self):
        now, k = datetime.now(timezone.utc).isoformat(), "AGENT|web-01|agent_offline"
        state.save_problem(k, {"status": "active", "channel_type": "agent", "host": "web-01", "plugin_name": "agent_offline", "last_line": "x", "last_seen": now})
        conn = state._get_conn()
        try:
            conn.executemany("INSERT INTO issue_history (key, channel_type, host, plugin_name, last_line, first_seen, last_seen, resolved_at) VALUES "
                             "(?,'agent','web-01','agent_offline','x',?,?,?)", [(k, now, now, now)] * 4)
            conn.execute("INSERT INTO false_positive_patterns (plugin_name, host_pattern, msg_pattern) VALUES ('agent_offline', '*', 'x')")
            conn.commit()
        finally:
            conn.close()
        c = self.boss()
        for url, rows in (("/api/reports/plugin_efficiency", "plugins"), ("/api/plugins/stats", "stats"), ("/api/analytics/resolution_time", "stats"),
                          ("/api/analytics/flapping", "issues"), ("/api/analytics/alert_fatigue", "stats")):
            for lang in ("cs", "en"):
                got = c.get(url + "?lang=" + lang).get_json()[rows]
                labels = {r["plugin"]: r["plugin_label"] for r in got}
                self.assertEqual(labels["agent_offline"], finding_text.detector_name("agent_offline", lang), url)

    def test_logs_without_a_directory(self):
        with mock.patch.object(config, "LOG_DIR", "/nonexistent-196"):
            r = self.boss().get("/api/logs/list")
        self.assertEqual((r.status_code, r.get_json()), (200, {"files": []}))

    def test_one_row_for_a_device_two_sensors_see(self):
        conn = state._get_conn()
        try:
            for host, first, last in (("s1", "2026-12-01T00:00:00", "2099-01-01T00:00:00"), ("s2", "2026-12-02T00:00:00", "2099-01-02T00:00:00")):
                conn.execute("INSERT INTO aegis_devices VALUES (?,'192.0.2.50','02:00:00:00:00:01',?,?)", (host, first, last))
            conn.commit()
        finally:
            conn.close()
        rows = [d for d in state_aegis.devices() if d["ip"] == "192.0.2.50"]
        self.assertEqual([(d["first_seen"], d["last_seen"]) for d in rows], [("2026-12-01T00:00:00", "2099-01-02T00:00:00")])


if __name__ == "__main__":
    unittest.main()
