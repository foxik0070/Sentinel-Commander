"""Audit 2026-12-23: stored XSS from agent data, forged client address, LAN brute force, findings a monitored
machine closes itself, repeated action execution, unverified LDAPS."""
import os
import ssl
import threading
import unittest
from unittest import mock

from sentinel import auth, config, ldap_tls, state
from sentinel.routes.agents import _numbers_only


class NumbersTest(unittest.TestCase):
    def test_markup_in_a_counter_never_survives_ingest(self):
        events = [{"records": [{"ip": "x", "count": "<img src=x onerror=a()>"}]},
                  {"details": {"records": [{"count": "7"}]}}]
        _numbers_only(events)
        self.assertEqual(events[0]["records"][0]["count"], 1)
        self.assertEqual(events[1]["details"]["records"][0]["count"], 7)

    def test_card_renders_a_number(self):
        import inspect
        from sentinel.routes import issues_render
        self.assertNotIn("×{r.get('count',1)}", inspect.getsource(issues_render))


class ClientAddressTest(unittest.TestCase):
    def _ip(self, remote, headers):
        from flask import Flask
        app = Flask(__name__)
        with app.test_request_context(headers=headers, environ_base={"REMOTE_ADDR": remote}), \
                mock.patch.object(config, "TRUSTED_PROXIES", ["127.0.0.1"], create=True):
            return auth.get_real_ip()

    def test_forged_left_entries_and_header_are_ignored(self):
        h = {"X-Forwarded-For": "127.0.0.1, 203.0.113.9", "X-Real-IP": "192.168.0.1"}
        self.assertEqual(self._ip("127.0.0.1", h), "0.0.0.0")   # the headers disagree: neither is believed
        self.assertEqual(self._ip("127.0.0.1", {"X-Forwarded-For": "127.0.0.1, 203.0.113.9"}), "203.0.113.9")

    def test_real_ip_alone_and_untrusted_peer(self):
        self.assertEqual(self._ip("127.0.0.1", {"X-Real-IP": "203.0.113.5"}), "203.0.113.5")
        self.assertEqual(self._ip("198.51.100.1", {"X-Forwarded-For": "127.0.0.1"}), "198.51.100.1")

    def test_a_proxy_setting_only_real_ip_cannot_be_escaped(self):
        h = {"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "203.0.113.9"}
        self.assertEqual(self._ip("127.0.0.1", h), "203.0.113.9")

    def test_localhost_only_without_forwarding_headers(self):
        self.assertEqual(self._ip("127.0.0.1", {}), "127.0.0.1")
        self.assertEqual(self._ip("127.0.0.1", {"X-Forwarded-For": "127.0.0.1"}), "0.0.0.0")
        self.assertEqual(self._ip("127.0.0.1", {"X-Real-IP": "::1"}), "0.0.0.0")

    def test_private_networks_are_not_exempt_from_the_ban(self):
        import inspect
        self.assertNotIn("startswith('192.168.')", inspect.getsource(auth))


class HumanOnlyTest(unittest.TestCase):
    def setUp(self):
        self.host = "node-%d.example.org" % id(self)
        self.key = "AGENT|%s|agent_security_auditd_monitor" % self.host
        state.save_problem(self.key, {"status": "active", "channel_type": "security", "host": self.host,
                                      "plugin_name": "agent_security_auditd_monitor", "last_line": "x"})
        state.set_issue_severity(self.key, "critical")

    def tearDown(self):
        state.delete_problem(self.key)

    def test_silence_does_not_close_a_critical_finding(self):
        for _ in range(8):
            self.assertEqual(state.reconcile_agent_issues(self.host, set()), [])
        self.assertIsNotNone(state.get_problem(self.key))

    def test_ordinary_finding_still_resolves(self):
        key = "AGENT|%s|agent_disk_usage" % self.host
        state.save_problem(key, {"status": "active", "channel_type": "agent", "host": self.host,
                                 "plugin_name": "agent_disk_usage", "last_line": "x"})
        done = []
        for _ in range(4):
            done += state.reconcile_agent_issues(self.host, set())
        self.assertEqual(done, [key])


class IngestSeverityTest(unittest.TestCase):
    """Most attack signals arrive as status CRITICAL with no severity field."""
    PLUGIN = "agent_security_log_integrity"

    @classmethod
    def setUpClass(cls):
        from tests.test_routes import _create_test_app
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        os.unlink(cls._tmp)

    def _flow(self, host, bulk):
        token = "c" * 64
        state.register_new_agent(host, token)
        key = "AGENT|%s|%s" % (host, self.PLUGIN)
        for status in ("CRITICAL", "OK"):
            event = {"plugin": self.PLUGIN, "status": status, "message": "audit log truncated"}
            with mock.patch("sentinel.notifier.notify"):
                if bulk:
                    r = self.client.post("/api/v1/ingest/bulk", json={"alerts": [
                        {"hostname": host, "token": token, "events": [event]}]})
                else:
                    r = self.client.post("/api/v1/agent/ingest", json={"hostname": host, "events": [event]},
                                         headers={"Authorization": "Bearer " + token})
            self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(state.issue_severity(key), "critical")
        return key

    def test_ok_after_critical_keeps_the_finding(self):
        for host, bulk in (("sev-single", False), ("sev-bulk", True)):
            key = self._flow(host, bulk)
            self.assertIsNotNone(state.get_problem(key), host)

    def test_no_clock_closes_it(self):
        key = self._flow("sev-clock", False)
        with state.db_lock:
            conn = state._get_conn()
            conn.execute("UPDATE problems SET last_seen='2000-01-01T00:00:00+00:00' WHERE key=?", (key,))
            conn.execute("UPDATE agents SET status='ONLINE'")
            conn.commit()
            conn.close()
        state.resolve_stale_problems()
        state.auto_resolve_old_problems()                                        # "agent_silent"
        with mock.patch.object(config, "ISSUE_EXPIRY_DAYS", {"security": 1}, create=True):
            state.auto_resolve_old_problems()                                    # per channel expiry
        self.assertIsNotNone(state.get_problem(key))


class ClaimTest(unittest.TestCase):
    def test_reject_and_expiry_leave_a_running_or_finished_action_alone(self):
        for status in ("executing", "executed"):
            aid = self._action(status)
            self.assertFalse(state.close_action(aid, "rejected", "Rejected", "a"))
            self.assertFalse(state.close_action(aid, "expired", "Timeout", "System"))
            self.assertEqual(state.get_action(aid)["status"], status)
        self.assertTrue(state.close_action(self._action("pending"), "rejected", "Rejected", "a"))

    def _action(self, status):
        with state.db_lock:
            conn = state._get_conn()
            aid = conn.execute("INSERT INTO actions (problem_key, cluster, command, status) VALUES ('k','c','uptime',?)",
                               (status,)).lastrowid
            conn.commit()
            conn.close()
        return aid

    def test_one_winner_and_never_a_closed_proposal(self):
        aid = self._action("pending")
        got = []
        threads = [threading.Thread(target=lambda: got.append(state.claim_action(aid, "a"))) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(got.count(True), 1)
        for status in ("rejected", "executed", "expired", "resolved_auto"):
            self.assertFalse(state.claim_action(self._action(status), "a"), status)


class LdapTlsTest(unittest.TestCase):
    def test_tls_is_verified_by_default(self):
        srv = ldap_tls.server("ldaps://ldap.example.org", 636, True)
        self.assertEqual(srv.tls.validate, ssl.CERT_REQUIRED)
        self.assertEqual(ldap_tls.server("ldap.example.org", 636, True, verify=False).tls.validate, ssl.CERT_NONE)
        self.assertIsNone(ldap_tls.server("ldap.example.org", 389, False).tls)

    def test_certificate_for_an_address_is_matched(self):
        import ldap3.core.tls as t
        cert = {"subjectAltName": (("DNS", "ldap.example.org"), ("IP Address", "192.0.2.7"))}
        t.match_hostname(cert, "192.0.2.7")
        with self.assertRaises(t.CertificateError):
            t.match_hostname(cert, "192.0.2.8")


if __name__ == "__main__":
    unittest.main()
