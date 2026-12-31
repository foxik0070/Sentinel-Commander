"""Findings of the independent audit of release 202."""
import hashlib
import hmac
import json
import os
import signal
import sys
import threading
import time
import unittest
from datetime import datetime
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import (config, config_file, display, plugin_manager, snmp_trap, state, state_issues_lifecycle as life,  # noqa: E402
                      utils, watcher)
from sentinel.routes import actions as action_routes, chat as chat_routes, integrations  # noqa: E402
from tests.test_audit_server2 import H, Base  # noqa: E402

# the plugins the agent keeps CRITICAL as signs of an attack (checks/__init__.py, _ATTACK)
ATTACK = ("agent_security_suspicious_activity", "agent_self_integrity", "agent_self_tamper", "agent_security_web_roots",
          "agent_decoy_read", "agent_security_auth_ban", "agent_audit_log", "agent_log_integrity")


class TestAttackFindings(unittest.TestCase):
    def test_a_machine_cannot_close_a_critical_sign_of_an_attack(self):
        for plugin in ATTACK:
            with self.subTest(plugin), mock.patch.object(life, "issue_severity", return_value="critical"):
                self.assertEqual(utils.channel_for_plugin(plugin), "security")
                self.assertTrue(life.needs_human("AGENT|node1|" + plugin))

    def test_a_stopped_logging_service_may_end(self):
        with mock.patch.object(life, "issue_severity", return_value="medium"):
            self.assertFalse(life.needs_human("AGENT|node1|agent_log_integrity"))


class TestSecurityManager(unittest.TestCase):
    def test_wrong_codes_survive_a_restart(self):
        kept = {}
        with mock.patch.object(state, "get_setting", kept.get), mock.patch.object(state, "set_setting", kept.__setitem__):
            first = utils.SecurityManager()
            first.restore_bans()
            for _ in range(first.CODE_ATTEMPTS):
                first.register_wrong_code("alice")
            second = utils.SecurityManager()
            second.restore_bans()
            self.assertTrue(second.code_attempts_used_up("alice"))

    def test_two_requests_at_the_end_of_a_ban(self):
        class Raced(dict):
            def __getitem__(self, key):
                return self.pop(key)          # the other thread removes it right after this one has read it
        m = utils.SecurityManager()
        m.banned_ips = Raced({"192.0.2.9": 1.0})
        self.assertFalse(m.is_ip_banned("192.0.2.9"))


class TestDisplayMasking(unittest.TestCase):
    def test_addresses_in_other_shapes(self):
        for text in ("source:2001:db8:1:2:3:4:5:6", "node:2001:db8:1:2:3:4:5:6", "mac 0011.2233.4455", "host 10-0-0-5 down",
                     "ip-192-0-2-7", "ip:2001:db8::1"):
            out = display.clean(text)
            self.assertIn("…", out, text)
            for part in ("2001:db8", "2233", "10-0-0", "192-0-2"):
                self.assertNotIn(part, out, text)
        for text in ("12:30:00", "2026-12-31-05", "version 1-2-3", "node:12"):
            self.assertEqual(display.clean(text), text)


def _tlv(tag, value):
    return bytes([tag, len(value)]) + value


def _oid(text):
    parts = [int(x) for x in text.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for n in parts[2:]:
        chunk = [n & 0x7F]
        while n > 0x7F:
            n >>= 7
            chunk.append(0x80 | (n & 0x7F))
        out += bytes(reversed(chunk))
    return _tlv(0x06, bytes(out))


class TestSnmpV2c(unittest.TestCase):
    def test_the_kind_of_a_v2c_trap(self):
        varbinds = (_tlv(0x30, _oid("1.3.6.1.2.1.1.3.0") + _tlv(0x43, b"\x01"))
                    + _tlv(0x30, _oid("1.3.6.1.6.3.1.1.4.1.0") + _oid("1.3.6.1.6.3.1.1.5.3")))
        pdu = _tlv(0x02, b"\x07") + _tlv(0x02, b"\x00") + _tlv(0x02, b"\x00") + _tlv(0x30, varbinds)
        packet = _tlv(0x30, _tlv(0x02, b"\x01") + _tlv(0x04, b"public") + _tlv(0xA7, pdu))
        trap = snmp_trap._parse_trap(packet, "192.0.2.1")
        self.assertEqual(trap["enterprise_oid"], "1.3.6.1.6.3.1.1.5.3")
        self.assertEqual(len(trap["varbinds"]), 2)


class TestConfigFile(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "config.yaml")
        with open(self.path, "w") as f:
            f.write("a: 1\nkeep: " + "x" * 6000 + "\n")
        os.chmod(self.path, 0o640)
        for target, value in (("CONFIG_PATH", self.path), ("DATA_DIR", tempfile.mkdtemp())):
            p = mock.patch.object(config, target, value)
            p.start()
            self.addCleanup(p.stop)

    def content(self):
        with open(self.path) as f:
            return f.read()

    def test_changes_made_at_once_are_all_kept(self):
        threads = [threading.Thread(target=config_file.update, args=(lambda d, i=i: d.update({"k%d" % i: i}),))
                   for i in range(30)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        text = self.content()
        self.assertTrue(all("k%d: %d" % (i, i) in text for i in range(30)))
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o640)
        self.assertEqual(os.listdir(self.dir), ["config.yaml"])

    def _full_disk(self):
        import resource
        old = signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        limit = resource.getrlimit(resource.RLIMIT_FSIZE)
        resource.setrlimit(resource.RLIMIT_FSIZE, (4096, limit[1]))
        self.addCleanup(signal.signal, signal.SIGXFSZ, old)
        self.addCleanup(resource.setrlimit, resource.RLIMIT_FSIZE, limit)

    def test_a_full_disk_leaves_the_old_file(self):
        before = self.content()
        self._full_disk()
        with self.assertRaises(OSError):
            config_file.update(lambda d: d.update(a=2))
        self.assertEqual(self.content(), before)
        self.assertEqual(os.listdir(self.dir), ["config.yaml"])

    def test_a_directory_that_cannot_be_written(self):
        with mock.patch.object(config_file.tempfile, "mkstemp", side_effect=PermissionError):
            config_file.update(lambda d: d.update(a=2))
        self.assertIn("a: 2", self.content())
        with open(os.path.join(config.DATA_DIR, "config.yaml.before-change")) as f:
            self.assertIn("a: 1", f.read())


class TestConfigReload(unittest.TestCase):
    def test_a_change_within_the_interval_is_read_later(self):
        h = watcher.ConfigHandler()
        h.debounce_interval = 0.3
        h.last_reload_time["config.yaml"] = time.time()
        loaded = threading.Event()
        with mock.patch.object(config, "CONFIG_PATH", "/tmp/none/config.yaml"), \
                mock.patch.object(config, "load_config", side_effect=lambda: loaded.set() or "not read"), \
                mock.patch("sentinel.selfcheck.refresh"), mock.patch.object(watcher.time, "sleep"):
            h._handle("/tmp/none/config.yaml")
            h._handle("/tmp/none/config.yaml")
            self.assertFalse(loaded.is_set())
            self.assertTrue(loaded.wait(5))


class TestCustomPattern(unittest.TestCase):
    def test_nested_repetition_is_refused_and_not_run(self):
        self.assertFalse(state.add_custom_pattern("n", "p", "(a+)+$"))
        import re
        items = [({"id": 1, "plugin": "p", "name": "n"}, re.compile("(a+)+$"))]
        with mock.patch.object(plugin_manager, "_custom_patterns", return_value=items), \
                mock.patch("sentinel.api.report_problem") as report:
            plugin_manager._apply_custom_patterns("p", ["a" * 40 + "!"], "/var/log/x.log")
        report.assert_not_called()


class TestLoops(unittest.TestCase):
    def test_memory_is_the_current_one(self):
        before = utils.current_rss_mb()
        block = bytearray(200 * 1024 * 1024)
        block[::4096] = b"x" * len(block[::4096])
        high = utils.current_rss_mb()
        del block
        self.assertGreater(high - before, 150)
        self.assertLess(utils.current_rss_mb(), high - 100)

    def test_a_report_once_a_day_and_after_a_restart_too(self):
        from sentinel.chat_reports import ReportsMixin
        kept = {}
        now = datetime(2026, 12, 31, 8, 7)
        with mock.patch.object(state, "get_setting", kept.get), mock.patch.object(state, "set_setting", kept.__setitem__):
            self.assertTrue(ReportsMixin()._report_due("daily", now))
            self.assertFalse(ReportsMixin()._report_due("daily", now))
            self.assertTrue(ReportsMixin()._report_due("weekly", now))

    def test_a_wrong_timeout_does_not_stop_the_other_addresses(self):
        from sentinel.chat_reports import ReportsMixin
        entries = [{"name": "a", "url": "http://192.0.2.1/", "timeout_s": "5s"}, {"name": "b", "url": "http://192.0.2.2/"}]
        with mock.patch.object(config, "HEARTBEAT_URLS", entries, create=True), \
                mock.patch("urllib.request.urlopen") as urlopen, mock.patch.object(state, "resolve_problem"):
            urlopen.return_value.status = 200
            ReportsMixin()._check_heartbeat_urls()
        self.assertEqual(urlopen.call_count, 2)


class TestHttp2(unittest.TestCase):
    def test_hypercorn_serves_a_page_from_a_thread(self):
        try:
            import hypercorn.config
        except ImportError:
            self.skipTest("hypercorn is not installed")
        import socket
        import urllib.request
        from flask import Flask
        from sentinel.chat_service import ChatService
        app = Flask("h2")
        app.add_url_rule("/", view_func=lambda: "page")
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            port = free.getsockname()[1]
        hcfg = hypercorn.config.Config()
        hcfg.bind = ["127.0.0.1:%d" % port]
        service = ChatService.__new__(ChatService)
        service.app = app
        thread = threading.Thread(target=service._serve_http2, args=(hcfg,), daemon=True)
        thread.start()
        page = None
        for _ in range(50):
            try:
                page = urllib.request.urlopen("http://127.0.0.1:%d/" % port, timeout=2).read()
                break
            except OSError:
                time.sleep(0.1)
        self.assertEqual(page, b"page")


class TestRootStaysOut(unittest.TestCase):
    ISSUES = [{"key": "AGENT|secret-host|agent_security_root_monitor", "channel_type": "root", "host": "secret-host",
               "plugin_name": "agent_security_root_monitor", "status": "active"}]

    def test_daily_report(self):
        from sentinel.chat_reports import ReportsMixin
        sent = []
        service = ReportsMixin()
        service._send_notification = lambda *a, **k: sent.append(a[3])
        with mock.patch.object(state, "get_active_issues", return_value=self.ISSUES), \
                mock.patch.object(state, "get_all_agents", return_value=[]):
            service._send_daily_report()
        self.assertEqual(len(sent), 1)
        self.assertNotIn("secret-host", sent[0])
        self.assertNotIn("ROOT", sent[0])

    def test_joke_log(self):
        from sentinel.chat_digest import DigestMixin
        with mock.patch.object(state, "get_active_issues", return_value=self.ISSUES), \
                mock.patch.object(state, "_get_conn"):
            for _ in range(20):
                self.assertNotIn("secret-host", DigestMixin().pick_infra_joke(source="hourly"))


class TestRequests(Base):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.app.register_blueprint(action_routes.create_blueprint(cls.service))
        cls.app.register_blueprint(chat_routes.create_blueprint(cls.service))

    def admin(self):
        return self.client("boss", "superadmin")

    def test_a_number_that_is_not_one(self):
        for url, body in (("/api/agents/n1/maintenance", {"minutes": "x"}),
                          ("/api/agents/group/g/maintenance", {"minutes": "x"}),
                          ("/api/analyze/auto_clusters", {"window_min": "x"}),
                          ("/api/benchmark/run", {"iterations": "x"}), ("/api/benchmark/run", {"max_parallel": "x"}),
                          ("/api/queue/workers", {"workers": "x"}), ("/api/reports/capacity_plan", {"days": "x"}),
                          ("/api/agents/n1/maintenance", {"minutes": 10 ** 12}),
                          ("/api/chat", {"message": 5}), ("/api/chat/stream", {"message": 5})):
            r = self.admin().post(url, json=body, headers=H)
            self.assertEqual(r.status_code, 400, (url, body, r.get_data(as_text=True)[:200]))

    def test_a_closed_change_of_the_network_stays_closed(self):
        for plugin in ("agent_netconfig_firewall", "agent_netconfig_routes", "agent_netconfig_dns"):
            key = "AGENT|n1|" + plugin
            state.save_problem(key, {"status": "active", "channel_type": "agent", "host": "n1", "plugin_name": plugin,
                                     "last_line": "changed", "details": {"event_ids": ["a@1"]}})
            conn = state._get_conn()
            life.remember_closed_event(conn, key)
            conn.commit()
            conn.close()
            self.assertTrue(life.event_closed(key, "changed", ["a@1"]), plugin)
            self.assertFalse(life.event_closed(key, "changed again", ["a@1", "b@2"]), plugin)

    def test_a_changed_command_is_not_run(self):
        aid = state.create_pending_action("K|x", "n1", "n1", "systemctl restart b.service", "why")
        with mock.patch("sentinel.actions.run_ssh_command_real", return_value=(True, "done")) as run:
            r = self.admin().post("/api/v1/actions/%d/execute" % aid, json={"command": "systemctl restart a.service"},
                                  headers=H)
            self.assertEqual(r.status_code, 409)
            run.assert_not_called()
            r = self.admin().post("/api/v1/actions/%d/execute" % aid, json={"command": "systemctl restart b.service\n"},
                                  headers=H)
            self.assertEqual(r.status_code, 200, r.get_json())

    def test_a_debug_run_is_simulated_not_executed(self):
        aid = state.create_pending_action("K|sim", "n1", "n1", "uptime", "why")
        with mock.patch.dict(config.ARGS, {"DEBUG_MODE": True}), mock.patch("sentinel.utils.send_to_teams"), \
                mock.patch.object(state, "check_command_allowed", return_value=True):
            r = self.admin().post("/api/v1/actions/%d/execute" % aid, headers=H)
            self.assertEqual((r.status_code, r.get_json()["simulated"]), (200, True), r.get_json())
            self.admin().post("/api/ssh/execute", json={"host": "n1", "command": "uptime"}, headers=H)
        self.assertEqual(state.get_action(aid)["status"], "simulated")
        self.assertIn("simulated", [e["event"] for e in state.get_action_audit(aid)])
        self.assertFalse(state.delete_action(aid))
        rows = [x for x in state.get_ssh_execute_log() if x["hostname"] == "n1"]
        self.assertTrue(rows and all(x["simulated"] for x in rows), rows)

    def signed(self, body, nonce="nonce-0001", ts=None, secret="hook~token"):
        ts = str(int(ts or time.time()))
        sig = hmac.new(secret.encode(), ("%s.%s." % (ts, nonce)).encode() + body, hashlib.sha256).hexdigest()
        return {"X-Webhook-Timestamp": ts, "X-Webhook-Nonce": nonce, "X-Webhook-Signature": "sha256=" + sig}

    def test_signed_webhooks_only_when_asked_for(self):
        def check(headers, body=b"{}"):
            with self.app.test_request_context("/api/inbound/webhook", method="POST", data=body, headers=headers):
                return integrations._verify_webhook_auth()
        token = {"Authorization": "Bearer hook~token"}
        with mock.patch.object(config, "INBOUND_WEBHOOK_TOKEN", "hook~token"):
            self.assertTrue(check(token))                                   # off by default: as before
            with mock.patch.object(config, "INBOUND_WEBHOOK_REQUIRE_SIGNED", True):
                self.assertFalse(check(token))
                good = self.signed(b"{}")
                self.assertTrue(check(good))
                self.assertFalse(check(good), "sent again")
                self.assertFalse(check(self.signed(b"{}", "nonce-0002", time.time() - 400)), "old")
                self.assertFalse(check(self.signed(b"{}", "nonce-0003"), b'{"a": 1}'), "another body")
                self.assertFalse(check(self.signed(b"{}", "nonce-0004", secret="x")), "another key")

    def test_every_entry_of_a_detector_is_switched_off(self):
        import tempfile
        path = os.path.join(tempfile.mkdtemp(), "config.yaml")
        dets = [{"plugin": "p", "match_pattern": "a*.log"}, {"plugin": "p", "match_pattern": "b*.log"}]
        with open(path, "w") as f:
            json.dump({"detectors": dets}, f)
        live = [dict(d) for d in dets]
        with mock.patch.object(config, "CONFIG_PATH", path), mock.patch.object(config, "DETECTORS", live):
            r = self.admin().post("/api/plugins/toggle", json={"plugin": "p", "enabled": False}, headers=H)
            self.assertEqual(r.status_code, 200)
            with open(path) as f:
                self.assertEqual(f.read().count("enabled: false"), 2)
        self.assertEqual([d["enabled"] for d in live], [False, False])

    def test_the_self_check_header_hides_only_a_local_request(self):
        from sentinel import auth
        for address, listed in (("192.0.2.7", True), ("127.0.0.1", False)):
            with auth.global_active_clients_lock:
                auth.global_active_clients.clear()
            self.admin().get("/api/issues/meta", headers={"X-Sentinel-Self-Check": "1"},
                             environ_base={"REMOTE_ADDR": address})
            self.assertEqual(bool(auth.global_active_clients), listed, address)

    def test_a_refused_ssh_key_does_not_stay(self):
        import tempfile
        path = os.path.join(tempfile.mkdtemp(), "id_test")
        with mock.patch.object(config, "SSH_KEY_PATH", path, create=True):
            r = self.admin().post("/api/system/ssh-key", json={"pem": "-----BEGIN nonsense~"}, headers=H)
        self.assertEqual(r.status_code, 400)
        self.assertFalse(os.path.exists(path))

    def test_the_stream_ends_after_its_limit(self):
        from sentinel import actions
        with mock.patch("sentinel.ssh_utils.build_ssh_cmd", return_value=["sh", "-c", "sleep 30"]), \
                mock.patch.object(state, "check_command_allowed", return_value=True), \
                mock.patch.object(actions, "LONG_TIMEOUT", 1):
            started = time.time()
            r = self.admin().post("/api/ssh/stream", json={"host": "n1", "command": "uptime"}, headers=H)
            self.assertIn('"done": true', r.get_data(as_text=True))
        self.assertLess(time.time() - started, 10)


if __name__ == "__main__":
    unittest.main()
