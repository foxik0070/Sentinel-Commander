"""Escaping in exports and inline handlers, ROOT visibility, who may start SSH or autonomy, sessions and reporters."""
import base64
import glob
import os
import re
import sys
import time
import unittest
from html.parser import HTMLParser
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from flask import g  # noqa: E402
from sentinel import actions, auth, background, config, ssh_utils, state, utils  # noqa: E402
from sentinel.routes import export as export_routes, issues_analytics, overwatch as ow_routes  # noqa: E402
from sentinel.routes import main as main_routes  # noqa: E402,F401
from tests.test_routes import _create_test_app  # noqa: E402

HOSTILE = "x');alert(1)//"
MARK = "ROOTMARK9"


class _Handlers(HTMLParser):
    """The JavaScript a browser would run for every on* attribute (entities decoded)."""

    def __init__(self):
        super().__init__()
        self.code = []

    def handle_starttag(self, tag, attrs):
        self.code += [v for k, v in attrs if k.startswith("on") and v]


def _leaking_handlers(html_text):
    p = _Handlers()
    p.feed(html_text)
    # what is left once complete double-quoted JS strings are removed is code
    return [c for c in p.code if "alert(" in re.sub(r'"(?:\\.|[^"\\])*"', '""', c)]


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig_db = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.service = cls.app.sentinel_service
        cls.app.register_blueprint(export_routes.create_blueprint(cls.service))
        cls.app.register_blueprint(ow_routes.create_blueprint(None))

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

    def client(self, user, role):
        c = self.app.test_client()
        su = "s-%s-%s" % (user, time.time())
        state.session_register(su, user, role, "127.0.0.1", "ua")
        with c.session_transaction() as s:
            s.update(user=user, role=role, _suuid=su, _born=time.time(), csrf_token="T")
        return c


H = {"X-CSRF-Token": "T"}


class TestEscaping(Base):
    def test_export_filter_line_is_escaped(self):
        r = self.client("boss", "superadmin").get("/api/export/incidents.html?host=<img src=x onerror=alert(1)>"
                                                  "&channels=<b>&plugins=<i>&statuses=<u>")
        page = r.get_data(as_text=True)
        for raw in ("<img src=x", "<B>", "<i>", "<u>"):
            self.assertNotIn(raw, page)

    def test_issue_cards_keep_hostile_names_inside_js_strings(self):
        issue = {"key": "AGENT|n|p", "host": HOSTILE, "plugin_name": HOSTILE, "channel_type": HOSTILE,
                 "last_line": "m", "status": "active", "last_seen": "2026-01-01T00:00:00"}
        with self.app.test_request_context():
            g.user_role, g.username, g.root_scope, g.access = "admin", "a", False, None
            card = self.service._render_issue_card(issue, "admin")
        self.assertIn("openRunbookModal(", card)
        self.assertEqual(_leaking_handlers(card), [])

    def test_issues_modal_keeps_hostile_names_inside_js_strings(self):
        state.save_problem("AGENT|h9|disk", {"status": "active", "channel_type": "agent", "host": HOSTILE,
                                             "plugin_name": "disk", "last_line": "m"})
        key = base64.b64encode(b"AGENT|h9|disk").decode()
        admin = self.client("boss", "superadmin")
        admin.post("/api/issues/%s/tags" % key, json={"tag": HOSTILE}, headers=H)
        r = admin.get("/api/issues/render?channel=agent")
        body = r.get_json() or {}
        page = body.get("html") or r.get_data(as_text=True)
        self.assertEqual(_leaking_handlers(page), [])
        state.delete_problem("AGENT|h9|disk")

    def test_scripts_do_not_put_escaped_text_into_quoted_handler_arguments(self):
        bad = []
        for path in glob.glob(os.path.join(_ROOT, "sentinel", "static", "script*.js")):
            if ".min." in path:
                continue
            with open(path, encoding="utf-8") as f:
                for n, line in enumerate(f, 1):
                    if re.search(r"""\bon[a-z]+="[^"]*'\$\{_escape\(""", line):
                        bad.append("%s:%d" % (os.path.basename(path), n))
        self.assertEqual(bad, [])

    def test_only_unit_names_are_taken_from_a_message(self):
        names = actions._extract_service_names(
            "k", {"last_line": "Failed units detected: x');alert(3)//.service, nginx.service, a@1.service"})
        self.assertEqual(names, ["nginx.service", "a@1.service"])

    def test_csv_cells_do_not_start_a_formula(self):
        state.save_problem("AGENT|h8|disk", {"status": "active", "channel_type": "agent", "host": "h8",
                                             "plugin_name": "disk", "last_line": '=HYPERLINK("x")'})
        text = self.client("boss", "superadmin").get("/api/export/incidents.csv").get_data(as_text=True)
        self.assertIn("'=HYPERLINK", text)
        state.delete_problem("AGENT|h8|disk")


class TestRootVisibility(Base):
    KEY = "AGENT|h1|agent_security_root_monitor"

    def setUp(self):
        super().setUp()
        state.save_problem(self.KEY, {"status": "active", "channel_type": "root", "host": "h1",
                                      "plugin_name": "agent_security_root_monitor", "last_line": MARK + " root login"})
        state.save_problem("AGENT|h1|disk", {"status": "active", "channel_type": "agent", "host": "h1",
                                             "plugin_name": "disk", "last_line": "PLAINMARK disk full"})

    def _get(self, client, url):
        return client.get(url).get_data(as_text=True)

    def _urls(self):
        kb = base64.b64encode(self.KEY.encode()).decode()
        return ["/api/export/incidents.csv", "/api/export/incidents.md", "/api/export/incidents.html",
                "/api/issues/triage", "/api/issues/history", "/api/digest/changes", "/api/dashboard",
                "/api/agents/h1/issues", "/api/issues/%s/markdown" % kb, "/api/issues/%s/postmortem" % kb,
                "/api/issues/%s/incident_timeline" % kb]

    def test_viewer_does_not_read_root_findings(self):
        viewer = self.client("eve", "viewer")
        self.assertEqual([u for u in self._urls() if MARK in self._get(viewer, u)], [])

    def test_viewer_still_reads_the_other_findings(self):
        self.assertIn("PLAINMARK", self._get(self.client("eve", "viewer"), "/api/export/incidents.csv"))

    def test_admin_reads_root_findings(self):
        self.assertIn(MARK, self._get(self.client("boss", "superadmin"), "/api/export/incidents.csv"))

    def test_outside_a_request_nothing_is_hidden(self):
        self.assertTrue(any(i["key"] == self.KEY for i in state.get_active_issues()))


class TestWhoStartsCommands(Base):
    def test_viewer_does_not_start_ssh(self):
        issues_analytics_ran = mock.Mock(return_value=(True, "STDOUT: x"))
        with mock.patch.object(actions, "run_ssh_command_real", issues_analytics_ran):
            viewer = self.client("eve", "viewer")
            self.assertEqual(viewer.get("/api/analytics/dependencies?hosts=10.9.9.9").status_code, 200)
            viewer.get("/api/hosts/h1/blast_radius?hosts=10.9.9.9")
            self.assertEqual(issues_analytics_ran.call_count, 0)
            state.register_new_agent("polled01", "d" * 64)
            self.client("boss", "superadmin").get("/api/analytics/dependencies?hosts=10.9.9.9")
            self.assertEqual(issues_analytics_ran.call_count, 0)          # not a registered machine
            self.client("boss", "superadmin").get("/api/analytics/dependencies?hosts=polled01")
            self.assertGreater(issues_analytics_ran.call_count, 0)

    def test_ssh_target_must_be_a_host_name_or_address(self):
        for bad in ("x@attacker.example", "-oProxyCommand=x", "a b", ""):
            with self.assertRaises(ValueError):
                ssh_utils.build_ssh_cmd(bad, "true")
        for good in ("h1", "web-01.example.org", "192.0.2.7", "2001:db8::1", "node_2"):
            self.assertIn("true", ssh_utils.build_ssh_cmd(good, "true"))

    def _submitted(self, call):
        with mock.patch.object(config, "AUTONOMY_ENABLED", True, create=True), \
                mock.patch.object(background, "submit") as submit, \
                mock.patch("sentinel.autonomy.schedule_update") as update:
            call()
        return ([c.args[0] for c in submit.call_args_list if c.args[0] == "remediate"], update.call_count)

    def test_finding_from_outside_starts_nothing(self):
        for key, plugin in (("INBOUND|h1|services_detector", "services_detector"),
                            ("INBOUND|h1|agent_security_vulnerability_scan", "agent_security_vulnerability_scan"),
                            ("AGENT|h1|services_detector", "services_detector")):
            data = {"status": "active", "host": "h1", "plugin_name": plugin, "last_line": "Failed units detected: a.service"}
            self.assertEqual(self._submitted(lambda: state.save_problem(key, data)), ([], 0), key)

    def test_own_detector_and_agent_updates_still_start(self):
        from sentinel import api
        data = {"status": "active", "host": "h1", "plugin_name": "services_detector",
                "last_line": "Failed units detected: a.service", "channel_type": "infra"}
        self.assertEqual(self._submitted(lambda: api.report_problem("SERVICE_FAILED|h1|a.service", data))[0], ["remediate"])
        scan = {"status": "active", "host": "h2", "plugin_name": "agent_security_vulnerability_scan", "last_line": "m"}
        self.assertEqual(self._submitted(lambda: state.save_problem("AGENT|h2|agent_security_vulnerability_scan", scan))[1], 1)


class TestOverwatchReporters(Base):
    def _report(self, host, token):
        return self.app.test_client().post("/api/overwatch/ingest", headers={"X-Overwatch-Token": token},
                                           json={"host": host, "cluster": "c1", "nalezy": [], "oblasti": ["disk"]})

    def test_an_ordinary_agent_cannot_report_as_overwatch(self):
        state.register_new_agent("web01", "a" * 64)
        self.assertEqual(self._report("web01", "a" * 64).status_code, 403)

    def test_a_reporter_can(self):
        state.register_new_agent("mgmt01", "b" * 64, category="overwatch")
        self.assertEqual(self._report("mgmt01", "b" * 64).status_code, 200)

    def test_a_running_agent_cannot_turn_itself_into_a_reporter(self):
        state.register_new_agent("web02", "c" * 64)
        client = self.app.test_client()
        for kind in (None, "overwatch"):
            body = {"hostname": "web02", "events": [], "agent_version": "1", **({"kind": kind} if kind else {})}
            client.post("/api/v1/ingest", headers={"X-Agent-Token": "c" * 64}, json=body)
        self.assertEqual(self._report("web02", "c" * 64).status_code, 403)


class TestSessions(Base):
    def test_removing_a_role_ends_the_sessions(self):
        boss, other = self.client("boss", "superadmin"), self.client("temp", "superadmin")
        self.assertEqual(other.get("/api/local_users").status_code, 200)
        self.assertEqual(boss.delete("/api/users/roles/temp", headers=H).status_code, 200)
        self.assertNotEqual(other.get("/api/local_users").status_code, 200)

    def test_changing_a_role_ends_the_sessions(self):
        boss, other = self.client("boss", "superadmin"), self.client("temp2", "superadmin")
        boss.post("/api/users/roles", json={"username": "temp2", "role": "viewer"}, headers=H)
        self.assertNotEqual(other.get("/api/local_users").status_code, 200)

    def test_2fa_setup_does_not_switch_off_an_enabled_factor(self):
        conn = state._get_conn()
        conn.execute("INSERT OR REPLACE INTO user_totp (username, totp_secret, enabled) VALUES ('tina', 'S', 1)")
        conn.commit()
        conn.close()
        r = self.client("tina", "admin").post("/api/2fa/setup", headers=H)
        self.assertEqual(r.status_code, 409)
        self.assertTrue(state.totp_get("tina")["enabled"])

    def _private(self, room):
        c = self.client("eve", "viewer")
        sock = self.service.socketio.test_client(self.app, flask_test_client=c,
                                                 headers={"Host": "localhost"})
        sock.emit("join_private", {"room_id": room})
        sock.get_received()
        self.service.socketio.emit("direct_probe", {"x": 1}, to=room)
        got = [m["name"] for m in sock.get_received()]
        sock.disconnect()
        return "direct_probe" in got

    def test_private_room_of_someone_else_is_refused(self):
        auth.global_active_clients["MOB_9_9"] = {"user": "boss (Mobil)", "ip": "192.0.2.50", "last_seen": time.time()}
        auth.global_active_clients["MOB_8_8"] = {"user": "eve (Mobil)", "ip": "192.0.2.51", "last_seen": time.time()}
        self.assertFalse(self._private("MOB_9_9"))
        self.assertFalse(self._private("192.0.2.77"))
        self.assertTrue(self._private("MOB_8_8"))
        self.assertTrue(self._private("127.0.0.1"))


class TestRtInput(Base):
    def test_ticket_number_and_text_cannot_add_fields(self):
        from sentinel.routes import rt
        sent = {}

        def fake(req, **kw):
            sent["url"], sent["data"] = req.full_url, req.data.decode()
            return mock.Mock(read=lambda: b"RT/4 200 Ok")
        cfg = {"url": "https://rt.example.org", "user": "u", "pass": "p"}
        with mock.patch("urllib.request.urlopen", fake), mock.patch.object(rt, "rt_ssl_context", return_value=None):
            self.assertFalse(rt._rt_comment_direct(cfg, "1/../../ticket/999", "hi"))
            self.assertEqual(sent, {})
            self.assertTrue(rt._rt_comment_direct(cfg, "12", "hi\nAction: correspond\nCc: a@example.org"))
        import urllib.parse
        content = urllib.parse.parse_qs(sent["data"])["content"][0]
        self.assertNotIn("\nAction: correspond", content)
        self.assertNotIn("\nCc:", content)


if __name__ == "__main__":
    unittest.main()


def test_decoy_finding_keeps_who_read_the_file_in_both_languages():
    from sentinel import finding_text
    raw = ("The decoy file /root/.recovery-api.conf was read on 2026-12-23 19:15. It serves no purpose and only root can "
           "open it: check who was there (a backup or an antivirus scan reading it needs an exception or "
           "checks.decoy.enabled: false).")
    for lang in ("cs", "en"):
        assert "uid=root pid=42 comm=grep" in finding_text.text(raw + " Audit log: uid=root pid=42 comm=grep.", lang)
        assert "auditd" in finding_text.text(
            raw + " Who read it is unknown: no audit watch on this host (auditd is missing, stopped or locked).", lang)
