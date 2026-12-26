"""ROOT data in actions and statistics, comments, search, sockets after sign-out, syslog/SNMP limits, CSV built in the browser."""
import base64
import glob
import os
import re
import shutil
import subprocess
import unittest

from sentinel import receiver_guard, state
from sentinel.routes import actions as action_routes
from tests.test_audit_server2 import _ROOT, Base, H, MARK


class TestMore(Base):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.app.register_blueprint(action_routes.create_blueprint(cls.app.sentinel_service))

    def setUp(self):
        super().setUp()
        state.save_problem("ROOT|h1|x", {"status": "active", "channel_type": "root", "host": "h1",
                                         "plugin_name": "rootplug", "last_line": MARK + " secret"})
        state.save_problem("AGENT|h1|disk", {"status": "active", "channel_type": "agent", "host": "h1",
                                             "plugin_name": "diskplug", "last_line": "disk full"})

    def test_actions_of_root_findings_are_hidden_from_a_viewer(self):
        aid = state.create_pending_action("ROOT|h1|x", "c", "h1", "echo " + MARK, "why " + MARK)
        self.assertTrue(aid)
        viewer, admin = self.client("v", "viewer"), self.client("a", "admin")
        for url in ("/api/v1/actions?status=all&mode=all", "/api/actions/audit_log", "/api/v1/actions/%d/audit" % aid):
            self.assertNotIn(MARK, viewer.get(url).get_data(as_text=True), url)
        self.assertIn(MARK, admin.get("/api/v1/actions?status=all&mode=all").get_data(as_text=True))

    def test_root_detector_is_not_counted_for_a_viewer(self):
        viewer, admin = self.client("v", "viewer"), self.client("a", "admin")
        for url in ("/api/dashboard", "/api/plugins/stats", "/api/plugins/graph", "/api/reports/plugin_efficiency"):
            r = viewer.get(url)
            self.assertEqual(r.status_code, 200, url)
            self.assertNotIn("rootplug", r.get_data(as_text=True), url)
            self.assertIn("rootplug", admin.get(url).get_data(as_text=True), url)

    def test_search_finds_issues_and_hides_root(self):
        viewer, admin = self.client("v", "viewer"), self.client("a", "admin")
        self.assertIn("disk full", viewer.get("/api/search?q=disk").get_data(as_text=True))
        self.assertIn(MARK, admin.get("/api/search?q=secret").get_data(as_text=True))
        self.assertEqual(viewer.get("/api/search?q=secret").get_json()["results"], [])

    def test_a_viewer_cannot_comment(self):
        key = base64.b64encode(b"AGENT|h1|disk").decode()
        url = "/api/issues/%s/comments" % key
        self.assertEqual(self.client("v", "viewer").post(url, json={"text": "x"}, headers=H).status_code, 403)
        self.assertEqual(self.client("a", "admin").post(url, json={"text": "x"}, headers=H).status_code, 200)

    def test_signing_out_closes_the_live_connection(self):
        sio = self.app.sentinel_service.socketio
        c, other = self.client("boss", "superadmin"), self.client("two", "admin")
        live = sio.test_client(self.app, flask_test_client=c)
        stays = sio.test_client(self.app, flask_test_client=other)
        self.assertTrue(live.is_connected() and stays.is_connected())
        c.get("/logout")
        self.assertFalse(live.is_connected())
        self.assertTrue(stays.is_connected())


class TestReceiverGuard(unittest.TestCase):
    def test_no_setting_lets_every_existing_sender_in(self):
        g = receiver_guard.Guard({})
        self.assertTrue(all(g.allow("192.0.2.7") for _ in range(500)))

    def test_allowed_sources_and_rate(self):
        g = receiver_guard.Guard({"allowed_sources": ["192.0.2.0/24"], "rate_limit_per_minute": 3})
        self.assertFalse(g.allow("198.51.100.1", now=0))
        self.assertEqual([g.allow("192.0.2.7", now=1) for _ in range(5)], [True, True, True, False, False])
        self.assertTrue(g.allow("192.0.2.8", now=1))
        self.assertTrue(g.allow("192.0.2.7", now=62))

    def test_a_broken_allow_list_does_not_open_the_door(self):
        self.assertFalse(receiver_guard.Guard({"allowed_sources": ["not-a-network"]}).allow("192.0.2.7"))


class TestBrowserCsv(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_cells_do_not_start_a_formula(self):
        src = open(os.path.join(_ROOT, "sentinel", "static", "script-base.js"), encoding="utf-8").read()
        fn = re.search(r"^function _csvSafe\(.*?^}", src, re.M | re.S).group(0)
        js = fn + ';console.log(JSON.stringify(["=1+1","@x","-2.5","+4","-cmd","ok",null,7].map(_csvSafe)))'
        out = subprocess.check_output(["node", "-e", js], universal_newlines=True).strip()
        self.assertEqual(out, '["\'=1+1","\'@x","-2.5","+4","\'-cmd","ok",null,7]')

    def test_every_browser_csv_uses_it(self):
        for path in glob.glob(os.path.join(_ROOT, "sentinel", "static", "script*.js")):
            if path.endswith(".min.js"):
                continue
            src = open(path, encoding="utf-8").read()
            for m in re.finditer(r"""replace\(/"/g, *'""'\)""", src):
                line = src[src.rfind("\n", 0, m.start()) - 200:m.start()]
                self.assertIn("_csv", line, "%s: a CSV cell without _csvSafe" % os.path.basename(path))

    def test_tag_cloud_handler_closes_the_panel(self):
        src = open(os.path.join(_ROOT, "sentinel", "static", "script-agents.js"), encoding="utf-8").read()
        self.assertNotIn(");panel.remove();", src)
