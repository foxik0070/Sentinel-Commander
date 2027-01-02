"""S-027..S-029 and S-076..S-094: windows loaded when opened, one source of colours, what a finding and an empty window
say, the put-off overview, bulk actions, the checklist of the first start."""
import base64
import pathlib
import re
import subprocess
import shutil
import unittest
from unittest import mock

from sentinel import config, state, vulndb
from tests.test_routes import _create_test_app

ROOT = pathlib.Path(__file__).resolve().parent.parent / "sentinel"


def _read(*parts):
    return ROOT.joinpath(*parts).read_text(encoding="utf-8")


def _b64(key):
    return base64.urlsafe_b64encode(key.encode()).decode()


class TestPage(unittest.TestCase):
    def test_rare_windows_are_not_part_of_the_page(self):
        html, base = _read("templates", "index.html"), _read("static", "script-base.js")
        groups = re.findall(r"\{files: \[(.*?)\], names: \[(.*?)\]\}", base)
        self.assertEqual(len(groups), 4)
        lazy = {}
        for files, names in groups:
            files = re.findall(r"'(\w+)'", files)
            source = "".join(_read("static", "script-%s.js" % f) for f in files)
            for name in re.findall(r"'(\w+)'", names):
                self.assertRegex(source, r"(?m)^(async )?function %s\(" % name)
            for f in files:
                lazy[f] = re.findall(r"'(\w+)'", names)
                self.assertNotIn("script-%s.min.js" % f, html)
        # anything else of these scripts that the page or another script calls would be missing until they are loaded
        outside = html + "".join(p.read_text(encoding="utf-8") for p in ROOT.glob("static/script-*.js")
                                 if p.stem[7:] not in lazy and not p.name.endswith(".min.js") and p.stem != "script-base")
        stand_ins = {n for names in lazy.values() for n in names}
        for f in lazy:
            for name in re.findall(r"(?m)^(?:async )?function (\w+)", _read("static", "script-%s.js" % f)):
                if name not in stand_ins:
                    self.assertNotRegex(outside, r"(?<![\w.])%s\(" % name)

    def test_the_first_report_is_not_the_registration(self):
        if not shutil.which("node"):
            self.skipTest("node is not installed")
        r = subprocess.run(["node", str(pathlib.Path(__file__).with_name("first_report.js"))], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_highlighting_is_loaded_only_for_code(self):
        self.assertNotIn("vendor/highlight", _read("templates", "index.html"))
        self.assertIn("highlight-11.9.0.js", _read("static", "script-core.js"))

    def test_one_source_of_colours(self):
        for page in (("templates", "index.html"), ("templates", "login.html"), ("static", "sw.js")):
            self.assertIn("tokens", _read(*page).lower(), page)
        self.assertNotRegex(_read("static", "sw.js"), r"#[0-9a-fA-F]{3,6}\b")
        self.assertNotIn("--bg: #0f0f0f", _read("static", "style.css"))


class TestRoutes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._db = state.DB_FILE
        cls.app, _ = _create_test_app()
        cls.vdb = mock.patch.object(vulndb, "path", return_value=state.DB_FILE + ".vulns")
        cls.vdb.start()

    @classmethod
    def tearDownClass(cls):
        cls.vdb.stop()
        state.DB_FILE = cls._db

    def setUp(self):
        self.key = "AGENT|p2host|disk|%s" % self.id()
        state.save_problem(self.key, {"status": "active", "channel_type": "agent", "host": "p2host",
                                      "plugin_name": "disk", "last_line": "disk nearly full"})
        self.client = self.app.test_client()
        self.auth = {"X-API-Key": config.CLIENT_API_KEY}
        if not config.CLIENT_API_KEY:
            patch = mock.patch.object(config, "CLIENT_API_KEY", "p2~client~key")
            patch.start()
            self.addCleanup(patch.stop)
            self.auth = {"X-API-Key": "p2~client~key"}

    def get(self, url):
        r = self.client.get(url, headers=self.auth)
        self.assertEqual(r.status_code, 200, url)
        return r.get_json()

    def post(self, url, body):
        r = self.client.post(url, json=body, headers=self.auth)
        self.assertEqual(r.status_code, 200, url)
        return r.get_json()

    def test_put_off_findings_in_one_place(self):
        state.snooze_problem(self.key, 4)
        mine = [i for i in self.get("/api/snoozed")["items"] if i["key"] == base64.b64encode(self.key.encode()).decode()]
        self.assertEqual((mine[0]["host"], bool(mine[0]["until"])), ("p2host", True))

    def test_bulk_summary_and_the_reason_of_an_acknowledgement(self):
        gone = _b64("AGENT|gone|x")
        got = self.post("/api/issues/bulk_preview", {"keys": [_b64(self.key), gone], "action": "ack"})
        self.assertEqual((got["count"], got["hosts"], [b["why"] for b in got["blocked"]]), (1, 1, ["gone"]))
        self.post("/api/issues/%s/acknowledge" % _b64(self.key), {"reason": "waiting for the vendor"})
        self.assertIn("waiting for the vendor", state.get_issue_comments(self.key)[-1]["text"])
        got = self.post("/api/issues/bulk_preview", {"keys": [_b64(self.key)], "action": "ack"})
        self.assertEqual([b["why"] for b in got["blocked"]], ["acked"])

    def test_new_findings_of_seven_days(self):
        days = self.get("/api/channel_trend")["agent"]
        self.assertEqual(len(days), 7)
        self.assertGreaterEqual(days[-1], 1)

    def test_a_silent_machine_is_said_at_its_finding(self):
        with mock.patch.object(state, "offline_hosts", return_value={"p2host": "2027-01-01T00:00:00+00:00"}):
            self.assertIn("src-silent", self.get("/api/modal_issues/agent")["html"])
            got = self.get("/api/issues/%s/detail" % _b64(self.key))
        self.assertEqual(got["issue"]["source_silent_since"], "2027-01-01T00:00:00+00:00")

    def test_host_card_has_one_time_axis(self):
        from sentinel import host_card
        pkg = {"os_id": "debian", "os_version": "13", "kind": "deb", "kernel": "6.1.0-1", "hash": "a",
               "items": [["openssl", "1.0", "amd64"]]}
        vulndb.save_inventory("p2host", pkg)
        vulndb.save_inventory("p2host", dict(pkg, kernel="6.1.0-2", hash="b", items=[["openssl", "1.1", "amd64"]]))
        axis = host_card.timeline("p2host", admin=True)
        self.assertLessEqual({"found", "kernel", "packages"}, {e["kind"] for e in axis})
        self.assertEqual(next(e for e in axis if e["kind"] == "packages")["counts"], {"updated": 1})

    def test_time_axis_leaves_out_the_root_channel_for_who_may_not_read_it(self):
        from sentinel import host_card, scope_policy
        state.save_problem("ROOT|p2root|x", {"status": "active", "channel_type": "root", "host": "p2root",
                                             "plugin_name": "x", "last_line": "root~only line"})
        self.assertIn("root~only line", [e["text"] for e in host_card.timeline("p2root", admin=True)])
        with mock.patch.object(scope_policy, "root_hidden", return_value=True):
            self.assertNotIn("root~only line", [e["text"] for e in host_card.timeline("p2root", admin=True)])

    def test_time_axis_speaks_the_language_of_the_reader(self):
        state.save_problem("AGENT|p2lang|x", {"status": "active", "channel_type": "agent", "host": "p2lang",
                                              "plugin_name": "agent_pool_monitor", "last_line": "All ZFS pools are online."})
        texts = lambda lang: [e["text"] for e in self.get("/api/host/p2lang?lang=" + lang)["timeline"]]
        self.assertIn("Všechny pooly ZFS jsou online", " ".join(texts("cs")))
        self.assertIn("All ZFS pools are online", " ".join(texts("en")))

    def test_a_registered_machine_has_not_reported_yet(self):
        with mock.patch.object(state, "get_all_agents", return_value=[{"registered_at": "t1", "last_seen": "t1"}]):
            self.assertFalse(self.get("/api/system/setup")["agent"])
        with mock.patch.object(state, "get_all_agents", return_value=[{"registered_at": "t1", "last_seen": "t2"}]):
            self.assertTrue(self.get("/api/system/setup")["agent"])

    def test_checklist_of_the_first_start(self):
        with mock.patch.object(config, "INITIAL_PASSWORD_ACTIVE", True):
            got = self.get("/api/system/setup")
        self.assertEqual(set(got), {"password", "https", "agent", "notify"})
        self.assertFalse(got["password"])

    def test_settings_say_what_waits_for_a_restart(self):
        from sentinel import config_file
        with mock.patch.object(config_file, "update"), mock.patch.object(config, "WORKER_THREADS", 4), \
                mock.patch.object(config, "INSTANCE_NAME", "a"):
            got = self.post("/api/config/update", {"worker_threads": 8, "instance_name": "b"})
        self.assertEqual(got["restart"], ["worker_threads"])

    def test_an_empty_list_says_why(self):
        with mock.patch.object(config, "RT_CONFIG", {}):
            self.assertIn("sv_empty_rt_off", self.get("/api/modal_issues/rt")["html"])


if __name__ == "__main__":
    unittest.main()
