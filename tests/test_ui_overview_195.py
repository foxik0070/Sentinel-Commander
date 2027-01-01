"""The reworked overview: what to deal with now, advice in the detail, the menu and the header."""
import base64
import glob
import os
import re
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from sentinel import finding_advice, finding_text, overview, state, state_issues_ignore

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sentinel")


def _read(*p):
    with open(os.path.join(ROOT, *p), encoding="utf-8") as f:
        return f.read()


class Todo(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False); self.tmp.close()
        self.orig = state.DB_FILE; state.DB_FILE = self.tmp.name
        state._local = threading.local(); state.init_db(); state_issues_ignore._invalidate_ignored()
        self.now = datetime.now(timezone.utc)

    def tearDown(self):
        state.DB_FILE = self.orig; os.unlink(self.tmp.name); state_issues_ignore._invalidate_ignored()

    def _add(self, key, ch, sev, hours):
        with mock.patch("sentinel.notifier.notify"):
            state.save_problem(key, {"status": "active", "channel_type": ch, "severity": sev, "host": "web01",
                                     "last_line": "message " + key, "plugin_name": "p", "last_seen": self.now.isoformat()})
        c = state._get_conn()
        c.execute("UPDATE problems SET first_seen=? WHERE key=?", ((self.now - timedelta(hours=hours)).isoformat(), key))
        c.commit(); c.close()

    def _keys(self, name, role="admin"):
        return overview.data(role)["todo"]["filters"][name]

    def test_severity_first_then_the_oldest(self):
        self._add("A|new", "agent", "critical", 1); self._add("A|old", "agent", "critical", 50); self._add("S|m", "security", "medium", 90)
        self.assertEqual(self._keys("all"), ["A|old", "A|new", "S|m"])

    def test_filters(self):
        self._add("A|1", "agent", "low", 50); self._add("S|1", "security", "high", 50); self._add("S|2", "security", "low", 1)
        self.assertEqual(self._keys("security"), ["S|1", "S|2"])
        self.assertEqual(self._keys("ops"), ["A|1"])
        self.assertEqual(self._keys("new"), ["S|2"])

    def test_root_only_for_those_who_may_see_it(self):
        self._add("R|1", "root", "high", 1)
        self.assertEqual(self._keys("all", "admin"), ["R|1"])
        self.assertEqual(self._keys("all", "viewer"), [])
        self.assertEqual(overview.data("viewer")["todo"]["items"], [])

    def test_ignored_and_acknowledged_are_left_out(self):
        for k in ("A|1", "A|2", "A|3"):
            self._add(k, "agent", "high", 5)
        with mock.patch.object(state, "is_ignored", lambda k: k == "A|1"):
            c = state._get_conn(); c.execute("UPDATE problems SET status='acknowledged' WHERE key='A|2'"); c.commit(); c.close()
            self.assertEqual(self._keys("all"), ["A|3"])

    def test_assigned_permissions_replace_the_role(self):
        from sentinel.permissions import Access
        self._add("R|1", "root", "high", 1); self._add("A|1", "agent", "high", 1)
        since = (self.now - timedelta(days=1)).isoformat()
        for perms, want in ((("overview",), []), (("overview", "incidents.read"), ["A|1"]), (("overview", "incidents.read", "root"), ["A|1", "R|1"])):
            d = overview.data("admin", since, Access(perms=frozenset(perms), role="admin"))
            self.assertEqual(sorted(i["key"] for i in d["todo"]["items"]), want)
            self.assertEqual(len(d["od_posledne"]["polozky"]), len(want))

    def test_snoozing_a_finding_that_is_gone_is_no_success(self):
        self._add("A|1", "agent", "high", 1)
        self.assertTrue(state.snooze_problem("A|1", 5))
        self.assertFalse(state.snooze_problem("A|gone", 5))

    def test_few_rows_but_the_whole_total(self):
        for n in range(20):
            self._add("A|%02d" % n, "agent", "high", 5)
        t = overview.data("admin")["todo"]
        self.assertEqual(len(t["filters"]["all"]), overview.TODO_ROWS)
        self.assertEqual(t["totals"]["all"], 20)
        self.assertLessEqual(len(t["items"]), 4 * overview.TODO_ROWS)


class Advice(unittest.TestCase):
    def test_both_languages_complete(self):
        for plugin, langs in finding_advice._ADVICE.items():
            self.assertIn(plugin, finding_text.DETECTOR_NAMES, plugin)
            self.assertEqual(len(langs), 2, plugin)
            self.assertEqual(len(langs[0][1]), len(langs[1][1]), plugin + ": a different number of steps")
            for why, steps in langs:
                self.assertTrue(why and steps, plugin)

    def test_unknown_detector_has_none(self):
        self.assertIsNone(finding_advice.advice("nothing_like_it"))
        self.assertIsNone(finding_advice.advice(None))


class NothingLost(unittest.TestCase):
    """Every window the header and the menu opened before 195 stays reachable."""
    BEFORE = ["openConnectionModal()", "openClientModal()", "openAgentManager()", "openAiModal()", "openIssuesModal('infra')",
              "openIssuesModal('agent')", "openIssuesModal('root')", "openIssuesModal('security')", "openIssuesModal('rt')", "openAiSessions()",
              "openOverwatch()", "openAegis()", "openPalette()", "toggleNotifCenter()", "openDocs()", "openRoleModal()", "openLocalUsers()",
              "openSettingsModal()", "openNotificationsModal('me')", "openNotificationsModal('mqtt')", "openThemeModal()", "openHistoryModal()", "openAboutModal()", "openIncidents()",
              "openIgnoredModal()", "openBackups()", "openAudit()", "openSecCenter()", "openVulns()", "openProposals()", "openIssuesModal('root_audit')",
              "openForensics()", "openSysInfoModal()", "openDashboard()", "openLogViewer()", "openLogGroups()", "openPendingActionsModal()",
              "openAutonomy()", "openPredictions()", "openToolsModal('agent_health')", "openReportModal()", "clearConsole()"]
    IDS = ["online-badge", "client-status-indicator", "devices-indicator", "ai-badge", "header-clock", "ai-sessions-indicator",
           "overwatch-indicator", "aegis-indicator", "mqtt-indicator", "notif-center-btn", "integ-alert", "integ-dot",
           "aegis-menu-btn", "pending-actions-btn", "autonomy-btn", "copy-reply-btn"]

    def test_windows_and_ids(self):
        menu = _read("templates", "index.html")
        for kind, fn in (("theme", "toggleTheme"), ("lang", "toggleLang"), ("push", "toggleNotifications"), ("sound", "toggleAlertSound")):
            self.assertIn("_umSet('%s', " % kind, menu, fn)                       # switches in the menu of the person
            self.assertIn("%s: %s" % (kind, fn), _read("static", "script-core.js"))
        page = _read("templates", "index.html")
        for fn in self.BEFORE:
            self.assertIn('onclick="%s"' % fn, page, fn)
        for i in self.IDS:
            self.assertEqual(page.count('id="%s"' % i), 1, i)

    def test_matrix_cell_opens_the_findings_of_its_machine(self):
        self.assertIn("openIncidents('${sev}','${c}',this.dataset.host)", _read("static", "script-overview.js"))
        self.assertIn("k.dataset.host === _incFilter.host.toLowerCase()", _read("static", "script-incidents.js"))

    def test_an_operator_keeps_the_ai_analysis(self):
        js = _read("static", "script-incidents.js")
        self.assertRegex(js, r"currentRole !== 'viewer' \? `<button[^`]*_analyzeIssue")

    def test_the_text_filter_is_a_condition_of_the_list(self):
        self.assertIn("(!_incTextQ || issueCardMatches(k, _incTextQ))", _read("static", "script-incidents.js"))

    def test_a_shared_link_survives_the_second_factor(self):
        self.assertIn("'/login/totp' + location.hash", _read("templates", "login.html"))

    def test_menu_functions_exist(self):
        js = "".join(_read("static", os.path.basename(f)) for f in glob.glob(os.path.join(ROOT, "static", "script-*.js")) if not f.endswith(".min.js"))
        page = _read("templates", "index.html")
        menu = page[page.index('id="tools-panel"'):page.index('id="log-groups-modal"')]
        for fn in set(re.findall(r'onclick="(\w+)\(', menu)):
            self.assertRegex(js, r"function %s\(" % fn)


class RoutesOfTheDetail(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from tests.test_routes import _create_test_app
        cls.orig = state.DB_FILE
        cls.app, cls.path = _create_test_app()
        cls.client = cls.app.test_client()
        cls.head = {"X-API-Key": state.create_api_key("test-ui", "admin", None, "tester")}
        cls.key = "AGENT|web01|agent_storage_capacity_monitor"
        with mock.patch("sentinel.notifier.notify"):
            state.save_problem(cls.key, {"status": "active", "channel_type": "agent", "severity": "high", "host": "web01",
                                         "last_line": "disk", "plugin_name": "agent_storage_capacity_monitor"})
        cls.kb = base64.urlsafe_b64encode(cls.key.encode()).decode()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls.orig; os.unlink(cls.path)

    def test_snooze_until_morning(self):
        """The menu sends the hours left until the morning or Monday, not only 1, 4, 24 and 72."""
        def send(h):
            return self.client.post("/api/issues/snooze", json={"key": self.kb, "hours": h}, headers=self.head).status_code
        for h in (1, 11, 37, 72, 168):
            self.assertEqual(send(h), 200, h)
        for h in (0, -5, 169, "x", None):
            self.assertEqual(send(h), 400, h)

    def test_detail_carries_the_advice_in_the_language(self):
        for lang in ("cs", "en"):
            d = self.client.get(f"/api/issues/{self.kb}/detail?lang={lang}", headers=self.head).get_json()
            self.assertEqual(d["advice"], finding_advice.advice("agent_storage_capacity_monitor", lang))


if __name__ == "__main__":
    unittest.main()
