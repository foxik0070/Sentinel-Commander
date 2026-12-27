"""A detector that stopped receiving data is reported (SENTINEL|stale_input|<detector>).

The finding message is stored in Czech and matched by the finding_text catalogue,
so the input sentences in test_english_text stay Czech."""
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import config, finding_text, plugin_manager, state, watcher  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

PREFIX = "SENTINEL|stale_input"


class _D:
    def __init__(self, name):
        self.name = name

    def process(self, lines, file_path):
        pass


class TestStaleDetectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        _, cls._tmp = _create_test_app()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        try:
            os.unlink(cls._tmp)
        except OSError:
            pass

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.now = time.time()
        c = state._get_conn()
        for q in ("DELETE FROM problems", "DELETE FROM kv_settings WHERE key LIKE 'stale_ok|%'",
                  "DELETE FROM ignored_issues"):
            c.execute(q)
        c.commit()
        c.close()
        self.det = []
        for p in (mock.patch.object(config, "LOG_DIR", self.dir),
                  mock.patch.object(config, "DETECTORS", self.det),
                  mock.patch.object(config, "INPUT_STALE_HOURS", 24.0),
                  mock.patch.object(plugin_manager, "active_plugins", []),
                  mock.patch.object(watcher, "SNAPSHOT_REGEXES", []),
                  mock.patch("sentinel.notifier.notify")):
            p.start()
            self.addCleanup(p.stop)

    def add(self, name, pattern, **kw):
        self.det.append(dict({"plugin": name, "match_pattern": pattern}, **kw))
        plugin_manager.active_plugins.append((plugin_manager.re.compile(plugin_manager.fnmatch.translate(pattern)), _D(name)))

    def write(self, name, text="", age_h=0.0):
        p = os.path.join(self.dir, name)
        with open(p, "w") as f:
            f.write(text)
        os.utime(p, (self.now - age_h * 3600,) * 2)
        return p

    def check(self):
        plugin_manager.report_stale_inputs()
        c = state._get_conn()
        rows = dict(c.execute("SELECT key, last_line FROM problems WHERE key LIKE 'SENTINEL|stale_input%'").fetchall())
        c.close()
        return rows

    def test_one_finding_per_detector(self):
        for n, age in (("who", 50), ("icinga", 1), ("rt", 30)):
            self.add("detector_" + n, n + ".log")
            self.write(n + ".log", age_h=age)
        rows = self.check()
        self.assertEqual(set(rows), {PREFIX + "|detector_who", PREFIX + "|detector_rt"})
        self.assertIn("50 h", rows[PREFIX + "|detector_who"])
        self.write("who.log")
        self.assertEqual(set(self.check()), {PREFIX + "|detector_rt"})

    def test_old_aggregate_finding_closes(self):
        state.save_problem(PREFIX, {"status": "active", "channel_type": "infra", "host": "sentinel",
                                    "plugin_name": "sentinel_self_check", "last_line": "Detektory bez novych dat: x"})
        self.add("detector_who", "who.log")
        self.write("who.log", age_h=50)
        self.assertEqual(set(self.check()), {PREFIX + "|detector_who"})

    def test_disabled_or_removed_detector_closes(self):
        self.add("detector_who", "who.log")
        self.write("who.log", age_h=50)
        self.assertEqual(len(self.check()), 1)
        self.det[0]["stale_hours"] = 0
        self.assertEqual(self.check(), {})

    def test_unreadable_log_dir_keeps_findings(self):
        self.add("detector_who", "who.log")
        self.write("who.log", age_h=50)
        self.check()
        with mock.patch.object(config, "LOG_DIR", os.path.join(self.dir, "gone")):
            self.assertEqual(len(self.check()), 1)

    def test_newest_file_counts_unless_per_file(self):
        self.add("detector_security", "login-*.log")
        self.write("login-a.log", age_h=30)
        self.write("login-b.log", age_h=2)
        self.assertEqual(self.check(), {})
        self.det[0]["stale_per_file"] = True
        rows = self.check()
        self.assertEqual(set(rows), {PREFIX + "|detector_security|login-a.log"})
        os.unlink(os.path.join(self.dir, "login-a.log"))
        self.assertEqual(self.check(), {})

    def test_missing_file_only_with_explicit_threshold(self):
        self.add("detector_siem", "siem.log")
        self.add("detector_temp", "temp.log", stale_hours=6)
        self.add("detector_win", "win-*.log", stale_hours=0)
        self.assertEqual(set(self.check()), {PREFIX + "|detector_temp"})

    def test_same_plugin_twice(self):
        self.add("detector_x", "a.log")
        self.add("detector_x", "b.log")
        self.write("a.log", age_h=50)
        self.write("b.log", age_h=50)
        self.assertEqual(set(self.check()), {PREFIX + "|detector_x|a.log", PREFIX + "|detector_x|b.log"})

    def test_ok_match_fresh_file_without_success(self):
        self.add("detector_temp", "temp.log", stale_hours=2, ok_match=r"^TEMP: \d")
        self.write("temp.log", "ERROR: timeout\n")
        rows = self.check()
        self.assertIn("uspesny", rows[PREFIX + "|detector_temp"])
        p = self.write("temp.log", "TEMP: 17\n")
        plugin_manager.dispatch(p, ["TEMP: 17\n"])
        self.assertEqual(self.check(), {})

    def test_ok_match_later_errors_do_not_refresh(self):
        self.add("detector_a", "a.log", stale_hours=2, ok_match="^OK")
        p = self.write("a.log", "OK\n", age_h=5)
        plugin_manager.dispatch(p, ["OK\n"])
        self.write("a.log", "OK\nERROR\n")
        plugin_manager.dispatch(p, ["ERROR\n"])
        self.assertIn("5 h", self.check()[PREFIX + "|detector_a"])

    def test_ok_match_restart_keeps_timestamp(self):
        self.add("detector_a", "a.log", stale_hours=2, ok_match="^OK")
        p = self.write("a.log", "OK\n", age_h=5)
        self.assertEqual(len(self.check()), 1)               # seeded from the file, with its mtime
        os.utime(p)                                          # touched, no new success line dispatched
        self.assertEqual(len(self.check()), 1)

    def test_ok_match_snapshot_is_read_at_check_time(self):
        self.add("detector_a", "a.log", stale_hours=2, ok_match="^OK")
        self.write("a.log", "OK\n", age_h=5)
        self.check()
        self.write("a.log", "OK\n")                          # same size rewrite, never dispatched
        with mock.patch.object(watcher, "SNAPSHOT_REGEXES", [plugin_manager.re.compile("a\\.log")]):
            self.assertEqual(self.check(), {})

    def test_bad_or_explosive_regex_falls_back_to_mtime(self):
        for i, rx in enumerate(("(", r"(a+)+$", r"(?:x|(\w*)\s)*!", 5)):
            self.add("detector_%d" % i, "%d.log" % i, ok_match=rx)
            self.write("%d.log" % i, "a" * 5000 + "!\n")
        t = time.time()
        self.assertEqual(self.check(), {})
        self.assertLess(time.time() - t, 2)

    def test_ordinary_regex_is_accepted(self):
        for rx in (r"^SV3_TEMP:\s*-?\d+(\.\d+)?C", r"(OK|DONE) \d{4}-\d\d", r"status=(?:ok)+"):
            self.assertIsNotNone(plugin_manager._ok_regex({"ok_match": rx}), rx)

    def rows(self, like):
        c = state._get_conn()
        out = dict(c.execute("SELECT key, last_line FROM problems WHERE key LIKE ?", (like,)).fetchall())
        c.close()
        return out

    def test_rejected_ok_match_is_a_finding_until_fixed(self):
        for i, rx in enumerate(("(", r"(a+)+$", 5)):
            self.add("detector_%d" % i, "%d.log" % i, ok_match=rx)
        self.add("detector_good", "g.log", ok_match="^OK")
        self.add("detector_off", "o.log", ok_match="(", stale_hours=0)
        self.check()
        rows = self.rows("SENTINEL|bad_ok_match|%")
        self.assertEqual(set(rows), {"SENTINEL|bad_ok_match|detector_%d" % i for i in range(3)})
        msg = rows["SENTINEL|bad_ok_match|detector_0"]
        self.assertTrue(finding_text.text(msg, "en").startswith("Detector detector_0: the ok_match"), finding_text.text(msg, "en"))
        self.assertIn("ok_match", finding_text.text(msg, "cs"))
        self.assertNotIn("nelze pouzit", finding_text.text(msg, "cs"))
        for d in self.det:
            d.pop("ok_match", None)
        self.check()
        self.assertEqual(self.rows("SENTINEL|bad_ok_match|%"), {})

    def test_ignored_old_aggregate_keeps_explicit_thresholds_checked(self):
        state.add_ignored(PREFIX, "tester", "not wanted")
        self.addCleanup(state.remove_ignored, PREFIX)
        self.add("detector_who", "who.log")
        self.add("detector_temp", "temp.log", stale_hours=2)
        self.write("who.log", age_h=50)
        self.write("temp.log", age_h=50)
        self.assertEqual(set(self.check()), {PREFIX + "|detector_temp"})

    def test_package_repository_check_has_a_name(self):
        self.assertEqual(finding_text.detector_name("agent_package_repository", "cs"), "Repozitáře balíčků")
        self.assertEqual(finding_text.detector_name("agent_package_repository", "en"), "Package repositories")

    def test_english_text(self):
        for msg, en in (
                ("Zdroj detector_who: zadna nova data 50 h. Vstupni log se nemeni.", "Source detector_who: no new data for 50 h."),
                ("Zdroj detector_temp: zadny vstupni soubor temp.log. Zdroj dat nic nezapsal.", "Source detector_temp: no input file temp.log."),
                ("Zdroj detector_a / a.log: 5 h zadny uspesny zaznam. Sber nejspis konci chybou.", "Source detector_a / a.log: no successful record for 5 h."),
                ("Zdroj detector_a: zatim zadny uspesny zaznam. Sber nejspis konci chybou.", "Source detector_a: no successful record yet.")):
            self.assertTrue(finding_text.text(msg, "en").startswith(en), finding_text.text(msg, "en"))
            self.assertNotIn("zadn", finding_text.text(msg, "cs"))


if __name__ == "__main__":
    unittest.main()
