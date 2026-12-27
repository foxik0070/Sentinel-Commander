"""Detectors that fail, half-written lines, backups, vulnerability data, posture, secrets and the daily cleanup."""
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
import unittest
from datetime import datetime
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import backup, chat_loops, config, finding_text, plugin_manager, predictions, security_center, state, utils, vulndb, watcher  # noqa: E402
from tests.test_vulndb import make_zip, rec  # noqa: E402


class Temp(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.dir, True)
        p = mock.patch.object(state, "DB_FILE", os.path.join(self.dir, "s.db")); p.start(); self.addCleanup(p.stop)
        state.init_db()


class TestDetector(Temp):
    def test_failing_detector_is_a_finding_until_it_works(self):
        plugin_manager._fails.pop("Foo", None); self.addCleanup(plugin_manager._fails.pop, "Foo", None)
        for _ in range(2):
            plugin_manager._note_result("Foo", ValueError("x"))
        self.assertIsNone(state.get_problem("SENTINEL|detector_failing|Foo"))
        plugin_manager._note_result("Foo", ValueError("x"))
        p = state.get_problem("SENTINEL|detector_failing|Foo")
        self.assertIn("failed 3 times", finding_text.text(p["last_line"], "en"))
        self.assertIn("skončil chybou", finding_text.text(p["last_line"], "cs"))
        plugin_manager._fails.pop("Foo")                            # Sentinel was restarted
        plugin_manager._note_result("Foo")
        self.assertIsNone(state.get_problem("SENTINEL|detector_failing|Foo"))


class TestWatcher(Temp):
    def test_half_a_line_waits_for_the_rest(self):
        f, got = os.path.join(self.dir, "x.log"), []
        h = watcher.LogHandler()
        with mock.patch.object(watcher, "should_process_file", return_value=True), \
             mock.patch.object(watcher, "is_snapshot_file", return_value=False), \
             mock.patch.object(watcher.plugin_manager, "dispatch", lambda p, lines: got.extend(lines)):
            with open(f, "w") as o:
                o.write("one\nERR"); o.flush(); h._process_event(f, False)
                o.write("OR two\n"); o.flush(); h._process_event(f, False)
                o.write("last"); o.flush(); h._process_event(f, False)
            h.on_closed(mock.Mock(src_path=f, is_directory=False))
        self.assertEqual(got, ["one\n", "ERROR two\n", "last"])

    def test_catching_up_leaves_it_too(self):
        f = os.path.join(self.dir, "x.log")
        open(f, "w").write("one\ntw")
        self.assertEqual(watcher.read_new_lines(f, 0), (["one\n"], 4))


class TestBackup(Temp):
    def setUp(self):
        super().setUp()
        p = mock.patch.object(config, "BACKUP", {"dir": self.dir, "keep": 9}); p.start(); self.addCleanup(p.stop)

    def test_second_restore_keeps_the_original(self):
        db = os.path.join(self.dir, "live.db")
        c = sqlite3.connect(db); c.execute("CREATE TABLE t (v)"); c.execute("INSERT INTO t VALUES (1)"); c.commit()
        with mock.patch.object(state, "DB_FILE", db):
            p = backup.path_of(backup.create(include_config=False))
            c.execute("UPDATE t SET v=2"); c.commit(); c.close()
            backup.restore(p, target_dir=self.dir); backup.restore(p, target_dir=self.dir)
        c = sqlite3.connect(db + ".pre-restore")
        self.assertEqual(c.execute("SELECT v FROM t").fetchone()[0], 2); c.close()

    def test_leftovers_of_a_killed_backup_go_and_nothing_else(self):
        old = time.time() - 7 * 3600
        def made(name, *files):
            d = os.path.join(self.dir, name); os.mkdir(d)
            for x in files:
                open(os.path.join(d, x), "w").close()
            os.utime(d, (old, old)); return d
        ours, theirs = made("tmpabcd1234", "sentinel_state.db"), made("tmpabcd1235", "sentinel_state.db", "photo.jpg")
        part = os.path.join(self.dir, "sentinel_backup_20260101_000000.tar.gz.part"); open(part, "w").close(); os.utime(part, (old, old))
        backup._clean_leftovers(self.dir)
        self.assertEqual([os.path.exists(x) for x in (ours, theirs, part)], [False, True, False])

    def test_no_space_is_not_a_bad_backup(self):
        usage = mock.Mock(free=1000)
        with mock.patch.object(backup.shutil, "disk_usage", return_value=usage):
            with self.assertRaisesRegex(OSError, "free space"):
                backup._work_dir(os.path.join(self.dir, "a.tar.gz"), 1 << 30)


class TestVulnerabilities(Temp):
    def test_one_unknown_release_does_not_hold_up_the_others(self):
        def download(url, dest, timeout=300):
            if "Rocky" in url:
                raise OSError("no answer")
            make_zip(dest, [rec("DSA-1", "Debian:13", "foo", [{"introduced": "0"}])])
        with mock.patch.object(vulndb, "_download", download):
            self.assertTrue(vulndb.refresh(["Rocky Linux:9", "Debian:13"], {}, kev=False, epss=False))
            self.assertIn("no answer", vulndb.status()["error"])
            self.assertTrue(vulndb.refresh(["Debian:99", "Debian:13"], {}, kev=False, epss=False))
        self.assertIn("updated", vulndb.meta())
        c = vulndb._conn()
        with c:
            c.executemany("INSERT INTO inventory (host, os_id, os_version, items) VALUES (?,?,?,'[]')",
                          [("odd", "debian", "99"), ("ok", "debian", "13")])
        c.close()
        self.assertEqual([z[0] for z in vulndb.missing_data()], ["odd"])

    def test_interim_ubuntu_is_not_called_lts(self):
        self.assertEqual(vulndb.ecosystem_for("ubuntu", "25.10")[1], "Ubuntu:25.10")
        self.assertEqual(vulndb.ecosystem_for("ubuntu", "25.04")[1], "Ubuntu:25.04")
        self.assertEqual(vulndb.ecosystem_for("ubuntu", "24.04")[1], "Ubuntu:24.04:LTS")


class TestPosture(Temp):
    def test_one_malformed_posture_does_not_take_the_overview_down(self):
        c = vulndb._conn()
        with c:
            for host, data in (("bad", {"os": "x", "ssh": [], "accounts": {"uid0": 5}, "fail2ban": 1}), ("list", [1]), ("good", {"os": {"id": "debian"}})):
                c.execute("INSERT INTO posture (host, updated, data) VALUES (?,?,?)", (host, "2026-01-01T00:00:00Z", json.dumps(data)))
        c.close()
        self.assertEqual({h["host"] for h in security_center.overview()["hosts"]}, {"bad", "list", "good"})
        security_center.evaluate()
        self.assertIsNotNone(security_center.host_detail("bad"))


class TestSmall(Temp):
    def test_secret_survives_a_reload(self):
        f = os.path.join(self.dir, "config.yaml"); open(f, "w").write("instance_name: '{SECRET:T189_NAME}'\n")
        name = config.INSTANCE_NAME
        self.addCleanup(setattr, config, "INSTANCE_NAME", name)
        with mock.patch.object(config, "CONFIG_PATH", type(config.CONFIG_PATH)(f)), mock.patch.object(config, "DATA_DIR", self.dir), \
             mock.patch.dict(os.environ, {"T189_NAME": "first"}):
            config.load_config(); os.environ.pop("T189_NAME", None); config.load_config()
            self.assertEqual(config.INSTANCE_NAME, "first")

    def test_nul_does_not_break_a_csv(self):
        self.assertEqual(list(utils.csv_row(["a\x00b", 1])), ["ab", 1])

    def test_infinity_in_old_telemetry(self):
        state.save_telemetry("m189", float("inf"))
        from sentinel import state_issues_telemetry as t
        self.assertFalse([r for r in t._telemetry_buffer if r[2] == "m189"])

    def test_cleanup_day_is_remembered(self):
        self.assertIsNone(chat_loops._last_cleanup_date(datetime(2026, 1, 5, 1, 0)))
        state.set_setting(chat_loops._CLEANUP_SETTING, "2026-01-04")
        self.assertEqual(str(chat_loops._last_cleanup_date(datetime(2026, 1, 5, 9, 0))), "2026-01-04")


if __name__ == "__main__":
    unittest.main()
