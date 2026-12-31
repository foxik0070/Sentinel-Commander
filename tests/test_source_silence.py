"""Snapshot written in pieces, limits for buffered telemetry, false positives of detectors, findings of a silent source."""
import importlib.util
import os
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import config, issue_lifecycle, state, state_base, state_issues_telemetry, watcher  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402


class TestSourceSilence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        _, cls._tmp = _create_test_app()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        os.unlink(cls._tmp)

    def _snapshot(self, delay):
        path = os.path.join(tempfile.mkdtemp(), "x.log")
        open(path, "w").close()
        got = []
        with mock.patch.object(config, "SNAPSHOT_SETTLE_SECONDS", delay), \
                mock.patch.object(watcher, "should_process_file", return_value=True), \
                mock.patch.object(watcher, "is_snapshot_file", return_value=True), \
                mock.patch.object(watcher.plugin_manager, "dispatch", side_effect=lambda p, lines: got.append(len(lines))):
            handler = watcher.LogHandler()
            for i in range(3):
                with open(path, "a") as f:
                    f.write("line\n")
                handler._process_event(path, False)
            time.sleep(delay * 3)
            handler._process_event(path, False, replaced=True)
        return got

    def test_snapshot_in_pieces_is_read_once(self):
        self.assertEqual(self._snapshot(0.2), [3, 3])      # settled, then renamed into place
        self.assertEqual(self._snapshot(0), [1, 2, 3, 3])  # default: as before

    def test_buffered_telemetry_is_checked_against_the_limits(self):
        with mock.patch.object(config, "TELEMETRY_ALERTS", [{"metric": "O2*", "below": 19.5}]), \
                mock.patch.object(state_issues_telemetry, "shutdown_event") as stop:
            stop.wait.side_effect = [False, True]              # one round of the loop
            state.save_telemetry("O2 room", 15.0, "SENSOR")
            state_issues_telemetry._telemetry_flush_loop()
        self.assertIsNotNone(state.get_problem("TALERT|SENSOR|O2 room"))

    def test_false_positive_of_a_detector_with_brackets(self):
        conn = state_base._get_conn()
        conn.execute("INSERT INTO false_positive_patterns (plugin_name, host_pattern, msg_pattern, created_by) "
                     "VALUES ('detector_x', 'h', '[1 IP / 2 x] bad', 'u')")
        conn.commit()
        conn.close()
        mod = importlib.util.module_from_spec(importlib.util.spec_from_loader("sentinel.plugins.detector_x", None))
        exec("from sentinel import api\ndef go(k, m): api.report_problem(k, {'status': 'active', 'host': 'h', 'last_line': m})",
             mod.__dict__)
        mod.go("X|1", "[1 IP / 2 x] bad")
        mod.go("X|2", "another")
        self.assertIsNone(state.get_problem("X|1"))
        self.assertIsNotNone(state.get_problem("X|2"))

    def test_the_clock_closes_nothing_of_a_silent_source(self):
        for key, plugin in (("A|1", "detector_a"), ("B|1", "detector_b"), ("SENTINEL|stale_input|detector_a", "sentinel")):
            state.save_problem(key, {"status": "active", "host": "h", "last_line": key, "plugin_name": plugin})
        old = (datetime.now(timezone.utc) - timedelta(hours=100)).isoformat()
        conn = state_base._get_conn()
        conn.execute("UPDATE problems SET last_seen=?, first_seen=? WHERE key IN ('A|1', 'B|1')", (old, old))
        conn.commit()
        conn.close()
        closed = [k for k, _ in issue_lifecycle.auto_recheck_pass(0)]
        self.assertIn("B|1", closed)
        self.assertNotIn("A|1", closed)
        state.resolve_stale_problems()
        self.assertIsNotNone(state.get_problem("A|1"))


if __name__ == "__main__":
    unittest.main()
