"""TELEMETRY_ANOMALY_IGNORE — metrics for which a jump is not reported.

These tests originally lived with port_detector, which is unrelated. The
detector moved to sentinel-plugins; this belongs to Sentinel.
"""
import os
import sys
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import config


class TestAnomalyIgnore(unittest.TestCase):
    def test_default_ignores_ai_sessions(self):
        import fnmatch
        self.assertTrue(any(fnmatch.fnmatch('ai_sessions', p)
                            for p in config.TELEMETRY_ANOMALY_IGNORE))

    def test_ignore_list_checked_in_detection(self):
        import glob
        src = ''.join(open(f, encoding='utf-8').read() for f in sorted(glob.glob(os.path.join(_ROOT, 'sentinel', 'state_issues*.py'))))
        self.assertIn('TELEMETRY_ANOMALY_IGNORE', src)

    def test_counters_of_the_proxy_are_no_anomaly(self):
        import tempfile
        from unittest import mock
        from sentinel import state, state_issues_telemetry as tel
        with tempfile.TemporaryDirectory() as d, mock.patch.object(state, 'DB_FILE', os.path.join(d, 's.db')), \
                mock.patch.object(config, 'TELEMETRY_ANOMALY_IGNORE', []), mock.patch.dict(tel._anomaly_cooldown, clear=True):
            state.init_db()
            names = ['proxy_waiting', 'proxy_waiting_bytes', 'proxy_stored', 'proxy_delivered', 'queue_length']
            c = state._get_conn()
            c.executemany("INSERT INTO telemetry (timestamp, category, metric, value) VALUES (datetime('now', ?), 'gate-1', ?, ?)",
                          [('-%d minutes' % i, n, i % 2) for n in names for i in range(1, 60)])
            c.commit()
            c.close()
            with mock.patch('sentinel.notifier.notify'):
                state.save_telemetry_snapshot('gate-1', dict.fromkeys(names, 5000.0))
            self.assertEqual([i['key'] for i in state.get_active_issues()], ['TELEMETRY_ANOMALY|gate-1|queue_length'])


if __name__ == '__main__':
    unittest.main()
