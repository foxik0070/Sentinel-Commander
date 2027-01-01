"""Medium and low findings of the audit of 2026-12-23."""
import unittest
from unittest.mock import patch

from sentinel import state
from sentinel.plugins import services_detector


class TestTotpLetterCase(unittest.TestCase):
    def test_second_factor_is_found_whatever_the_case(self):
        conn = state._get_conn()
        conn.execute("CREATE TABLE IF NOT EXISTS user_totp (username TEXT PRIMARY KEY, totp_secret TEXT, enabled INTEGER)")
        conn.execute("DELETE FROM user_totp")
        conn.execute("INSERT INTO user_totp (username, totp_secret, enabled) VALUES ('jdoe', 'JBSWY3DPEHPK3PXP', 1)")
        conn.commit()
        conn.close()
        self.assertTrue(state.totp_get('JDoe')['enabled'])
        state.totp_disable('JDOE')
        self.assertIsNone(state.totp_get('jdoe'))


class TestUnitAndHostFromLogs(unittest.TestCase):
    def test_server_line_that_is_not_a_host_is_ignored(self):
        reported = []
        with patch.object(services_detector.api, 'report_problem', lambda key, data: reported.append(key)):
            services_detector.Detector('services_detector').process(
                ["SERVER: -oProxyCommand=x", "a.service loaded failed", "SERVER: web1.example.org", "b.service loaded failed"],
                "/nonexistent/services.log")
        self.assertEqual(reported, ["SERVICE_FAILED|web1.example.org|b.service"])


if __name__ == '__main__':
    unittest.main()
