"""Watched addresses and domains: expected code and text, orphaned findings, late weekly report, languages
(S-016, S-018, S-050, S-051, S-052)."""
import io
import os
import unittest
from datetime import datetime
from unittest import mock

from sentinel import chat_reports, config, finding_text, state


class Resp(io.BytesIO):
    def __init__(self, status, body=b""):
        super().__init__(body)
        self.status = status


class Checks(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.original = state.DB_FILE
        fd, self.tmp = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        state.DB_FILE = self.tmp
        state.init_db()
        chat_reports._heartbeat_failed.clear()
        self.m = chat_reports.ReportsMixin()

    def tearDown(self):
        state.DB_FILE = self.original
        os.unlink(self.tmp)

    def check(self, entries, status=200, body=b""):
        with mock.patch.object(config, "HEARTBEAT_URLS", entries, create=True), \
                mock.patch("urllib.request.urlopen", lambda *a, **k: Resp(status, body)):
            self.m._check_heartbeat_urls()

    def test_expected_text_and_status(self):
        e = {"name": "web", "url": "http://example.org/h", "expect_text": "all good", "failures": 1}
        self.check([e], body=b"<h1>error</h1>")
        line = state.get_problem("HEARTBEAT|web")["last_line"]
        self.assertIn("without the expected text", line)
        self.assertIn("bez očekávaného textu", finding_text.text(line, "cs"))
        self.check([e], body=b"all good")
        self.assertIsNone(state.get_problem("HEARTBEAT|web"))
        self.check([{**e, "expect_text": "", "expect_status": 401}], status=401)
        self.assertIsNone(state.get_problem("HEARTBEAT|web"))
        self.check([{**e, "expect_text": "", "expect_status": [204]}], status=200)
        self.assertIsNotNone(state.get_problem("HEARTBEAT|web"))

    def test_removed_address_and_domain_close_their_findings(self):
        self.check([{"name": "web", "url": "http://example.org/h", "failures": 1}], status=500)
        state.save_problem("DNS_CHANGE|example.org|A", {"status": "active", "channel_type": "infra", "host": "example.org",
                                                        "plugin_name": "dns_monitor", "last_line": "x"})
        self.check([])
        with mock.patch.object(config, "DNS_CHECKS", [], create=True):
            self.m._check_dns_records()
        self.assertEqual(state.get_active_issues(), [])

    def test_dns_texts_in_both_languages(self):
        for line in ("DNS A for example.org does not resolve: NXDOMAIN", "DNS MX for example.org fails (Timeout), other domains resolve",
                     "DNS A record of example.org changed: 192.0.2.1 → 192.0.2.2",
                     "SSL cert for 'example.org' expires in 3 days (Jan  4 00:00:00 2027 GMT)",
                     "Heartbeat URL 'http://example.org/h' returned HTTP 502",
                     "Heartbeat URL 'http://example.org/h' unreachable: timed out"):
            self.assertNotEqual(finding_text.text(line, "cs"), line, line)
            self.assertNotEqual(finding_text.text(line, "cs"), finding_text.text(line, "en"), line)

    def test_weekly_report_after_a_missed_hour(self):
        monday8, wednesday = datetime(2027, 1, 4, 8, 0), datetime(2027, 1, 6, 15, 0)
        self.assertFalse(self.m._weekly_due(wednesday, 0, 8), "never sent: waits for the hour")
        self.assertTrue(self.m._weekly_due(monday8, 0, 8))
        self.assertFalse(self.m._weekly_due(wednesday, 0, 8), "sent on time")
        self.assertFalse(self.m._weekly_due(datetime(2027, 1, 11, 7, 0), 0, 8), "this Monday before the hour")
        self.assertTrue(self.m._weekly_due(datetime(2027, 1, 13, 7, 0), 0, 8), "the server was off on Monday")
        self.assertFalse(self.m._weekly_due(datetime(2027, 1, 14, 7, 0), 0, 8))

    def test_report_in_the_language_of_the_reader(self):
        got = {}

        def keep(*a, localize=None, **k):
            got[a[1]] = localize("en"), localize("cs")
        self.m._send_notification = keep
        self.m._send_weekly_report()
        self.m._send_daily_report()
        en, cs = got["report"]
        self.assertIn("daily report", en[1])
        self.assertIn("denní report", cs[1])
