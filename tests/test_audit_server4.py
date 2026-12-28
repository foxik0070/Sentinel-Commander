"""Receiver limit after the severity filter, a health check that sees a stuck database, who may comment."""
import base64
import socket
import unittest
from unittest import mock

from sentinel import config, receiver_guard, selfcheck, state, syslog_receiver
from tests.test_audit_server2 import Base, H, MARK


class TestSyslogLimit(unittest.TestCase):
    def test_noise_below_the_severity_filter_does_not_use_up_the_budget(self):
        frames = [b"<14>Dec 23 19:00:00 host app: info noise"] * 10 + [b"<10>Dec 23 19:00:00 host app: critical"]
        saved = []

        class Sock:
            def __init__(self, *a):
                pass

            def setsockopt(self, *a):
                pass

            bind = settimeout = close = setsockopt

            def recvfrom(self, n):
                if frames:
                    return frames.pop(0), ("192.0.2.7", 1)
                state.shutdown_event.set()
                raise socket.timeout()

        cfg = {"enabled": True, "rate_limit_per_minute": 3}
        with mock.patch.object(config, "SYSLOG_RECEIVER", cfg, create=True), \
                mock.patch.object(syslog_receiver.socket, "socket", Sock), \
                mock.patch.object(state, "save_problem", lambda k, p: saved.append(p)):
            try:
                t = syslog_receiver.start_syslog_receiver()
                if t is None:
                    import threading
                    t = next(x for x in threading.enumerate() if x.name == "SyslogReceiver")
                t.join(10)
            finally:
                state.shutdown_event.clear()
        self.assertEqual(len(saved), 1)

    def test_a_wrong_limit_value_falls_back_to_the_default(self):
        g = receiver_guard.Guard({"rate_limit_per_minute": "many"})
        self.assertEqual(g.limit, receiver_guard.DEFAULT_PER_MINUTE)


class TestHealth(Base):
    def _answer(self, status):
        return mock.patch("requests.get", return_value=mock.Mock(status_code=status))

    def test_redirects_are_not_followed_and_the_login_redirect_counts_as_alive(self):
        with self._answer(302) as get:
            selfcheck.probe_web("https://127.0.0.1:1/api/status_check")
        self.assertIs(get.call_args.kwargs["allow_redirects"], False)

    def test_a_stuck_database_lock_fails_the_check(self):
        import threading
        held, release = threading.Event(), threading.Event()

        def hold():
            with state.db_lock:
                held.set()
                release.wait(20)

        t = threading.Thread(target=hold, daemon=True)
        t.start()
        held.wait(5)
        try:
            with self.assertRaises(Exception):
                selfcheck.probe_db(wait=0.2)
        finally:
            release.set()
            t.join(5)
        selfcheck.probe_db(wait=0.2)

    def test_a_busy_database_is_not_a_failure_but_a_broken_one_is(self):
        import sqlite3
        with mock.patch.object(state, "_get_conn", side_effect=sqlite3.OperationalError("database is locked")):
            selfcheck.probe_db(wait=0.2)
        with mock.patch.object(state, "_get_conn", side_effect=sqlite3.DatabaseError("database disk image is malformed")):
            with self.assertRaises(sqlite3.DatabaseError):
                selfcheck.probe_db(wait=0.2)


class TestComments(Base):
    def setUp(self):
        super().setUp()
        for key, channel in (("AGENT|h1|disk", "agent"), ("ROOT|h1|x", "root")):
            state.save_problem(key, {"status": "active", "channel_type": channel, "host": "h1",
                                     "plugin_name": "p", "last_line": MARK})

    def _url(self, key):
        return "/api/issues/%s/comments" % base64.b64encode(key.encode()).decode()

    def test_an_operator_without_assigned_permissions_still_comments(self):
        c = self.client("o", "operator")
        self.assertEqual(c.post(self._url("AGENT|h1|disk"), json={"text": "x"}, headers=H).status_code, 200)

    def test_root_comments_are_not_readable_below_admin(self):
        self.assertIn(self.client("o", "operator").get(self._url("ROOT|h1|x"), headers=H).status_code, (403, 404))
        self.assertEqual(self.client("a", "admin").get(self._url("ROOT|h1|x"), headers=H).status_code, 200)
