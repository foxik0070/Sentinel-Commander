"""The self health check must not log in; du and ss must not be run through sudo."""
import unittest
from unittest import mock

from sentinel import selfcheck
from sentinel.ssh_utils import _apply_sudo


class TestWebProbe(unittest.TestCase):
    def _probe(self, status):
        with mock.patch("requests.get", return_value=mock.Mock(status_code=status)) as get:
            selfcheck.probe_web("http://127.0.0.1:5050/api/status_check")
        return get.call_args

    def test_sends_no_credentials(self):
        call = self._probe(401)
        self.assertNotIn("Authorization", call.kwargs["headers"])
        self.assertIsNone(call.kwargs.get("auth"))

    def test_answering_web_is_healthy(self):
        for status in (200, 401):
            self._probe(status)

    def test_broken_web_is_detected(self):
        for status in (403, 500, 502):
            with self.assertRaises(Exception):
                self._probe(status)
        with mock.patch("requests.get", side_effect=ConnectionError("refused")):
            with self.assertRaises(ConnectionError):
                selfcheck.probe_web("http://127.0.0.1:5050/api/status_check")


class TestDiagnosticsWithoutSudo(unittest.TestCase):
    def test_du_and_ss_run_as_the_ssh_user(self):
        for command in ("du -sh /var/* 2>/dev/null | sort -rh | head -20", "ss -tlnp", "du /etc/shadow"):
            self.assertNotIn("sudo", _apply_sudo(command))
