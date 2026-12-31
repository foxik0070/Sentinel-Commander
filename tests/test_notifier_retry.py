"""Regression: the notifier retry queue was dead code + the throttle silenced lost alerts.

Three bugs that added up:
  A) every _send_* had its own `except → logger.warning`, so the exception
     never reached _with_retry and the retry queue (362) never ran;
  B) _throttle[key] was set BEFORE sending, so during a Teams/Slack outage
     the alert was lost AND silenced for 15-60 min;
  C) the _throttle dict was never pruned (key per problem_key).
"""
import os
import sys
import time
import unittest
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import notifier


class TestWithRetry(unittest.TestCase):
    def setUp(self):
        with notifier._retry_lock:
            notifier._retry_queue.clear()

    def test_success_returns_true_and_queues_nothing(self):
        self.assertTrue(notifier._with_retry(lambda: None))
        self.assertEqual(len(notifier._retry_queue), 0)

    def test_failure_returns_false_and_queues_retry(self):
        def boom():
            raise RuntimeError("Slack down")
        self.assertFalse(notifier._with_retry(boom))
        self.assertEqual(len(notifier._retry_queue), 1, "a failure must be put into the retry queue")

    def test_queued_entry_has_attempt_and_backoff(self):
        def boom():
            raise RuntimeError("x")
        notifier._with_retry(boom)
        fn, args, kwargs, attempt, due = notifier._retry_queue[0]
        self.assertEqual(attempt, 1)
        self.assertGreater(due, time.time(), "the retry must be scheduled in the future")


class TestSendersPropagate(unittest.TestCase):
    """Core of bug A: _send_* must propagate the exception, not swallow it."""

    def test_teams_failure_propagates(self):
        with patch.object(notifier.config, 'TEAMS_ENABLED', True), \
             patch.object(notifier.config, 'TEAMS_CHANNELS', {'all': 'http://x'}), \
             patch.object(notifier.requests, 'post', side_effect=RuntimeError("net down")), \
             patch.object(notifier, 'logger'):
            with self.assertRaises(Exception):
                notifier._send_teams("t", "b", "infra", "inst")

    def test_disabled_channel_does_not_raise(self):
        """A disabled channel is not an error — it must not fill the retry queue."""
        with patch.object(notifier.config, 'TEAMS_ENABLED', False):
            self.assertIs(notifier._send_teams("t", "b", "infra", "inst"), False)   # nothing sent, nothing recorded


class TestThrottle(unittest.TestCase):
    def setUp(self):
        teams = patch.object(notifier, "_teams_url", lambda channel: "https://hooks.example.org/x")
        teams.start()
        self.addCleanup(teams.stop)
        notifier._throttle.clear()
        with notifier._retry_lock:
            notifier._retry_queue.clear()

    def _all_channels_fail(self):
        """All channels fail → send_notification must not silence the alert."""
        return patch.object(notifier, '_with_retry', return_value=False)

    def _all_channels_ok(self):
        return patch.object(notifier, '_with_retry', return_value=True)

    def test_throttle_released_when_every_channel_fails(self):
        """Core of bug B: after a total failure the alert must be sendable again."""
        with self._all_channels_fail(), \
             patch.object(notifier, 'logger'):
            notifier.send_notification("KEY|1", "security", "host1", "message")
        self.assertNotIn("notify_KEY|1", notifier._throttle,
                         "the throttle must be released, otherwise the alert is silenced for hours")

    def test_throttle_held_when_send_succeeds(self):
        with self._all_channels_ok():
            notifier.send_notification("KEY|2", "security", "host1", "message")
        self.assertIn("notify_KEY|2", notifier._throttle)

    def test_second_alert_within_window_is_throttled(self):
        calls = []
        with patch.object(notifier, '_with_retry', side_effect=lambda *a, **k: calls.append(1) or True):
            notifier.send_notification("KEY|3", "security", "h", "m")
            first = len(calls)
            notifier.send_notification("KEY|3", "security", "h", "m")
        self.assertEqual(len(calls), first, "a second alert within the window must not be sent")

    def test_throttle_dict_is_pruned(self):
        """Bug C: the dict grew without limit with the cardinality of problem_key."""
        old = time.time() - 99999          # long outside the longest window
        for i in range(600):
            notifier._throttle[f"notify_old_{i}"] = old
        with self._all_channels_ok():
            notifier.send_notification("KEY|new", "security", "h", "m")
        self.assertLess(len(notifier._throttle), 600, "old locks must be pruned")
        self.assertIn("notify_KEY|new", notifier._throttle)


class TestLocalizeSeverityLabel(unittest.TestCase):
    """"Security · high" reads as security itself rated highly (good), not a high-severity problem: the word
    "severity" must name what the value is, in both languages."""

    def _body(self, sev, lang):
        with patch("sentinel.state.get_problem", return_value={}):
            _, body = notifier._localize("KEY|1", "security", "host1", "message", sev, "TEST")(lang)
        return body

    def test_czech_names_the_severity_explicitly(self):
        self.assertIn("Bezpečnost — závažnost: vysoká", self._body("high", "cs"))

    def test_english_names_the_severity_explicitly(self):
        self.assertIn("Security — severity: critical", self._body("critical", "en"))

    def test_every_severity_level_is_translated(self):
        for sev, cs in (("critical", "kritická"), ("high", "vysoká"), ("medium", "střední"), ("low", "nízká")):
            self.assertIn("závažnost: %s" % cs, self._body(sev, "cs"))


class TestOneMessageForOneFinding(unittest.TestCase):
    def test_two_threads_with_the_same_finding(self):
        """The saving of a finding announces it in the background; whoever announces it at the same moment must not double it."""
        import threading
        from sentinel import user_notify
        sent = []

        def slow(_channel):
            time.sleep(0.05)
            return 3600
        with patch.object(notifier, "_throttle", {}), patch.object(notifier, "_throttle_seconds", slow), \
                patch.object(user_notify, "recipients", lambda *a, **k: sent.append(1) or []):
            ts = [threading.Thread(target=notifier.notify, args=("K|h|x", "security", "h", "m")) for _ in range(2)]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
        self.assertEqual(len(sent), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
