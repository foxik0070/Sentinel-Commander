"""A low finding of Sentinel about itself is escalated to medium at most."""
import unittest
from unittest import mock

from sentinel import config, selfcheck, state
from sentinel.chat_reports import ReportsMixin

LOW, HIGH = "admins_no_2fa", "audit_chain"


class TestSelfCheckEscalation(unittest.TestCase):
    def setUp(self):
        self.keys = ["%s|%s" % (selfcheck.KEY, c) for c in (LOW, HIGH)]
        self.addCleanup(lambda: [state.delete_problem(k) for k in self.keys])

    def store(self):
        selfcheck._store(LOW, ("low", "1 administrator account(s) sign in with a password only"))
        selfcheck._store(HIGH, ("high", "the audit chain is broken"))

    def escalate(self):
        sent = mock.Mock()
        sent.execute_ollama.return_value = ""
        rules = [{"after_hours": 0, "severity": "critical", "channels": "*"}]
        with mock.patch.object(config, "ESCALATION_RULES", rules), \
                mock.patch.object(state, "get_active_issues", lambda *a: [state.get_problem(k) for k in self.keys]):
            ReportsMixin._run_escalation_rules(sent)
        return {c.args[0]: c.kwargs["severity"] for c in sent._send_notification.call_args_list}

    def severities(self):
        return [state.get_problem(k)["severity"] for k in self.keys]

    def test_low_stops_at_medium_and_is_told_once(self):
        low, high = ("escalation_%s" % k for k in self.keys)
        self.store()
        self.assertEqual(self.escalate(), {low: "medium", high: "critical"})
        self.assertEqual(self.severities(), ["medium", "critical"])
        self.store()
        self.assertEqual(self.severities()[0], "medium")
        self.assertNotIn(low, self.escalate())

    def test_one_raised_before_comes_down(self):
        self.store()
        state.set_issue_severity(self.keys[0], "critical")
        self.store()
        self.assertEqual(self.severities()[0], "medium")
        self.assertNotIn("escalation_%s" % self.keys[0], self.escalate())


if __name__ == "__main__":
    unittest.main()
