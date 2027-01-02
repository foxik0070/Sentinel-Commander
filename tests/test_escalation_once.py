"""A source that stores its own severity again at every run must not get the finding escalated (and told) again."""
import unittest
from unittest import mock

from sentinel import config, selfcheck, state
from sentinel.chat_reports import ReportsMixin

CHECK = "ai_gateway_down"
KEY = "%s|%s" % (selfcheck.KEY, CHECK)


class TestEscalationOnce(unittest.TestCase):
    def setUp(self):
        self.addCleanup(state.delete_problem, KEY)

    def store(self):
        selfcheck._store(CHECK, ("medium", "the AI gateway does not answer"))

    def escalate(self, *targets):
        sent = mock.Mock()
        sent.execute_ollama.return_value = ""
        rules = [{"after_hours": 0, "severity": t, "channels": "*"} for t in targets or ("high",)]
        with mock.patch.object(config, "ESCALATION_RULES", rules), \
                mock.patch.object(state, "get_active_issues", lambda *a: [state.get_problem(KEY)]):
            ReportsMixin._run_escalation_rules(sent)
        return [c.kwargs["severity"] for c in sent._send_notification.call_args_list]

    def severity(self):
        return state.get_problem(KEY)["severity"]

    def test_told_once_and_the_raised_severity_holds(self):
        self.store()
        self.assertEqual(self.escalate(), ["high"])
        self.store()
        self.assertEqual(self.escalate(), [])
        self.assertEqual(self.severity(), "high")

    def test_a_higher_step_is_told(self):
        self.store()
        self.assertEqual(self.escalate("high"), ["high"])
        self.store()
        self.assertEqual(self.escalate("critical"), ["critical"])

    def test_a_severity_a_person_lowered_stays(self):
        self.store()
        self.escalate()
        state.set_issue_severity(KEY, "low", person=True)
        self.assertEqual(self.escalate(), [])
        self.assertEqual(self.severity(), "low")
        self.assertEqual(self.escalate("critical"), ["critical"])           # a step not announced yet still applies

    def test_a_lowered_severity_is_forgotten_when_the_finding_comes_back(self):
        self.store()
        self.escalate()
        state.set_issue_severity(KEY, "low", person=True)
        selfcheck._store(CHECK, None)
        self.store()
        self.assertEqual(self.escalate(), ["high"])

    def test_told_again_after_it_was_resolved(self):
        self.store()
        self.escalate()
        selfcheck._store(CHECK, None)
        self.store()
        self.assertEqual(self.escalate(), ["high"])

    def test_told_again_when_reopened_in_the_same_row(self):
        self.store()
        self.escalate()
        conn = state._get_conn()
        conn.execute("UPDATE problems SET status='resolved' WHERE key=?", (KEY,))
        conn.commit()
        conn.close()
        self.store()
        self.assertEqual(self.escalate(), ["high"])


if __name__ == "__main__":
    unittest.main()
