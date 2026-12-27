"""A finding that was noted as over and is reported again is not over."""
import unittest

from sentinel import state


class ClearedThenReported(unittest.TestCase):
    def test_a_new_report_removes_the_over_mark(self):
        key = "AGENT|web-09|agent_security_escalation"
        details = {"status": "CRITICAL", "channel_type": "security", "host": "web-09", "last_line": "x"}
        state.save_problem(key, dict(details))
        state.mark_security_cleared(key)
        conn = state._get_conn()
        self.assertTrue(conn.execute("SELECT cleared_at FROM problems WHERE key=?", (key,)).fetchone()[0])
        conn.close()
        state.save_problem(key, dict(details, last_line="y"))
        conn = state._get_conn()
        self.assertFalse(conn.execute("SELECT cleared_at FROM problems WHERE key=?", (key,)).fetchone()[0])
        conn.close()


if __name__ == "__main__":
    unittest.main()
