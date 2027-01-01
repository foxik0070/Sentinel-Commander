"""#43: batch SSH runs each command of the line on its own and refuses a list that is not text."""
from unittest import mock

from sentinel import actions, state
from tests.test_audit_189_actions import H, Lab


class TestBatch(Lab):
    def test_each_command_runs_on_its_own(self):
        with mock.patch.object(state, "check_command_allowed", side_effect=lambda c: {"id": 1} if ";" not in c else None), \
                mock.patch.object(actions, "run_ssh_command_real", side_effect=lambda h, c, **kw: (True, c)):
            r = self.client("adam", "admin").post("/api/ssh/batch", json={"hosts": ["a1"], "command": "uptime; df -h"}, headers=H)
        self.assertEqual(r.get_json()["results"], [{"host": "a1", "ok": True, "output": "uptime\ndf -h"}])

    def test_a_host_that_is_not_text(self):
        r = self.client("adam", "admin").post("/api/ssh/batch", json={"hosts": [123], "command": "uptime"}, headers=H)
        self.assertEqual(r.status_code, 400)
