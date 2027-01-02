"""The optional apt update check over SSH verifies host keys (it used StrictHostKeyChecking=no)."""
import os
import subprocess
import threading
import unittest
from unittest.mock import patch

from sentinel import chat_loops, config, ssh_utils, state


class UpdateCheckHostKeys(unittest.TestCase):
    def _run_once(self, returncode=0, stdout="0\n", stderr=""):
        stop, calls, resolved = threading.Event(), [], []

        def run(cmd, **kw):
            calls.append(cmd)
            stop.set()
            return subprocess.CompletedProcess(cmd, returncode, stdout, stderr)

        class Loops(chat_loops.LoopsMixin):
            def log_event(self, *a, **k):
                pass
        with patch.object(state, "shutdown_event", stop), \
             patch.object(state, "get_all_agents", return_value=[{"hostname": "srv01", "status": "ONLINE"}]), \
             patch.object(state, "mark_resolved", side_effect=lambda *a, **k: resolved.append(a)), \
             patch.object(config, "SSH_UPDATE_CHECK_ENABLED", True, create=True), \
             patch.object(chat_loops.time, "sleep"), \
             patch.object(chat_loops.subprocess, "run", side_effect=run):
            Loops().ssh_update_check_loop()
        return calls[0], resolved

    def test_keys_are_verified_and_kept_in_the_servers_known_hosts(self):
        cmd, _ = self._run_once()
        self.assertNotIn("StrictHostKeyChecking=no", cmd)
        self.assertIn("StrictHostKeyChecking=accept-new", cmd)
        self.assertIn("UserKnownHostsFile=" + ssh_utils.KNOWN_HOSTS_PATH, cmd)
        self.assertEqual(cmd[-2], "srv01", "destination as before: the service account's ssh settings still apply")

    def test_a_changed_host_key_is_reported_and_resolves_nothing(self):
        with self.assertLogs(chat_loops.logger, "WARNING") as logs:
            _, resolved = self._run_once(255, "", "Host key verification failed.\n")
        self.assertEqual(resolved, [])
        self.assertIn("srv01", logs.output[0])
        self.assertIn(ssh_utils.KNOWN_HOSTS_PATH, logs.output[0])

    def test_a_machine_without_apt_resolves_nothing(self):
        cmd, resolved = self._run_once(stdout="unsupported\n")
        self.assertIn("command -v apt", cmd[-1])
        self.assertEqual(resolved, [])

    def test_no_updates_resolves(self):
        self.assertEqual(len(self._run_once(stdout="0\n")[1]), 1)

    def test_no_ssh_call_turns_the_check_off(self):
        root = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sentinel")
        for base, _, files in os.walk(root):
            for name in files:
                if name.endswith(".py"):
                    with open(os.path.join(base, name), encoding="utf-8") as f:
                        text = f.read().replace('"', "'")
                    self.assertFalse("'StrictHostKeyChecking=no'" in text, name)


if __name__ == "__main__":
    unittest.main()
