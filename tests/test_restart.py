"""Restart from the UI: the packaged unit restarts itself by ending (sudo is unusable under NoNewPrivileges)."""
import os
import signal
import subprocess
import unittest
from unittest.mock import patch

from sentinel import restart


class _Done:
    def __init__(self, returncode=0, stdout=b'', stderr=b''):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


def _runner(policy, main_pid, sudo=None, calls=None):
    def run(cmd, **kwargs):
        if calls is not None:
            calls.append(cmd)
        if cmd[0] == 'systemctl':
            return _Done(stdout=('MainPID=%s\nRestart=%s\n' % (main_pid, policy)).encode())
        return sudo or _Done()
    return run


class TestRestart(unittest.TestCase):
    def setUp(self):
        restart._exit_code = None
        self.addCleanup(setattr, restart, '_exit_code', None)

    def _request(self, run, unit='sentinel-commander.service'):
        with patch.object(restart, '_own_unit', return_value=unit), patch.object(subprocess, 'run', run), \
                patch.object(restart.threading, 'Timer') as timer:
            return restart.request(), timer

    def test_unit_restarts_itself_without_sudo(self):
        calls = []
        (started, why), timer = self._request(_runner('always', os.getpid(), calls=calls))
        self.assertEqual((started, why, restart.exit_code()), (True, '', 0))
        self.assertEqual(timer.call_args[0][1:], (os.kill, (os.getpid(), signal.SIGTERM)))
        self.assertEqual([c[0] for c in calls], ['systemctl'])

    def test_on_failure_ends_with_an_error_status(self):
        self._request(_runner('on-failure', os.getpid()))
        self.assertEqual(restart.exit_code(), 75)

    def test_a_refused_sudo_is_reported(self):
        refused = _Done(returncode=1, stderr=b'sudo: the "no new privileges" flag is set')
        (started, why), timer = self._request(_runner('no', os.getpid(), sudo=refused))
        self.assertFalse(started)
        self.assertIn('no new privileges', why)
        self.assertIsNone(restart.exit_code())
        timer.assert_not_called()

    def test_another_processs_unit_is_not_taken_for_ours(self):
        calls = []
        self._request(_runner('always', os.getpid() + 1, calls=calls))
        self.assertEqual(calls[-1], ['sudo', '-n', '/usr/bin/systemctl', 'restart', 'sentinel-commander'])


if __name__ == '__main__':
    unittest.main()
