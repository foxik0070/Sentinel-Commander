"""The privilege level shown next to a component's version is what the component measured."""
import subprocess
import unittest
from unittest import mock

from sentinel import privilege


class PrivilegeTest(unittest.TestCase):
    def setUp(self):
        privilege._server = None
        self.addCleanup(setattr, privilege, "_server", None)

    def test_only_known_words_are_accepted(self):
        for value in privilege.LEVELS:
            self.assertEqual(privilege.shown(value), value)
        for value in (None, "", "ROOT", "<img src=x>", "2026.12.093", 1, True, ["root"], {"root": 1}):
            self.assertIsNone(privilege.clean(value))
            self.assertEqual(privilege.shown(value), "unknown")

    def test_server_measures_itself(self):
        for euid, caps, sudo, level in ((0, False, False, "root"), (999, True, False, "limited"),
                                        (999, False, True, "limited"), (999, False, False, "none")):
            privilege._server = None
            with mock.patch.object(privilege.os, "geteuid", return_value=euid, create=True), \
                    mock.patch.object(privilege, "_has_capabilities", return_value=caps), \
                    mock.patch.object(privilege, "_has_sudo", return_value=sudo):
                self.assertEqual(privilege.server(), level)

    def test_missing_or_refused_sudo_is_no_right(self):
        for effect in (OSError(), subprocess.TimeoutExpired("sudo", 5)):
            with mock.patch.object(privilege.subprocess, "run", side_effect=effect):
                self.assertFalse(privilege._has_sudo())
        with mock.patch.object(privilege.subprocess, "run", return_value=mock.Mock(returncode=1)):
            self.assertFalse(privilege._has_sudo())


if __name__ == "__main__":
    unittest.main()
