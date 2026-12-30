"""A wildcard in an allow rule stands for plain arguments, never for shell syntax.

A rule that itself contains '|' and '>' used to let its '*' add pipes and
redirects of its own, so any command could be run. Stored rules are matched by
the same code, so they need no migration.
"""
import os
import sys
import unittest
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import policy, state_agents

_DU = "du -sh /var/* /home/* /tmp/* 2>/dev/null | sort -rh | head -20"
_CHAIN = "journalctl --rotate && journalctl --vacuum-time=*; df -h > /tmp/df.txt"


def _du(filled):
    return _DU.replace("/var/*", "/var/" + filled)


_PAYLOADS = [
    "x | id", "x | tee /var/tmp/proof", "x > /etc/motd", "x >> /etc/motd", "x < /etc/shadow",
    "x; id", "x && id", "x || id", "x & id", "x\nid", "x\rid", "x\tid", "x\\", "x\\; id",
    "$(id)", "${IFS}", "$HOME", "`id`", "<(id)", ">(id)", "(id)", "{a,b}",
    "'", '"', "x' 'y", '"$(id)"', "x #", "!x", "*", "?", "[a-z]", "~",
    "x\u0000", "x\u2028y",
]


class TestWildcardCannotAddShellSyntax(unittest.TestCase):
    def _check(self, rules, cmd):
        rows = [{"pattern": p} for p in rules]
        with patch.object(state_agents, "list_allowed_commands", return_value=rows):
            allowed = state_agents.check_command_allowed(cmd) is not None
        # the block explanation must agree with the real check
        self.assertEqual(allowed, policy._match_allowlist(cmd.strip(), rows) is not None, repr(cmd))
        return allowed

    def test_payloads_in_a_rule_that_has_metacharacters(self):
        for bad in _PAYLOADS:
            if _du(bad) != _DU:     # filling '*' with '*' gives the rule itself
                self.assertFalse(self._check([_DU], _du(bad)), repr(bad))

    def test_payloads_at_the_end_and_in_the_middle(self):
        for rule in ["systemctl restart *", "cat /var/log/* | head", 'grep "*" /var/log/syslog',
                     "ping -c ? example.org", "tail /var/log/[!x]*"]:
            for bad in _PAYLOADS:
                for wild in ("*", "?", "[!x]"):
                    if wild in rule:
                        cmd = rule.replace(wild, "a" + bad + "b", 1)
                        if cmd != rule:
                            self.assertFalse(self._check([rule], cmd), (rule, cmd))

    def test_reported_bypasses(self):
        tail = " /home/x /tmp/x 2>/dev/null | sort -rh | head -20"
        for head in ["du -sh /var/x | id | tee /var/tmp/proof", "du -sh /var/x > /etc/motd",
                     "du -sh /var/x | sh /var/tmp/s"]:
            self.assertFalse(self._check([_DU], head + tail), head)

    def test_single_character_and_class_match_one_safe_character_only(self):
        for bad in ";|&<>$`\n'\"\\(){}*?#":
            if bad != "?":          # that one is the rule itself
                self.assertFalse(self._check(["ls a?b"], f"ls a{bad}b"), repr(bad))
            self.assertFalse(self._check(["ls a[!z]b"], f"ls a{bad}b"), repr(bad))
            self.assertFalse(self._check(["ls a[;|x]b"], f"ls a{bad}b"), repr(bad))

    def test_the_rule_as_written_still_runs(self):
        for rule in [_DU, _CHAIN, "awk '{print $1}' /proc/loadavg", "[ -f /etc/fstab ] && echo ok"]:
            self.assertTrue(self._check([rule], rule), rule)

    def test_plain_arguments_still_match(self):
        for rule, cmd in [
            (_DU, _DU.replace("*", "log")),
            (_CHAIN, _CHAIN.replace("=*", "=7d")),
            ("systemctl restart *", "systemctl restart getty@tty1.service"),
            ("systemctl restart *.service", "systemctl restart a.service b-c_d.service"),
            ("apt-get install -y *", "apt-get install -y libstdc++6=12.2.0-14:amd64"),
            ("ping -c ? *", "ping -c 3 192.0.2.10"),
            ("ls /var/log/*", "ls /var/log/app,1/%h/příliš.log"),
            ("tail -n [0-9][!a-z] /var/log/syslog", "tail -n 50 /var/log/syslog"),
        ]:
            self.assertTrue(self._check([rule], cmd), (rule, cmd))

    def test_a_broken_rule_matches_nothing_else(self):
        self.assertFalse(self._check(["ls [z-a]"], "ls b"))
        self.assertTrue(self._check(["ls [z-a]", "df *"], "df /tmp"))
        self.assertFalse(self._check(["df *"], "df -h"))   # an option is written out in the rule


if __name__ == "__main__":
    unittest.main()
