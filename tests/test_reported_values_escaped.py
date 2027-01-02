"""Values that machines report or administrators store never become markup, and agent tokens never reach the browser."""
import os
import re
import unittest
from unittest import mock

_STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sentinel", "static")
EVIL = "<img src=x onerror=alert(1)>'\""


def _js(name):
    with open(os.path.join(_STATIC, name), encoding="utf-8") as f:
        return f.read()


class TestScripts(unittest.TestCase):
    def test_no_raw_value_in_a_template(self):
        raw = {
            "script-seccenter.js": [r"fail2ban \|\| \{\}\)\.banned \|\| 0"],
            "script-aegis.js": [r"npu\.load \+", r"npu\.freq_mhz \+", r"p\.speed \+"],
            "script-agents.js": [r"\$\{t\.(above|below|channel)\}", r"\$\{typeIcon\} \$\{hostname\}", r'href="\$\{webUiUrl\}',
                                 r"\$\{rule\.id\}", r"\$\{v\}</td>"],
            "script-ui.js": [r"\$\{sv\.instance_name", r"int_topic_prefix'\), details", r"\), `\$\{details\.host\}"],
            "script-modals.js": [r"\$\{fullMsg\}"],
        }
        for name, patterns in raw.items():
            for p in patterns:
                self.assertIsNone(re.search(p, _js(name)), f"{name}: {p}")


class TestStatusHtml(unittest.TestCase):
    def test_plugin_name_in_the_status_view(self):
        from sentinel import chat_render, state
        cls = next(c for c in vars(chat_render).values() if isinstance(c, type) and hasattr(c, "get_status_html"))
        obj = cls.__new__(cls)
        obj.ignored_issues = {}
        issues = [{"key": f"k{n}", "plugin_name": EVIL, "host": "h", "channel_type": "agent"} for n in range(5)]
        with mock.patch.object(state, "get_active_issues", return_value=issues), \
                mock.patch.object(state, "get_snoozed_count", return_value=0), \
                mock.patch.object(cls, "_render_issue_card", return_value=""):
            html = obj.get_status_html("admin")
        self.assertIn("+ 2 more", html)
        self.assertNotIn("<IMG", html.upper())


if __name__ == "__main__":
    unittest.main()
