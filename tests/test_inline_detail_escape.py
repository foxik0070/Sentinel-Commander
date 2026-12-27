"""Text of a finding (anybody can put markup there, e.g. as a User-Agent) never becomes markup in the detail."""
import os
import shutil
import subprocess
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_JS = os.path.join(_HERE, "..", "sentinel", "static", "script-modals.js")


@unittest.skipUnless(shutil.which("node"), "needs node")
class TestInlineDetail(unittest.TestCase):
    def test_finding_text_and_tool_name_are_escaped(self):
        out = subprocess.run(["node", os.path.join(_HERE, "inline_detail_escape.js"), _JS],
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(out.stdout.strip(), "SAFE", out.stderr)


if __name__ == "__main__":
    unittest.main()
