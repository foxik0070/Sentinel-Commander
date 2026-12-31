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

    def test_similar_findings_show_the_note_as_text(self):
        code = r"""
const src = require('fs').readFileSync(process.argv[2], 'utf8'), pick = re => src.match(re)[0];
const el = {style: {}, innerHTML: ''};
global.document = {getElementById: () => el};
global.t = k => k;
const one = note => ({host: 'web-01', similarity: .5, last_line: 'x', resolved_at: '', note});
global.fetch = async () => ({json: async () => ({similar: [one('<img src=x> restarted'), one('')]})});
eval(pick(/function _escape\(s\)[\s\S]*?\n}\n/) + pick(/async function _openSimilarModal[\s\S]*?\n}\n/)
    + "; _openSimilarModal('x').then(() => console.log(el.innerHTML));");
"""
        out = subprocess.run(["node", "-", _JS], input=code, capture_output=True, text=True, timeout=30)
        self.assertIn("&lt;img src=x&gt; restarted", out.stdout, out.stderr)
        self.assertNotIn("<img", out.stdout)
        self.assertEqual(out.stdout.count("fa-comment"), 1)


if __name__ == "__main__":
    unittest.main()
