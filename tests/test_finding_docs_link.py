import os
import shutil
import subprocess
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(HERE, "..", "sentinel", "static")


class TestFindingDocsLink(unittest.TestCase):
    def test_detail_has_the_button(self):
        with open(os.path.join(STATIC, "script-incidents.js"), encoding="utf-8") as f:
            self.assertIn("openFindingDocs(this.dataset.kind)", f.read())

    @unittest.skipUnless(shutil.which("node"), "needs node")
    def test_opens_the_row_of_the_kind(self):
        r = subprocess.run(["node", os.path.join(HERE, "finding_docs_link.js"), os.path.join(STATIC, "script-docs.js")],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.stdout.strip(), "OK", r.stderr)


if __name__ == "__main__":
    unittest.main()
