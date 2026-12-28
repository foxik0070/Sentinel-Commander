"""Own dialogs instead of the browser's confirm() and prompt()."""
import glob
import os
import re
import shutil
import subprocess
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(os.path.dirname(HERE), "sentinel")
NATIVE = re.compile(r"(?<![\w$.])(?:(?:window|self|globalThis)\s*\.\s*)?(?:confirm|prompt)\s*\(")
OWN = re.compile(r"(?<![\w$])_ui(?:Confirm|Prompt)\s*\(")


def _js():
    for p in sorted(glob.glob(os.path.join(ROOT, "static", "script-*.js"))):
        if not p.endswith(".min.js"):
            with open(p, encoding="utf-8") as f:
                yield os.path.basename(p), f.read().split("\n")


class Dialogs(unittest.TestCase):
    def test_no_native_dialog(self):
        bad = [f"{n}:{i}" for n, lines in _js() for i, line in enumerate(lines, 1)
               if NATIVE.search(line) and not line.lstrip().startswith("//")]
        self.assertEqual(bad, [], "use await _uiConfirm()/_uiPrompt()")

    def test_no_native_dialog_in_html(self):
        attr = re.compile(r"on\w+=[^>]*(?<![\w$.])(?:window\.)?(?:confirm|prompt)\(")
        files = glob.glob(os.path.join(ROOT, "templates", "**", "*.html"), recursive=True) + glob.glob(os.path.join(ROOT, "**", "*.py"), recursive=True)
        bad = []
        for p in files:
            with open(p, encoding="utf-8") as f:
                bad += [f"{os.path.relpath(p, ROOT)}:{i}" for i, line in enumerate(f, 1) if attr.search(line)]
        self.assertEqual(bad, [])

    def test_every_answer_is_awaited(self):
        # A promise is always true: a missing await would run the action without an answer.
        n = 0
        for name, lines in _js():
            for i, line in enumerate(lines, 1):
                if line.lstrip().startswith(("//", "function _ui")):
                    continue
                for m in OWN.finditer(line):
                    n += 1
                    self.assertTrue(line[:m.start()].endswith("await "), f"{name}:{i}")
        self.assertGreater(n, 60)

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_logic(self):
        r = subprocess.run(["node", os.path.join(HERE, "ui_dialogs.js"), os.path.join(ROOT, "static", "script-base.js")],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual((r.stdout.strip(), r.stderr), ("OK", ""))


if __name__ == "__main__":
    unittest.main()
