"""Two SQLite libraries in one process drop each other's locks and damage the database: rag must not bring a second one."""
import os
import subprocess
import sys
import unittest

_ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
_CODE = """
import sys, types
import %s
own = sys.modules.get("sqlite3")
fake = types.ModuleType("pysqlite3"); fake.connect = None
sys.modules["pysqlite3"] = fake
sys.modules["chromadb"] = types.ModuleType("chromadb")
src = open("sentinel/rag.py", encoding="utf-8").read().split("import os")[0]
exec(src)
print("kept" if own is not None and sys.modules["sqlite3"] is own else "switched")
"""


class TestOneSqlite(unittest.TestCase):
    def run_code(self, first):
        r = subprocess.run([sys.executable, "-c", _CODE % first], cwd=_ROOT, capture_output=True, text=True, timeout=60)
        return r.stdout.strip() or r.stderr

    def test_a_loaded_library_is_kept(self):
        self.assertEqual(self.run_code("sqlite3"), "kept")

    def test_switch_before_the_first_use(self):
        self.assertEqual(self.run_code("os"), "switched")


if __name__ == "__main__":
    unittest.main()
