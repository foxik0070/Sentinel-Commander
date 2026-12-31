"""After the nightly VACUUM the write-ahead log must not stay as large as the database (it raised wal_large on a 500 MB DB)."""
import os
import sqlite3
import sys
import tempfile
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import state, state_base  # noqa: E402


class TestWalAfterVacuum(unittest.TestCase):

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self._orig = (state.DB_FILE, state_base.DB_FILE)
        state.DB_FILE = state_base.DB_FILE = os.path.join(self._dir.name, "s.db")
        c = sqlite3.connect(state.DB_FILE)
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("CREATE TABLE t (a INTEGER, b BLOB)")
        c.executemany("INSERT INTO t VALUES (?, ?)", ((i, b"x" * 2000) for i in range(6000)))
        c.commit()
        c.execute("DELETE FROM t WHERE a % 2 = 0")        # fragmentation, so VACUUM has work to do
        c.commit()
        c.close()

    def tearDown(self):
        state.DB_FILE, state_base.DB_FILE = self._orig
        self._dir.cleanup()

    def test_wal_is_truncated_after_vacuum(self):
        wal = state.DB_FILE + "-wal"
        keeper = sqlite3.connect(state.DB_FILE)           # in production one connection always stays open
        keeper.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchall()
        try:
            state.run_db_vacuum()
        finally:
            size = os.path.getsize(wal) if os.path.exists(wal) else 0
            keeper.close()
        self.assertLess(size, 1024 * 1024)
        c = sqlite3.connect(state.DB_FILE)
        try:
            self.assertEqual(c.execute("SELECT COUNT(*) FROM t").fetchone()[0], 3000)
        finally:
            c.close()

    def test_new_connections_limit_the_wal_size(self):
        c = state_base._get_conn()
        try:
            self.assertEqual(c.execute("PRAGMA journal_size_limit").fetchone()[0], 67108864)
        finally:
            c.close()


if __name__ == "__main__":
    unittest.main()
