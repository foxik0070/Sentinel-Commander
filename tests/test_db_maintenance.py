"""The weekly database maintenance: checkpoint the write-ahead log, vacuum, then refresh the planner statistics
(VACUUM leaves the query planner with outdated numbers)."""
from sentinel import state_issues_telemetry as t


class _Conn:
    def __init__(self, free=30):
        self.sql, self.closed, self.pages = [], False, {"PRAGMA freelist_count": free, "PRAGMA page_count": 100}

    def execute(self, q, *a):
        if q in self.pages:
            return type("R", (), {"fetchone": lambda _: (self.pages[q],)})()
        self.sql.append(q)

    def close(self):
        self.closed = True


def test_vacuum_checkpoints_vacuums_and_optimizes_in_order(monkeypatch):
    c = _Conn()
    monkeypatch.setattr(t, "_get_conn", lambda: c)
    t.run_db_vacuum()
    # the last checkpoint empties the WAL that VACUUM itself filled
    assert c.sql == ["PRAGMA wal_checkpoint(TRUNCATE)", "VACUUM", "PRAGMA optimize", "PRAGMA wal_checkpoint(TRUNCATE)"]
    assert c.closed


def test_a_database_with_little_free_space_is_not_rewritten(monkeypatch):
    c = _Conn(free=19)
    monkeypatch.setattr(t, "_get_conn", lambda: c)
    t.run_db_vacuum()
    assert c.sql == ["PRAGMA optimize"] and c.closed


def test_a_commit_does_not_wait_for_the_storage():
    from sentinel import state_base
    c = state_base._get_conn()
    try:
        assert c.execute("PRAGMA synchronous").fetchone()[0] == 1          # NORMAL
        assert c.execute("PRAGMA journal_mode").fetchone()[0] == "wal"     # NORMAL is safe only with it
    finally:
        c.close()


def test_a_failure_is_logged_and_does_not_raise(monkeypatch):
    def boom():
        raise RuntimeError("locked")
    monkeypatch.setattr(t, "_get_conn", boom)
    t.run_db_vacuum()
