import threading

import pytest

from sentinel import state
from sentinel import state_issues_telemetry as telemetry


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "DB_FILE", str(tmp_path / "t.db"))
    state.init_db()
    conn = state._get_conn()
    yield conn
    conn.close()


def add(conn, rows):
    conn.executemany("INSERT INTO telemetry (timestamp, category, metric, value) VALUES (?,?,?,?)", rows)


def rows(conn):
    return conn.execute("SELECT timestamp, category, metric, value FROM telemetry ORDER BY category, metric, timestamp").fetchall()


def test_machines_are_averaged_separately_and_both_time_formats_count(db):
    add(db, [("2020-01-01T10:05:00.000001+00:00", "a", "cpu", 1.0), ("2020-01-01 10:50:00", "a", "cpu", 3.0),
             ("2020-01-01T10:10:00+00:00", "b", "cpu", 10.0), ("2020-01-01T10:20:00+00:00", "b", "cpu", 20.0),
             ("2020-01-01T11:00:00+00:00", "a", "cpu", 7.0), ("2999-01-01T10:00:00+00:00", "a", "cpu", 1.0),
             ("2999-01-01T10:30:00+00:00", "a", "cpu", 2.0)])
    assert telemetry.aggregate_telemetry(24) == 2
    assert rows(db) == [("2020-01-01T10:00:00", "a", "cpu", 2.0), ("2020-01-01T11:00:00+00:00", "a", "cpu", 7.0),
                        ("2999-01-01T10:00:00+00:00", "a", "cpu", 1.0), ("2999-01-01T10:30:00+00:00", "a", "cpu", 2.0),
                        ("2020-01-01T10:00:00", "b", "cpu", 15.0)]
    assert telemetry.aggregate_telemetry(24) == 0


def test_the_rewrite_uses_the_index(db, monkeypatch):
    add(db, [("2020-01-01T10:%02d:00+00:00" % m, "a", "cpu", 1.0) for m in (1, 2)])
    seen = []
    real = telemetry._get_conn

    def traced():
        conn = real()
        conn.set_trace_callback(seen.append)
        return conn

    monkeypatch.setattr(telemetry, "_get_conn", traced)
    assert telemetry.aggregate_telemetry(24) == 1
    queries = [q for q in seen if q.startswith(("SELECT category, AVG", "DELETE FROM telemetry"))]
    assert len(queries) == 2, seen
    for query in queries:
        plan = " ".join(r[3] for r in db.execute("EXPLAIN QUERY PLAN " + query))
        assert "idx_telemetry_metric (metric=? AND timestamp>? AND timestamp<?)" in plan, plan
        assert "SCAN" not in plan and "idx_telemetry_cat" not in plan, plan


def test_the_lock_is_free_between_batches(db, monkeypatch):
    add(db, [("2020-01-01T%02d:%02d:00+00:00" % (h, m), "a", "cpu", 1.0) for h in range(6) for m in (1, 2)])
    free = []

    me = threading.current_thread()

    def probe(_):
        # time.sleep is patched for the whole process: ignore threads left over from other tests
        if threading.current_thread() is not me:
            return
        t = threading.Thread(target=lambda: free.append(state.db_lock.acquire(timeout=1) and not state.db_lock.release()))
        t.start()
        t.join()

    monkeypatch.setattr(telemetry.time, "sleep", probe)
    assert telemetry.aggregate_telemetry(24, batch_hours=2) == 6
    assert free == [True, True, True]
