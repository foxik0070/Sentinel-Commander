"""Agent ingest must not queue behind the global state lock or pay one disk sync per row.

Connections are in autocommit mode: without BEGIN every statement of a batch is its own commit, synced to disk
while db_lock is held. Single SELECTs need no db_lock at all, a WAL reader blocks nobody.
"""
import threading
from datetime import datetime, timezone

import pytest

from sentinel import config, state, state_aegis, state_base
from sentinel import state_issues_admin as admin
from sentinel import state_issues_telemetry as telemetry
from sentinel.routes import agents as agents_routes


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "DB_FILE", str(tmp_path / "t.db"))
    state.init_db()
    yield


def _trace(monkeypatch, module, seen):
    """Records (statement, inside a transaction, db_lock free for another thread) of the module's connections."""
    real = module._get_conn

    def probe(out):
        got = state_base.db_lock.acquire(timeout=0.05)
        if got:
            state_base.db_lock.release()
        out.append(got)

    def get_conn():
        conn = real()

        def cb(sql):
            free = []
            t = threading.Thread(target=probe, args=(free,))
            t.start()
            t.join()
            seen.append((sql.lstrip(), conn.in_transaction, free[0]))
            if sql.lstrip().startswith("SELECT value FROM telemetry"):
                one_at_a_time.append(telemetry._history_lock.locked())
        conn.set_trace_callback(cb)
        return conn
    monkeypatch.setattr(module, "_get_conn", get_conn)


one_at_a_time = []


def _loose_writes(seen):
    return [s[:60] for s, in_tx, _ in seen if s.split()[0] in ("INSERT", "UPDATE", "DELETE") and not in_tx]


BODY = {"status": {}, "alerts": [{"sid": 1, "src_ip": "192.0.2.1", "dest_ip": "192.0.2.2"}] * 3,
        "flows": [{"ip": "192.0.2.1", "peer": "198.51.100.1", "port": 443}],
        "dns": [{"ip": "192.0.2.1", "name": "a.example.org"}]}


def test_a_sensor_report_is_one_transaction(db, monkeypatch):
    seen = []
    _trace(monkeypatch, state_aegis, seen)
    new_alerts, _ = state_aegis.ingest("br", BODY)
    assert len(new_alerts) == 3
    assert not _loose_writes(seen)
    assert state_aegis.significant_count(24) == 0 and len(state_aegis.alerts()["items"]) == 3


def test_a_failed_sensor_report_leaves_nothing_behind(db, monkeypatch):
    def boom(_conn):
        raise RuntimeError("broken")
    monkeypatch.setattr(state_aegis, "_suppressions", boom)
    with pytest.raises(RuntimeError):
        state_aegis.ingest("br", BODY)
    assert state_aegis.sensors() == []


def test_the_telemetry_buffer_is_written_in_one_transaction(db, monkeypatch):
    seen = []
    _trace(monkeypatch, telemetry, seen)
    for i in range(3):
        telemetry.save_telemetry("m.%d" % i, i, "sentinel")
    telemetry._flush_telemetry_buffer()
    # other tests may leave rows in the shared buffer
    assert sum(s.startswith("INSERT INTO telemetry") for s, _, _ in seen) >= 3
    assert not _loose_writes(seen)


def test_a_snapshot_is_one_transaction_and_its_history_is_read_without_the_lock(db, monkeypatch):
    monkeypatch.setattr(config, "TELEMETRY_ANOMALY_IGNORE", [], raising=False)
    monkeypatch.setattr(config, "TELEMETRY_NORMAL_RANGES", [], raising=False)
    seen = []
    _trace(monkeypatch, telemetry, seen)
    telemetry.save_telemetry_snapshot("host1", {"load.one": 1.0, "load.five": 2.0})
    assert not _loose_writes(seen)
    history = [free for s, _, free in seen if s.startswith("SELECT value FROM telemetry")]
    assert history and all(history)
    assert one_at_a_time and all(one_at_a_time)      # parallel row reads only burn CPU on the GIL


def test_ai_sessions_are_saved_in_one_transaction(db, monkeypatch):
    seen = []
    _trace(monkeypatch, admin, seen)
    admin.save_ai_sessions("host1", [{"pid": 1, "tool": "a"}, {"pid": 2, "tool": "b"}])
    assert sum(s.startswith("INSERT INTO ai_sessions") for s, _, _ in seen) == 2
    assert not _loose_writes(seen)


def test_reads_do_not_wait_for_the_state_lock(db):
    state.register_new_agent("host1", "t" * 16)
    state_aegis.ingest("br", BODY)
    calls = [
        lambda: state.agent_token_candidates("host1"), lambda: state.verify_agent_token("host1", "t" * 16),
        lambda: state.token_known("t" * 16), lambda: state.is_agent_approved("host1"),
        lambda: state.agent_rotation_info("host1"), lambda: agents_routes._in_maintenance_now("host1"),
        state_aegis.sensors, lambda: state_aegis.series("br"), state_aegis.alert_stats,
        lambda: state_aegis._counts.clear() or state_aegis.alert_counts(), state_aegis.significant_count,
        state_aegis.alerts, lambda: state_aegis.alert(1), state_aegis.devices,
        lambda: state_aegis.device_detail("192.0.2.1"), lambda: state_aegis.lookup("192.0.2.1"),
        state_aegis.suppress_list, lambda: state_aegis.commands("br"),
    ]
    done = []
    worker = threading.Thread(target=lambda: [done.append(c()) for c in calls], daemon=True)
    with state_base.db_lock:
        worker.start()
        worker.join(20)
        finished = len(done)
    assert finished == len(calls)
    assert done[0] == ["t" * 16] and done[1] is True and done[2] is True


def test_vacuum_runs_under_the_state_lock(monkeypatch):
    free = []

    class Conn:
        def execute(self, sql):
            if sql == "VACUUM":
                def probe():
                    # the lock of the module: another test may have reloaded state_base with a new one
                    free.append(telemetry.db_lock.acquire(timeout=0.05))
                    if free[-1]:
                        telemetry.db_lock.release()
                t = threading.Thread(target=probe)
                t.start()
                t.join()
            return type("R", (), {"fetchone": lambda _: (100,)})()

        def close(self):
            pass
    monkeypatch.setattr(telemetry, "_get_conn", Conn)
    telemetry.run_db_vacuum()
    assert free == [False]


def test_the_nightly_prune_does_not_vacuum(db, monkeypatch):
    """Freed pages are reused; rewriting the whole database every night stalls all writers. Sunday VACUUM stays."""
    c = state._get_conn()
    old = "2020-01-01T00:00:00+00:00"
    c.execute("BEGIN")
    c.executemany("INSERT INTO telemetry (timestamp, category, metric, value) VALUES (?,?,?,?)",
                  [(old, "a", "m", 1.0)] * 10001)
    c.execute("INSERT INTO telemetry (timestamp, category, metric, value) VALUES (?,?,?,?)",
              (datetime.now(timezone.utc).isoformat(), "a", "m", 1.0))
    c.execute("COMMIT")
    c.close()
    calls = []
    monkeypatch.setattr(telemetry, "run_db_vacuum", lambda: calls.append(1))
    assert telemetry.prune_telemetry(days=2)
    assert calls == []
