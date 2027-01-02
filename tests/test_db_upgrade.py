"""Upgrade of a database made by older releases (S-039).

tests/fixtures/db/<tag>.sql is the schema `init_db()` of that release created. To add one: run that tag's init_db()
on an empty directory and write out sqlite_master.
"""
import glob
import os

import pytest

from sentinel import state

FIXTURES = sorted(glob.glob(os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "db", "*.sql")))


def _connect(path):
    return state.sqlite3.connect(path)


def _columns(path):
    c = _connect(path)
    try:
        tables = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        return {t: {r[1] for r in c.execute(f'PRAGMA table_info("{t}")')} for t in tables}
    finally:
        c.close()


def _init(monkeypatch, path):
    monkeypatch.setattr(state, "DB_FILE", str(path))
    state.init_db()


def test_there_are_older_schemas_to_test():
    assert len(FIXTURES) >= 3


@pytest.mark.parametrize("schema", FIXTURES, ids=[os.path.basename(f)[:-4] for f in FIXTURES])
def test_an_older_database_is_upgraded_and_keeps_its_data(schema, tmp_path, monkeypatch):
    old = tmp_path / "old.db"
    c = _connect(str(old))
    with open(schema, encoding="utf-8") as f:
        c.executescript(f.read())
    c.execute("INSERT INTO problems (key, status, channel_type, last_seen, missing_count, details) VALUES "
              "('AGENT|web-1|disk', 'active', 'infra', '2026-12-01T10:00:00+00:00', 0, "
              "'{\"host\": \"web-1\", \"last_line\": \"disk full\", \"plugin_name\": \"agent_disk\"}')")
    c.execute("INSERT INTO agents (hostname, token) VALUES ('web-1', 'token~of~web')")
    c.commit()
    c.close()

    _init(monkeypatch, old)
    _init(monkeypatch, old)                                  # a second start changes nothing and does not fail
    fresh = tmp_path / "fresh.db"
    _init(monkeypatch, fresh)

    upgraded, wanted = _columns(str(old)), _columns(str(fresh))
    missing = {t: sorted(cols - upgraded.get(t, set())) for t, cols in wanted.items() if cols - upgraded.get(t, set())}
    assert not missing
    c = _connect(str(old))
    try:
        assert c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert c.execute("SELECT status, channel_type FROM problems WHERE key='AGENT|web-1|disk'").fetchone() == ("active", "infra")
        assert c.execute("SELECT token FROM agents WHERE hostname='web-1'").fetchone()[0]
    finally:
        c.close()
