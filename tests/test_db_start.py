"""Starting the service must never delete database files, and files it cannot write are named clearly."""
import os

import pytest

from sentinel import state_base

BUILD = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "packaging", "build.sh")


@pytest.mark.skipif(not os.path.isfile(BUILD), reason="packaging scripts are only in the monorepo")
def test_the_unit_does_not_touch_the_database_before_the_start():
    with open(BUILD, encoding="utf-8") as f:
        code = [line for line in f.read().splitlines() if not line.lstrip().startswith("#")]
    assert not [line for line in code if "sentinel_state.db" in line or "wal_checkpoint" in line]


def test_writable_database_says_nothing(tmp_path):
    db = tmp_path / "s.db"
    db.write_bytes(b"")
    assert state_base.unwritable_db_files(str(db)) is None
    assert state_base.unwritable_db_files(str(tmp_path / "new.db")) is None      # not created yet


@pytest.mark.parametrize("bad", ["s.db", "s.db-wal", "s.db-shm", ""])
def test_a_file_of_another_user_is_named(tmp_path, monkeypatch, bad):
    db = tmp_path / "s.db"
    for suffix in ("", "-wal", "-shm"):
        (tmp_path / ("s.db" + suffix)).write_bytes(b"x")
    target = str(tmp_path / bad) if bad else str(tmp_path)
    monkeypatch.setattr(state_base.os, "access", lambda p, mode: str(p) != target)     # root may write anything
    msg = state_base.unwritable_db_files(str(db))
    assert target in msg and "chown" in msg
    assert sorted(p.name for p in tmp_path.iterdir()) == ["s.db", "s.db-shm", "s.db-wal"]
