"""Periodic work with a shifted clock and a restart in the middle (S-042): daily cleanup, reports, backups."""
import os
import time
from datetime import datetime
from unittest import mock

import pytest

from sentinel import backup, chat_loops, chat_reports, config, state


class _Stop(BaseException):
    """Ends the endless loop after one pass."""


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "DB_FILE", str(tmp_path / "state.db"))
    state.init_db()
    monkeypatch.setattr(config, "ANALYTICS", {"daily_report_hour": 8})
    monkeypatch.setattr(config, "AI_DIGEST_HOUR", -1)
    monkeypatch.setattr(config, "WEEKLY_REPORT_DAY", 0, raising=False)
    monkeypatch.setattr(config, "WEEKLY_REPORT_HOUR", 8, raising=False)


class _Service(chat_loops.LoopsMixin, chat_reports.ReportsMixin):
    """One start of the maintenance loop: what it keeps in memory is new, the database is not."""

    def __init__(self):
        self.events, self.started, self.user_sessions = [], [], {}

    def log_event(self, kind, text, **_kw):
        self.events.append((kind, text))

    def format_size(self, n):
        return str(n)

    def _run_escalation_rules(self):
        pass

    _save_health_snapshot = _run_self_monitor_webhook = _generate_hourly_joke = _run_escalation_rules


def _one_pass(now):
    """Starts the loop at `now`, lets it do one pass -> names of the threads it started."""
    service = _Service()

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return now if tz is None else now.astimezone(tz)

    class Thread:
        def __init__(self, target=None, name="", **_kw):
            self.name = name

        def start(self):
            service.started.append(self.name)

        def is_alive(self):
            return False

    with mock.patch.object(chat_loops, "datetime", Clock), mock.patch.object(chat_loops.threading, "Thread", Thread), \
            mock.patch.object(chat_loops.time, "sleep", side_effect=_Stop), pytest.raises(_Stop):
        service.daily_cleanup_loop()
    assert not [e for e in service.events if e[0] == "maintenance_error"]
    service.cleaned = any(e[0] == "maintenance_done" for e in service.events)
    return service


def test_the_cleanup_runs_once_a_day_over_restarts_and_catches_up(db):
    assert not _one_pass(datetime(2027, 1, 4, 10, 0)).cleaned     # the first start waits for the night
    assert not _one_pass(datetime(2027, 1, 5, 2, 59)).cleaned
    assert _one_pass(datetime(2027, 1, 5, 3, 1)).cleaned
    assert not _one_pass(datetime(2027, 1, 5, 3, 5)).cleaned      # restarted in the same night
    assert not _one_pass(datetime(2027, 1, 6, 1, 0)).cleaned
    assert _one_pass(datetime(2027, 1, 7, 15, 0)).cleaned         # the machine was off at night


def test_a_restart_within_the_report_hour_sends_nothing_twice(db):
    monday = datetime(2027, 1, 4, 8, 0)
    first, second = _one_pass(monday), _one_pass(monday.replace(minute=20))
    assert {"DailyReport", "WeeklyReport"} <= set(first.started)
    assert not {"DailyReport", "WeeklyReport"} & set(second.started)
    assert "DailyReport" in _one_pass(datetime(2027, 1, 5, 8, 40)).started


def test_a_scheduled_backup_follows_the_age_of_the_newest_one_not_the_uptime(db, tmp_path, monkeypatch):
    monkeypatch.setattr(config, "BACKUP", {"enabled": True, "interval_hours": 24, "directory": str(tmp_path / "backups")}, raising=False)
    monkeypatch.setattr(backup, "_cfg", lambda: config.BACKUP)
    made = []
    os.makedirs(tmp_path / "backups")
    monkeypatch.setattr(backup, "directory", lambda: str(tmp_path / "backups"))
    monkeypatch.setattr(backup, "listing", lambda: [{"name": n} for n in sorted(os.listdir(tmp_path / "backups"), reverse=True)])

    def create():
        made.append(len(made))
        (tmp_path / "backups" / f"b{len(made)}").write_text("x")
        return made[-1]
    monkeypatch.setattr(backup, "create", create)
    backup.run_if_due()
    backup.run_if_due()                                           # right after a restart
    assert len(made) == 1
    old = time.time() - 25 * 3600
    os.utime(tmp_path / "backups" / "b1", (old, old))
    backup.run_if_due()
    assert len(made) == 2
