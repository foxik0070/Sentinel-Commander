"""A time stored as ISO text ('…T…+00:00') compared as text with datetime('now') stretches a window to the whole day."""
import os
import re
import sqlite3
import unittest
from unittest import mock
from datetime import datetime, timedelta, timezone

from tests.test_selfcheck import env  # noqa: F401  (fixture)
from sentinel import selfcheck, state

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sentinel")
# file, column: written by SQLite itself (column default or datetime('now')), so it has the same form
OWN_FORM = {("api_audit", "ts"), ("health_snapshots", "timestamp"), ("sentinel_errors", "timestamp"),
            ("webhook_deliveries", "created_at"), ("ai_audit", "created_at"), ("ai_feedback", "created_at"),
            ("notify_log", "ts"), ("people_messages", "created_at"), ("root_audit", "connected_at")}
PLAIN = re.compile(r"(?<![(\w.])(\w+)\s*[<>]=?\s*datetime\(")


def _sql_lines():
    for d, _, files in os.walk(ROOT):
        for name in files:
            if name.endswith(".py"):
                with open(os.path.join(d, name), encoding="utf-8") as f:
                    lines = f.read().split("\n")
                for n, line in enumerate(lines):
                    if PLAIN.search(line):
                        yield os.path.join(d, name), n, PLAIN.findall(line), " ".join(lines[max(0, n - 12):n + 1])


class TestNoTextComparison(unittest.TestCase):
    def test_only_columns_sqlite_writes_are_compared_as_text(self):
        bad = []
        for path, n, columns, before in _sql_lines():
            tables = re.findall(r"(?:FROM|UPDATE)\s+(\w+)", before)
            for column in columns:
                if not tables or (tables[-1], column) not in OWN_FORM:
                    bad.append("%s:%d %s" % (path, n + 1, column))
        self.assertEqual(bad, [])


def test_a_task_waiting_longer_than_the_limit_is_stuck_the_same_day(env):
    c = sqlite3.connect(state.DB_FILE)
    old = (datetime.now(timezone.utc) - timedelta(minutes=45)).isoformat()
    c.execute("INSERT INTO task_queue (status, created_at) VALUES ('pending', ?)", (old,))
    c.commit()
    c.close()
    assert "1 task" in selfcheck.check()["queue_stuck"][1]


from tests.test_audit_184 import _App, _basic  # noqa: E402
from sentinel import config  # noqa: E402


class TestWindowedPages(_App):
    """Every rewritten query still runs: the number of its parameters fits."""

    def test_pages_answer(self):
        boss = _basic(config.WEB_USER, config.WEB_PASS)
        c = self.app.test_client()
        old = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        db = sqlite3.connect(state.DB_FILE)
        for i in range(10):
            db.execute("INSERT INTO telemetry (timestamp, category, metric, value) VALUES (?,'h1','disk_pct',?)", (old, i))
        db.commit()
        db.close()
        for url in ("/api/predictions", "/api/predictions/capacity", "/api/agents/h1/telemetry", "/api/agents/compare?a=h1&b=h2",
                    "/api/export/telemetry.csv", "/metrics?token=scrape~me", "/api/dashboard"):
            with mock.patch.object(config, "PROMETHEUS_SCRAPE_TOKEN", "scrape~me", create=True):
                r = c.get(url, headers=boss)
            self.assertEqual(r.status_code, 200, url)
            self.assertNotIn(b'"error"', r.data[:200], url)
        r = c.post("/api/reports/capacity_plan", json={"days": 7}, headers=boss)          # no AI here, the query still runs
        self.assertNotIn(b"DB error", r.data)
        r = c.post("/api/telemetry/compare", json={"metric": "disk_pct"}, headers=boss)
        self.assertEqual(r.get_json()["current"]["count"], 10)


def test_no_deprecated_utcnow_in_the_server():
    import glob
    for path in glob.glob(os.path.join(os.path.dirname(__file__), os.pardir, "sentinel", "**", "*.py"), recursive=True):
        with open(path, encoding="utf-8") as f:
            assert "datetime.utcnow(" not in f.read().replace("(datetime.utcnow() is deprecated)", ""), path
