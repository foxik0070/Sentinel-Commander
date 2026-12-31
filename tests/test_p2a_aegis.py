"""Alerts the network sensor sends late (after an outage) and reports it sends twice."""
import os
import sqlite3
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from sentinel import state, state_aegis, state_issues
from sentinel.routes import aegis as aegis_routes

ALERT = {"sid": 2000001, "signature": "ET MALWARE Test C2", "category": "Misc", "severity": 1,
         "src_ip": "192.0.2.10", "dest_ip": "203.0.113.5", "flow_id": 42}
KEY = "AEGIS|sensor-1|sid:2000001"


def _ago(seconds):
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat()


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.tmp.close()
        self.orig = state.DB_FILE
        state.DB_FILE = self.tmp.name
        state._local = threading.local()
        state.init_db()
        state_issues._invalidate_ignored()

    def tearDown(self):
        state.DB_FILE = self.orig
        os.unlink(self.tmp.name)


class TestTwice(Base):
    def test_a_report_sent_again_is_stored_once(self):
        body = {"host": "sensor-1", "alerts": [dict(ALERT, ts=_ago(30))]}
        first, _ = state_aegis.ingest("sensor-1", body)
        again, _ = state_aegis.ingest("sensor-1", body)
        self.assertEqual((len(first), len(again)), (1, 0))
        self.assertEqual(state_aegis.alerts()["total"], 1)

    def test_another_flow_time_signature_or_source_is_another_alert(self):
        ts = _ago(30)
        base = dict(ALERT, ts=ts)
        state_aegis.ingest("sensor-1", {"alerts": [base, dict(base, flow_id=43), dict(base, sid=7),
                                                   dict(base, src_ip="192.0.2.11"), dict(base, ts=_ago(29))]})
        state_aegis.ingest("sensor-2", {"alerts": [base]})
        self.assertEqual(state_aegis.alerts()["total"], 6)


class TestLate(Base):
    def _report(self, *ages):
        alerts = [dict(ALERT, ts=_ago(a), flow_id=i) for i, a in enumerate(ages)]
        return {"host": "sensor-1", "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "alerts": alerts}

    def _handle(self, body):
        new, _ = state_aegis.ingest("sensor-1", body)
        with mock.patch("sentinel.notifier.notify") as told:
            fresh = aegis_routes._take_alerts("sensor-1", body.get("ts"), new)
        return new, fresh, told

    def test_old_alerts_open_a_quiet_finding_with_their_time(self):
        new, fresh, told = self._handle(self._report(7200))
        self.assertEqual((len(new), fresh), (1, []))
        p = state.get_problem(KEY)
        age = datetime.now(timezone.utc) - datetime.fromisoformat(p["last_seen"])
        self.assertAlmostEqual(age.total_seconds(), 7200, delta=60)
        self.assertEqual(p["first_seen"], p["last_seen"])
        told.assert_not_called()

    def test_young_alerts_go_on_to_blocking(self):
        _, fresh, _ = self._handle(self._report(7200, 60))
        self.assertEqual([a["flow_id"] for a in fresh], [1])
        self.assertIsNotNone(state.get_problem(KEY))

    def test_old_alerts_do_not_move_an_open_finding_back(self):
        self._handle(self._report(30))
        before = state.get_problem(KEY)
        self._handle(dict(self._report(7200), alerts=[dict(ALERT, ts=_ago(7200), flow_id=9)]))
        self.assertEqual(state.get_problem(KEY)["last_seen"], before["last_seen"])

    def test_without_a_time_of_the_report_everything_is_young(self):
        body = self._report(7200)
        body.pop("ts")
        _, fresh, _ = self._handle(body)
        self.assertEqual(len(fresh), 1)


if __name__ == "__main__":
    unittest.main()
