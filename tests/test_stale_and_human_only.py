"""Findings only a person closes, saw-tooth disks and machines that stopped sending their inventory."""
import os
import sqlite3
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from sentinel import predictions, security_center, state, vulndb

NOW = datetime(2026, 12, 20, 12, tzinfo=timezone.utc)


class _State(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.orig = state.DB_FILE; state.DB_FILE = os.path.join(self.tmp.name, "s.db")
        state._local = threading.local(); state.init_db()
        p = mock.patch("sentinel.notifier.notify"); p.start(); self.addCleanup(p.stop)

    def tearDown(self):
        state.DB_FILE = self.orig; state._local = threading.local(); self.tmp.cleanup()

    def add(self, key, sql="", args=()):
        state.save_problem(key, {"status": "active", "channel_type": "security", "host": "node1", "last_line": "x",
                                 "severity": "high", "last_seen": datetime.now(timezone.utc).isoformat()})
        c = sqlite3.connect(state.DB_FILE)
        c.execute("UPDATE problems SET severity='high'" + sql + " WHERE key=?", (*args, key))
        c.commit(); c.close()

    def keys(self):
        c = sqlite3.connect(state.DB_FILE)
        out = {r[0] for r in c.execute("SELECT key FROM problems")}
        c.close()
        return out


class HumanOnly(_State):
    def test_cleared_findings_of_human_only_kinds_stay(self):
        kept = ["AGENT|node1|agent_decoy_read", "AGENT|node1|agent_security_file_change", "AGENT|node1|agent_security_auth_ban"]
        for k in kept + ["AGENT|node1|agent_updates"]:
            self.add(k, ", cleared_at=?", (datetime.now(timezone.utc).isoformat(),))
        self.assertEqual([k for k, _h in state.resolve_cleared_noncritical()], ["AGENT|node1|agent_updates"])
        self.assertEqual(self.keys(), set(kept))

    def test_retention_keeps_acknowledged_human_only_findings(self):
        for k in ("AGENT|node1|agent_decoy_read", "AGENT|node1|agent_updates"):
            self.add(k, ", status='acknowledged', last_seen='2020-01-01T00:00:00'")
        state.auto_resolve_old_problems(days=30)
        self.assertEqual(self.keys(), {"AGENT|node1|agent_decoy_read"})


def _disk(days):
    """days: [(average, latest, max)] oldest first."""
    c = sqlite3.connect(":memory:")
    c.execute("CREATE TABLE hw_daily (host TEXT, metric TEXT, day TEXT, vmin REAL, vmax REAL, vsum REAL, n INTEGER, vlast REAL)")
    for i, (avg, last, top) in enumerate(days):
        day = (NOW.date() - timedelta(days=len(days) - 1 - i)).strftime("%Y-%m-%d")
        c.execute("INSERT INTO hw_daily VALUES ('mc','disk_used_pct:/',?,?,?,?,10,?)", (day, 50, top, avg * 10, last))
    return predictions.overview(c, now=NOW)["co_nastane"]


class Disk(unittest.TestCase):
    def test_sawtooth_is_not_filling_up(self):
        days = [(a, last, 96) for a, last in ((70, 60), (74, 90), (68, 55), (77, 95), (71, 58), (73, 80),
                                               (69, 52), (75, 94), (72, 70), (76, 96), (70, 61), (78, 52))]
        self.assertEqual(_disk(days), [])

    def test_sawtooth_with_rising_maxima(self):
        self.assertEqual(_disk([(70, 52, 70 + 2 * i) for i in range(12)]), [])

    def test_after_a_cleanup_nothing_is_predicted(self):
        days = [(60 + 3 * i, 60 + 3 * i, 60 + 3 * i) for i in range(11)] + [(70, 40, 93)]
        self.assertEqual(_disk(days), [])

    def test_real_fill_up_stays_detected(self):
        p = _disk([(80 + i + (i % 3) * 0.5, 80 + i + 0.5, 82 + i) for i in range(12)])
        self.assertEqual((p[0]["kind"], p[0]["value"]), ("full", 91.5))
        self.assertLessEqual(p[0]["days"], 12)

    def test_sudden_ramp_stays_detected(self):
        v = [50] * 10 + [60, 70, 80, 90]
        self.assertTrue(_disk([(x, x, x) for x in v]))

    def test_long_flat_then_steep_rise_is_detected(self):
        v = [40] * 11 + [58, 76, 94]
        self.assertEqual(_disk([(x, x, x) for x in v])[0]["kind"], "full")

    def test_peak_reading_on_a_noisy_disk_is_not_a_rise(self):
        days = [(a, 60, 96) for a in (70, 74, 68, 77, 71, 73, 69, 75, 72, 70, 72)] + [(74, 99, 99)]
        self.assertEqual(_disk(days), [])


class StaleInventory(_State):
    def setUp(self):
        super().setUp()
        c = vulndb._conn()
        with c:
            c.execute("INSERT INTO adv VALUES ('A1','s','critical','','CVE-2026-0001')")
            for host, age in (("fresh", 0), ("weekly", 7), ("gone", 9)):
                seen = (datetime.utcnow() - timedelta(days=age, minutes=5)).isoformat(timespec="seconds") + "Z"
                c.execute("INSERT INTO inventory VALUES (?,'debian','13','k','deb','h',1,?,?,'[]')", (host, seen, seen))
                c.execute("INSERT INTO host_vulns VALUES (?,'CVE-2026-0001','A1','p','1','2','critical',1,0,0.5,'s')", (host,))
                c.execute("INSERT INTO posture VALUES (?,'h',?,?,'{}')", (host, seen, seen))
        c.close()

    def test_one_vulnerability_of_more_packages_counts_once(self):
        c = vulndb._conn()
        with c:
            c.execute("INSERT INTO host_vulns VALUES ('fresh','CVE-2026-0001','A1','p-libs','1',NULL,'high',0,0,0.5,'s')")
            c.execute("INSERT INTO host_vulns VALUES ('fresh','CVE-2026-0002','A2','q','1',NULL,NULL,0,0,0.5,'s')")
        c.close()
        h = next(x for x in vulndb.overview()["hosts"] if x["host"] == "fresh")
        self.assertEqual((h["total"], h["severity"]["critical"], h["severity"]["high"], h["severity"]["unknown"], h["kev"], h["fixable"]),
                         (2, 1, 0, 1, 1, 1))
        sec = next(x for x in security_center.overview()["hosts"] if x["host"] == "fresh")["vulns"]
        self.assertEqual(sec, {"critical": 1, "kev": 1, "fixable": 1})

    def test_gone_machine_drops_out_and_comes_back(self):
        live = {"fresh", "weekly"}
        self.assertEqual({h["host"] for h in vulndb.overview()["hosts"]}, live)
        self.assertEqual(vulndb.cve_list()[0]["hosts"], 2)
        self.assertEqual(vulndb.cve_list(allow=lambda h: True)[0]["hosts"], 2)
        self.assertEqual({h["host"] for h in vulndb.cve_detail("CVE-2026-0001", fetch=False)["hosts"]}, live)
        self.assertEqual(vulndb.host_findings("gone"), [])
        sec = {h["host"]: h for h in security_center.overview()["hosts"]}
        self.assertNotIn("kev", sec["gone"]["flags"])
        self.assertEqual(sec["gone"]["vulns"], {"critical": 0, "kev": 0, "fixable": 0})
        self.assertIn("kev", sec["weekly"]["flags"])
        vulndb.save_inventory("gone", {"hash": "h"})
        self.assertEqual(len(vulndb.host_findings("gone")), 1)

    def test_open_vulnerability_findings_of_a_gone_machine_close(self):
        for f in ("kev", "critical_cve", "no_firewall"):
            self.add("SECCENTER|gone|%s" % f)
        security_center.evaluate()
        self.assertEqual({k for k in self.keys() if "|gone|" in k}, {"SECCENTER|gone|no_firewall"})
        self.assertEqual(self.reasons(), {"SECCENTER|gone|kev": "host_silent", "SECCENTER|gone|critical_cve": "host_silent"})

    def test_reason_is_host_silent_while_the_posture_still_arrives(self):
        c = vulndb._conn()
        with c:
            c.execute("UPDATE posture SET seen=? WHERE host='gone'", (datetime.utcnow().isoformat(timespec="seconds") + "Z",))
        c.close()
        self.add("SECCENTER|gone|kev")
        security_center.evaluate()
        self.assertEqual(self.reasons(), {"SECCENTER|gone|kev": "host_silent"})

    def test_a_fixed_weak_spot_is_still_recovered(self):
        self.add("SECCENTER|fresh|uid0")
        security_center.evaluate()
        self.assertEqual(self.reasons(), {"SECCENTER|fresh|uid0": "auto_recovered"})

    def reasons(self):
        c = sqlite3.connect(state.DB_FILE)
        out = dict(c.execute("SELECT key, resolve_reason FROM issue_history"))
        c.close()
        return out


if __name__ == "__main__":
    unittest.main()
