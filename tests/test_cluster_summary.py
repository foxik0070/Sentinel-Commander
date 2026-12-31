"""Cluster summary for reporting tools: no fresh data is "unknown", ROOT and hidden findings stay out."""
import unittest
from datetime import datetime, timezone
from unittest import mock

from sentinel import cluster_summary

NOW = datetime(2026, 12, 22, 0, 0, tzinfo=timezone.utc)
AGENTS = [{"hostname": "login1.alpha", "status": "ONLINE", "last_seen": "2026-12-21T23:59:00+00:00"},
          {"hostname": "mgmt1.alpha.example.org", "status": "OFFLINE", "last_seen": "2026-12-20T00:00:00+00:00"},
          {"hostname": "web1.example.org", "status": "ONLINE", "last_seen": "2026-12-21T23:59:00+00:00"}]
ISSUES = [{"key": "a", "host": "login1.alpha", "plugin_name": "agent_systemd_global_monitor", "channel_type": "AGENT",
           "severity": "high", "last_line": "Failed systemd units: high: x.service; medium: y.timer", "first_seen": "t"},
          {"key": "r", "host": "login1.alpha", "plugin_name": "agent_security_root", "channel_type": "ROOT",
           "last_line": "secret session", "first_seen": "t"}]
SEEN = "2026-12-21T23:58:00+00:00"
NODES = [{"cluster": "alpha", "uzel": "n1", "stav": "idle", "zdravy": True, "naposledy": SEEN},
         {"cluster": "alpha", "uzel": "n2", "stav": "drained", "duvod": "disk", "zdravy": False, "prvni_viden": "2026-12-21", "naposledy": SEEN},
         {"cluster": "alpha", "uzel": "n3", "stav": "drained", "duvod": "disk", "zdravy": False, "prvni_viden": "2026-12-20", "naposledy": SEEN}]


def _build(nodes=NODES, issues=ISSUES, **kw):
    with mock.patch.object(cluster_summary.state_overwatch, "nodes", return_value=nodes), \
         mock.patch.object(cluster_summary.state, "get_all_agents", return_value=AGENTS), \
         mock.patch.object(cluster_summary.state, "get_active_issues", return_value=issues):
        return cluster_summary.build(now=NOW, **kw)


class Summary(unittest.TestCase):
    def test_healthy_reporter(self):
        c = _build()["clusters"]
        self.assertEqual([x["cluster"] for x in c], ["alpha"])
        s = c[0]["slurm"]
        self.assertEqual((s["state"], s["nodes"]), ("up", {"idle": 1, "drained": 2}))
        self.assertEqual(s["unavailable"], [{"state": "drained", "planned": False, "reason": "disk", "count": 2, "since": "2026-12-20"}])
        planned = [dict(n, stav=n["stav"] + "$") for n in NODES[1:]]
        self.assertTrue(_build(nodes=planned)["clusters"][0]["slurm"]["unavailable"][0]["planned"])
        login, mgmt = c[0]["hosts"]
        self.assertEqual((login["name"], login["role"], login["state"]), ("login1.alpha", "login", "problem"))
        self.assertEqual(login["failed_units"], ["x.service", "y.timer"])
        self.assertEqual((mgmt["role"], mgmt["agent"], mgmt["state"]), ("mgmt", "offline", "unknown"))

    def test_old_inventory_says_unknown_and_gives_no_numbers(self):
        old = [dict(n, naposledy="2026-12-21T20:00:00+00:00") for n in NODES]
        s = _build(nodes=old)["clusters"][0]["slurm"]
        self.assertEqual((s["state"], s["nodes"], s["unavailable"]), ("unknown", None, []))

    def test_an_hourly_inventory_of_a_living_reporter_still_counts(self):
        def nodes(at):
            return [dict(n, naposledy=at, hlasil="login1.alpha") for n in NODES]
        self.assertEqual(_build(nodes=nodes("2026-12-21T23:05:00+00:00"))["clusters"][0]["slurm"]["state"], "up")
        self.assertEqual(_build(nodes=nodes("2026-12-21T22:00:00+00:00"))["clusters"][0]["slurm"]["state"], "unknown")
        silent = [dict(n, hlasil="web9.example.org") for n in nodes("2026-12-21T23:05:00+00:00")]
        self.assertEqual(_build(nodes=silent)["clusters"][0]["slurm"]["state"], "unknown")

    def test_controller_finding_means_down_even_without_an_inventory(self):
        issues = [{"key": "AGENT|mgmt1.alpha.example.org|overwatch_slurm_slurmctld", "host": "mgmt1.alpha.example.org",
                   "plugin_name": "overwatch_slurm_slurmctld", "channel_type": "CLUSTERS", "last_line": "slurmctld is not responding"}]
        self.assertEqual(_build(issues=issues)["clusters"][0]["slurm"]["state"], "down")
        self.assertEqual(_build(nodes=[], issues=issues)["clusters"][0]["slurm"]["state"], "down")

    def test_inventory_named_by_the_management_host_joins_its_hosts(self):
        named = [dict(n, cluster="mgmt1.alpha.example.org") for n in NODES]
        out = _build(nodes=named)["clusters"]
        self.assertEqual([c["cluster"] for c in out], ["alpha"])
        self.assertEqual(out[0]["slurm"]["state"], "up")

    def test_root_channel_and_hidden_findings(self):
        self.assertNotIn("secret session", str(_build()))
        self.assertIn("secret session", str(_build(see_root=True)))
        self.assertEqual(_build(ignored={"a"})["clusters"][0]["hosts"][0]["findings"], [])

    def test_one_cluster_or_nothing(self):
        self.assertEqual(len(_build(cluster="ALPHA")["clusters"]), 1)
        self.assertIsNone(_build(cluster="nothing"))


if __name__ == "__main__":
    unittest.main()


def _with_cluster_host_db(tmp_path, rows):
    import sqlite3
    db = str(tmp_path / "chost.db")
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE cluster_host (host TEXT PRIMARY KEY, data TEXT, updated_at TEXT)")
    conn.executemany("INSERT INTO cluster_host VALUES (?,?,?)", rows)
    conn.commit()
    conn.close()
    return db


def test_cluster_host_data_is_attached_and_stale_data_reads_unknown(tmp_path, monkeypatch):
    fresh = '{"load": {"state": "ok", "checked": "2026-12-22T00:00:00Z", "load1": 0.5}}'
    stale = '{"load": {"state": "ok", "checked": "2026-12-21T00:00:00Z", "load1": 9.0}}'
    db = _with_cluster_host_db(tmp_path, [
        ("login1.alpha", fresh, NOW.isoformat()),
        ("mgmt1.alpha.example.org", stale, (NOW - __import__("datetime").timedelta(hours=1)).isoformat()),
    ])
    monkeypatch.setattr(cluster_summary.state, "DB_FILE", db)
    with mock.patch.object(cluster_summary.state_overwatch, "nodes", return_value=NODES), \
         mock.patch.object(cluster_summary.state_overwatch, "reporters", return_value=[]), \
         mock.patch.object(cluster_summary.state, "get_all_agents", return_value=AGENTS), \
         mock.patch.object(cluster_summary.state, "get_active_issues", return_value=[]):
        hosts = {h["name"]: h for h in cluster_summary.build(now=NOW)["clusters"][0]["hosts"]}
    assert hosts["login1.alpha"]["cluster_host"]["load"]["state"] == "ok"
    assert hosts["mgmt1.alpha.example.org"]["cluster_host"]["load"]["state"] == "unknown"


def test_host_without_a_report_has_no_cluster_host_key(tmp_path, monkeypatch):
    db = _with_cluster_host_db(tmp_path, [])
    monkeypatch.setattr(cluster_summary.state, "DB_FILE", db)
    with mock.patch.object(cluster_summary.state_overwatch, "nodes", return_value=NODES), \
         mock.patch.object(cluster_summary.state_overwatch, "reporters", return_value=[]), \
         mock.patch.object(cluster_summary.state, "get_all_agents", return_value=AGENTS), \
         mock.patch.object(cluster_summary.state, "get_active_issues", return_value=[]):
        hosts = {h["name"]: h for h in cluster_summary.build(now=NOW)["clusters"][0]["hosts"]}
    assert "cluster_host" not in hosts["login1.alpha"]
