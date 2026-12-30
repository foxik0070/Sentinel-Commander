"""What the phone app reads: the load of machines, machines that need action, the meaning of an IDS rule, history as titles."""
import base64
import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from sentinel import address_info, config, ids_text, state, state_aegis, vulndb
from sentinel.routes import aegis
from tests.test_aegis import PAYLOAD
from tests.test_routes import _create_test_app

GOOD = {"os": {"id": "debian", "version": "13", "eol": "ok"}, "ssh": {}, "accounts": {}, "firewall": "nftables", "fail2ban": {"running": True}}


class TestRules(unittest.TestCase):
    def test_known_families_and_the_rest(self):
        for rule, cs, en in (
                ("ET CINS Active Threat Intelligence Poor Reputation IP group 1", "Adresa ze seznamu známých útočníků", "Address from a list of known attackers"),
                ("ET SCAN Potential SSH Scan", "Zkouší se dostat na SSH", "Tries to reach SSH"),
                ("ET SCAN Nikto Web App Scan in Progress", "Hledá díry ve webu", "Looks for holes in a web site"),
                ("ET SCAN Suspicious inbound to MSSQL port 1433", "Hledá přístupnou databázi", "Looks for an open database"),
                ("ET SCAN NMAP -sS window 1024", "Zjišťuje, co v síti běží", "Finds out what runs in the network"),
                ("ET WEB_SPECIFIC_APPS x", "Zkouší útok na web", "Tries an attack on a web site"),
                ("ET MALWARE Test C2", "Provoz jako u škodlivého programu", "Traffic like that of malware")):
            self.assertEqual((ids_text.human(rule), ids_text.human(rule, "en")), (cs, en))
        for rule in ("ET INFO noise", "ET POLICY ET SCAN x", "local rule", "", None):
            self.assertEqual(ids_text.human(rule), rule or "")


class TestApp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.app.register_blueprint(aegis.create_blueprint(mock.Mock()))
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        os.path.exists(cls._tmp) and os.unlink(cls._tmp)

    def get(self, url):
        head = {"Authorization": "Basic " + base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()}
        r = self.client.get(url, headers=head)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return r.get_json()

    def test_load(self):
        now = datetime.now(timezone.utc)
        c = state._get_conn()
        for host, path, back, value in (("load-1", "/", 60, 41.26), ("load-1", "/data", 60, 80.0), ("load-1", "/data", 700, 99.0),
                                        ("load-1", "/gone", 9000, 95.0), ("load-2", "/", 40 * 60, 12.0)):
            at = now - timedelta(seconds=back)
            metric = "disk_used_pct:" + path
            c.execute("INSERT INTO telemetry (timestamp, category, metric, value) VALUES (?,?,?,?)", (at.isoformat(), host, metric, value))
            c.execute("INSERT OR IGNORE INTO hw_daily VALUES (?,?,?,0,0,0,1,0)", (host, metric, at.strftime("%Y-%m-%d")))
        c.commit()
        c.close()
        for h in ("load-1", "load-2", "load-3"):
            state.register_new_agent(h, "p" * 64)
        got = {a["hostname"]: a["load"] for a in self.get("/api/agents/list")["agents"]}
        self.assertEqual((got["load-1"]["disk"], got["load-1"]["disk_path"], got["load-3"]), (80.0, "/data", {}))
        self.assertAlmostEqual(got["load-1"]["age"]["disk"], 60, delta=10)
        self.assertAlmostEqual(got["load-2"]["age"]["disk"], 2400, delta=10)
        self.assertEqual(self.get("/api/agents/load-1/detail")["load"]["disk"], 80.0)
        with mock.patch.object(state, "last_load", side_effect=RuntimeError):
            self.assertEqual(self.get("/api/agents/list")["agents"][0]["load"], {}, "the list does not depend on it")

    def test_action(self):
        import json
        c = vulndb._conn()
        with c:
            for host, posture, fixed in (("act-kev", {}, "2"), ("act-nofix", {}, None), ("act-uid", {"accounts": {"uid0": ["eva"]}}, 0),
                                         ("act-pw", {"ssh": {"password_auth": "yes"}}, 0)):
                c.execute("INSERT INTO posture (host, updated, data) VALUES (?,?,?)", (host, "2026-12-27", json.dumps({**GOOD, **posture})))
                if fixed != 0:
                    c.execute("INSERT INTO host_vulns (host, cve, package, installed, fixed, severity, kev) VALUES (?,?,?,?,?,?,1)",
                              (host, "CVE-2026-0001", "lib", "1", fixed, "high"))
        c.close()
        got = {h["host"]: h["action"] for h in self.get("/api/security_center")["hosts"] if h["host"].startswith("act-")}
        self.assertEqual(got, {"act-kev": True, "act-nofix": False, "act-uid": True, "act-pw": False})

    def test_network_alerts(self):
        with mock.patch.object(state_aegis, "_now", lambda: datetime.now(timezone.utc)):
            state_aegis.ingest("sensor-1", PAYLOAD)
        asked = []

        def codes(ips):
            asked.append(set(ips))
            return {"203.0.113.5": "DE"}
        with mock.patch.object(address_info, "countries", codes):
            for extra in ("", "&group=1"):
                got = {i["sid"]: i for i in self.get("/api/aegis/alerts?lang=cs" + extra)["items"]}
                self.assertEqual((got[2000001]["human"], got[2000001]["country"]), ("Provoz jako u škodlivého programu", "DE"))
                self.assertEqual((got[2000002]["human"], got[2000002]["country"], "ips" in got[2000002]), ("ET INFO noise", "", False))
        self.assertEqual(len(asked), 2, "one look into the database for a list")
        with mock.patch.object(config, "GEOIP_DB", "/nonexistent"):
            self.assertEqual(address_info.countries({"203.0.113.5"}), {})

    def test_history(self):
        with mock.patch("sentinel.background.submit", lambda *a, **k: True), mock.patch("sentinel.background.submit_urgent"):
            state.save_problem("AGENT|hist-1|agent_x", {"status": "active", "channel_type": "infra", "plugin_name": "agent_x", "host": "hist-1",
                                                        "last_line": "Source failed (a.log): boom"})
        for lang, title in (("cs", "Zdroj a.log odpovídá chybou"), ("en", "Source a.log answers with an error")):
            item = self.get("/api/issues/history?host=hist-1&lang=" + lang)["items"][0]
            self.assertEqual((item["view"], item["last_line"], "details" in item), ({"title": title}, "Source failed (a.log): boom", False))


if __name__ == "__main__":
    unittest.main()
