"""The second round of the audit of 28 December: gaps the first one left."""
import gzip
import ipaddress
import json
import os
import sys
import tempfile
import threading
import sqlite3
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import (aegis_block as ab, agent_proposals, auth, config, heavy, local_users, permissions, quiet_events, safety, selfcheck, socket_scope, state, state_aegis,  # noqa: E402
                      utils, vulndb)
from sentinel.routes import export, windows_ingest  # noqa: E402
from tests import test_agent_proposals, test_vulndb  # noqa: E402
from tests.test_aegis_block import Base as BlockBase, PUB  # noqa: E402
from tests.test_audit_184 import PW, _App, _basic, _full_app  # noqa: E402

FLOW = {"pkts_toserver": 4, "pkts_toclient": 3, "bytes_toserver": 700, "bytes_toclient": 400}


class OnlyTheCertainIsBlocked(BlockBase):
    """Without a person only an address that attacks from outside over an established connection is blocked."""
    ATTACK = {"id": 1, "sid": 1, "signature": "ET EXPLOIT x", "severity": 1, "category": "Attempted Administrator Privilege Gain",
              "proto": "TCP", "app_proto": "http", "direction": "to_server", "flow": FLOW,
              "src_ip": PUB, "src_port": 40000, "dest_ip": "192.168.77.5", "dest_port": 80}

    def run_one(self, **alert):
        self.calls.clear(); ab._recent.clear()
        with mock.patch.object(ab, "offer") as offer:
            ab.process_alerts("s", [{**self.ATTACK, **alert}])
        self.offered = [c for c in offer.call_args_list if c.kwargs.get("blocked") is None]
        return [c[1]["ip"] for c in self.calls]

    def test_an_attacker_from_outside(self):
        self.assertEqual(self.run_one(), [PUB])

    def test_a_place_our_machine_connects_to_is_only_offered(self):
        out = {"src_ip": "192.168.77.5", "dest_ip": PUB, "category": "Malware Command and Control Activity Detected"}
        self.assertEqual(self.run_one(**out), [])                       # a page made the browser ask a shared address
        self.assertEqual(len(self.offered), 1)
        self.assertEqual(self.run_one(**out, app_proto="tls"), [])

    def test_a_spoofed_packet_proves_nobody(self):
        one = dict(FLOW, pkts_toserver=1, pkts_toclient=0, bytes_toclient=0)
        answered = dict(FLOW, pkts_toserver=2, pkts_toclient=2, bytes_toclient=120)     # SYN+ACK and RST go to the forged address
        for alert in ({"flow": one}, {"flow": answered, "app_proto": None}, {"flow": answered, "app_proto": "failed"}):
            self.assertEqual(self.run_one(**alert), [], alert)
            self.assertEqual(len(self.offered), 1, alert)
        self.assertEqual(self.run_one(app_proto=None), [PUB])           # our server sent data: the other side finished the handshake

    # The rule sets with lists of attackers match the first packet, so there is no connection to prove.
    LISTED = {"sid": 2402000, "signature": "ET DROP Dshield Block Listed Source group 1", "category": "Misc Attack",
              "severity": 2, "app_proto": None}
    OLD = {"direction": None, "flow": None}                                                           # an older sensor
    NEW = {"direction": "to_server", "flow": {"pkts_toserver": 1, "pkts_toclient": 0, "bytes_toserver": 60, "bytes_toclient": 0}}

    def test_an_address_on_a_list_of_attackers_is_blocked_on_its_first_packet(self):
        for sensor in (self.OLD, self.NEW):
            for signature in (self.LISTED["signature"], "ET CINS Active Threat Intelligence Poor Reputation IP group 1",
                              "ET DROP Spamhaus DROP Listed Traffic Inbound group 1"):
                self.assertEqual(self.run_one(**{**self.LISTED, **sensor, "signature": signature}), [PUB], (sensor, signature))
                self.assertEqual(self.offered, [])
                c = ab._get_conn(); c.execute("DELETE FROM aegis_blocks"); c.commit(); c.close()
            with mock.patch.object(config, "TRUSTED_PROXIES", [PUB]):                                 # the guard holds
                self.assertEqual(self.run_one(**{**self.LISTED, **sensor}), [], sensor)
                self.assertEqual(self.offered, [])

    def test_a_listed_address_our_machine_talks_to_is_offered(self):
        out = {"src_ip": "192.168.77.5", "src_port": 40000, "dest_ip": PUB, "dest_port": 443}
        for alert in ({**self.OLD, **out}, {**self.NEW, **out}, {**self.NEW, "direction": "to_client"}):
            self.assertEqual(self.run_one(**{**self.LISTED, **alert}), [], alert)
            self.assertEqual(len(self.offered), 1, alert)
        with mock.patch.object(ab, "_offered", return_value=False):
            self.calls.clear(); ab._recent.clear()
            with mock.patch.object(ab, "offer", return_value=1) as offer:                            # not once for every packet
                ab.process_alerts("s", [{**self.ATTACK, **self.LISTED, **self.NEW, **out}] * 5)
            self.assertEqual(offer.call_count, 1)

    def test_what_is_not_known_is_offered(self):
        for alert in ({"flow": None}, {"direction": None}, {"flow": "x"}, {"flow": {"pkts_toserver": "9"}}, {"dest_ip": "5.6.7.8"}):
            self.assertEqual(self.run_one(**alert), [], alert)
            self.assertEqual(len(self.offered), 1, alert)

    def test_own_public_address(self):
        found = [(2, 1, 6, "", (PUB, 0))]
        with mock.patch.object(config, "NOTIFY_INTERNAL_HOSTS", ["notify.example.org"]), \
                mock.patch.object(ab.socket, "getaddrinfo", return_value=found) as asked, mock.patch.dict(ab._names, {"at": None, "ips": frozenset()}):
            self.assertEqual(self.run_one(), [])                        # seen from inside, the router put its own address there
            self.assertIn("notify.example.org", [c.args[0] for c in asked.call_args_list])
            self.assertFalse(ab.block(PUB, 1, "ui", user="adam")[0])     # not by hand either
            asked.reset_mock(); ab.learn_names(); asked.assert_not_called()
            ab._names["at"] = None                                       # the name server is down later: what is known stays
            asked.side_effect = OSError
            ab.learn_names()
            self.assertFalse(ab.blockable(PUB))

    def test_one_guard_for_every_source(self):
        own = {"at": ab.time.monotonic(), "nets": (ipaddress.ip_network("5.5.5.5/32"),), "dns": frozenset([ipaddress.ip_address("6.6.6.6")])}
        with mock.patch.object(ab, "_own", own), mock.patch.object(config, "TRUSTED_PROXIES", ["127.0.0.1", "7.7.7.0/24"]):
            for ip in ("5.5.5.5", "6.6.6.6", "7.7.7.7", "1.1.1.1"):
                self.assertFalse(ab.block(ip, 1, "ui", user="adam")[0], ip)
        self.assertEqual(self.calls, [])


class FewerWrites(unittest.TestCase):
    """One report of an agent must not rewrite dozens of pages of the database; findings are on the disk at once."""

    def setUp(self):
        from sentinel import state_issues_telemetry as T
        self.T = T
        self.addCleanup(setattr, state, "DB_FILE", state.DB_FILE)
        self.app, self.tmp = _full_app()
        state.init_db()
        self.addCleanup(lambda: os.path.exists(self.tmp) and os.unlink(self.tmp))
        for name in ("_telemetry_buffer", "_hw_buffer", "_to_check"):
            p = mock.patch.object(T, name, []); p.start(); self.addCleanup(p.stop)
        self.token = "t" * 64
        state.register_new_agent("web-01", self.token, approved=True)

    def report(self, **more):
        r = self.app.test_client().post("/api/v1/agent/ingest", headers={"Authorization": "Bearer " + self.token}, json={
            "hostname": "web-01", "agent_version": "2026.12.125", "os_name": "Debian 13", "os_id": "debian",
            "timestamp": datetime.now(timezone.utc).isoformat(), "metrics": {"disk_used_pct:/": 71.0, "temp:cpu": 40},
            "events": [{"plugin": "agent_updates_monitor", "status": "WARNING", "message": "3 updates are waiting"}], **more})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))

    def rows(self, sql, *a):
        c = sqlite3.connect(self.tmp)
        try:
            return c.execute(sql, a).fetchall()
        finally:
            c.close()

    def test_telemetry_waits_and_a_finding_does_not(self):
        self.report()
        self.assertEqual(len(self.rows("SELECT 1 FROM problems WHERE host='web-01'")), 1)
        self.assertEqual(self.rows("SELECT COUNT(*) FROM telemetry"), [(0,)])
        self.T.write_telemetry()                                          # too young
        self.assertEqual(self.rows("SELECT COUNT(*) FROM telemetry"), [(0,)])
        self.report()
        self.T.write_telemetry(0)
        self.assertEqual(self.rows("SELECT metric, COUNT(*) FROM telemetry GROUP BY 1"), [("disk_used_pct:/", 2), ("temp:cpu", 2)])
        self.assertEqual(self.rows("SELECT metric, n, vlast FROM hw_daily WHERE host='web-01' AND metric LIKE 'disk%'"), [("disk_used_pct:/", 2, 71.0)])

    def test_a_failed_write_keeps_the_points(self):
        self.report()
        with mock.patch.object(self.T, "_get_conn", side_effect=sqlite3.OperationalError("disk I/O error")):
            self.T.write_telemetry(0)
        self.T.write_telemetry(0)
        self.assertEqual(self.rows("SELECT COUNT(*) FROM telemetry"), [(2,)])
        self.assertEqual(self.rows("SELECT n FROM hw_daily WHERE metric LIKE 'disk%'"), [(1,)])

    def test_a_limit_does_not_wait_for_the_write(self):
        with mock.patch.object(config, "TELEMETRY_ALERTS", [{"metric": "room.*", "above": 30}], create=True), \
                mock.patch.object(self.T, "_check_alert_rules") as check, \
                mock.patch.object(self.T, "shutdown_event") as stop:
            stop.wait.side_effect = [False, True]
            state.save_telemetry("room.temp", 35, "SENSOR")
            self.T._telemetry_flush_loop()
        self.assertEqual([r[2:] for r in check.call_args.args[0]], [("room.temp", 35.0)])
        self.assertEqual(self.rows("SELECT COUNT(*) FROM telemetry"), [(0,)])

    def test_the_same_finding_again_names_no_indexed_column_but_its_time(self):
        self.report()
        seen, real = [], state._get_conn

        def traced():
            c = real(); c.set_trace_callback(seen.append)
            return c
        with mock.patch("sentinel.state_issues_problems._get_conn", traced):
            self.report()
        writes = [q for q in seen if "problems" in q and q.split()[0] in ("INSERT", "UPDATE")]
        self.assertEqual(len(writes), 1, writes)
        self.assertNotIn("plugin_name=", writes[0].split("WHERE")[0])
        self.assertEqual(self.rows("SELECT occurrence_count FROM problems"), [(2,)])

    def test_an_unchanged_machine_is_one_write_of_its_row(self):
        self.report()
        c = sqlite3.connect(self.tmp)
        c.execute("CREATE TABLE seen (n)"); c.execute("CREATE TRIGGER t AFTER UPDATE ON agents BEGIN INSERT INTO seen VALUES (1); END")
        c.commit(); c.close()
        self.report()
        self.assertEqual(self.rows("SELECT COUNT(*) FROM seen"), [(1,)])
        self.report(os_name="Debian 14", agent_version="2026.12.126")
        self.assertEqual(self.rows("SELECT os_name, agent_version FROM agents"), [("Debian 14", "2026.12.126")])
        self.assertIsNotNone(self.rows("SELECT last_data_lag_ms FROM agents")[0][0])


class ProposalsComeBack(test_agent_proposals.TestProposals):
    """The id of a proposal is a fingerprint of the plan: the same trouble a week later has the same one."""
    def test_a_later_plan_is_a_new_question(self):
        now = time.time()
        for ended in ("executed", "not_run", "closed", "expired"):
            self.setUp()
            self._report(proposals=[self._prop(created=now - 60)])
            agent_proposals._run("UPDATE agent_proposals SET status=?, decided_by='adam', decided_at=?, result='x' WHERE host=?",
                                 (ended, agent_proposals._now().isoformat(), self.host))
            self._report(proposals=[self._prop(created=now - 60)])
            self.assertEqual(self._status(), ended)                       # the same plan, still listed by the agent
            self._report(proposals=[self._prop(created=now + 60)])
            self.assertEqual(self._status(), "pending", ended)
            row = agent_proposals._rows("SELECT * FROM agent_proposals WHERE host=?", (self.host,))[0]
            self.assertIsNone(row["decided_by"])                          # the old decision does not count for the new one

    def test_a_decision_that_is_still_open_stays(self):
        for held in ("approved", "rejected"):
            self.setUp()
            self._report(proposals=[self._prop(created=time.time())])
            agent_proposals._run("UPDATE agent_proposals SET status=?, decided_at=? WHERE host=?", (held, agent_proposals._now().isoformat(), self.host))
            self._report(proposals=[self._prop(created=time.time() + 60)])
            self.assertEqual(self._status(), held)

    def test_no_time_or_nonsense(self):
        self._report(proposals=[self._prop()])
        agent_proposals._run("UPDATE agent_proposals SET status='executed' WHERE host=?", (self.host,))
        for made in (None, "x", 1e300, float("nan")):
            self._report(proposals=[self._prop(created=made)])
            self.assertEqual(self._status(), "executed")


for _name in [n for n in dir(test_agent_proposals.TestProposals) if n.startswith("test_")]:       # they run in their own file
    setattr(ProposalsComeBack, _name, None)


class DangerousCommands(unittest.TestCase):
    def test_blocked(self):
        for c in ("rm -rf /", "rm --recursive --force /", "r''m -rf /", "\\rm -rf /", "ls $(rm -rf /)", "ls `rm -rf /`", "ls <(rm -rf /)",
                  "bash -c 'rm -rf /'", 'ls "$(rm -rf /)"', "rm / -rf", "rm -rf -- /", "rm -rf --no-preserve-root /", "rm${IFS}-rf${IFS}/", "rm -r /..",
                  "find / -delete", "find / -xdev -type f -delete", "find / -exec rm -f {} +", "echo $(mkfs.ext4 /dev/sda)", "m\\kfs.ext4 /dev/sda",
                  "/bin/rm -r --force /*", "env rm -rf ~"):
            self.assertTrue(safety.is_blocked(c), c)

    def test_not_more_than_before(self):
        for c, most in (("echo 'rm -rf /'", 0), ("grep -r rm /", 0), ("ls -la /", 0), ("rm -rf /tmp/x", 25), ("rm --recursive --force /opt/x", 25),
                        ("find /tmp -name x -delete", 50), ("systemctl restart nginx", 0)):
            self.assertLessEqual(safety.classify(c)[0], most, c)

    def test_quick_on_a_long_line(self):
        t = time.time()
        safety.classify("rm -r /" + "./" * 20000 + "x")
        self.assertLess(time.time() - t, 2)


class VulnerabilitySources(test_vulndb.Base):
    def many(self, n):
        return json.dumps({"vulnerabilities": [{"cveID": "CVE-2099-%05d" % i} for i in range(n)]})

    def test_an_empty_or_small_answer_keeps_what_is_here(self):
        vulndb.import_kev(self.many(200))
        for bad in ("{}", "[]", self.many(0), self.many(20), '{"vulnerabilities": "x"}'):
            with self.assertRaises(ValueError):
                vulndb.import_kev(bad)
        self.assertEqual(vulndb.meta()["kev"], 200)
        self.assertEqual(vulndb.import_kev(self.many(190)), 190)

    def test_epss(self):
        head = b"#v\ncve,epss,percentile\n"
        vulndb.import_epss(gzip.compress(head + b"".join(b"CVE-2099-%05d,0.5,0.9\n" % i for i in range(200))))
        for bad in (b"<html>an error</html>", gzip.compress(head), head + b"CVE-2099-1,0.1,0.1\n"):
            with self.assertRaises(ValueError):
                vulndb.import_epss(bad)
        with mock.patch.object(vulndb, "MAX_LIST", 1000), self.assertRaises(ValueError):
            vulndb.import_epss(gzip.compress(b"x" * 5000))

    def test_one_damaged_record_is_left_out(self):
        good = test_vulndb.rec("EX-1", "Debian:13", "foo", [{"introduced": "0"}, {"fixed": "1.0-2"}])
        for bad in ({**good, "id": "EX-4", "aliases": 5}, {**good, "id": "EX-2", "affected": [None]}, {**good, "id": "EX-3", "affected": {"a": 1}}):
            self.assertEqual(self.load([good, bad], "Debian:13"), (1, 1), repr(bad)[:60])

    def test_half_a_distribution_does_not_replace_it(self):
        def some(n):
            return [test_vulndb.rec("EX-%d" % i, "Debian:13", "foo%d" % i, [{"introduced": "0"}, {"fixed": "1.0-2"}]) for i in range(n)]
        self.load(some(150), "Debian:13")
        with self.assertRaises(ValueError):
            self.load(some(10), "Debian:13")
        self.assertEqual(vulndb.meta()["advisories"], 150)


class Directory(unittest.TestCase):
    def test_the_filter_of_people_is_used(self):
        with mock.patch.object(config, "LDAP_USER_OBJECT_FILTER", "(memberOf=cn=admins,dc=example,dc=org)"):
            self.assertEqual(config.ldap_user_filter("uid", "e*va"), "(&(uid=e\\2ava)(memberOf=cn=admins,dc=example,dc=org))")
        with mock.patch.object(config, "LDAP_USER_OBJECT_FILTER", "objectClass=person"):
            self.assertEqual(config.ldap_user_filter("uid", "eva"), "(&(uid=eva)(objectClass=person))")
        with mock.patch.object(config, "LDAP_USER_OBJECT_FILTER", ""):
            self.assertEqual(config.ldap_user_filter("uid", "eva"), "(uid=eva)")
        for name in ("auth.py", "duty_people.py"):
            with open(os.path.join(_ROOT, "sentinel", name), encoding="utf-8") as f:
                self.assertIn("config.ldap_user_filter(", f.read(), name)

    def test_one_name_is_not_its_letters(self):
        self.assertEqual(config._names_list("alice"), ["alice"])
        self.assertEqual(config._names_list("alice, bob"), ["alice", "bob"])
        self.assertEqual(config._names_list(["alice", 7]), ["alice", "7"])
        self.assertEqual((config._names_list(None), config._names_list({"a": 1})), ([], []))

    def test_an_address_that_turns_tls_off_is_told(self):
        def told(host, **more):
            with mock.patch.object(config, "VALIDATION_WARNINGS", []):
                config._validate_config({"ldap": {"enabled": True, "host": host, "base_dn": "dc=example", **more}})
                return any("unencrypted" in w["message"] for w in config.VALIDATION_WARNINGS)
        self.assertTrue(told("ldap://192.0.2.5", use_ssl=True))
        self.assertFalse(told("ldap://192.0.2.5") or told("ldaps://192.0.2.5", use_ssl=True) or told("192.0.2.5", use_ssl=True))


class HeavyOverviews(unittest.TestCase):
    def setUp(self):
        heavy._kept.clear()

    def test_computed_once_for_all_who_wait(self):
        runs = []

        def compute():
            runs.append(1); time.sleep(0.1)
            return {"n": 1}
        t = [threading.Thread(target=heavy.once, args=("x", 60, compute)) for _ in range(5)]
        for x in t:
            x.start()
        for x in t:
            x.join()
        self.assertEqual(len(runs), 1)
        heavy.once("x", 60, compute, 24)
        self.assertEqual(len(runs), 2)                    # another question
        heavy.once("x", 0, compute)
        self.assertEqual(len(runs), 3)                    # too old

    def test_other_rights_other_numbers(self):
        with mock.patch.object(heavy.scope_policy, "current", return_value=permissions.Access(scope=["web-*"], role="viewer")):
            self.assertEqual(heavy.once("x", 60, lambda: "part"), "part")
        self.assertEqual(heavy.once("x", 60, lambda: "all"), "all")

    def test_a_failure_is_not_kept(self):
        with self.assertRaises(ZeroDivisionError):
            heavy.once("x", 60, lambda: 1 / 0)
        self.assertEqual(heavy.once("x", 60, lambda: 5), 5)


class ServerGaps(_App):
    def setUp(self):
        super().setUp()
        for name, value in (("INBOUND_WEBHOOK_TOKEN", "t~hook"), ("WINDOWS_INGEST_KEY", "k~win"), ("LOG_DIR", tempfile.mkdtemp())):
            p = mock.patch.object(config, name, value, create=True); p.start(); self.addCleanup(p.stop)
        utils.security.request_history.clear(); self.addCleanup(utils.security.request_history.clear)
        windows_ingest._LOG_DIR_CACHE = None; self.addCleanup(setattr, windows_ingest, "_LOG_DIR_CACHE", None)

    def hook(self, name, body, **kw):
        return self.client.post("/api/inbound/" + name, data=body if isinstance(body, str) else json.dumps(body), content_type="application/json",
                                headers={"Authorization": "Bearer t~hook"}, **kw).status_code

    def test_a_body_that_is_nothing(self):
        for name in ("webhook", "grafana", "alertmanager", "zabbix"):
            for bad in ("[]", '"x"', "5", "{", "null"):
                self.assertEqual(self.hook(name, bad), 400, (name, bad))
        self.assertEqual(self.hook("webhook", {"labels": "x"}), 400)
        for bad in ({"alerts": ["x"]}, {"alerts": [{"labels": {"severity": 5}}]}, {"alerts": [None]}):
            self.assertEqual(self.hook("alertmanager", bad), 400, bad)
        self.assertEqual(self.hook("webhook", {"host": "h-1", "message": "m"}), 200)

    def test_limits(self):
        codes = [self.hook("webhook", {"host": "h-1", "message": "m"}, environ_overrides={"REMOTE_ADDR": "192.0.2.77"}) for _ in range(125)]
        self.assertEqual((codes[0], codes[-1]), (200, 429))
        utils.security.request_history.clear()
        self.assertEqual(self.hook("webhook", {"message": "x" * (5 << 20)}), 413)
        self.assertEqual(self.client.post("/api/inbound/webhook", json={"message": "m"}, headers={"Authorization": "Bearer no"}).status_code, 401)
        self.assertEqual(self.client.post("/api/inbound/webhook?token=t~hook", json={"message": "m"}).status_code, 200)

    def test_windows(self):
        def send(body):
            return self.client.post("/api/ingest/windows", json=body, headers={"Authorization": "Bearer k~win"})
        for bad in ([], ["host", "events"], 5, "host events"):
            self.assertEqual(send(bad).status_code, 400, bad)
        r = send({"host": "pc-1", "events": [{"m": "x" * 100000}, {"m": "ok"}]})
        self.assertEqual(r.get_json(), {"accepted": 1, "dropped": 1})
        with mock.patch.object(windows_ingest, "_FILE_BYTES", 10):
            send({"host": "pc-1", "events": [{"m": "ok"}]})
        self.assertEqual(sorted(os.listdir(config.LOG_DIR)), ["windows-pc-1.log", "windows-pc-1.log.1"])

    def test_pruning_lets_the_others_in(self):
        c = state._get_conn()
        c.executemany("INSERT INTO aegis_alerts (host, ts, sid) VALUES ('s-9', '2001-01-01T00:00:00+00:00', ?)", [(i,) for i in range(5000)])
        c.execute("INSERT INTO aegis_alerts (host, ts, sid) VALUES ('s-9', ?, 1)", (state_aegis._iso(state_aegis._now()),))
        c.commit(); c.close()
        most = []
        real = state_aegis._get_conn

        def conn():
            most.append(state_aegis.db_lock._is_owned())
            return real()
        with mock.patch.object(state_aegis, "_get_conn", conn):
            state_aegis.prune()
        c = state._get_conn(); left = c.execute("SELECT COUNT(*) FROM aegis_alerts WHERE host='s-9'").fetchone()[0]; c.close()
        self.assertEqual(left, 1)
        self.assertFalse(state_aegis.db_lock._is_owned())
        self.assertGreater(sum(most), 3)                                  # the lock was taken for each piece again

    def test_old_records_end_and_a_lifted_block_does_not(self):
        c = state._get_conn()
        c.execute("DELETE FROM aegis_blocks"); c.execute("DELETE FROM ssh_execute_log")
        old = "2001-01-01T00:00:00+00:00"
        for ip, until, removed, by, ok in (("203.0.113.1", old, None, "", 1), ("203.0.113.2", old, old, "adam", 1), ("203.0.113.3", "", None, "", 1),
                                           ("203.0.113.4", "", None, "", 0), ("203.0.113.5", old, old, "auto", 1)):
            c.execute("INSERT INTO aegis_blocks (ip, created_at, until, removed_at, removed_by, ok) VALUES (?,?,?,?,?,?)", (ip, old, until, removed, by, ok))
        c.execute("INSERT INTO ssh_execute_log (hostname, command, executed_at) VALUES ('h', 'x', '2001-01-01 00:00:00')")
        c.execute("INSERT INTO ssh_execute_log (hostname, command) VALUES ('h', 'y')")
        c.commit(); c.close()
        state_aegis.prune(); state_aegis.prune_records()
        c = state._get_conn()
        self.assertEqual([r[0][-1] for r in c.execute("SELECT ip FROM aegis_blocks ORDER BY ip")], ["2", "3"])   # until lifted, and lifted by a person
        self.assertEqual([r[0] for r in c.execute("SELECT command FROM ssh_execute_log")], ["y"])
        c.close()

    def test_an_outage_is_remembered_over_a_restart(self):
        now = time.time() // 60 * 60
        self.addCleanup(quiet_events._outages.clear)
        quiet_events._outages.clear(); quiet_events.server_started(0, 0)
        self.assertTrue(quiet_events._harmless("proxy-7", now - 3600, now - 3540))
        quiet_events._outages.clear(); quiet_events._recalled = False     # the server was restarted
        self.assertFalse(quiet_events._harmless("proxy-7", now - 600, now - 540))

    def test_telemetry_export(self):
        local_users.create("eva", "Invented~phrase~198", "viewer", "test")
        eva = _basic("eva", "Invented~phrase~198")
        r = self.client.get("/api/export/telemetry.csv", headers=eva)
        self.assertEqual((r.status_code, r.get_data(as_text=True).splitlines()[0]), (200, "timestamp,category,metric,value"))
        with export._telemetry_export:
            self.assertEqual(self.client.get("/api/export/telemetry.csv", headers=eva).status_code, 429)


class SecondFactorReminder(_App):
    """Administrators without a second factor are reminded; nobody is refused anything."""
    PW = "Invented~phrase~198"

    def setUp(self):
        super().setUp()
        self._sql("DELETE FROM user_totp", "DELETE FROM user_roles", "DELETE FROM local_users")
        for name, role in (("ada", "admin"), ("sue", "superadmin"), ("vic", "viewer"), ("off", "admin")):
            local_users.create(name, self.PW, role, "test")
        local_users.set_enabled("off", False)
        for name, value in (("WEB_USER", "owner"), ("WEB_PASS", self.PW), ("LDAP_ENABLED", False)):
            p = mock.patch.object(config, name, value); p.start(); self.addCleanup(p.stop)

    def enable(self, name):
        self._sql("INSERT INTO user_totp (username, totp_secret, enabled) VALUES ('%s', 'x', 1)" % name)

    def test_who_is_counted(self):
        self.assertEqual(auth.admins_without_totp(), ["ada", "owner", "sue"])
        self.enable("ADA"); self.enable("owner")
        self.assertEqual(auth.admins_without_totp(), ["sue"])
        self._sql("INSERT INTO user_totp (username, totp_secret, enabled) VALUES ('sue', 'x', 0)")    # begun, not finished
        self.assertEqual(auth.admins_without_totp(), ["sue"])
        with mock.patch.object(config, "LDAP_ENABLED", True), mock.patch.object(config, "LDAP_ADMINS", ["dir-1", "Ada"]), \
                mock.patch.object(config, "LDAP_SUPERADMINS", ["dir-2"]):
            self.assertEqual(auth.admins_without_totp(), ["dir-1", "dir-2", "sue"])

    def test_the_finding_has_a_number_and_no_names(self):
        sev, text = selfcheck._admins_no_2fa()
        self.assertEqual((sev, text), ("low", "3 administrator account(s) sign in with a password only"))
        for name in ("ada", "sue", "owner"):
            self.enable(name)
        self.assertIsNone(selfcheck._admins_no_2fa())
        from sentinel import finding_text
        for lang, words in (("cs", "3 účty"), ("en", "3 administrator account(s)")):
            self.assertIn(words, finding_text.text("Sentinel health [admins_no_2fa]: " + text, lang))

    def page(self, name):
        c = self.app.test_client()
        c.post("/login", data={"username": name, "password": self.PW}, environ_overrides={"REMOTE_ADDR": "127.0.0.1"})
        r = c.get("/")
        self.assertEqual(r.status_code, 200, name)
        return r.get_data(as_text=True)

    def test_the_page_tells_the_browser(self):
        self.assertIn("window.REMIND_2FA = true", self.page("ada"))
        self.assertIn("window.REMIND_2FA = true", self.page("sue"))
        self.assertIn("window.REMIND_2FA = false", self.page("vic"))
        for name in ("ada", "vic"):                                      # everybody can set it up, without the settings window
            self.assertIn('id="totp-modal"', self.page(name))
        c = self.app.test_client()
        self.enable("ada")
        with mock.patch.object(state, "totp_get", return_value={"enabled": 1}):
            r = c.post("/login", data={"username": "ada", "password": self.PW})
        self.assertIn("totp_code", r.get_data(as_text=True))


class KeysOfPhones(_App):
    def key(self, name, scope="admin", owner="owner", **kw):
        raw = state.create_api_key(name, scope, None, owner, **kw)
        return raw, next(k["id"] for k in state.list_api_keys() if k["name"] == name)

    def setUp(self):
        super().setUp()
        self._sql("DELETE FROM api_keys")
        p = mock.patch.object(config, "WEB_USER", "owner"); p.start(); self.addCleanup(p.stop)

    def names(self):
        return sorted(k["name"] for k in state.list_api_keys())

    def test_a_key_ends_itself_and_nothing_else(self):
        self.key("other")
        for scope, more in (("admin", {}), ("read", {}), ("read:issues", {}), ("write:actions", {}), ("read", {"hosts": ["web-*"]})):
            raw, kid = self.key("mobile-a", scope, **more)
            c = self.app.test_client()
            with mock.patch.object(socket_scope, "disconnect_keys") as closed, mock.patch("sentinel.sso.end_alert_sessions") as alert, \
                    mock.patch("sentinel.audit.record") as rec:
                r = c.delete("/api/apikeys/self", headers={"X-API-Key": raw})
            self.assertEqual((r.status_code, r.get_json()), (200, {"status": "ok"}), scope)
            closed.assert_called_once_with(key_id=kid)
            alert.assert_called_once()
            self.assertIn(("api_key_delete", "mobile-a"), [call.args[1:3] for call in rec.call_args_list])
            self.assertEqual(self.names(), ["other"])
            self.assertEqual(c.delete("/api/apikeys/self", headers={"X-API-Key": raw}).status_code, 302)     # the key is no more

    def test_not_a_person_and_not_the_shared_key(self):
        self.key("other")
        self.assertEqual(self.client.delete("/api/apikeys/self", headers=_basic("viewer", PW)).status_code, 403)
        with mock.patch.object(config, "CLIENT_API_KEY", "c~" * 20, create=True):
            self.assertEqual(self.client.delete("/api/apikeys/self", headers={"X-API-Key": "c~" * 20}).status_code, 403)
        self.assertEqual(self.names(), ["other"])

    def left(self, name):
        end = next(k["expires_at"] for k in state.list_api_keys() if k["name"] == name)
        return end and round((state.parse_expiry(end) - datetime.now(timezone.utc)).total_seconds() / 86400, 1)

    def renew(self, raw):
        r = self.app.test_client().post("/api/apikeys/self/renew", headers={"X-API-Key": raw})
        return r.status_code, r.get_json(silent=True)

    def ends(self, name, days):
        c = state._get_conn(); c.execute("UPDATE api_keys SET expires_at=? WHERE name=?",
                                         (days and (datetime.now(timezone.utc) + timedelta(days=days)).isoformat(), name)); c.close()

    def test_a_key_of_a_phone_ends_after_90_days(self):
        for given, days in ((None, 90), ((datetime.now(timezone.utc) + timedelta(days=5)).isoformat(), 5), ("2099-01-01", 90)):
            self._sql("DELETE FROM api_keys")
            r = self.client.post("/api/apikeys", json={"name": "mobile-a", "scope": "read", "expires_at": given}, headers=_basic("owner", config.WEB_PASS))
            self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
            self.assertAlmostEqual(self.left("mobile-a"), days, delta=.2)
        self.client.post("/api/apikeys", json={"name": "script", "scope": "read"}, headers=_basic("owner", config.WEB_PASS))
        self.assertIsNone(self.left("script"))

    def test_it_is_renewed_while_used(self):
        raw, kid = self.key("mobile-a", "read", hosts=["web-*"])
        before = next(k for k in state.list_api_keys())
        self.ends("mobile-a", 10)
        with mock.patch("sentinel.audit.record") as rec:
            code, answer = self.renew(raw)
        self.assertEqual((code, answer["status"], answer["days"]), (200, "ok", 90))
        self.assertEqual(self.left("mobile-a"), 90)
        self.assertEqual(state.parse_expiry(answer["expires_at"]), state.parse_expiry(state.list_api_keys()[0]["expires_at"]))
        self.assertIn(("api_key_renew", "mobile-a"), [c.args[1:3] for c in rec.call_args_list])
        with mock.patch("sentinel.audit.record") as rec:                 # asked every day: the end is told, nothing is written
            self.assertEqual(self.renew(raw), (code, answer))
        self.assertNotIn("api_key_renew", [c.args[1] for c in rec.call_args_list])
        after = state.list_api_keys()[0]
        self.assertEqual({k: v for k, v in after.items() if k not in ("expires_at", "last_used")},
                         {k: v for k, v in before.items() if k not in ("expires_at", "last_used")})

    def test_who_cannot_renew(self):
        raw, _ = self.key("mobile-a")
        self.ends("mobile-a", -1)
        self.assertEqual(self.renew(raw)[0], 302)                         # ended: only signing in helps
        other, _ = self.key("script")
        self.ends("script", 10)
        self.assertEqual(self.renew(other)[0], 403)
        self.assertEqual(self.left("script"), 10)
        self.assertEqual(self.client.post("/api/apikeys/self/renew", headers=_basic("viewer", PW)).status_code, 403)

    def test_keys_from_before_the_upgrade(self):
        for name in ("mobile-old", "mobile-dated", "script"):
            self.key(name)
        self.ends("mobile-old", None); self.ends("mobile-dated", 20)
        state.init_db()
        self.assertEqual((self.left("mobile-old"), self.left("mobile-dated"), self.left("script")), (90, 20, None))
        self.ends("mobile-old", 40)
        state.init_db()                                                   # a second start gives no new time
        self.assertEqual(self.left("mobile-old"), 40)

    def test_a_live_connection_ends_with_the_key(self):
        raw, kid = self.key("mobile-a")
        with self.app.test_request_context(headers={"X-API-Key": raw}):
            goes_on = auth.socket_check(("owner", "superadmin"))
        self.assertTrue(goes_on())
        self.ends("mobile-a", -1)
        self.assertFalse(goes_on())

    def test_unused_keys_of_phones_are_counted(self):
        for name, used, made in (("mobile-a", "2001-01-01T00:00:00+00:00", "2001-01-01 00:00:00"), ("mobile-b", None, "2001-01-01 00:00:00"),
                                 ("mobile-c", "2099-01-01T00:00:00+00:00", "2001-01-01 00:00:00"), ("script", None, "2001-01-01 00:00:00")):
            self.key(name)
            c = state._get_conn(); c.execute("UPDATE api_keys SET last_used=?, created_at=? WHERE name=?", (used, made, name)); c.close()
        self.key("mobile-new")                                            # made just now, not used yet
        self.assertEqual(selfcheck._phone_keys_unused(), ("low", "2 key(s) of phones have not been used for 30 days"))
        self._sql("DELETE FROM api_keys WHERE name IN ('mobile-a', 'mobile-b')")
        self.assertIsNone(selfcheck._phone_keys_unused())


if __name__ == "__main__":
    unittest.main()
