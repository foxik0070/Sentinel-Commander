"""Reports that come through Sentinel Proxy: the envelope, stored requests, and a proxy that goes silent."""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import agent_protocol, agent_relay, config, finding_text, late_reports, notifier, state, state_agents  # noqa: E402
from sentinel.routes import agents as routes  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

PATH = agent_protocol.INGEST_PATH
PROXY, KEY = "proxy-1", "p" * 64
HOST, TOKEN = "web-01", "t" * 64
DISK = f"AGENT|{HOST}|agent_storage_capacity_monitor"


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        try:
            os.unlink(cls._tmp)
        except OSError:
            pass

    def setUp(self):
        self.sql("DELETE FROM agents")
        self.sql("DELETE FROM problems")
        for table in ("agent_relay_nonces", "agent_late_criticals", "issue_history"):
            self.sql(f"DELETE FROM {table}")
        agent_protocol.reset()
        late_reports.reset()
        routes._LAST_LATE.clear()
        for name, token in ((PROXY, KEY), (HOST, TOKEN)):
            state.register_new_agent(name, token)
        log = tempfile.NamedTemporaryFile(suffix=".log", delete=False)
        log.close()
        self.addCleanup(os.unlink, log.name)
        self.log = log.name
        for name, value in (("AGENT_RELAYS", [PROXY]), ("AGENT_RELAY_MAX_AGE_HOURS", 72), ("SECURITY_LOG_FILE", log.name),
                            ("AGENT_SIGNATURE_MODE", "verify"), ("AUTO_REGISTER_TOKEN", "")):
            p = patch.object(config, name, value)
            p.start()
            self.addCleanup(p.stop)
        p = patch("sentinel.utils.security.check_rate_limit", return_value=True)
        p.start()
        self.addCleanup(p.stop)

    def sql(self, query, args=()):
        conn = state._get_conn()
        try:
            return conn.execute(query, args).fetchall()
        finally:
            conn.close()

    def agent(self, name=HOST):
        return next(a for a in state.get_all_agents() if a["hostname"] == name)

    def history(self):
        with open(self.log, encoding="utf-8") as f:
            return [z for z in map(json.loads, f) if z["event"] == "late"]


class Sending(Base):
    def send(self, status="WARNING", ago=0, sent=0, stored=False, key=KEY, name=PROXY, signature=None, addr="192.0.2.7",
             envelope=True, events=None, headers=None, host=HOST, token=TOKEN, **more):
        now = int(time.time())
        event = {"plugin": "agent_storage_capacity_monitor", "target": "/srv", "status": status, "message": f"disk {status}"}
        body = json.dumps({"hostname": host, "events": [event] if events is None else events, **more}).encode()
        self.signature = signature or agent_relay.sign_agent(token, PATH, body, now - ago)
        sealed = agent_relay.seal(key, name, now - sent, now - max(ago, sent), stored, addr, PATH, body, self.signature)
        send = {"Content-Type": "application/json", agent_relay.SIGNATURE: self.signature, **(headers or {})}
        if envelope:
            send[agent_relay.HEADER] = sealed if envelope is True else envelope
        with patch("threading.Thread"):
            r = self.client.post(PATH, data=body, headers=send)
        return r.status_code, r.headers.get(agent_relay.HEADER)


class Relayed(Sending):
    # --- live ---

    def test_live_takes_the_address_of_the_client_and_the_name_of_the_proxy(self):
        self.assertEqual(self.send(), (200, "ok"))
        a = self.agent()
        self.assertEqual((a["via_proxy"], a["status"], json.loads(a["ip_addresses"])), (PROXY, "ONLINE", ["192.0.2.7"]))
        self.assertIsNotNone(state.get_problem(DISK))

    def test_a_direct_report_ends_via_proxy_and_has_no_answer_header(self):
        self.send()
        self.assertEqual(self.send(envelope=None), (200, None))
        self.assertIsNone(self.agent()["via_proxy"])

    def test_the_address_behind_an_ordinary_trusted_proxy(self):
        """No envelope (nginx, or a Sentinel Proxy that is not in agent_relays yet): the machine keeps its own address."""
        self.assertEqual(self.send(envelope=None, headers={"X-Forwarded-For": "192.0.2.7"})[0], 200)
        self.assertEqual(json.loads(self.agent()["ip_addresses"]), ["192.0.2.7"])
        with patch.object(config, "TRUSTED_PROXIES", ["198.51.100.1"]):      # somebody unknown says who it is
            self.send(envelope=None, headers={"X-Forwarded-For": "192.0.2.8"})
        self.assertEqual(json.loads(self.agent()["ip_addresses"]), ["192.0.2.7"])

    def test_a_machine_with_a_trusted_address_cannot_name_another_one(self):
        with patch.object(config, "TRUSTED_PROXIES", ["127.0.0.1", "192.0.2.0/24"]):
            self.send(envelope=None, headers={"X-Forwarded-For": "198.51.100.66, 192.0.2.50"})
        self.assertNotIn("198.51.100.66", self.agent()["ip_addresses"] or "")

    def test_only_the_last_addresses_are_kept(self):
        for i in range(1, 31):
            state.update_agent_ip(HOST, f"192.0.2.{i}")
        self.assertEqual(json.loads(self.agent()["ip_addresses"]), [f"192.0.2.{i}" for i in range(11, 31)])

    def test_the_report_of_the_proxy_itself(self):
        """It carries an envelope too, but nobody relays it."""
        self.send()
        self.assertEqual(self.send(host=PROXY, token=KEY, events=[], addr="192.0.2.1"), (200, "ok"))
        a = self.agent(PROXY)
        self.assertEqual((a["via_proxy"], a["status"], json.loads(a["ip_addresses"])), (None, "ONLINE", ["192.0.2.1"]))
        self.sql("UPDATE agents SET last_seen='2026-12-01T00:00:00+00:00'")
        conn = state._get_conn()
        try:
            now = datetime.now(timezone.utc)
            told = state_agents.silent_agents(conn, now, now - timedelta(days=60))
        finally:
            conn.close()
        self.assertEqual([(t[0], t[4]) for t in told], [(PROXY, [HOST])])

    def test_a_refused_envelope_does_not_silence_a_live_report(self):
        for wrong in ({"key": "x" * 64}, {"name": HOST, "key": TOKEN}, {"name": "nobody"}, {"envelope": "v1 nonsense"}, {"addr": "1:2:3"}):
            with self.subTest(wrong):
                code, verdict = self.send(**wrong)
                self.assertEqual((code, verdict.split()[0]), (200, "refused"))
                self.assertIsNone(self.agent()["via_proxy"])

    def test_only_a_listed_and_approved_machine_may_relay(self):
        with patch.object(config, "AGENT_RELAYS", []):
            self.assertEqual(self.send(), (200, "refused unknown"))
            self.assertEqual(self.send(stored=True, ago=600), (401, "refused unknown"))
        state.set_agent_approved(PROXY, False)
        self.assertEqual(self.send(), (200, "refused unknown"))
        state.delete_agent(PROXY)
        self.assertEqual(self.send(), (200, "refused unknown"))

    def test_a_proxy_cannot_speak_for_a_machine(self):
        now = int(time.time())
        body = json.dumps({"hostname": HOST, "events": []}).encode()
        for stored in (False, True):
            forged = agent_relay.sign_agent(KEY, PATH, body, now)
            self.assertEqual(self.send(events=[], signature=forged, stored=stored), (401, "ok"))
        self.assertEqual(self.sql("SELECT newest_signed FROM agents WHERE hostname=?", (HOST,))[0][0], 0)

    def test_no_token_goes_through_a_proxy(self):
        self.sql("UPDATE agents SET token_issued=1, token_rotated_at='2026-01-01T00:00:00+00:00'")
        with patch.object(config, "AGENT_TOKEN_ROTATE_DAYS", 1, create=True):
            self.send(capabilities=["token_rotation"])
            self.assertEqual(state.agent_token_candidates(HOST), [TOKEN])
            self.send(capabilities=["token_rotation"], envelope=None)
            self.assertEqual(len(state.agent_token_candidates(HOST)), 2)

    # --- stored ---

    def test_stored_opens_a_finding_and_says_nothing_about_the_present(self):
        self.sql("UPDATE agents SET status='OFFLINE', last_seen='2026-12-01T00:00:00+00:00' WHERE hostname=?", (HOST,))
        self.assertEqual(self.send(stored=True, ago=3600, metrics={"cpu": 1}, os_name="x", capabilities=["approvals"]), (200, "ok"))
        a = self.agent()
        self.assertEqual((a["status"], a["last_seen"], a["via_proxy"], a["os_name"], a["ip_addresses"]),
                         ("OFFLINE", "2026-12-01T00:00:00+00:00", None, None, "[]"))
        self.assertFalse(agent_protocol.has(HOST, "approvals"))
        self.assertIsNotNone(state.get_problem(DISK))

    def test_stored_only_once_also_after_a_restart(self):
        self.assertEqual(self.send(stored=True, ago=3600), (200, "ok"))
        for _ in range(2):
            self.assertEqual(self.send(stored=True, ago=3600, signature=self.signature)[1], "duplicate")
            agent_protocol.reset()                      # the memory of live nonces is gone, the table is not
        self.assertEqual(self.history(), [])

    def test_accepted_live_and_delivered_again(self):
        self.send()
        self.assertEqual(self.send(stored=True, signature=self.signature)[1], "duplicate")

    def test_an_old_report_only_goes_to_the_history_and_only_once(self):
        self.send("OK")
        for ago in (900, 600):
            self.assertEqual(self.send("CRITICAL", stored=True, ago=ago), (200, "ok"))
        self.assertIsNone(state.get_problem(DISK))
        z, = self.history()
        self.assertEqual((z["host"], z["status"], z["via_proxy"], z["message"]), (HOST, "CRITICAL", PROXY, "disk CRITICAL"))
        self.assertAlmostEqual(datetime.fromisoformat(z["agent_time"]).timestamp(), time.time() - 900, delta=5)

    def test_an_old_ok_does_not_close_a_finding(self):
        self.send("CRITICAL")
        self.assertEqual(self.send("OK", stored=True, ago=600), (200, "ok"))
        self.assertIsNotNone(state.get_problem(DISK))

    def test_replay_after_every_nonce_is_forgotten(self):
        self.send("CRITICAL", stored=True, ago=600)
        first = self.signature
        self.send("OK")
        agent_protocol.reset()
        self.sql("DELETE FROM agent_relay_nonces")
        self.assertEqual(self.send("CRITICAL", stored=True, ago=600, signature=first), (200, "ok"))
        self.assertIsNone(state.get_problem(DISK))

    def test_refused_stored_requests(self):
        for wrong, verdict in (({"ago": 73 * 3600}, "refused old"), ({"ago": 3600, "sent": 900}, "refused skew"),
                               ({"ago": 600, "key": "x" * 64}, "refused bad")):
            self.assertEqual(self.send(stored=True, **wrong), (401, verdict))
        self.assertIsNone(state.get_problem(DISK))
        with patch.object(config, "AGENT_SIGNATURE_MODE", "off"):
            self.assertEqual(self.send(stored=True, headers={"Authorization": f"Bearer {TOKEN}"})[0], 401)

    def test_a_storage_failure_lets_the_same_request_in_again(self):
        for stored in (True, False):
            with self.subTest(stored=stored):
                self.setUp()
                with patch.object(routes, "write_failed_since", return_value=True):
                    self.assertEqual(self.send(stored=stored)[0], 503)
                self.assertEqual(self.send(stored=True, signature=self.signature), (200, "ok"))

    def test_every_answer_carries_the_verdict(self):
        self.assertEqual(self.send(stopping={"reason": "SIGTERM"}), (200, "ok"))
        self.assertEqual(self.send(events="x" * 10, host=""), (401, "ok"))
        with patch.object(config, "AGENT_SIGNATURE_MODE", "off"):                   # nobody proved who he is, a big body
            self.assertEqual(self.send(pad="x" * 70000), (401, "ok"))
        limit = "sentinel.utils.security.check_rate_limit"
        with patch(limit, side_effect=lambda who, kind: who.startswith("relay:")):
            self.assertEqual(self.send(stored=True, ago=600), (429, "ok"))
            self.assertEqual(self.send(stored=True, key="x" * 64), (429, "refused bad"))
        with patch(limit, side_effect=lambda who, kind: kind == "ingest"):
            self.assertEqual(self.send(), (429, "ok"))
        with patch(limit, return_value=False):                                      # a flood is not computed for
            self.assertEqual(self.send(), (429, None))
        self.assertEqual(self.send(stored=True, ago=600), (200, "ok"))

    def test_an_error_of_a_live_request_does_not_make_its_copy_a_duplicate(self):
        with patch.object(state, "save_problem", side_effect=RuntimeError("x")):
            self.assertEqual(self.send()[0], 500)
        self.assertEqual(self.send(stored=True, signature=self.signature), (200, "ok"))

    def test_an_error_lets_the_same_request_in_again(self):
        with patch.object(state, "save_problem", side_effect=RuntimeError("x")):
            self.assertEqual(self.send(stored=True, ago=600)[0], 500)
        self.assertEqual(self.send(stored=True, ago=600, signature=self.signature), (200, "ok"))
        self.assertIsNotNone(state.get_problem(DISK))

    def test_history_that_cannot_be_written_is_not_called_delivered(self):
        self.send("OK")
        with patch.object(state, "log_security_event", return_value=False):
            self.assertEqual(self.send(stored=True, ago=600)[0], 503)
        self.assertEqual(self.send(stored=True, ago=600, signature=self.signature), (200, "ok"))
        self.assertEqual(len(self.history()), 1)

    def test_the_lock_is_free_while_an_envelope_is_verified(self):
        real, held = agent_relay.verify, []

        def verify(*a):
            held.append(state.db_lock._is_owned() if hasattr(state.db_lock, "_is_owned") else state.db_lock.locked())
            return real(*a)
        with patch.object(agent_relay, "verify", verify):
            self.assertEqual(self.send(stored=True, ago=600), (200, "ok"))
        self.assertEqual(held, [False])

    def test_the_detail_names_the_proxy(self):
        self.send()
        from sentinel import host_card
        self.assertEqual(host_card.data(HOST, "superadmin")["agent"]["via_proxy"], PROXY)
        self.assertEqual({a["hostname"]: a["via_proxy"] for a in state.get_agent_health()}, {HOST: PROXY, PROXY: None})


class LateCriticals(Sending):
    """A machine hit during an outage: its alarm waited in the proxy and the machine says nothing about it any more."""
    NOTICE = f"RELAY|{HOST}|proxy_late_critical"
    ATTACK = {"plugin": "agent_security_suspicious_activity", "target": "proc", "status": "CRITICAL",
              "message": "Suspicious process activity detected: reverse-shell pattern in 'bash' (PID 1): bash -i"}

    def setUp(self):
        super().setUp()
        p = patch.object(notifier, "notify")
        self.notify = p.start()
        self.addCleanup(p.stop)
        self.send("OK")                                              # the outage is over, the machine reports again

    def later(self, seconds=late_reports.WAIT + 5):
        with patch("sentinel.background.submit_urgent", side_effect=lambda pool, fn, *a, **k: self.told.append(a[0])):
            late_reports.announce(int(time.time()) + seconds)
        return state.get_problem(self.NOTICE)

    told = property(lambda self: self.__dict__.setdefault("_told", []))

    def late(self, *events, ago=600, **more):
        self.assertEqual(self.send(events=list(events), stored=True, ago=ago, **more)[1], "ok")

    def test_one_finding_for_all_of_them(self):
        self.late(self.ATTACK, {**self.ATTACK, "target": "b", "message": "another"}, ago=900)
        self.late(self.ATTACK, {"plugin": "agent_memory_monitor", "status": "WARNING", "message": "memory"}, ago=600)
        self.assertIsNone(self.later(60))
        f = self.later()
        self.assertEqual((f["details"]["params"]["count"], self.told), (2, [self.NOTICE]))
        self.assertIsNone(state.get_problem(f"AGENT|{HOST}|agent_security_suspicious_activity"))      # the present is not touched
        self.assertIn("Podezřelý proces: reverse-shell", f["last_line"])
        en = finding_text.text(f["last_line"], "en", "proxy_late_critical", f["details"]["params"])
        self.assertIn("has not repeated critical findings from an outage (2)", en)
        self.assertNotIn("memory", en)

    def test_repeated_by_the_machine(self):
        self.late(self.ATTACK)
        self.send(events=[{**self.ATTACK, "message": "the same thing, other numbers"}])
        self.assertIsNone(self.later())

    def test_a_weaker_live_report_is_no_repetition(self):
        self.late(self.ATTACK)
        self.send(events=[{**self.ATTACK, "status": "WARNING"}])
        self.assertIsNotNone(self.later())

    def test_told_live_before_the_stored_copy_came(self):
        self.send(events=[self.ATTACK])                              # the agent held it in its buffer
        self.late(self.ATTACK)
        self.assertIsNone(self.later())
        state.mark_resolved(f"AGENT|{HOST}|agent_security_suspicious_activity")
        self.late(self.ATTACK, ago=500)
        self.assertIsNone(self.later())

    def test_a_replay_says_nothing_new(self):
        self.late(self.ATTACK)
        first = self.signature
        self.assertIsNotNone(self.later())
        state.mark_resolved(self.NOTICE, resolved_by="admin")
        self.assertEqual(self.send(events=[self.ATTACK], stored=True, ago=600, signature=first)[1], "duplicate")
        agent_protocol.reset()
        late_reports.reset()
        routes._LAST_LATE.clear()
        self.sql("DELETE FROM agent_relay_nonces")
        self.assertEqual(self.send(events=[self.ATTACK], stored=True, ago=600, signature=first), (200, "ok"))
        self.assertIsNone(self.later())
        self.assertEqual(len(self.told), 1)

    def test_more_of_them_join_the_open_finding(self):
        self.late(self.ATTACK)
        self.later()
        self.late({**self.ATTACK, "message": "another"})
        self.assertEqual(self.later()["details"]["params"]["count"], 2)
        self.assertEqual(self.told, [self.NOTICE])

    def test_a_finding_that_could_not_be_written_comes_later(self):
        self.late(self.ATTACK)
        for broken in ({"return_value": False}, {"side_effect": RuntimeError("database is locked")}):
            with patch("sentinel.state_issues.save_problem", **broken):
                self.assertIsNone(self.later())
        self.assertEqual(self.later(late_reports.WAIT + 65)["details"]["params"]["count"], 1)
        self.assertEqual(self.told, [self.NOTICE])

    def test_only_a_person_closes_it(self):
        self.late(self.ATTACK)
        self.later()
        for _ in range(5):
            self.send(events=[])
            self.send(events=[{"plugin": "proxy_late_critical", "status": "OK", "message": "fine"}])
        self.sql("UPDATE problems SET last_seen='2026-01-01T00:00:00+00:00' WHERE key=?", (self.NOTICE,))
        state.resolve_stale_problems()
        self.assertIsNotNone(state.get_problem(self.NOTICE))
        self.assertTrue(state.is_human_only(self.NOTICE))

    def test_the_wait_survives_a_restart(self):
        self.late(self.ATTACK)
        late_reports.reset()
        self.assertIsNotNone(self.later())

    def test_logins_of_root_are_only_named(self):
        self.late({"plugin": "agent_security_root_monitor", "status": "CRITICAL", "message": "pts/0 from 192.0.2.99"})
        f = self.later()
        self.assertNotIn("192.0.2.99", json.dumps(f))
        self.assertIn("Přihlášení roota", f["last_line"])

    def test_ignored_or_in_maintenance(self):
        with patch("sentinel.state_issues_ignore.is_ignored", return_value=True):
            self.late(self.ATTACK)
        self.sql("UPDATE agents SET maintenance_until='2099-01-01T00:00:00+00:00' WHERE hostname=?", (HOST,))
        self.late(self.ATTACK, ago=500)
        self.assertIsNone(self.later())


class SilentProxy(Base):
    """The clock is moved: each minute the machines that are up report, then the watchdog looks."""
    MACHINES = [f"db-{i}" for i in range(1, 8)]
    watchdog = staticmethod(state_agents.silent_agents)

    def setUp(self):
        super().setUp()
        # the watchdog of the process (started at import) must not look in between with the real clock
        stilled = patch.object(state_agents, "silent_agents", return_value=[])
        stilled.start()
        self.addCleanup(stilled.stop)
        self.sql("DELETE FROM agents WHERE hostname=?", (HOST,))
        self.now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
        self.start, self.told, self.via = self.now - timedelta(days=1), [], {}
        for m in self.MACHINES:
            state.register_new_agent(m, "t" * 60 + m)
            self.via[m] = PROXY
        self.minutes(2, up=[PROXY, *self.MACHINES])
        self.assertEqual(self.told, [])

    def minutes(self, n, up):
        for _ in range(n):
            self.now += timedelta(minutes=1)
            seen = [((self.now - timedelta(seconds=5 * i)).isoformat(), self.via.get(m), m) for i, m in enumerate(up)]
            conn = state._get_conn()
            try:
                conn.execute("BEGIN")
                conn.executemany("UPDATE agents SET last_seen=?, status='ONLINE', via_proxy=?, offline_waits=NULL WHERE hostname=?", seen)
                self.told += self.watchdog(conn, self.now, self.start)
                conn.commit()
            finally:
                conn.close()

    def names(self):
        return [t[0] for t in self.told]

    def test_proxy_down_is_one_finding_with_the_machines(self):
        self.minutes(60, up=[])
        self.assertEqual(self.names(), [PROXY])
        self.assertEqual({self.agent(m)["status"] for m in self.MACHINES}, {"OFFLINE"})
        state.report_agent_offline(*self.told[0])
        f = state.get_problem(f"AGENT|{PROXY}|agent_offline")
        params = f["details"]["params"]
        self.assertEqual((params["behind"], params["names"]), (7, self.MACHINES[:5]))
        self.assertIn("hlásí přes ni: 7 (db-1, db-2, db-3, db-4, db-5 a další: 2)", f["last_line"])
        self.assertIn("hlásí přes ni: 7 (db-1, db-2, db-3, db-4, db-5 a další: 2)", finding_text.text("", "cs", code="agent_offline", params=params))
        self.assertIn("report through it: 7 (db-1, db-2, db-3, db-4, db-5 and 2 more)",
                      finding_text.text("", "en", code="agent_offline", params=params))

    def test_proxy_back_with_one_machine_still_down(self):
        self.minutes(30, up=[])
        self.minutes(1, up=[PROXY])
        self.assertEqual(self.names(), [PROXY])                     # they get their usual time to come back
        self.minutes(10, up=[PROXY, *self.MACHINES[1:]])
        self.assertEqual(self.names(), [PROXY, "db-1"])
        self.assertEqual(self.told[1][4], ())

    def test_one_machine_down_behind_a_living_proxy(self):
        self.minutes(10, up=[PROXY, *self.MACHINES[1:]])
        self.assertEqual(self.names(), ["db-1"])

    def test_the_wait_survives_a_restart_of_the_server(self):
        self.minutes(10, up=[])
        self.start = self.now
        self.minutes(10, up=[PROXY, *self.MACHINES[1:]])
        self.assertEqual(self.names(), [PROXY, "db-1"])

    def test_a_machine_that_moved_to_another_route_speaks_for_itself(self):
        self.via["db-1"] = None
        self.minutes(1, up=[PROXY, *self.MACHINES])
        self.minutes(10, up=["db-1"])
        self.assertEqual((self.names(), len(self.told[0][4])), ([PROXY], 6))
        self.minutes(10, up=[])
        self.assertEqual(self.names(), [PROXY, "db-1"])

    def test_proxy_removed_from_the_configuration(self):
        self.minutes(10, up=[])
        with patch.object(config, "AGENT_RELAYS", []):
            self.minutes(5, up=[])
        self.assertEqual(sorted(self.names()), sorted([PROXY, *self.MACHINES]))

    def test_proxy_deleted_or_not_approved_any_more(self):
        for change in (lambda: state.delete_agent(PROXY), lambda: state.set_agent_approved(PROXY, False)):
            self.setUp()
            self.minutes(10, up=[])
            change()
            self.minutes(5, up=[])
            self.assertEqual(sorted(self.names()), sorted([PROXY, *self.MACHINES]))

    def test_a_muted_proxy_hides_nobody(self):
        state.set_agent_ignore_offline(PROXY, True)
        self.minutes(10, up=[])
        self.assertEqual(sorted(self.names()), self.MACHINES)

    def test_an_ignored_finding_of_the_proxy_hides_nobody(self):
        with patch("sentinel.state_issues_ignore.is_ignored", lambda key: key == f"AGENT|{PROXY}|agent_offline"):
            self.minutes(10, up=[])
        self.assertEqual(sorted(self.names()), self.MACHINES)

    def test_muted_after_it_was_announced(self):
        self.minutes(10, up=[])
        state.set_agent_ignore_offline(PROXY, True)
        self.minutes(10, up=[])
        self.assertEqual(self.names(), [PROXY])

    def test_maintenance_of_the_proxy_that_ends_without_it(self):
        self.sql("UPDATE agents SET maintenance_until=? WHERE hostname=?", ((self.now + timedelta(minutes=30)).isoformat(), PROXY))
        self.minutes(25, up=[])
        self.assertEqual(self.names(), [])
        self.minutes(10, up=[])
        self.assertEqual((self.names(), len(self.told[0][4])), ([PROXY], 7))

    def test_a_machine_with_a_longer_time_limit(self):
        self.sql("UPDATE agents SET heartbeat_timeout=1200 WHERE hostname='db-1'")
        self.minutes(40, up=[])
        self.assertEqual(self.names(), [PROXY])

    def test_without_proxies_as_before(self):
        self.via.clear()
        with patch.object(config, "AGENT_RELAYS", []):
            self.minutes(1, up=[PROXY, *self.MACHINES])
            self.sql("UPDATE agents SET ignore_offline=1 WHERE hostname='db-1'")
            self.minutes(10, up=["db-2"])
        self.assertEqual(sorted(self.names()), sorted([PROXY, *self.MACHINES[2:]]))
        self.assertTrue(all(t[4] == () for t in self.told))


class Texts(unittest.TestCase):
    CASES = [
        ("proxy_queue", "61 stored requests wait (2048 KB, 61% of the limit).", "61 %"),
        ("proxy_queue", "3 stored requests wait (9 KB, 0% of the limit). The server does not take them: refused bad.", "9 KB"),
        ("proxy_queue", "3 stored requests wait (9 KB, 0% of the limit). The server does not take them: it does not know them.", "9 KB"),
        ("proxy_loss", "Reports of agents were lost: 1 damaged, 4 old, 2 refused. The last one 2026-12-28 10:00 UTC.", "4"),
        ("proxy_loss", "Reports of agents were lost: 1 old, 5 too old for the server (its agent_relay_max_age_hours is less than queue_hours "
                       "here). The last one 2026-12-28 10:00 UTC.", "queue_hours"),
        ("proxy_refused", "Requests refused in the last hour: 3 memory. The log names the addresses.", "3"),
        ("proxy_server", "The server was unreachable from 2026-12-28 09:00 UTC to 2026-12-28 10:00 UTC.", finding_text.local_time("09:00 UTC", "cs")),
        ("proxy_certificate", "The certificate of the proxy ends 2027-01-10 10:00 UTC, days left: 12.", "12"),
        ("proxy_certificate", "The certificate of the server ends 2026-12-20 10:00 UTC, days left: -8.", "-8"),
        ("proxy_refused", "Requests refused in the last hour: 2 queue full, 7 unsigned. The log names the addresses.", "7"),
        ("agent_server_route", "The agent has not reached Sentinel by its first route (a.example.org) for more than an hour; "
                               "it uses route 2 of 3 (b.example.org).", "b.example.org"),
        ("proxy_queue", "3 stored requests wait (9 KB, 0% of the limit). The server does not take them: no verdict, status 413.", "413"),
        ("proxy_certificate", "The certificate of the proxy ends 2027-01-10 10:00 UTC, days left: 12. "
                              "The file on the disk is newer: restart sentinel-proxy.", "sentinel-proxy"),
    ]

    def test_czech_of_the_sentences_of_the_proxy(self):
        for msg, czech in ((self.CASES[-2][1], "bez rozhodnutí, stav 413"), (self.CASES[-1][1], "Soubor na disku je novější")):
            self.assertIn(czech, finding_text.text(msg, "cs", plugin=""))

    def test_both_languages(self):
        for plugin, msg, detail in self.CASES:
            cs, en = (finding_text.text(msg, lang, plugin=plugin) for lang in ("cs", "en"))
            self.assertNotEqual(cs, msg)
            self.assertNotEqual(cs, en)
            self.assertIn(detail.replace(" %", "%"), cs.replace(" %", "%"))
            self.assertIn(detail.replace(" %", "%"), en)
            for word in ("refused", "unsigned", "queue full", "damaged", "know", "too old", "memory"):
                self.assertNotIn(word, cs)
            for lang in ("cs", "en"):
                self.assertNotEqual(finding_text.detector_name(plugin, lang), plugin)
        self.assertIn("příliš staré 4", finding_text.text(self.CASES[3][1], "cs"))


class Settings(unittest.TestCase):
    def test_names_and_hours(self):
        """In a process of its own: loading changes the whole module."""
        code = ("import sys\nfrom pathlib import Path\nfrom sentinel import config\nfor text in sys.argv[2:]:\n"
                "    Path(sys.argv[1]).write_text(text)\n    config.CONFIG_PATH = Path(sys.argv[1])\n    config._load_config_file()\n"
                "    print('=', config.AGENT_RELAYS, config.AGENT_RELAY_MAX_AGE_HOURS)")
        with tempfile.TemporaryDirectory() as d:
            env = {**os.environ, "SENTINEL_DATA_DIR": d, "PYTHONPATH": _ROOT}
            out = subprocess.run([sys.executable, "-c", code, f"{d}/c.yaml", "agent_relays: [a, b]\nagent_relay_max_age_hours: 500",
                                  "agent_relays: a\nagent_relay_max_age_hours: x", "web: {}"],
                                 capture_output=True, text=True, env=env, cwd=d, timeout=120)
        self.assertEqual([x for x in out.stdout.splitlines() if x.startswith("=")], ["= ['a', 'b'] 168", "= [] 72", "= [] 72"], out.stderr[-500:])


if __name__ == "__main__":
    unittest.main()
