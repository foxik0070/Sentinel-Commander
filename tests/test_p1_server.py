"""Time windows over ISO times, a backlog of a log, the generic webhook, the node inventory of a reporter,
losses and lost commands of the network sensor, the channel window."""
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import agent_protocol, agent_signing, config, state, state_aegis, state_overwatch, watcher  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

PATH = "/api/v1/agent/ingest"


def _ago(**kw):
    return (datetime.now(timezone.utc) - timedelta(**kw)).isoformat()


def _sql(query, params=()):
    with state.db_lock:
        conn = state._get_conn()
        try:
            rows = conn.execute(query, params).fetchall()
            conn.commit()
            return rows
        finally:
            conn.close()


class _Db(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        from sentinel.routes import integrations, aegis
        svc = cls.app.sentinel_service
        cls.app.register_blueprint(integrations.create_blueprint(svc))
        cls.app.register_blueprint(aegis.create_blueprint(svc))
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        os.unlink(cls._tmp)


class TestWindowsOverIsoTimes(_Db):
    """An ISO time compared as text with datetime('now', ...) made every window last until the end of the day.
    The rows below are older than the window but, as far as the day allows, on its first day."""

    def _old(self, hours):
        boundary = datetime.now(timezone.utc) - timedelta(hours=hours)
        late = boundary - timedelta(minutes=30)
        # keep the date of the boundary: the text comparison failed exactly there
        if late.date() != boundary.date():
            late = boundary.replace(hour=0, minute=0, second=0, microsecond=0)
        return late.isoformat()

    def test_an_old_proposal_does_not_hold_back_the_next_one(self):
        _sql("INSERT INTO actions (problem_key, status, created_at) VALUES ('k-old', 'expired', ?)", (self._old(2),))
        _sql("INSERT INTO actions (problem_key, status, created_at) VALUES ('k-new', 'expired', ?)", (_ago(minutes=5),))
        self.assertFalse(state.has_recent_action_for_key("k-old", hours=2))
        self.assertTrue(state.has_recent_action_for_key("k-new", hours=2))

    def test_suspicious_calls_count_the_last_hour_only(self):
        from sentinel import state_audit
        for ts, ip in ((self._old(1), "192.0.2.1"), (_ago(minutes=5), "192.0.2.2")):
            for n in range(25):
                _sql("INSERT INTO api_audit (ts, method, path, status, ip) VALUES (?, 'GET', ?, 404, ?)", (ts, "/a%d" % n, ip))
                _sql("INSERT INTO api_audit (ts, method, path, status, ip) VALUES (?, 'GET', '/b', 401, ?)", (ts, ip))
        out = state_audit.suspicious_calls(hours=1)
        self.assertEqual([r["ip"] for r in out["hadani_cest"]], ["192.0.2.2"])
        self.assertEqual([r["ip"] for r in out["odmitnuta_autentizace"]], ["192.0.2.2"])

    def test_findings_seen_before_the_window_are_not_in_it(self):
        _sql("INSERT INTO problems (key, status, host, last_seen) VALUES ('h-old', 'active', 'old.example.org', ?)", (self._old(24),))
        _sql("INSERT INTO problems (key, status, host, last_seen) VALUES ('h-new', 'active', 'new.example.org', ?)", (_ago(hours=1),))
        self.assertEqual({r["host"] for r in state.get_host_heatmap(days=1)}, {"new.example.org"})


class TestClockClosingAndSuppression(_Db):
    def setUp(self):
        for table in ("problems", "agents", "suppress_rules"):
            _sql("DELETE FROM " + table)

    def _machine(self, host, category=None):
        state.register_new_agent(host, host[0] * 64, category=category)
        _sql("UPDATE agents SET status='ONLINE', last_seen=? WHERE hostname=?", (_ago(), host))

    def _finding(self, key, host, hours):
        _sql("INSERT INTO problems (key, status, host, channel_type, last_seen) VALUES (?, 'active', ?, 'agent', ?)",
             (key, host, _ago(hours=hours)))

    def _close(self):
        with mock.patch.object(config, "AUTO_RESOLVE_HOURS", 4), mock.patch.object(config, "ISSUE_EXPIRY_DAYS", {}, create=True):
            state.auto_resolve_old_problems(days=30)
        return {r[0] for r in _sql("SELECT key FROM problems")}

    def test_the_hours_hold_exactly_for_what_an_agent_repeats(self):
        self._machine("one.example.org")
        self._finding("AGENT|one.example.org|disk", "one.example.org", 4.1)
        self._finding("AGENT|one.example.org|load", "one.example.org", 3.9)
        self.assertEqual(self._close(), {"AGENT|one.example.org|load"})

    def test_what_may_come_once_a_day_is_left_26_hours(self):
        self._machine("two.example.org")
        self._machine("bridge.example.org", "alert")
        for hours in (25, 27):
            self._finding("LOG|two.example.org|%d" % hours, "two.example.org", hours)         # from collected logs
            self._finding("AGENT|bridge.example.org|c%d" % hours, "bridge.example.org", hours)  # sent once, not repeated
        self.assertEqual(self._close(), {"LOG|two.example.org|25", "AGENT|bridge.example.org|c25"})

    def test_a_server_that_was_down_closes_nothing_before_the_agent_speaks(self):
        self._machine("three.example.org")
        _sql("UPDATE agents SET last_seen=? WHERE hostname='three.example.org'", (_ago(hours=10),))
        self._finding("AGENT|three.example.org|disk", "three.example.org", 10)
        self.assertEqual(self._close(), {"AGENT|three.example.org|disk"})

    def test_an_expired_suppression_no_longer_hides(self):
        from sentinel.state_issues_problems import _get_suppress_rules
        now = datetime.now(timezone.utc)
        past = max(now - timedelta(minutes=30), now.replace(hour=0, minute=0, second=0, microsecond=0))
        for host, expires in (("past", past.isoformat()), ("future", (now + timedelta(hours=1)).isoformat()),
                              ("never", None), ("odd", "31.12.2026")):
            _sql("INSERT INTO suppress_rules (host_pattern, plugin_pattern, expires_at) VALUES (?, '*', ?)", (host, expires))
        self.assertEqual({r["host"] for r in _get_suppress_rules()}, {"future", "never", "odd"})


class TestLogBacklog(unittest.TestCase):
    def test_nothing_of_a_backlog_is_lost(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.log")
            with open(path, "w") as f:
                f.write("".join("line %06d\n" % n for n in range(5000)) + "unfinished")
            with mock.patch.object(watcher, "_BACKLOG_CHUNK", 4096):
                got, pos, rounds = [], 0, 0
                while True:
                    lines, new = watcher.read_new_lines(path, pos)
                    got += lines
                    rounds += 1
                    if new == pos:
                        break
                    pos = new
            self.assertEqual(got, ["line %06d\n" % n for n in range(5000)])
            self.assertGreater(rounds, 5)                               # in pieces, not the whole file at once
            self.assertEqual(pos, os.path.getsize(path) - len("unfinished"))

    def test_a_line_longer_than_a_piece_moves_on(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.log")
            with open(path, "w") as f:
                f.write("x" * 100 + "\ny\n")
            with mock.patch.object(watcher, "_BACKLOG_CHUNK", 16):
                got, pos = [], 0
                for _ in range(50):
                    lines, pos = watcher.read_new_lines(path, pos)
                    got += lines
            self.assertEqual("".join(got), "x" * 100 + "\ny\n")


class TestGenericWebhook(_Db):
    def test_ok_closes_the_finding(self):
        with mock.patch.object(config, "INBOUND_WEBHOOK_TOKEN", "t~okenvalue", create=True):
            for status in ("resolved", "ok", "OK"):
                url = "/api/inbound/webhook?token=t~okenvalue"
                self.client.post(url, json={"host": "w.example.org", "plugin": "p", "message": "broken"})
                self.assertTrue(state.get_problem("INBOUND|w.example.org|p"))
                r = self.client.post(url, json={"host": "w.example.org", "plugin": "p", "status": status})
                self.assertEqual(r.get_json().get("action"), "resolved", status)
                self.assertFalse(state.get_problem("INBOUND|w.example.org|p"), status)


class TestOverwatchInventory(_Db):
    """The inventory travels inside the reporter's ordinary report: signed, and by any of its routes."""

    def _post(self, host, token, payload, signed=True):
        body = json.dumps({"hostname": host, "events": [], **payload}).encode()
        headers = {"Content-Type": "application/json"}
        if signed:
            headers[agent_signing.HEADER] = agent_signing.sign(token, "POST", PATH, body)
        else:
            headers["Authorization"] = "Bearer " + token
        with mock.patch("threading.Thread"):
            return self.client.post(PATH, data=body, headers=headers)

    def setUp(self):
        agent_protocol.reset()

    INV = {"cluster": "example", "uzly": [{"node": "n01", "state": "idle"}]}

    def test_a_reporter_stores_it_with_a_signature_and_no_token_sent(self):
        state.register_new_agent("mgmt1.example.org", "a" * 64)
        r = self._post("mgmt1.example.org", "a" * 64, {"kind": "overwatch", "agent_version": "1", "overwatch_inventory": self.INV})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json().get("inventory"), {"written": 1})
        self.assertEqual([n["uzel"] for n in state_overwatch.nodes(cluster="example")], ["n01"])

    def test_an_ordinary_agent_cannot(self):
        state.register_new_agent("plain.example.org", "b" * 64)
        r = self._post("plain.example.org", "b" * 64, {"agent_version": "1", "overwatch_inventory": {"cluster": "other", "uzly": [{"node": "x"}]}})
        self.assertIn("error", r.get_json()["inventory"])
        self.assertEqual(state_overwatch.nodes(cluster="other"), [])

    def test_the_cluster_of_another_reporter_is_refused(self):
        for host, t, cluster in (("mgmt2.example.org", "c", "shared"), ("mgmt3.example.org", "d", "mine"),
                                 ("mgmt3.example.org", "d", "shared")):
            if not state.agent_token_row(host):
                state.register_new_agent(host, t * 64)
            r = self._post(host, t * 64, {"kind": "overwatch", "agent_version": "1",
                                          "overwatch_inventory": {"cluster": cluster, "uzly": [{"node": host}]}})
        self.assertIn("error", r.get_json()["inventory"])
        self.assertEqual([n["uzel"] for n in state_overwatch.nodes(cluster="shared")], ["mgmt2.example.org"])


class TestAegisLosses(_Db):
    def test_what_a_report_left_out_is_kept_and_summed(self):
        state_aegis.ingest("probe-a", {"alerts_dropped": 7, "names_dropped": 2, "flows_dropped": 3, "flows_dropped_bytes": 900,
                                       "truncated": ["details", "names"], "anomalies": {"decoder.invalid": 4}})
        state_aegis.ingest("probe-a", {"alerts_dropped": 1, "anomalies": {"decoder.invalid": 1, "x" * 500: "no number"}})
        state_aegis.ingest("probe-a", {"alerts_dropped": 0, "anomalies": {}})
        got = state_aegis.losses("probe-a", hours=24)
        self.assertEqual((got["alerts_dropped"], got["names_dropped"], got["flows_dropped"], got["flows_dropped_bytes"]),
                         (8, 2, 3, 900))
        self.assertEqual(got["truncated_reports"], 1)
        self.assertEqual(got["anomalies"], {"decoder.invalid": 5})
        self.assertEqual(state_aegis.losses("probe-none", hours=24), {})

    def test_the_window_gets_them_and_shows_them(self):
        state_aegis.ingest("probe-b", {"alerts_dropped": 3})
        import base64
        auth = {"Authorization": "Basic " + base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()}
        rows = {s["host"]: s for s in self.client.get("/api/aegis/overview", headers=auth).get_json()["sensors"]}
        self.assertEqual(rows["probe-b"]["losses"]["alerts_dropped"], 3)
        js = open(os.path.join(_ROOT, "sentinel", "static", "script-aegis.js"), encoding="utf-8").read()
        self.assertIn("s.losses", js)


class TestAegisLostCommand(_Db):
    def test_a_command_without_an_answer_fails_and_can_be_asked_again(self):
        state_aegis.ingest("probe-c", {})
        first = state_aegis.command_add("probe-c", "rules_update", "t")
        _sql("UPDATE aegis_commands SET status='sent', sent_at=? WHERE id=?", (_ago(minutes=2), first))
        state_aegis.ingest("probe-c", {})
        self.assertEqual(state_aegis.commands("probe-c")[0]["status"], "sent")        # still within its time
        _sql("UPDATE aegis_commands SET sent_at=? WHERE id=?", (_ago(minutes=30), first))
        state_aegis.ingest("probe-c", {})
        self.assertEqual(state_aegis.commands("probe-c")[0]["status"], "failed")
        self.assertNotEqual(state_aegis.command_add("probe-c", "rules_update", "t"), first)

    def test_a_late_answer_still_counts(self):
        state_aegis.ingest("probe-d", {})
        cid = state_aegis.command_add("probe-d", "rules_update", "t")
        _sql("UPDATE aegis_commands SET status='sent', sent_at=? WHERE id=?", (_ago(minutes=30), cid))
        state_aegis.ingest("probe-d", {"command_results": [{"id": cid, "ok": True, "output": "done"}]})
        self.assertEqual(state_aegis.commands("probe-d")[0]["status"], "done")

    def test_asking_again_does_not_return_the_stuck_one(self):
        state_aegis.ingest("probe-e", {})
        cid = state_aegis.command_add("probe-e", "rules_update", "t")
        _sql("UPDATE aegis_commands SET status='sent', sent_at=? WHERE id=?", (_ago(minutes=30), cid))
        self.assertNotEqual(state_aegis.command_add("probe-e", "rules_update", "t"), cid)


class TestChannelWindowVersion(_Db):
    def test_an_unchanged_list_is_not_sent_again(self):
        import base64
        auth = {"Authorization": "Basic " + base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()}
        first = self.client.get("/api/modal_issues/infra", headers=auth).get_json()
        self.assertTrue(first["version"])
        again = self.client.get("/api/modal_issues/infra?v=" + first["version"], headers=auth)
        self.assertEqual((again.status_code, again.data), (304, b""))
        state.save_problem("p1-window", {"status": "active", "channel_type": "infra", "host": "h.example.org",
                                         "plugin_name": "p", "last_line": "new one"})
        changed = self.client.get("/api/modal_issues/infra?v=" + first["version"], headers=auth)
        self.assertEqual(changed.status_code, 200)
        self.assertIn("new one", changed.get_json()["html"])


def _js(name):
    with open(os.path.join(_ROOT, "sentinel", "static", name), encoding="utf-8") as f:
        return f.read()


class TestWebPage(unittest.TestCase):
    def test_no_sound_from_outside_and_one_context(self):
        core = _js("script-core.js")
        self.assertNotIn("actions.google.com", core)
        self.assertEqual(core.count("new (window.AudioContext"), 1)

    def test_the_live_connection_never_gives_up(self):
        core = _js("script-core.js")
        self.assertIn("reconnectionAttempts: Infinity", core)
        self.assertIn("socket.io.on('reconnect_attempt'", core)        # the manager emits it, not the socket (4.x)
        self.assertNotIn("socket.on('reconnect_attempt'", core)
        self.assertIn("visibilitychange", core)
        with open(os.path.join(_ROOT, "sentinel", "templates", "index.html"), encoding="utf-8") as f:
            self.assertIn('id="conn-retry"', f.read())

    def test_the_channel_window_is_refreshed_by_events(self):
        modals = _js("script-modals.js")
        self.assertNotIn("refreshModalIssuesContent(true), 3000)", modals)
        self.assertIn("document.hidden", modals)
        self.assertIn("_modalRefreshSoon", _js("script-core.js"))


class TestCliListCache(unittest.TestCase):
    def test_the_list_is_kept_in_a_private_place(self):
        import importlib.util
        import io
        import stat
        from contextlib import redirect_stdout
        from importlib.machinery import SourceFileLoader
        loader = SourceFileLoader("sentinel_cli_p1", os.path.join(_ROOT, "sentinel-cli"))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        cli = importlib.util.module_from_spec(spec)
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": d}):
                loader.exec_module(cli)
                items = {"items": [{"key": "K1", "issue_status": "active", "host": "h", "last_line": "l"}]}
                with mock.patch.object(cli, "api", return_value=items), redirect_stdout(io.StringIO()):
                    cli.cmd_issues([])
                    self.assertEqual(cli._resolve_key("1"), "K1")
                path = cli._cache_path()
                self.assertTrue(path.startswith(d + os.sep), path)
                self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
                self.assertNotIn("/tmp/.sentinel-cli", open(os.path.join(_ROOT, "sentinel-cli")).read())


if __name__ == "__main__":
    unittest.main()
