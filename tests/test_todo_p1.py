"""Approved P1 items of the 2027-01-01 list: blocking, suppressions, sensor removal, health check, bulk snooze,
heartbeat URLs, daily pruning, the required second factor."""
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import aegis_block as ab
from tests.test_aegis_block import PUB, Base, Resp


def _iso(days):
    return (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()


class _Blocks(Base):
    def row(self, until, ok=1, target="router", source="ui"):
        from tests.test_aegis import _sqlite
        c = _sqlite.connect(self.db)
        c.execute("INSERT INTO aegis_blocks (ip, created_at, until, source, ok, target) VALUES (?,?,?,?,?,?)",
                  (PUB, _iso(0), until, source, ok, target))
        c.commit()
        c.close()


class TestLongestBlockWins(_Blocks):
    def test_the_sensor_list_keeps_the_permanent_block(self):
        self.row("", target="sensor")
        self.row(_iso(1), target="sensor")
        self.assertEqual(ab.sensor_blocklist()["items"], [{"ip": PUB, "until": 0}])

    def test_the_router_gets_the_longest_block_again(self):
        for order in (("", _iso(1)), (_iso(30), _iso(1))):
            self.setUp()
            for until in order:
                self.row(until)

            def post(url, **kw):
                self.calls.append((url, kw["json"]))
                return Resp(200, {"ok": True, "added": 1})
            with mock.patch.object(ab.requests, "get", return_value=Resp(200, {"ips": {}, "connected": True})), \
                    mock.patch.object(ab.requests, "post", side_effect=post), \
                    mock.patch.object(ab, "router_configured", return_value=True), \
                    mock.patch.object(ab, "blockable", return_value=True), mock.patch.object(ab, "learn_names"):
                ab.reconcile()
            sent = self.calls[-1][1]["items"][0]["until"]
            if order[0] == "":
                self.assertEqual(sent, 0)
            else:
                self.assertGreater(sent, datetime.now(timezone.utc).timestamp() + 29 * 86400)
            self.tearDown()
        self.setUp()


class TestFailedRouterIsNotSuccess(_Blocks):
    def test_router_and_sensor_with_a_failing_router(self):
        with mock.patch.object(ab, "targets", return_value=["router", "sensor"]), \
                mock.patch.object(ab, "configured", return_value=True), mock.patch.object(ab, "learn_names"), \
                mock.patch.object(ab, "blockable", return_value=True), \
                mock.patch.object(ab, "_router_block", return_value=(False, "HTTP 502")):
            ok, err = ab.block(PUB, 30, "ui")
        self.assertFalse(ok)
        self.assertIn("HTTP 502", err)
        self.assertEqual([i["ip"] for i in ab.sensor_blocklist()["items"]], [PUB])     # the sensors still block

        def post(url, **kw):
            self.calls.append((url, kw["json"]))
            return Resp(200, {"ok": True, "added": 1})
        there = {}
        with mock.patch.object(ab.requests, "get", side_effect=lambda *a, **k: Resp(200, {"ips": there, "connected": True})), \
                mock.patch.object(ab.requests, "post", side_effect=post), \
                mock.patch.object(ab, "router_configured", return_value=True), \
                mock.patch.object(ab, "blockable", return_value=True), mock.patch.object(ab, "learn_names"):
            ab.reconcile()                                   # sent to the router again
            self.assertEqual(self.calls[-1][1]["items"][0]["ip"], PUB)
            there[PUB] = 1
            ab.reconcile()                                   # arrived: the error is gone
        from tests.test_aegis import _sqlite
        c = _sqlite.connect(self.db)
        self.assertEqual(c.execute("SELECT ok, error FROM aegis_blocks").fetchall(), [(1, "")])
        c.close()

# --- suppressions and removal of a sensor ---------------------------------------------------

def _aegis_app():
    from tests.test_routes import _create_test_app
    from sentinel.routes import aegis as routes
    app, db = _create_test_app()
    app.register_blueprint(routes.create_blueprint(app.sentinel_service))
    return app, db


class _Api(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from sentinel import state
        cls._orig_db = state.DB_FILE
        cls.app, cls._db = _aegis_app()

    @classmethod
    def tearDownClass(cls):
        from sentinel import state
        state.DB_FILE = cls._orig_db
        os.unlink(cls._db)

    def headers(self):
        import base64
        from sentinel import config
        return {"Authorization": "Basic " + base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()}


class TestSuppressAndSensorRemoval(_Api):
    def test_a_mistyped_address_suppresses_nothing(self):
        from sentinel import state_aegis
        client = self.app.test_client()
        r = client.post("/api/aegis/suppress", json={"sid": 2000001, "ip": "192.0.2.300"}, headers=self.headers())
        self.assertEqual(r.status_code, 400)
        self.assertEqual(state_aegis.suppress_list(), [])

    def test_a_removed_sensor_is_gone_with_its_findings(self):
        from sentinel import state, state_aegis
        state_aegis.introduce("sensor1", "1")
        state_aegis.set_trusted("sensor1")
        state_aegis.ingest("sensor1", {"version": "1"})
        state_aegis.command_add("sensor1", "rules_update", "admin")
        for key in ("AEGIS|sensor1|sensor:silent", "AEGIS|sensor1|sid:1", "AEGIS|sensor2|sensor:silent"):
            state.save_problem(key, {"status": "active", "host": key.split("|")[1], "plugin_name": "aegis_sensor",
                                     "last_line": "x", "channel_type": "security",
                                     "last_seen": datetime.now(timezone.utc).isoformat()})
        client = self.app.test_client()
        r = client.delete("/api/aegis/sensors/sensor1", headers=self.headers())
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(state_aegis.sensors(), [])
        self.assertFalse(state_aegis.in_use("sensor1"))
        self.assertEqual(state_aegis.commands("sensor1"), [])
        self.assertIsNone(state.get_problem("AEGIS|sensor1|sensor:silent"))
        self.assertIsNone(state.get_problem("AEGIS|sensor1|sid:1"))
        self.assertIsNotNone(state.get_problem("AEGIS|sensor2|sensor:silent"))
        self.assertEqual(client.delete("/api/aegis/sensors/sensor1", headers=self.headers()).status_code, 404)


# --- health check for a watcher outside -----------------------------------------------------

class TestHealthz(_Api):
    def setUp(self):
        from sentinel import pulse
        from sentinel.routes import main
        self.patches = [mock.patch.object(pulse, "_loops", {}), mock.patch.object(pulse, "_beats", {}),
                        mock.patch.dict(main._health, {"at": float("-inf"), "ok": False}),
                        mock.patch.object(main, "HEALTH_CACHE_S", 0)]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()

    def test_ok_without_a_login_and_nothing_else(self):
        r = self.app.test_client().get("/healthz")
        self.assertEqual((r.status_code, r.get_json()), (200, {"ok": True}))

    def test_a_stopped_loop_or_database_is_not_ok(self):
        from sentinel import pulse, state
        pulse.tick("maintenance", 100)
        client = self.app.test_client()
        self.assertEqual(client.get("/healthz").status_code, 200)
        pulse._loops["maintenance"] = (pulse.time.monotonic() - 200, 100)
        r = client.get("/healthz")
        self.assertEqual((r.status_code, r.get_json()), (503, {"ok": False}))
        pulse.tick("maintenance", 100)
        with mock.patch.object(state, "_get_conn", side_effect=OSError("disk")):
            self.assertEqual(client.get("/healthz").status_code, 503)


# --- bulk snooze ----------------------------------------------------------------------------

def _finding(key):
    from sentinel import state
    state.save_problem(key, {"status": "active", "host": "web1", "plugin_name": "x", "last_line": key, "channel_type": "infra",
                             "last_seen": datetime.now(timezone.utc).isoformat()})


def _b64(key):
    import base64
    return base64.b64encode(key.encode()).decode()


class TestBulkSnooze(_Api):
    def test_put_off_several_and_undo_only_the_new_ones(self):
        from sentinel import state
        for key in ("A|1", "A|2", "A|3"):
            _finding(key)
        state.snooze_problem("A|3", 72)
        active = lambda: {i["key"] for i in state.get_active_issues()}
        client = self.app.test_client()
        r = client.post("/api/issues/bulk_snooze", json={"keys": [_b64(k) for k in ("A|1", "A|2", "A|3", "A|none")], "hours": 4},
                        headers=self.headers()).get_json()
        self.assertEqual((r["count"], r["skipped"], r["snoozed"]), (3, 1, [_b64("A|1"), _b64("A|2")]))
        self.assertFalse(active() & {"A|1", "A|2", "A|3"})
        client.post("/api/issues/bulk_snooze", json={"keys": r["snoozed"], "hours": 0}, headers=self.headers())
        self.assertEqual(active() & {"A|1", "A|2", "A|3"}, {"A|1", "A|2"})

    def test_undo_gives_an_older_snooze_its_end_back(self):
        from sentinel import state
        _finding("B|1")
        state.snooze_problem("B|1", 48)
        before = state.get_problem("B|1")["snoozed_until"]
        client = self.app.test_client()
        send = lambda body: client.post("/api/issues/bulk_snooze", json=body, headers=self.headers())
        r = send({"keys": [_b64("B|1")], "hours": 4}).get_json()
        self.assertEqual((r["snoozed"], r["previous"]), ([], {_b64("B|1"): before}))
        self.assertNotEqual(state.get_problem("B|1")["snoozed_until"], before)
        self.assertEqual(send({"restore": r["previous"]}).get_json()["count"], 1)
        self.assertEqual(state.get_problem("B|1")["snoozed_until"], before)
        self.assertEqual(send({"restore": {_b64("B|1"): "2000-01-01T00:00:00+00:00"}}).get_json()["count"], 1)
        self.assertIn("B|1", {i["key"] for i in state.get_active_issues()})
        self.assertEqual(send({"restore": {_b64("B|1"): "2999-01-01T00:00:00+00:00"}}).get_json()["skipped"], 1)
        self.assertEqual(send({"restore": {}}).status_code, 400)

    def test_bad_requests(self):
        client = self.app.test_client()
        for body in ({}, {"keys": [], "hours": 4}, {"keys": ["eA=="], "hours": 169}, {"keys": ["eA=="], "hours": "4"},
                     {"keys": ["eA=="] * 201, "hours": 4}):
            self.assertEqual(client.post("/api/issues/bulk_snooze", json=body, headers=self.headers()).status_code, 400, body)


# --- checks of addresses (heartbeat_urls) ---------------------------------------------------

class TestHeartbeatNeedsFailuresInARow(unittest.TestCase):
    def test_a_finding_only_after_n_failures(self):
        from sentinel import chat_reports, config, state
        opened, active, up = [], set(), [False]

        def urlopen(*a, **k):
            if not up[0]:
                raise OSError("refused")
            return type("R", (), {"status": 200})()
        with mock.patch.object(config, "HEARTBEAT_URLS", [{"name": "site", "url": "http://example.org/", "failures": 2}], create=True), \
                mock.patch("urllib.request.urlopen", side_effect=urlopen), \
                mock.patch.object(chat_reports, "_heartbeat_failed", {}), \
                mock.patch.object(state, "save_problem", side_effect=lambda k, d: (opened.append(k), active.add(k))), \
                mock.patch.object(state, "get_problem", side_effect=lambda k: k in active or None), \
                mock.patch.object(state, "resolve_problem", side_effect=lambda k: active.discard(k)):
            check = lambda: chat_reports.ReportsMixin._check_heartbeat_urls(None)
            check()
            up[0] = True
            check()
            up[0] = False
            check()
            self.assertEqual(opened, [])          # never two in a row
            check()
            self.assertEqual(opened, ["HEARTBEAT|site"])
            up[0] = True
            check()
            self.assertEqual(active, set())


# --- daily pruning --------------------------------------------------------------------------

class TestDailyPrune(_Api):
    def test_once_a_day_across_restarts(self):
        from sentinel import state, state_agents
        def old_row():
            c = state._get_conn()
            c.execute("INSERT INTO action_audit (action_id, event, at) VALUES (1, 'x', '2000-01-01 00:00:00')")
            c.commit()
            c.close()

        def left():
            c = state._get_conn()
            n = c.execute("SELECT COUNT(*) FROM action_audit").fetchone()[0]
            c.close()
            return n
        old_row()
        with mock.patch.object(state_agents, "_pruned_on", ""):
            self.assertTrue(state_agents.daily_prune())
        self.assertEqual(left(), 0)              # at the first pass after a start, not a day later
        old_row()
        with mock.patch.object(state_agents, "_pruned_on", ""):      # a restart the same day
            state_agents.daily_prune()
        self.assertEqual(left(), 1)
        state.set_setting(state_agents._PRUNE_SETTING, "2000-01-01")
        with mock.patch.object(state_agents, "_pruned_on", ""):
            state_agents.daily_prune()
        self.assertEqual(left(), 0)


# --- required second factor -----------------------------------------------------------------

class TestRequiredSecondFactor(_Api):
    def _status(self, path="/api/issues/meta"):
        return self.app.test_client().get(path, headers=self.headers()).status_code

    def test_only_after_the_day_and_only_the_setup(self):
        from sentinel import auth, config, state
        self.assertEqual(self._status(), 200)
        with mock.patch.dict(config.SECURITY, {"require_admin_2fa_after": "2999-01-01"}):
            self.assertEqual(self._status(), 200)
        with mock.patch.dict(config.SECURITY, {"require_admin_2fa_after": "2020-01-01"}):
            r = self.app.test_client().get("/api/issues/meta", headers=self.headers())
            self.assertEqual((r.status_code, r.get_json()), (403, {"error": "2fa_required"}))
            self.assertEqual(self._status("/api/2fa/status"), 200)
            self.assertEqual(self.app.test_client().post("/api/2fa/disable", json={"username": "other"},
                                                         headers=self.headers()).status_code, 403)
            self.assertTrue(auth.second_factor_due(config.WEB_USER, "superadmin", "config"))
            self.assertFalse(auth.second_factor_due("somebody", "viewer", "local"))
            with mock.patch.object(state, "totp_get", return_value={"enabled": True}):
                self.assertFalse(auth.second_factor_due(config.WEB_USER, "superadmin", "config"))

    def test_a_value_that_is_no_date_is_reported(self):
        from sentinel import config, selfcheck
        with mock.patch.dict(config.SECURITY, {"require_admin_2fa_after": "soon"}):
            self.assertEqual(selfcheck._admins_no_2fa()[0], "medium")

# --- unit of the knowledge base, undo in the ticket card ------------------------------------

class TestFiles(unittest.TestCase):
    def read(self, *path):
        with open(os.path.join(_ROOT, *path), encoding="utf-8") as f:
            return f.read()

    def test_the_knowledge_base_is_not_built_as_root(self):
        unit = self.read("deploy", "systemd", "sentinel-kb.service")
        self.assertIn("User=sentinel-commander\n", unit)
        self.assertNotIn("User=root", unit)
        self.assertIn("-o /opt/sentinel-commander/data/knowledge_base.txt", unit)

    def test_hiding_and_deleting_a_card_can_be_undone(self):
        render = self.read("sentinel", "routes", "issues_render.py")
        self.assertNotIn("fetch('/api/issues/{kb64}/ignore'", render)
        self.assertNotIn("fetch('/api/issues/{kb64}/delete'", render)


if __name__ == "__main__":
    unittest.main()
