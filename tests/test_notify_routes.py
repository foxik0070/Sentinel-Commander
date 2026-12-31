"""Which way a message goes: one main way per category, a backup for critical ones, or none. Settings stored before the
table existed keep sending every way that is on."""
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from flask import Flask, g  # noqa: E402

from sentinel import aegis_block, notifier, notify_log, state, state_aegis, user_notify as un  # noqa: E402

_send_outbox = notifier._send_outbox        # the background thread of the notifier must not deliver in the middle of a test
WH = "sentinel_example_0123456789"
OLD = {"ha_on": True, "ha_url": "https://ha.example.org", "email_on": True, "email": "eva@example.org",
       "categories": ["security", "infra"], "reports": ["daily"], "min_severity": "low"}


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.dir, True)
        self.sent, self.down = [], set()
        for p in (mock.patch.object(state, "DB_FILE", os.path.join(self.dir, "s.db")),
                  mock.patch.object(notifier.threading, "Timer"), mock.patch.object(notifier, "_send_outbox"),
                  mock.patch.object(un, "send_ha", lambda u, w, ti, bo, extra=None: self.arrive("ha", ti, bo)),
                  mock.patch.object(un, "send_email", lambda a, ti, bo: self.arrive("email", ti, bo)),
                  mock.patch.object(un, "_current_role", lambda u, r: r)):
            p.start(); self.addCleanup(p.stop)
        state.init_db()
        notify_log._outbox_used["maybe"] = True
        self.reset()
        self.addCleanup(self.reset)

    def reset(self):
        for d in (notifier._throttle, notifier._groups, notifier._retry_queue, un._before_save):
            d.clear()

    def arrive(self, way, title, body):
        if way in self.down:
            raise RuntimeError("no answer")
        self.sent.append((way, title, body))

    def store(self, settings, user="eva"):
        """A row as it is in the database, without save_settings()."""
        c = sqlite3.connect(state.DB_FILE)
        c.execute("INSERT OR REPLACE INTO user_notify (username, role, settings, ha_token_enc) VALUES (?,'admin',?,?)",
                  (user, settings if isinstance(settings, str) else json.dumps(settings), un._encrypt(WH)))
        c.commit(); c.close()

    def ways(self, sev="high", channel="security", **kw):
        """Ways one new event arrived by."""
        self.sent.clear(); notifier._groups.clear(); notifier._throttle.clear()
        notifier.notify(f"K|h1|{time.time_ns()}", channel, "h1", "something", severity=sev, **kw)
        return [w for w, _t, _b in self.sent]


class TestExistingUsers(Base):
    def test_both_ways_stay_both_ways(self):
        self.store(OLD)
        for sev in ("low", "high", "critical"):
            self.assertEqual(self.ways(sev), ["ha", "email"], sev)
        self.assertEqual(self.ways("critical", "agent"), ["ha", "email"])
        self.assertEqual(self.ways("high", "agent"), [])

    def test_failed_send_waits_for_its_own_way_as_before(self):
        self.store(OLD); self.down = {"ha"}
        self.assertEqual(self.ways("critical"), ["email"])
        self.sent.clear(); self.down = set()
        self.assertEqual(_send_outbox(time.time() + 60), 1)
        self.assertEqual([w for w, _t, _b in self.sent], ["ha"])

    def test_saving_something_else_keeps_both_ways(self):
        self.store(OLD)
        out = un.save_settings("eva", "admin", dict(OLD, min_severity="medium"))
        self.assertEqual(out["routes"], {})
        self.assertEqual(self.ways(), ["ha", "email"])

    def test_one_way_only(self):
        self.store(dict(OLD, email_on=False))
        self.assertEqual(self.ways("critical"), ["ha"])

    def test_report_and_digest_by_email_first(self):
        self.store(OLD)
        self.assertEqual(self.ways(kind="report:daily"), ["email"])
        self.store(dict(OLD, email_on=False))
        self.assertEqual(self.ways(kind="report:daily"), ["ha"])


class TestRoutes(Base):
    def test_one_event_one_message(self):
        self.store(dict(OLD, routes={"security": {"main": "ha", "backup": "email"}, "infra": {"main": "email", "backup": ""}}))
        for sev in ("high", "critical"):
            self.assertEqual(self.ways(sev), ["ha"])
            self.assertEqual(self.ways(sev, "infra"), ["email"])

    def test_backup_takes_a_critical_one_that_failed_and_the_main_way_does_not_repeat_it(self):
        self.store(dict(OLD, routes={"security": {"main": "ha", "backup": "email"}})); self.down = {"ha"}
        self.assertEqual(self.ways("critical"), ["email"])
        self.assertIn("záložní cestou", self.sent[0][2])
        self.sent.clear(); self.down = set()
        self.assertEqual(_send_outbox(time.time() + 3600), 0)
        self.assertEqual(self.sent, [])
        self.assertEqual([(r["target"], r["ok"]) for r in notify_log.list_entries("eva")][:2], [("email", 1), ("ha", 0)])

    def test_ordinary_one_waits_for_the_main_way(self):
        self.store(dict(OLD, routes={"security": {"main": "ha", "backup": "email"}})); self.down = {"ha"}
        self.assertEqual(self.ways("high"), [])
        self.down = set()
        _send_outbox(time.time() + 60)
        self.assertEqual([w for w, _t, _b in self.sent], ["ha"])

    def test_no_backup_chosen(self):
        self.store(dict(OLD, routes={"security": {"main": "ha", "backup": ""}})); self.down = {"ha"}
        self.assertEqual(self.ways("critical"), [])

    def test_both_ways_down_arrives_once_when_one_answers(self):
        self.store(dict(OLD, routes={"security": {"main": "ha", "backup": "email"}})); self.down = {"ha", "email"}
        self.assertEqual(self.ways("critical"), [])
        self.down = {"ha"}
        self.assertEqual(_send_outbox(time.time() + 60), 1)
        self.down = set()
        self.assertEqual(_send_outbox(time.time() + 7200), 0)
        self.assertEqual([w for w, _t, _b in self.sent], ["email"])

    def test_waiting_ones_split_critical_by_the_backup_the_rest_later(self):
        self.store(dict(OLD, routes={"security": {"main": "ha", "backup": "email"}}))
        now = time.time()
        for title, sev in (("Bad", "critical"), ("Plain", "high")):
            notify_log.outbox_add(("eva", "ha", "incident", "security", sev, "h1"), title, "b", now, now, attempts=1)
        self.down = {"ha"}
        self.assertEqual(_send_outbox(now + 60), 1)
        self.down = set()
        self.assertEqual(_send_outbox(now + 7200), 1)
        self.assertEqual([(w, t) for w, t, _b in self.sent], [("email", "Bad"), ("ha", "Plain")])

    def test_unreadable_backup_does_not_lose_the_message(self):
        self.store(dict(OLD, routes={"security": {"main": "ha", "backup": "email"}})); self.down = {"ha"}
        with mock.patch.object(un, "backup_way", side_effect=sqlite3.OperationalError("locked")):
            self.assertEqual(self.ways("critical"), [])
        self.down = set()
        self.assertEqual(_send_outbox(time.time() + 60), 1)

    def test_main_way_not_set_up_any_more(self):
        self.store(dict(OLD, ha_on=False, routes={"security": {"main": "ha", "backup": "email"}}))
        self.assertEqual(self.ways("critical"), ["email"])

    def test_none_sends_nothing_not_even_to_the_digest(self):
        self.store(dict(OLD, digest=["security:x"], routes={"security": {"main": "", "backup": ""}}))
        for sev in ("high", "critical"):
            self.assertEqual(self.ways(sev, plugin="x"), [])
        self.assertEqual(un.send_digests(), 0)
        self.assertEqual(self.ways("high", "infra"), ["ha", "email"], "a category without a choice stays as it was")

    def test_filters_still_apply(self):
        self.store(dict(OLD, categories=["security"], min_severity="high", categories_off=["infra"], quiet_from="00:00", quiet_to="23:59",
                        routes={k: {"main": "ha", "backup": ""} for k in un.CATEGORIES}))
        self.assertEqual((self.ways("medium"), self.ways("critical", "infra")), ([], []))
        self.assertEqual(self.ways("critical"), ["ha"])

    def test_report_and_digest_the_chosen_way(self):
        self.store(dict(OLD, digest=["security:x"], routes={"reports": {"main": "ha"}, "digest": {"main": "ha"}}))
        self.assertEqual(self.ways(kind="report:daily"), ["ha"])
        self.ways("high", plugin="x"); self.sent.clear()
        self.assertEqual(un.send_digests(), 1)
        self.assertEqual([w for w, _t, _b in self.sent], ["ha"])


class TestOutbox(Base):
    def test_a_message_added_while_the_empty_outbox_is_read_is_not_forgotten(self):
        now, real = time.time(), notify_log._outbox

        def read_in_between(fn, default=None):
            with mock.patch.object(notify_log, "_outbox", real):
                notify_log.outbox_rows(now)
            return real(fn, default)
        with mock.patch.object(notify_log, "_outbox", read_in_between):
            notify_log.outbox_add(("eva", "ha", "incident", "security", "critical", "h1"), "T", "b", now, now)
        self.assertEqual([r["title"] for r in notify_log.outbox_rows(now)], ["T"])


class TestStored(Base):
    def test_damaged_entries_fall_back_to_every_way(self):
        for bad in ([], "x", 5, {"security": "ha"}, {"security": {"main": "pigeon"}}, {"security": {"main": ["ha"]}},
                    {"security": {}}, {"nonsense": {"main": "ha"}}):
            self.store(dict(OLD, routes=bad))
            self.assertEqual(self.ways(), ["ha", "email"], bad)

    def test_damaged_backup_is_none(self):
        self.assertEqual(un._routes({"root": {"main": "ha", "backup": "ha"}, "digest": {"main": ""}}),
                         {"root": {"main": "ha", "backup": ""}})

    def test_damaged_settings_of_one_user_do_not_stop_the_others(self):
        self.store(OLD)
        for i, bad in enumerate(("{", "[1]", "null", '{"categories": 5}', '{"routes": 7}')):
            self.store(bad, f"broken{i}")
            un.load_settings(f"broken{i}")
        self.assertEqual(self.ways(), ["ha", "email"])

    def test_a_way_added_later_needs_no_migration(self):
        with mock.patch.object(un, "WAYS", ("app", "ha", "email")):
            self.assertEqual(un._routes({"security": {"main": "app", "backup": "ha"}}),
                             {"security": {"main": "app", "backup": "ha"}})


class TestSaving(Base):
    def test_new_user_gets_one_way_and_a_backup(self):
        out = un.save_settings("new", "admin", dict(OLD, ha_webhook=WH))
        self.assertEqual(out["routes"], {k: {"main": "ha", "backup": "email"} for k in un.CATEGORIES})
        self.assertEqual(self.ways("critical"), ["ha"])

    def test_second_way_switched_on_becomes_the_backup(self):
        self.store(dict(OLD, ha_on=False))
        out = un.save_settings("eva", "admin", dict(OLD, routes={"root": {"main": "ha", "backup": ""}}))
        self.assertEqual(out["routes"]["security"], {"main": "email", "backup": "ha"})
        self.assertEqual(out["routes"]["root"], {"main": "ha", "backup": ""}, "an explicit choice wins")

    def test_client_without_the_table_keeps_it(self):
        routes = {"security": {"main": "email", "backup": ""}}
        self.store(dict(OLD, routes=routes))
        self.assertEqual(un.save_settings("eva", "admin", OLD)["routes"], routes)

    def test_validation(self):
        self.store(OLD)
        for bad in ([], "x", {"nonsense": {"main": "ha"}}, {"security": "ha"}, {"security": {"main": "app"}}, {"security": {}},
                    {"security": {"main": "ha", "backup": "ha"}}, {"security": {"main": "", "backup": "ha"}},
                    {"security": {"main": ["ha"]}}, {"digest": {"main": ""}}, {"reports": {"main": "ha", "backup": "email"}}):
            with self.assertRaises(ValueError, msg=bad):
                un.save_settings("eva", "admin", dict(OLD, routes=bad))
        with self.assertRaises(ValueError):
            un.save_settings("eva", "admin", dict(OLD, email_on=False, routes={"security": {"main": "email"}}))
        self.assertEqual(un.load_settings("eva")["routes"], {}, "nothing was stored")

    def test_undo_restores_the_row_with_the_webhook(self):
        def row():
            c = sqlite3.connect(state.DB_FILE)
            try:
                return c.execute("SELECT settings, ha_token_enc FROM user_notify WHERE username='eva'").fetchone()
            finally:
                c.close()
        first = un.save_settings("eva", "admin", dict(OLD, ha_webhook=WH))["undo"]
        before = row()
        second = un.save_settings("eva", "admin", dict(OLD, ha_webhook=WH + "_other", routes={"security": {"main": "", "backup": ""}}))["undo"]
        for token in (first, "", None, 5):
            self.assertFalse(un.undo_save("eva", "admin", token))
        self.assertFalse(un.undo_save("bob", "admin", second))
        self.assertTrue(un.undo_save("eva", "admin", second))
        self.assertEqual(row(), before)
        self.assertFalse(un.undo_save("eva", "admin", second), "only once")

    def test_undo_of_the_first_save_removes_it(self):
        self.assertTrue(un.undo_save("eva", "admin", un.save_settings("eva", "admin", dict(OLD, ha_webhook=WH))["undo"]))
        loaded = un.load_settings("eva")
        self.assertEqual({k: loaded[k] for k in un.DEFAULTS}, un.DEFAULTS)


class TestAttacks(Base):
    """An attack goes to Home Assistant with the Block button, and to the chosen main way of its category as well."""
    ALERT = {"id": 1, "sid": 7, "signature": "ET TROJAN example", "severity": 1, "category": "A Network Trojan was detected",
             "src_ip": "192.0.2.5", "dest_ip": "198.51.100.7", "dest_port": 443}

    def setUp(self):
        super().setUp()
        aegis_block._recent.clear(); aegis_block._rate["offer"].clear()
        self.trusted = True
        for p in (mock.patch.object(aegis_block, "settings", return_value={"offer_ha": True, "enabled": False, "days": 30}),
                  mock.patch.object(state_aegis, "is_trusted", side_effect=lambda h: self.trusted)):
            p.start(); self.addCleanup(p.stop)

    def attack(self, sev="critical"):
        """The finding and the offer of the same attack."""
        ways = self.ways(sev, plugin="aegis_ids")
        aegis_block._recent.clear()
        alert = dict(self.ALERT, sid=time.time_ns() % 10**9, category=self.ALERT["category"] if sev == "critical" else "other")
        aegis_block.offer(alert, "h1")
        return [w for w, _t, _b in self.sent][len(ways):], ways

    def test_as_before_without_a_choice(self):
        self.store(OLD)
        self.assertEqual(self.attack(), (["ha"], ["email"]))

    def test_the_button_and_the_chosen_main_way(self):
        for main, backup, want in (("ha", "email", ["ha"]), ("email", "ha", ["ha", "email"]), ("email", "", ["ha", "email"])):
            self.store(dict(OLD, routes={"security": {"main": main, "backup": backup}}))
            self.assertEqual(self.attack(), (want, []), (main, backup))

    def test_home_assistant_down(self):
        self.down = {"ha"}
        for main, backup, sev, want in (("ha", "email", "critical", ["email"]), ("ha", "email", "high", []),      # waits in the outbox
                                        ("ha", "", "critical", []), ("email", "", "high", ["email"])):
            self.store(dict(OLD, routes={"security": {"main": main, "backup": backup}}))
            self.assertEqual(self.attack(sev), (want, []), (main, backup, sev))

    def flood(self, n, **kw):
        """n attacks as the ingest hands them over: the message of the finding and the offer. Way of every message."""
        notifier._groups.clear()
        out = [w for w in self.ways("critical", plugin="aegis_ids") for _ in range(n)]
        start = len(self.sent)
        aegis_block.process_alerts("h1", [dict(self.ALERT, id=i, sid=1000 + i, dest_ip="198.51.100.%d" % i, **kw) for i in range(1, n + 1)])
        for target in list(notifier._groups):
            notifier._flush_group(target)
        return out + [w for w, _t, _b in self.sent[start:]], "\n".join(t + b for _w, t, b in self.sent[start:])

    def test_a_critical_one_over_the_hourly_limit_is_told_too(self):
        for routes in ({"main": "ha", "backup": "email"}, {"main": "email", "backup": "ha"}, {"main": "email", "backup": ""}):
            aegis_block._recent.clear(); aegis_block._rate["offer"].clear()
            c = state._get_conn(); c.execute("DELETE FROM aegis_block_offers"); c.commit(); c.close()
            self.store(dict(OLD, routes={"security": routes}))
            _ways, text = self.flood(14)
            for i in range(1, 15):
                self.assertIn("198.51.100.%d:" % i, text, routes)

    def test_one_on_a_blacklist_is_told_too(self):
        self.store(dict(OLD, routes={"security": {"main": "email", "backup": ""}}))
        self.assertEqual(self.flood(1, signature="ET DROP example")[0], ["email"])
        self.store(OLD); aegis_block._recent.clear()
        self.assertEqual(self.flood(1, signature="ET DROP example")[0], ["email"], "both ways on: as before, with the finding")

    def test_the_same_attack_is_told_once(self):
        self.store(dict(OLD, routes={"security": {"main": "ha", "backup": "email"}}))
        self.assertEqual(self.flood(1)[0], ["ha"])
        self.assertEqual(self.flood(1)[0], [])

    def test_home_assistant_down_the_message_waits(self):
        self.down = {"ha"}
        self.store(dict(OLD, routes={"security": {"main": "ha", "backup": ""}}))
        self.attack("high")
        self.down = set()
        self.assertEqual(_send_outbox(time.time() + 60), 1)
        self.assertEqual(self.sent[-1][0], "ha")
        self.assertIn("ET TROJAN example", self.sent[-1][1])

    def test_nobody_offers_it_then_it_goes_the_main_way(self):
        self.trusted = False
        self.store(dict(OLD, routes={"security": {"main": "email", "backup": ""}}))
        self.assertEqual(self.ways("critical", plugin="aegis_ids"), ["email"])

    def test_none(self):
        self.store(dict(OLD, routes={"security": {"main": "", "backup": ""}}))
        self.assertEqual(self.attack(), ([], []))


class TestStopped(Base):
    """Sentinel is stopped in the middle of sending: the message has to be stored by then."""
    def stop(self, *_a, **_k):
        raise KeyboardInterrupt

    def test_a_message_is_stored_before_it_is_sent(self):
        self.store(dict(OLD, routes={"security": {"main": "ha", "backup": "email"}}))
        fn = un.sender("eva", "ha")
        for main_fails in (False, True):
            with self.subTest(main_fails=main_fails), mock.patch.object(un, "send_ha", self.stop), mock.patch.object(un, "send_email", self.stop):
                if main_fails:
                    self.down = {"ha"}
                    un.send_ha = lambda *a, **k: self.arrive("ha", "", "")
                sent = notify_log.wrap_logged(fn, "eva", "ha", "incident", "security", "critical", "web-1", "K|web-1|x")
                with self.assertRaises(KeyboardInterrupt):
                    notifier._with_retry(sent, "Title", "Body")
                rows = notify_log.outbox_rows(time.time())
                self.assertEqual([(r["target"], r["title"], r["ref"]) for r in rows], [("ha", "Title", "K|web-1|x")])
                notify_log.outbox_done([r["id"] for r in rows])


class TestApi(Base):
    def setUp(self):
        super().setUp()
        from sentinel.routes import integrations
        self.role = "admin"

        def auth(f):
            def inner(*a, **k):
                g.username, g.user_role = "eva", self.role
                return f(*a, **k)
            inner.__name__ = f.__name__
            return inner
        with mock.patch.object(integrations, "requires_auth", auth):
            app = Flask("t"); app.register_blueprint(integrations.create_blueprint(mock.Mock()))
        self.c = app.test_client()

    def test_save_and_undo(self):
        self.store(OLD)
        d = self.c.get("/api/me/notify").get_json()
        self.assertEqual((d["routes"], d["options"]["ways"]), ({}, ["ha", "email", "webhook", "ntfy", "teams_me"]))
        r = self.c.post("/api/me/notify", json=dict(OLD, routes={"security": {"main": "ha", "backup": "email"}}))
        self.assertEqual(r.status_code, 200)
        self.assertNotIn("undo", r.get_json()["settings"])
        undo = r.get_json()["undo"]
        self.assertEqual(self.c.post("/api/me/notify/undo", json={"undo": undo}).status_code, 200)
        self.assertEqual(self.c.get("/api/me/notify").get_json()["routes"], {})
        for body in ({"undo": undo}, {}, [1]):
            self.assertEqual(self.c.post("/api/me/notify/undo", json=body).status_code, 409)

    def test_refused(self):
        r = self.c.post("/api/me/notify", json=dict(OLD, ha_webhook=WH, routes={"security": {"main": "app"}}))
        self.assertEqual(r.status_code, 400)
        self.assertTrue(r.get_json()["errors"])
        self.role = None
        self.assertEqual(self.c.post("/api/me/notify/undo", json={"undo": "x"}).status_code, 403)


@unittest.skipUnless(shutil.which("node"), "needs node")
class TestTable(unittest.TestCase):
    def test_clicks(self):
        here = os.path.dirname(os.path.abspath(__file__))
        r = subprocess.run(["node", os.path.join(here, "notify_routes.js"),
                            os.path.join(here, "..", "sentinel", "static", "script-ui.js")],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.stdout.strip(), "OK", r.stderr)


if __name__ == "__main__":
    unittest.main()
