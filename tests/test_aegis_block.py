"""Router blocking from Aegis: blacklist auto-block, HA offers, UI controls."""
import os
import sys
import tempfile
import unittest
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import aegis_block as ab, config
from tests.test_aegis import _schema, _sqlite

PUB = "1.2.3.4"
# an established connection somebody outside opened, as a current sensor describes it
INBOUND = {"direction": "to_server", "proto": "TCP", "app_proto": "http",
           "flow": {"pkts_toserver": 4, "pkts_toclient": 3, "bytes_toserver": 700, "bytes_toclient": 400}}


class Resp:
    def __init__(self, code=200, data=None):
        self.status_code = code
        self._d = data if data is not None else {"ok": True}
        self.headers = {"content-type": "application/json"}

    def json(self):
        return self._d


class Base(unittest.TestCase):
    automatic = True

    def setUp(self):
        fd, self.db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        c = _sqlite.connect(self.db)
        for stmt in _schema():
            c.execute(stmt)
        c.commit()
        c.close()
        self.p = [mock.patch.object(ab, "_get_conn", lambda: _sqlite.connect(self.db)),
                  mock.patch.object(config, "AEGIS_BLOCKING",
                                    {"service_token": "t" * 40, "never_block": ["8.8.8.0/24"]}, create=True)]
        for x in self.p:
            x.start()
        ab._recent.clear()
        ab._rate["offer"].clear()
        ab._rate["auto"].clear()
        # blocking by itself is off until somebody switches it on; most tests are about what happens then
        if self.automatic:
            ab.save_settings({"auto_blacklist": True, "auto_severe": True})
        self.calls = []
        self.post = mock.patch.object(ab.requests, "post",
                                      side_effect=lambda url, **kw: (self.calls.append((url, kw["json"])), Resp())[1])
        self.post.start()

    def tearDown(self):
        self.post.stop()
        for x in self.p:
            x.stop()
        os.unlink(self.db)


class TestListingDetail(Base):
    def test_reason_attacks_and_end_from_alert(self):
        ab.block(PUB, 30, "blacklist", "listed", 1, "auto")
        attacks = {"count": 2, "services": [["smb", 445, 2]]}
        ips = {PUB: {"since": "x", "until": "2027-01-01T00:00:00+00:00", "comment": "sentinel-aegis-blacklist"},
               "1.2.3.5": {"since": "y", "until": "", "comment": "sentinel-honeypot", "attacks": attacks}}
        urls = []
        with mock.patch.object(ab.requests, "get", side_effect=lambda url, **kw: (
                urls.append(url), Resp(200, {"ips": ips, "connected": True}))[1]):
            items = {i["ip"]: i for i in ab.listing()["items"]}
        self.assertTrue(urls[0].endswith("/api/mikrotik/blocked?detail=1"))
        self.assertEqual((items[PUB]["reason"], items[PUB]["until"]), ("listed", "2027-01-01T00:00:00+00:00"))
        self.assertEqual((items["1.2.3.5"]["attacks"], items["1.2.3.5"]["until"]), (attacks, None))


class TestReconcile(Base):
    def _run(self, ips, reply=None, connected=True):
        def post(url, **kw):
            self.calls.append((url, kw["json"]))
            return reply or Resp(200, {"ok": True, "added": len(kw["json"].get("items") or []), "unblocked": []})
        with mock.patch.object(ab.requests, "get", return_value=Resp(200, {"ips": ips, "connected": connected})), \
                mock.patch.object(ab.requests, "post", side_effect=post):
            self.calls.clear()
            return ab.reconcile()

    def _rows(self):
        c = _sqlite.connect(self.db)
        try:
            return {r[0]: r[1:] for r in c.execute("SELECT ip, ok, removed_by FROM aegis_blocks")}
        finally:
            c.close()

    def test_a_missing_block_is_sent_again_with_its_end(self):
        ab.block(PUB, 30, "blacklist", "listed", 1, "auto")
        ab.block("1.2.3.5", 0, "ui", "", None, "a")
        self.assertEqual(self._run({"1.2.3.5": {}}), 1)
        (url, body), = self.calls
        self.assertTrue(url.endswith("/api/mikrotik/restore"))
        item, = body["items"]
        self.assertEqual((item["ip"], item["comment"]), (PUB, "sentinel-aegis-blacklist"))
        self.assertAlmostEqual(item["until"] - item["since"], 30 * 86400, delta=5)

    def test_nothing_is_sent_when_all_is_there_or_the_list_is_unknown(self):
        ab.block(PUB, 30, "blacklist", "", 1, "auto")
        self.assertEqual((self._run({PUB: {}}), self.calls), (0, []))
        self.assertEqual((self._run({}, connected=False), self.calls), (0, []))

    def test_unblocked_removed_and_foreign_blocks_are_not_sent(self):
        ab.block(PUB, 30, "blacklist", "", 1, "auto")
        ab.unblock(PUB, "admin")
        with mock.patch.object(ab, "targets", return_value=["sensor"]):
            ab.block("1.2.3.5", 30, "blacklist", "", 1, "auto")
        self.assertEqual((self._run({}), self.calls), (0, []))

    def test_a_block_removed_in_alert_ends_here(self):
        ab.block(PUB, 30, "blacklist", "", 1, "auto")
        self._run({}, Resp(200, {"ok": True, "added": 0, "unblocked": [PUB]}))
        self.assertEqual(self._rows()[PUB], (1, "alert"))
        self.assertTrue(ab._released(PUB))

    def test_a_block_recorded_as_failed_but_present_counts(self):
        with mock.patch.object(ab.requests, "post", return_value=Resp(500, {})):
            ab.block(PUB, 30, "blacklist", "", 1, "auto")
        self.assertEqual(self._rows()[PUB][0], 0)
        self._run({PUB: {}})
        self.assertEqual(self._rows()[PUB][0], 1)

    def test_an_older_alert_changes_nothing(self):
        ab.block(PUB, 30, "blacklist", "", 1, "auto")
        self.assertEqual(self._run({}, Resp(404, {"detail": "Not Found"})), 0)
        self.assertEqual(self._rows()[PUB], (1, ""))


class TestLoginBans(unittest.TestCase):
    def test_active_bans_of_machines(self):
        import time
        now = time.time()
        ban = {"ip": "192.0.2.7", "who": "192.0.2.7 (a.example.org)", "at": now - 60, "bantime": 1800, "attempts": 30,
               "accounts": [["demo", 30]], "active": True}
        bad = [{**ban, "active": False}, {**ban, "at": now - 9999}, {**ban, "at": 1e30, "ip": "192.0.2.8"}, "x", {}]
        issue = {"plugin_name": "agent_security_auth_ban", "host": "login1", "details": {"params": {"bans": [ban, *bad]}}}
        broken = [{**issue, "details": d} for d in (None, "x", {"params": []}, {"params": {"bans": 5}})]
        with mock.patch("sentinel.state.get_active_issues", return_value=[issue, *broken, {"plugin_name": "x"}]):
            out = ab.login_bans()
        self.assertEqual([(b["ip"], b["host"], b["accounts"], b["attempts"]) for b in out],
                         [("192.0.2.7", "login1", ["demo"], 30), ("192.0.2.8", "login1", ["demo"], 30)])
        self.assertTrue(out[0]["since"] < out[0]["until"])
        self.assertIsNone(out[1]["until"])


class TestSwitches(Base):
    automatic = False

    def test_a_token_alone_blocks_nothing_by_itself(self):
        st = ab.settings()
        self.assertTrue(st["configured"])
        self.assertFalse(st["auto_blacklist"] or st["auto_severe"])

    def test_a_server_that_was_blocking_goes_on_and_says_so(self):
        ab.block(PUB, 30, "blacklist", "listed", 1, "auto")
        self.assertTrue(ab.settings()["auto_blacklist"] and ab.settings()["auto_severe"])
        ab.save_settings({"auto_severe": False})
        self.assertFalse(ab.settings()["auto_severe"])

    def test_a_block_by_a_person_switches_nothing_on(self):
        ab.block(PUB, 30, "manual", "by hand", 1, "ada")
        self.assertFalse(ab.settings()["auto_blacklist"] or ab.settings()["auto_severe"])


class TestRules(Base):
    def test_defaults_on(self):
        st = ab.settings()
        self.assertTrue(st["enabled"] and st["offer_ha"] and st["auto_blacklist"])
        self.assertEqual(st["days"], 30)

    def test_blockable(self):
        self.assertTrue(ab.blockable(PUB))
        for ip in ("192.168.77.5", "10.0.0.1", "127.0.0.1", "8.8.8.8", "x", "203.0.113.5"):
            self.assertFalse(ab.blockable(ip), ip)

    def test_external_ip(self):
        self.assertEqual(ab.external_ip({"src_ip": "192.168.77.5", "dest_ip": PUB}), PUB)
        self.assertEqual(ab.external_ip({"src_ip": PUB, "dest_ip": "192.168.77.5"}), PUB)
        self.assertIsNone(ab.external_ip({"src_ip": "192.168.77.5", "dest_ip": "10.0.0.1"}))

    def test_blacklist_auto_block_inbound_once(self):
        a = {"sid": 2400001, "signature": "ET DROP Spamhaus DROP Listed Traffic Inbound group 1",
             "severity": 2, "src_ip": PUB, "dest_ip": "192.168.77.253", **INBOUND}
        ab.process_alerts("s", [a, a])
        self.assertEqual(len(self.calls), 1)
        url, body = self.calls[0]
        self.assertTrue(url.endswith("/api/mikrotik/block"))
        self.assertEqual((body["ip"], body["timeout"]), (PUB, "30d"))
        self.assertEqual(ab.listing()["items"][0]["source"], "blacklist")

    def test_blacklist_not_outbound_and_respects_switch(self):
        ab.process_alerts("s", [{"signature": "ET CINS Active Threat", "severity": 2,
                                 "src_ip": "192.168.77.5", "dest_ip": PUB}])
        ab.save_settings({"auto_blacklist": False})
        ab.process_alerts("s", [{"signature": "ET DROP Dshield Block Listed Source", "severity": 2,
                                 "src_ip": "5.6.7.8", "dest_ip": "192.168.77.253"}])
        self.assertEqual(self.calls, [])

    def test_disabled_does_nothing(self):
        ab.save_settings({"enabled": False})
        ab.process_alerts("s", [{"signature": "ET DROP Dshield", "src_ip": PUB, "dest_ip": "192.168.77.1"}])
        self.assertEqual(self.calls, [])

    def test_not_configured(self):
        with mock.patch.object(config, "AEGIS_BLOCKING", {}):
            self.assertFalse(ab.block(PUB, 30, "ui")[0])
        self.assertEqual(self.calls, [])

    def test_unblock_marks_removed(self):
        ab.block(PUB, 0, "ui", user="admin")
        self.assertEqual(self.calls[0][1]["timeout"], "")
        ab.unblock(PUB, "admin")
        self.assertTrue(self.calls[-1][0].endswith("/api/mikrotik/unblock"))
        with mock.patch.object(ab.requests, "get", return_value=Resp(200, {"ips": {}, "connected": True})):
            self.assertEqual(ab.listing()["items"], [])


class TestOffers(Base):
    def _users(self, lang="cs", role="admin"):
        return [("adm", role, {"ha_on": True, "ha_url": "http://ha", "lang": lang}, "enc")]

    def _send(self, alert, users=None, want=True):
        sent = []
        with mock.patch("sentinel.user_notify._all_users", return_value=users or self._users()), \
             mock.patch("sentinel.user_notify._current_role", side_effect=lambda u, r: r), \
             mock.patch("sentinel.user_notify._decrypt", return_value="w" * 20), \
             mock.patch("sentinel.user_notify.wants_incident", return_value=want), \
             mock.patch("sentinel.user_notify.send_ha",
                        side_effect=lambda *a, **kw: sent.append((a, kw))):
            ab.process_alerts("s", [alert])
        return sent

    def _offer(self, users=None, want=True):
        return self._send({"id": 7, "sid": 2000001, "signature": "ET MALWARE C2", "severity": 1,
                           "category": "A Network Trojan was detected",
                           "src_ip": "192.168.77.5", "dest_ip": PUB, "dest_port": 443}, users, want)

    def test_severe_alert_offer_when_auto_off(self):
        ab.save_settings({"auto_severe": False})
        sent = self._offer()
        self.assertEqual(len(sent), 1)
        (url, wh, title, body), kw = sent[0]
        self.assertIn("ET MALWARE C2", title)
        self.assertIn("kritické", title)
        self.assertIn("Zablokovat %s (30 dní)" % PUB, body)
        token = kw["extra"]["token"]
        acts = [a["action"] for a in kw["extra"]["actions"]]
        self.assertEqual(acts, ["SENTINEL_BLOCK_" + token, "SENTINEL_ANALYZE_" + token])
        self.assertEqual(self.calls, [])            # only offered, not blocked
        ok, ip = ab.use_offer(token)
        self.assertTrue(ok)
        self.assertEqual(ip, PUB)
        self.assertEqual(ab.use_offer(token), (False, "already used"))
        self.assertEqual(ab.use_offer("nope"), (False, "unknown token"))

    def test_a_repeated_blocked_attack_does_not_hide_a_successful_one(self):
        attack = {"id": 1, "sid": 1, "signature": "ET SCAN x", "severity": 1, "src_ip": PUB, "dest_ip": "192.168.77.5"}
        with mock.patch.object(ab, "_blocked", return_value=True):
            self.assertEqual(self._send(attack), [])
            self.assertEqual(self._send(attack), [])
            self.assertEqual(len(self._send(dict(attack, sid=2, direction="to_client",
                                                 category="Successful Administrator Privilege Gain"))), 1)

    def test_internal_alert_only_analyze(self):
        sent = self._send({"id": 8, "sid": 2000009, "signature": "ET SCAN internal", "severity": 1,
                           "src_ip": "192.168.77.5", "dest_ip": "192.168.77.6"})
        kw = sent[0][1]
        self.assertEqual([a["action"][:16] for a in kw["extra"]["actions"]], ["SENTINEL_ANALYZE"])
        self.assertEqual(ab.use_offer(kw["extra"]["token"]), (False, "nothing to block"))

    def _with_route(self, main, ha_works=True):
        """(messages to Home Assistant, messages the main way) of one offer to an admin who chose [main]."""
        ab.save_settings({"auto_severe": False})
        users = [("adm", "admin", {"ha_on": True, "ha_url": "http://ha", "lang": "cs", "email_on": False, "email": "",
                                   "routes": {"security": {"main": main, "backup": "ha"}}}, "enc")]
        other = []
        ha = mock.MagicMock(side_effect=None if ha_works else OSError("down"))
        with mock.patch("sentinel.user_notify.sender",
                        side_effect=lambda u, way: (lambda title, body: other.append((way, title, body)) or True)), \
             mock.patch("sentinel.notifier._send_to_target", side_effect=lambda t, fn, title, body, sev: fn(title, body)), \
             mock.patch("sentinel.user_notify.send_ha", ha), \
             mock.patch("sentinel.user_notify._all_users", return_value=users), \
             mock.patch("sentinel.user_notify._current_role", side_effect=lambda u, r: r), \
             mock.patch("sentinel.user_notify._decrypt", return_value="w" * 20), \
             mock.patch("sentinel.user_notify.wants_incident", return_value=True):
            ab.process_alerts("s", [{"id": 7, "sid": 2000001, "signature": "ET MALWARE C2", "severity": 1,
                                     "category": "A Network Trojan was detected", "src_ip": "192.168.77.5",
                                     "dest_ip": PUB, "dest_port": 443}])
        return ha.call_count, other

    def test_the_chosen_main_way_gets_the_attack_too(self):
        ha, other = self._with_route("app")
        self.assertEqual((ha, [w for w, _t, _b in other]), (1, ["app"]))
        _way, title, body = other[0]
        self.assertIn("ET MALWARE C2", title)
        self.assertIn(PUB, body)
        self.assertNotIn("Zablokovat", body)                # there is no button to answer with

    def test_home_assistant_as_the_main_way_stays_one_message(self):
        ha, other = self._with_route("ha")
        self.assertEqual((ha, other), (1, []))

    def test_home_assistant_down_is_still_one_message_the_main_way(self):
        _ha, other = self._with_route("app", ha_works=False)
        self.assertEqual([w for w, _t, _b in other], ["app"])

    def test_respects_user_filters(self):
        self.assertEqual(self._offer(want=False), [])

    def test_offer_english_and_viewer_excluded(self):
        ab.save_settings({"auto_severe": False})
        sent = self._offer(self._users("en") + [("v", "viewer", {"ha_on": True, "ha_url": "x"}, "enc")])
        self.assertEqual(len(sent), 1)
        self.assertIn("Block (30 days)", sent[0][1]["extra"]["actions"][0]["title"])
        self.assertEqual(sent[0][1]["extra"]["actions"][1]["title"], "Analyze")

    def test_no_repeat_offer_for_same_ip(self):
        ab.save_settings({"auto_severe": False})
        self._offer()
        ab._recent.clear()
        self.assertEqual(self._offer(), [])

    def test_offer_switch(self):
        ab.save_settings({"offer_ha": False})
        self.assertEqual(self._offer(), [])
        self.assertFalse(ab.ha_takes_over("admin"))

    def test_blocking_off_still_analyze(self):
        ab.save_settings({"enabled": False})
        kw = self._offer()[0][1]
        self.assertEqual([a["action"][:16] for a in kw["extra"]["actions"]], ["SENTINEL_ANALYZE"])

    def test_analyze_once_sends_result(self):
        ab.save_settings({"auto_severe": False})
        token = self._offer()[0][1]["extra"]["token"]
        sent = []
        alert = {"id": 7, "sid": 2000001, "signature": "ET MALWARE C2", "severity": 1, "src_ip": "192.168.77.5",
                 "dest_ip": PUB, "category": "A Network Trojan was detected"}
        ab.set_ai(lambda prompt, **kw: "vysvetleni" if "Czech" in prompt else "explanation")

        def now(kind, fn, *args, **kw):
            fn(*args, **kw)
            return True
        with mock.patch.object(ab.background, "submit", now), \
             mock.patch("sentinel.state_aegis.alert", return_value=alert), \
             mock.patch("sentinel.user_notify._all_users", return_value=self._users()), \
             mock.patch("sentinel.user_notify._current_role", side_effect=lambda u, r: r), \
             mock.patch("sentinel.user_notify._decrypt", return_value="w" * 20), \
             mock.patch("sentinel.user_notify.wants_incident", return_value=True), \
             mock.patch("sentinel.user_notify.send_ha", side_effect=lambda *a, **kw: sent.append((a, kw))):
            self.assertEqual(ab.analyze_offer(token), (True, ""))
            self.assertEqual(ab.analyze_offer(token), (False, "already analyzed"))
        (u, w, title, body), kw = sent[0]
        self.assertEqual(body, "vysvetleni")
        self.assertIn("analýza", title)
        self.assertEqual([a["action"] for a in kw["extra"]["actions"]], ["SENTINEL_BLOCK_" + token])

    def test_generic_ha_skipped_for_admins_only(self):
        from sentinel import user_notify
        s = {"ha_on": True, "ha_url": "http://ha", "email_on": False, "email": ""}
        with mock.patch.object(user_notify, "_all_users", return_value=[("a", "admin", s, "e"), ("v", "viewer", s, "e")]), \
             mock.patch.object(user_notify, "_current_role", side_effect=lambda u, r: r), \
             mock.patch.object(user_notify, "wants_incident", return_value=True), \
             mock.patch("sentinel.config.NOTIFY_INTERNAL_HOSTS", ["ha"]), \
             mock.patch.object(user_notify, "_decrypt", return_value="w" * 20):
            got = [u for u, t, _ in user_notify.recipients("incident", "SECURITY", "high", "s", plugin="aegis_ids")]
            self.assertEqual(got, ["v"])
            got = [u for u, t, _ in user_notify.recipients("incident", "SECURITY", "high", "s", plugin="other")]
            self.assertEqual(got, ["a", "v"])


class TestAutoSevere(TestOffers):
    def _offer(self, users=None, want=True):
        return self._send({"id": 7, "sid": 2000001, "signature": "ET MALWARE C2", "severity": 1, "category": "A Network Trojan was detected",
                           "src_ip": PUB, "dest_ip": "192.168.77.5", "dest_port": 443, **INBOUND}, users, want)

    def test_severe_blocked_and_reported_with_unblock(self):
        sent = self._offer()
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.calls[0][1]["comment"], "sentinel-aegis-severe")
        (url, wh, title, body), kw = sent[0]
        self.assertIn("zablokováno", title)
        self.assertIn("automaticky zablokována", body)
        token = kw["extra"]["token"]
        self.assertEqual([a["action"] for a in kw["extra"]["actions"]],
                         ["SENTINEL_ANALYZE_" + token, "SENTINEL_UNBLOCK_" + token])
        self.assertEqual(ab.use_offer(token), (False, "already used"))
        self.assertEqual(ab.active_by_sid(), {2000001: [{"ip": PUB, "until": mock.ANY, "source": "severe"}]})
        self.assertEqual(ab.unblock_offer(token), (True, PUB))
        self.assertTrue(self.calls[-1][0].endswith("/api/mikrotik/unblock"))
        self.assertEqual(ab.unblock_offer(token), (False, "nothing to unblock"))
        self.assertEqual(ab.active_by_sid(), {})

    def test_outbound_non_critical_only_offered(self):
        sent = self._send({"id": 9, "sid": 2009475, "signature": "ET INFO TeamViewer", "severity": 1,
                           "category": "Potential Corporate Privacy Violation",
                           "src_ip": "192.168.77.5", "dest_ip": PUB})
        self.assertEqual(self.calls, [])
        self.assertTrue(sent[0][1]["extra"]["actions"][0]["action"].startswith("SENTINEL_BLOCK_"))

    def test_inbound_attack_blocked(self):
        self._send({"id": 10, "sid": 2025883, "signature": "ET EXPLOIT DVR", "severity": 1,
                    "category": "Attempted Administrator Privilege Gain", "src_ip": PUB, "dest_ip": "192.168.77.253", **INBOUND})
        self.assertEqual(self.calls[0][1]["ip"], PUB)

    def test_already_blocked_not_again(self):
        self._offer()
        ab._recent.clear()
        self._offer()
        self.assertEqual(len(self.calls), 1)


class TestHaRoute(Base):
    def setUp(self):
        super().setUp()
        from flask import Flask
        from sentinel.routes import aegis as r
        app = Flask(__name__)
        svc = mock.MagicMock()
        app.register_blueprint(r.create_blueprint(svc))
        self.c = app.test_client()

    def test_key_required(self):
        with mock.patch.object(config, "AEGIS_BLOCKING", {"service_token": "t" * 40, "ha_key": "k" * 32}):
            self.assertEqual(self.c.post("/api/aegis/ha/block/xxxxxxxxxx").status_code, 401)
            self.assertEqual(self.c.post("/api/aegis/ha/block/xxxxxxxxxx", headers={"X-HA-Key": "bad"}).status_code, 401)
            r = self.c.post("/api/aegis/ha/block/xxxxxxxxxx", headers={"X-HA-Key": "k" * 32})
            self.assertEqual((r.status_code, r.get_json()["error"]), (400, "unknown token"))
            self.assertEqual(self.c.post("/api/aegis/ha/rm/xxxxxxxxxx", headers={"X-HA-Key": "k" * 32}).status_code, 404)

    def test_no_key_configured_refuses(self):
        self.assertEqual(self.c.post("/api/aegis/ha/block/xxxxxxxxxx", headers={"X-HA-Key": ""}).status_code, 401)

    def test_old_unkeyed_path_gone(self):
        self.assertEqual(self.c.post("/api/aegis/block/offer/xxxxxxxxxx").status_code, 404)


class TestNoCycle(unittest.TestCase):
    def test_card_shows_blocks(self):
        src = ''.join(open(_f, encoding='utf-8').read() for _f in __import__('glob').glob(os.path.join(os.path.join(_ROOT, "sentinel", "routes"), 'issues*.py')))
        self.assertIn("aegis_block.active_by_sid()", src)
        self.assertIn("{blocks_html}", src)

    def test_ingest_calls_block_in_background(self):
        src = open(os.path.join(_ROOT, "sentinel", "routes", "aegis.py"), encoding="utf-8").read()
        self.assertIn("aegis_block.process_async(host, fresh)", src)


if __name__ == "__main__":
    unittest.main()


class TestCounts(unittest.TestCase):
    def test_one_function_for_ui_and_mqtt(self):
        from sentinel import channels
        root = os.path.join(_ROOT, "sentinel")
        for f in ("routes/system_monitoring.py", "chat_service.py"):
            src = "".join(open(_p, encoding="utf-8").read() for _p in (sorted(__import__("glob").glob(os.path.join(root, "chat_*.py"))) if f == "chat_service.py" else [os.path.join(root, f)]))
            self.assertIn("channels.list_counts(", src, f)
            self.assertNotIn("i.get('channel_type') == 'security'", src, f)
        with mock.patch.object(channels, "issue_list", side_effect=lambda i: i["s"]):
            p = channels.list_counts([{"s": "security"}, {"s": "root"}, {"s": "rt"}, {"s": "maintenance"}], root=False)
        self.assertEqual(p, {"infra": 1, "agent": 0, "root": 0, "rt": 1, "security": 1})

    def test_mqtt_discovery_has_aegis_and_no_increasing_counts(self):
        src = open(os.path.join(_ROOT, "sentinel", "utils.py"), encoding="utf-8").read()
        for k in ("aegis_alerts_24h", "aegis_severe_24h", "aegis_muted_24h", "aegis_blocked", "infra_issues"):
            self.assertIn('"%s"' % k, src)
        self.assertNotIn('"agent_issues", "name": "Agent Issues", "icon": "mdi:server-network", "class": "total_increasing"', src)


class TestSensorBackend(TestRules):
    """Blocking on the bridge of an Aegis sensor when there is no router,
    or when the operator chooses it."""

    def _sensors(self, blocking=True):
        st = {"blocklist": {"enabled": True, "rev": "", "count": 0, "error": ""}} if blocking else {}
        return mock.patch("sentinel.state_aegis.sensors",
                          return_value=[{"host": "sensor-1", "status": st, "last_seen": "x"}])

    def test_sensor_states_pass_on_what_the_sensor_left_out(self):
        st = {"blocklist": {"enabled": True, "rev": "r", "count": 1, "error": "",
                            "skipped": [{"ip": "192.0.2.1", "reason": "default gateway"}, "junk", {"ip": "x" * 200, "reason": "y" * 500}]}}
        with mock.patch("sentinel.state_aegis.sensors", return_value=[{"host": "sensor-1", "status": st, "last_seen": "x"}]):
            out = ab.sensor_states()
        self.assertEqual(out[0]["skipped"][0], {"ip": "192.0.2.1", "reason": "default gateway"})
        self.assertEqual(len(out[0]["skipped"]), 2)                                  # a non-object entry is dropped
        self.assertLessEqual(len(out[0]["skipped"][1]["ip"]), 64); self.assertLessEqual(len(out[0]["skipped"][1]["reason"]), 120)

    def test_no_router_falls_back_to_sensor(self):
        with mock.patch.object(config, "AEGIS_BLOCKING", {}, create=True), self._sensors():
            self.assertTrue(ab.configured())
            self.assertEqual(ab.targets(), ["sensor"])
            ok, _ = ab.block(PUB, 30, "ui", user="u")
            self.assertTrue(ok)
            self.assertEqual(self.calls, [], "no router call")
            bl = ab.sensor_blocklist()
            self.assertEqual([i["ip"] for i in bl["items"]], [PUB])
            self.assertGreater(bl["items"][0]["until"], 0)
            # the sensor gets the list while its revision differs, then nothing
            self.assertEqual(ab.sensor_reply({"enabled": True, "rev": "old"}), bl)
            self.assertIsNone(ab.sensor_reply({"enabled": True, "rev": bl["rev"]}))
            self.assertEqual(ab.listing()["items"][0]["target"], "sensor")
            ok, _ = ab.unblock(PUB, "u")
            self.assertTrue(ok)
            self.assertEqual(ab.sensor_blocklist()["items"], [])

    def test_old_or_disabled_sensor_gets_nothing(self):
        self.assertIsNone(ab.sensor_reply(None))
        self.assertIsNone(ab.sensor_reply({"enabled": False, "rev": "x"}))
        with mock.patch.object(config, "AEGIS_BLOCKING", {}, create=True), self._sensors(blocking=False):
            self.assertFalse(ab.configured())

    def test_router_only_backend_keeps_sensor_list_empty(self):
        with self._sensors():
            self.assertEqual(ab.targets(), ["router"], "default backend is the router")
            ab.block(PUB, 30, "ui")
            self.assertEqual(len(self.calls), 1)
            self.assertEqual(ab.sensor_blocklist()["items"], [])

    def test_both_backends(self):
        with self._sensors():
            ab.save_settings({"backend": "both"})
            self.assertEqual(ab.targets(), ["router", "sensor"])
            ab.block(PUB, 0, "ui")
            self.assertEqual(len(self.calls), 1)
            self.assertEqual(ab.sensor_blocklist()["items"], [{"ip": PUB, "until": 0}])
            ab.save_settings({"backend": "nonsense"})
            self.assertEqual(ab.settings()["backend"], "both", "invalid value is ignored")
