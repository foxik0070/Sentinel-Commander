"""Alert inside the phone application: the ticket of the globe and the read-only numbers."""
import base64
import json
import os
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from flask import g

from sentinel import alert_view, config, permissions, sso, state

SECRET, TOKEN = "s" * 40, "t" * 40


class _Alert(BaseHTTPRequestHandler):
    """A stand-in for Alert. `answer` = (status, headers, body, seconds to wait)."""
    answer, seen = (200, {}, b"{}", 0), []

    def do_GET(self):
        _Alert.seen.append((self.path, self.headers.get("X-Service-Token")))
        status, headers, body, wait = _Alert.answer
        time.sleep(wait)
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def log_message(self, *a):
        pass


class AlertAppTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from sentinel.routes import alert_app
        from tests.test_routes import _create_test_app
        cls._orig_db = state.DB_FILE
        cls.app, cls.tmp = _create_test_app()
        cls.app.register_blueprint(alert_app.create_blueprint(cls.app.sentinel_service))
        cls.client = cls.app.test_client()
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _Alert)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        state.DB_FILE = cls._orig_db
        try:
            os.unlink(cls.tmp)
        except OSError:
            pass

    def setUp(self):
        _Alert.answer, _Alert.seen = (200, {}, b'{"rows":[1]}', 0), []
        alert_view._kept.clear()
        alert_view._asking.clear()
        alert_view._down.update(code="", until=0.0)
        alert_view._paused.clear()
        self._cfg()
        creds = base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()
        self.h = {"Authorization": f"Basic {creds}"}

    def _cfg(self, **kw):
        base = dict(SSO_ENABLED=True, SSO_SECRET=SECRET, SSO_TTL=60, ALERT_URL="https://alert.example.org",
                    AEGIS_BLOCKING={"alert_url": f"http://127.0.0.1:{self.srv.server_port}", "service_token": TOKEN})
        p = mock.patch.multiple(config, create=True, **{**base, **kw})
        p.start()
        self.addCleanup(p.stop)

    def _ticket(self, **kw):
        return self.client.post("/api/alert/ticket", headers=self.h, **kw)

    def _view(self, name="stream", **params):
        return self.client.get("/api/alert/view/" + name, headers=self.h, query_string=params)

    def test_ticket_is_for_the_globe_only(self):
        r = self._ticket(json={"look": "light", "lang": "cs"})
        d = r.get_json()
        self.assertEqual((r.status_code, d["origin"], d["expires_in"], r.headers["Cache-Control"]), (200, "https://alert.example.org", 60, "no-store"))
        self.assertTrue(d["url"].startswith("https://alert.example.org/sso/globe?ticket=v1.") and d["url"].endswith("&look=light&lang=cs"))
        ticket = d["url"].split("ticket=")[1].split("&")[0]
        self.assertIsNone(sso.verify(ticket, SECRET))             # it signs nobody in to Alert itself
        p = json.loads(sso._unb64(ticket.split(".")[1]))
        self.assertEqual((p["aud"], p["r"], p["u"], p["exp"] - p["iat"]), ("sentinel-alert-globe", "", config.WEB_USER, 60))

    def test_the_request_decides_nothing_about_the_address(self):
        r = self._ticket(json={"look": "&x=1", "lang": ["cs"], "url": "https://evil.example.org"},
                         base_url="https://evil.example.org", query_string={"url": "https://evil.example.org"})
        self.assertNotIn("evil", r.get_data(as_text=True))
        self.assertTrue(r.get_json()["url"].endswith("&look=dark&lang=en"))
        self.assertEqual(self._ticket(data="[1]", content_type="application/json").status_code, 200)

    def test_only_post_gives_a_ticket_and_only_to_the_signed_in(self):
        self.assertEqual(self.client.get("/api/alert/ticket", headers=self.h).status_code, 405)
        for method, path in (("post", "ticket"), ("get", "view/stream"), ("get", "status")):
            r = getattr(self.client, method)("/api/alert/" + path)
            self.assertIn(r.status_code, (401, 302, 403))
        self.assertEqual(_Alert.seen, [])

    def test_a_reading_key_gets_the_globe(self):
        key = state.create_api_key("telefon", "read", None, config.WEB_USER)
        key = key["key"] if isinstance(key, dict) else key
        r = self.client.post("/api/alert/ticket", headers={"X-API-Key": key})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        p = json.loads(sso._unb64(r.get_json()["url"].split("ticket=")[1].split(".")[1]))
        kid = next(k["id"] for k in state.list_api_keys() if k["name"] == "telefon")
        self.assertEqual((p["u"], p["r"]), ("apikey:%d:telefon" % kid, ""))

    def test_a_deleted_key_ends_its_globe(self):
        state.create_api_key("tablet", "read", None, config.WEB_USER)
        kid = next(k["id"] for k in state.list_api_keys() if k["name"] == "tablet")
        with mock.patch.object(sso, "end_alert_sessions") as end:
            r = self.client.delete(f"/api/apikeys/{kid}", headers=self.h)
        self.assertEqual(r.status_code, 200)
        end.assert_called_once_with("apikey:%d:tablet" % kid)

    def test_off_without_single_sign_on(self):
        self._cfg(SSO_ENABLED=False)
        self.assertEqual(self.client.get("/api/alert/status", headers=self.h).get_json(), {"globe": False, "views": False, "code": "off"})
        self.assertEqual((self._ticket().status_code, self._view().status_code), (404, 404))
        self.assertEqual(self._view().get_json()["code"], "off")

    def test_globe_without_the_service_token(self):
        self._cfg(AEGIS_BLOCKING={})
        self.assertEqual(self.client.get("/api/alert/status", headers=self.h).get_json(), {"globe": True, "views": False, "code": None})
        self.assertEqual(self._view().get_json()["code"], "off")

    def test_limited_to_machines_gets_nothing(self):
        from sentinel.routes import alert_app
        with self.app.test_request_context():
            g.access = permissions.Access(scope=["web-*"])
            self.assertEqual(alert_app._refusal(), "not_allowed")
            g.access = permissions.Access(perms={"incidents.read"})
            self.assertEqual(alert_app._refusal(), "not_allowed")
            g.access = permissions.Access(perms={"infra"})
            self.assertEqual(alert_app._refusal(), "")

    def test_view_is_asked_with_the_token_and_kept_for_all(self):
        self.assertEqual(self.client.get("/api/alert/status", headers=self.h).get_json(), {"globe": True, "views": True, "code": None})
        for _ in range(3):
            d = self._view().get_json()
        self.assertEqual((d["name"], d["max_age"], d["data"]), ("stream", 15, {"rows": [1]}))
        self.assertLess(abs(d["at"] - time.time()), 5)
        self.assertEqual(_Alert.seen, [("/api/phone/stream", TOKEN)])

    def test_only_names_from_the_list(self):
        for name in ("nothing", "..%2f..%2fapi%2fdevices", "stream%3Fx=1", "Stream"):
            r = self._view(name)
            self.assertEqual(r.status_code, 404, name)
        self.assertEqual(_Alert.seen, [])

    def test_redirect_is_not_followed(self):
        _Alert.answer = (302, {"Location": f"http://127.0.0.1:{self.srv.server_port}/elsewhere"}, b"", 0)
        r = self._view()
        self.assertEqual((r.status_code, r.get_json()["code"], r.headers["Retry-After"]), (503, "unreachable", "15"))
        self.assertEqual([p for p, _ in _Alert.seen], ["/api/phone/stream"])

    def test_bad_answers(self):
        for answer, code in (((404, {}, b"{}", 0), "old_alert"), ((401, {}, b"{}", 0), "unreachable"), ((500, {}, b"", 0), "unreachable"),
                             ((200, {}, b"[1]", 0), "unreachable"), ((200, {}, b"<html>", 0), "unreachable"),
                             ((200, {}, b'{"a":"' + b"x" * alert_view.MAX_ANSWER + b'"}', 0), "unreachable")):
            _Alert.answer = answer
            alert_view._down.update(code="", until=0.0)
            alert_view._paused.clear()                       # "does not know this view" pauses that view only
            self.assertEqual(self._view().get_json()["code"], code, answer[:1])

    def test_alert_that_is_down_is_left_alone(self):
        self._cfg(AEGIS_BLOCKING={"alert_url": "http://127.0.0.1:9", "service_token": TOKEN})
        self.assertEqual(self._view().status_code, 503)
        with mock.patch.object(alert_view, "_ask") as ask:
            for name in set(alert_view.VIEWS) - {"trap-service", "trap-commands", "trap-command", "trap-player", "traps-source"}:      # those need parameters
                self.assertEqual(self._view(name).get_json()["code"], "unreachable")
            ask.assert_not_called()

    def test_slow_alert_ends_in_time(self):
        _Alert.answer = (200, {}, b"{}", 3)
        t = time.monotonic()
        with mock.patch.object(alert_view, "DEADLINE_S", 1):
            self.assertEqual(self._view().get_json()["code"], "unreachable")
        self.assertLess(time.monotonic() - t, 2.5)

    def test_nobody_waits_for_somebody_elses_question(self):
        _Alert.answer = (200, {}, b"{}", 1)
        first = threading.Thread(target=alert_view.get, args=("stream",))
        first.start()
        time.sleep(0.3)
        t = time.monotonic()
        r = self._view()
        self.assertEqual((r.get_json()["code"], r.headers["Retry-After"]), ("busy", "2"))
        alert_view._kept["stream"] = (time.monotonic() - 30, b'{"old":1}')
        self.assertEqual(self._view().get_json(), {"old": 1})
        self.assertLess(time.monotonic() - t, 0.5)
        first.join()
        self.assertEqual(len(_Alert.seen), 1)

    def test_parameters_are_part_of_the_question_and_of_what_is_kept(self):
        for _ in range(2):
            self.assertEqual(self._view("trap", days="7").get_json()["name"], "trap")
            self._view("trap", days="30")
            self._view("trap-commands", page="2", service="ssh", days="90")
        self.assertEqual([p for p, _ in _Alert.seen],
                         ["/api/phone/trap?days=7", "/api/phone/trap?days=30", "/api/phone/trap-commands?days=90&page=2&service=ssh"])

    def test_only_valid_parameters_reach_alert(self):
        whole = {"service": "ssh", "id": "0" * 16}
        for name, bad in (("trap", {"days": "2"}), ("trap", {"days": "7\n"}), ("trap", {"days": ["1", "7"]}), ("trap", {"x": "1"}), ("trap", {"service": "ssh"}),
                          ("trap-service", {}), ("trap-service", {"service": "ssh&days=7"}), ("trap-service", {"service": "../devices"}),
                          ("trap-service", {"service": "a" * 21}), ("trap-commands", {"service": "ssh", "page": "0"}),
                          ("trap-commands", {"service": "ssh", "page": "\u0661"}), ("trap-commands", {"service": "ssh", "page": "10000"}),
                          ("trap-command", {"service": "ssh"}), ("trap-command", {**whole, "id": "' OR 1=1"}), ("trap-command", {**whole, "id": "0" * 17}),
                          ("trap-player", {}), ("trap-player", {"ip": "1.2.3"}), ("trap-player", {"ip": "203.0.113.7&days=7"}), ("trap-game", {"ip": "203.0.113.7"})):
            r = self._view(name, **bad)
            self.assertEqual((r.status_code, r.get_json()["code"]), (400, "bad_request"), (name, bad))
        self.assertEqual(_Alert.seen, [])
        self.assertEqual((self._view("stream", x="1").status_code, self._view("trap", days="7", lang="cs").status_code), (200, 200))
        self.assertEqual(_Alert.seen[1][0], "/api/phone/trap?days=7")
        self.assertEqual(_Alert.seen[0][0], "/api/phone/stream")

    def test_long_periods_are_kept_longer(self):
        self.assertEqual([self._view("trap", days=d).get_json()["max_age"] for d in ("1", "7", "30", "90")], [60, 60, 300, 300])
        self.assertEqual(self._view("trap-player", ip="2001:db8::7", days="7").status_code, 200)
        self.assertEqual(_Alert.seen[-1][0], "/api/phone/trap-player?days=7&ip=2001%3Adb8%3A%3A7")

    def test_kept_answers_are_bounded(self):
        for page in range(1, alert_view.MAX_KEPT + 20):
            self.assertEqual(self._view("trap-commands", service="ssh", page=str(page)).status_code, 200)
        self.assertEqual(len(alert_view._kept), alert_view.MAX_KEPT)
        self.assertIn("trap-commands?page=%d&service=ssh" % (alert_view.MAX_KEPT + 19), alert_view._kept)

    def test_an_older_alert_without_the_trap_keeps_the_rest(self):
        _Alert.answer = (404, {}, b"{}", 0)
        for _ in range(2):
            r = self._view("trap", days="7")
            self.assertEqual((r.status_code, r.get_json()["code"]), (503, "old_alert"))
        self.assertEqual(len(_Alert.seen), 1)
        _Alert.answer = (200, {}, b"{}", 0)
        self.assertEqual((self._view("honeypot").status_code, self._view("summary").status_code), (200, 200))
        _Alert.answer = (500, {}, b"", 0)
        self.assertEqual(self._view("trap-service", service="ssh").get_json()["code"], "unreachable")
        _Alert.answer = (200, {}, b"{}", 0)
        self.assertEqual(self._view("stream").status_code, 200)

    def test_one_question_of_a_view_at_a_time_whatever_its_parameters(self):
        _Alert.answer = (200, {}, b"{}", 1)
        first = threading.Thread(target=alert_view.get, args=("trap", "days=90"))
        first.start()
        time.sleep(0.3)
        self.assertEqual(self._view("trap", days="7").get_json()["code"], "busy")
        first.join()
        self.assertEqual(len(_Alert.seen), 1)

    def test_text_of_an_attacker_comes_whole_as_data(self):
        evil = "</script><img src=x> \u202e" + "y" * 280
        _Alert.answer = (200, {}, json.dumps({"rows": [{"command": evil}]}).encode(), 0)
        r = self._view("trap-commands", service="ssh")
        self.assertEqual((r.mimetype, r.get_json()["data"]["rows"][0]["command"]), ("application/json", evil))

    def _traps(self, view="overview", query="days=7"):
        return self.client.get(f"/api/alert/traps/{view}?{query}", headers=self.h)

    def test_traps_raw_values_are_asked_for_administrators_only(self):
        self.assertEqual(self._traps(query="days=7&trap=").status_code, 200)
        self.assertEqual(self._traps("source", "ip=192.0.2.7&days=7").status_code, 200)
        self.assertEqual([p for p, _ in _Alert.seen],
                         ["/api/phone/traps-overview?days=7&raw=1", "/api/phone/traps-source?days=7&ip=192.0.2.7&raw=1"])
        key = state.create_api_key("reader", "read", None, config.WEB_USER)
        key = key["key"] if isinstance(key, dict) else key
        _Alert.seen, _Alert.answer = [], (200, {}, b'{"rows":[]}', 0)
        r = self.client.get("/api/alert/traps/overview?days=7", headers={"X-API-Key": key})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        # neither the kept answer of the administrator nor the parameter itself gives what was typed
        self.assertEqual([p for p, _ in _Alert.seen], ["/api/phone/traps-overview?days=7"])
        self.assertEqual(self.client.get("/api/alert/traps/overview?raw=1", headers={"X-API-Key": key}).status_code, 400)
        self.assertEqual(self.client.get("/api/alert/view/traps-overview?raw=1", headers=self.h).status_code, 400)

    def test_traps_work_without_single_sign_on_and_say_when_alert_is_old(self):
        self._cfg(SSO_ENABLED=False)
        self.assertEqual(self._traps().status_code, 200)
        _Alert.answer = (404, {}, b"{}", 0)
        alert_view._kept.clear()
        r = self._traps()
        self.assertEqual((r.status_code, r.get_json()["code"]), (503, "old_alert"))
        self.assertEqual(self._traps("nothing").get_json()["code"], "unknown_view")
        self.assertEqual(self._traps("source", "days=7").status_code, 400)
        self._cfg(AEGIS_BLOCKING={})
        self.assertEqual(self._traps().get_json()["code"], "off")
        self.assertIn(self.client.get("/api/alert/traps/overview").status_code, (401, 302, 403))

    def test_traps_are_closed_to_a_limited_account(self):
        from sentinel.routes import alert_app
        with self.app.test_request_context():
            g.access = permissions.Access(scope=["web-*"])
            self.assertFalse(alert_app.sees_traps())
            g.access = permissions.Access(perms={"infra"})
            self.assertTrue(alert_app.sees_traps())


if __name__ == "__main__":
    unittest.main()
