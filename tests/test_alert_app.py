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

    def _view(self, name="stream"):
        return self.client.get("/api/alert/view/" + name, headers=self.h)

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
            self.assertEqual(self._view().get_json()["code"], code, answer[:1])

    def test_alert_that_is_down_is_left_alone(self):
        self._cfg(AEGIS_BLOCKING={"alert_url": "http://127.0.0.1:9", "service_token": TOKEN})
        self.assertEqual(self._view().status_code, 503)
        with mock.patch.object(alert_view, "_ask") as ask:
            for name in alert_view.VIEWS:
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


if __name__ == "__main__":
    unittest.main()
