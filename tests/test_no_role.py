"""An LDAP account with a correct password but no role gets one page telling it to ask a superadmin, and nothing else."""
import os
import re
import sys
import unittest
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import auth, config, state, utils  # noqa: E402
from tests.test_scope_policy import _full_app  # noqa: E402

# what anybody may open without signing in; none of it gives data to a signed-in role
OPEN = re.compile(r"^/(login|logout|no-role|static/|manifest\.webmanifest|sw\.js|healthz$|dashboard/link$)")


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig_db = state.DB_FILE
        cls.app, cls._tmp = _full_app()
        cls.app.config["PROPAGATE_EXCEPTIONS"] = False

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig_db
        os.unlink(cls._tmp)

    def setUp(self):
        fake = mock.MagicMock()
        fake.Connection.return_value.entries = [mock.Mock(entry_dn="uid=someone")]
        fake.Connection.return_value.bound = True
        fake.core.exceptions.LDAPBindError = type("E", (Exception,), {})
        for p in (mock.patch.dict(sys.modules, {"ldap3": fake}), mock.patch("sentinel.ldap_tls.server"),
                  mock.patch.multiple(config, create=True, LDAP_ENABLED=True, LDAP_SUPERADMINS=[], LDAP_ADMINS=[],
                                      LDAP_OPERATORS=[], LDAP_VIEWERS=[], LDAP_DEFAULT_ROLE="",
                                      LDAP_ROLE_REQUEST_CONTACT="admins@example.org"),
                  mock.patch.object(utils.security, "is_ip_banned", return_value=False),
                  mock.patch.object(utils.security, "check_rate_limit", return_value=True)):
            p.start()
            self.addCleanup(p.stop)

    def login(self, name):
        c = self.app.test_client()
        r = c.post("/login", data={"username": name, "password": "pw"})
        return c, r


class TestNoRole(Base):
    def test_login_leads_only_to_the_page(self):
        c, r = self.login("newbie")
        self.assertEqual(r.status_code, 302)
        self.assertTrue(r.headers["Location"].endswith("/no-role"))
        page = c.get("/no-role").get_data(as_text=True)
        self.assertIn("newbie", page)
        self.assertIn("mailto:admins@example.org?subject=", page)
        self.assertIn("superadmin", page)
        with c.session_transaction() as s:
            self.assertNotIn("user", s)
        self.assertIn("newbie", [u["username"] for u in state.get_user_audit()])     # the superadmin sees the account

    def test_every_route_refuses(self):
        c, _ = self.login("nobody1")
        anon = self.app.test_client()
        bad = []
        for rule in self.app.url_map.iter_rules():
            url = re.sub(r"<(int:)?[^>]*>", "1", rule.rule)
            if OPEN.match(url):
                continue
            for m in sorted(rule.methods - {"HEAD", "OPTIONS"}):
                got = c.open(url, method=m, json={} if m != "GET" else None)
                ref = anon.open(url, method=m, json={} if m != "GET" else None)
                if got.status_code != ref.status_code or (got.status_code < 300 and m == "GET"):
                    bad.append((m, url, got.status_code, ref.status_code))
        self.assertEqual(bad, [])
        self.assertEqual(state.list_api_keys(), [])

    def test_socket_and_basic_are_refused(self):
        c, _ = self.login("nobody2")
        sock = self.app.sentinel_service.socketio.test_client(self.app, flask_test_client=c, headers={"Host": "localhost"})
        self.assertFalse(sock.is_connected())
        r = self.app.test_client().get("/api/status_check", auth=("nobody2", "pw"))
        self.assertNotEqual(r.status_code, 200)

    def test_a_role_lets_the_next_refresh_in(self):
        c, _ = self.login("later")
        self.assertEqual(c.get("/no-role").status_code, 200)
        state.set_user_role("later", "viewer")
        r = c.get("/no-role")
        self.assertEqual(r.status_code, 302)
        self.assertEqual(c.get("/api/status_check").status_code, 200)

    def test_first_real_login_still_counts_as_new(self):
        self.login("fresh")
        with mock.patch("sentinel.permissions.ensure_minimal") as minimal:
            state.set_user_role("fresh", "viewer")
            self.login("fresh")
            minimal.assert_called_once_with("fresh")

    def test_default_role_keeps_the_old_behaviour(self):
        with mock.patch.object(config, "LDAP_DEFAULT_ROLE", "viewer"):
            c, r = self.login("reader")
            self.assertTrue(r.headers["Location"].endswith("/"))
            self.assertEqual(c.get("/api/status_check").status_code, 200)

    def test_an_open_session_that_lost_its_role_gets_the_page(self):
        state.set_user_role("lost", "viewer")
        c, _ = self.login("lost")
        state.delete_user_role("lost")
        auth._SESSION_TOUCH_TS.clear()
        self.assertNotEqual(c.get("/api/status_check").status_code, 200)
        self.assertTrue(c.get("/login").headers["Location"].endswith("/no-role"))

    def test_contact(self):
        link = auth.role_request_link
        self.assertTrue(link("a@example.org", "jo").startswith("mailto:a@example.org?subject="))
        self.assertIn("jo", link("a@example.org", "jo"))
        self.assertEqual(link("https://example.org/ask", "jo"), "https://example.org/ask")
        for bad in ("", "javascript:alert(1)", "data:text/html,x", "a b"):
            self.assertEqual(link(bad, "jo"), "", bad)
        with mock.patch.object(config, "LDAP_ROLE_REQUEST_CONTACT", ""):
            c, _ = self.login("nolink")
            page = c.get("/no-role").get_data(as_text=True)
            self.assertNotIn("mailto:", page)
            self.assertIn("superadmin", page)

    def test_without_a_pending_login_the_page_goes_to_login(self):
        self.assertIn("/login", self.app.test_client().get("/no-role").headers["Location"])


if __name__ == "__main__":
    unittest.main()
