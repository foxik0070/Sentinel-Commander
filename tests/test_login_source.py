"""An LDAP account named like the config account is not that account; keys made before owners were tracked keep
working only where that cannot revive a removed account; a correct password without a role is not a failed login."""
import os
import sys
import time
import unittest
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import auth, config, local_users, state, utils  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

H = {"X-CSRF-Token": "T"}
PW = "Kx7#mPq2vR9!wL"


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig_db = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig_db
        os.unlink(cls._tmp)

    def setUp(self):
        fake = mock.MagicMock()
        fake.Connection.return_value.entries = [mock.Mock(entry_dn="uid=x")]
        fake.Connection.return_value.bound = True
        fake.core.exceptions.LDAPBindError = type("E", (Exception,), {})
        for p in (mock.patch.dict(sys.modules, {"ldap3": fake}), mock.patch("sentinel.ldap_tls.server"),
                  mock.patch.multiple(config, create=True, LDAP_ENABLED=True, LDAP_SUPERADMINS=[], LDAP_ADMINS=[],
                                      LDAP_OPERATORS=[], LDAP_VIEWERS=[config.WEB_USER, "someone"],
                                      LDAP_DEFAULT_ROLE=""),
                  mock.patch.object(utils.security, "is_ip_banned", return_value=False),
                  mock.patch.object(utils.security, "check_rate_limit", return_value=True)):
            p.start()
            self.addCleanup(p.stop)
        auth._SESSION_TOUCH_TS.clear()

    def login(self, name, password):
        c = self.app.test_client()
        r = c.post("/login", data={"username": name, "password": password})
        with c.session_transaction() as s:
            s["csrf_token"] = "T"
        return c, r


class TestNamesakeOfTheConfigAccount(Base):
    def test_ldap_namesake_never_gets_the_config_role(self):
        c, _ = self.login(config.WEB_USER, "not-the-config-password")
        with c.session_transaction() as s:
            self.assertEqual((s["user"], s["role"], s["src"]), (config.WEB_USER, "viewer", "ldap"))
        auth._SESSION_TOUCH_TS.clear()                              # the role refresh
        self.assertEqual(c.get("/api/local_users").status_code, 403)
        with c.session_transaction() as s:
            self.assertEqual(s["role"], "viewer")
        r = self.app.test_client().get("/api/local_users", auth=(config.WEB_USER, "other"))
        self.assertEqual(r.status_code, 403)

    def test_viewer_namesake_too(self):
        with mock.patch.object(config, "WEB_VIEWER_USER", "someone"), mock.patch.object(config, "WEB_VIEWER_PASS", "v"):
            self.assertEqual(auth.account_role("someone", "ldap"), "viewer")
        with mock.patch.object(config, "LDAP_VIEWERS", []):
            self.assertIsNone(auth.account_role(config.WEB_USER, "ldap"))

    def test_an_unlisted_namesake_gets_only_the_page(self):
        with mock.patch.object(config, "LDAP_VIEWERS", []):
            c, r = self.login(config.WEB_USER, "other")
            self.assertTrue(r.headers["Location"].endswith("/no-role"))
            self.assertEqual(c.get("/no-role").status_code, 200)          # not promoted by the name
            with c.session_transaction() as s:
                self.assertNotIn("user", s)

    def test_the_config_account_itself_is_unchanged(self):
        c, _ = self.login(config.WEB_USER, config.WEB_PASS)
        auth._SESSION_TOUCH_TS.clear()
        self.assertEqual(c.get("/api/local_users").status_code, 200)
        with c.session_transaction() as s:
            self.assertEqual(s["src"], "config")

    def test_a_namesake_cannot_touch_what_belongs_to_the_name(self):
        with mock.patch.object(config, "LDAP_ADMINS", [config.WEB_USER]), mock.patch.object(config, "LDAP_VIEWERS", []):
            c, _ = self.login(config.WEB_USER, "other")
            for url in ("/api/2fa/setup", "/api/2fa/enable"):
                self.assertEqual(c.post(url, json={"code": "1"}, headers=H).status_code, 403, url)
            self.assertEqual(c.post("/api/apikeys", json={"name": "n", "scope": "read"}, headers=H).status_code, 403)
            self.assertEqual(c.get("/api/apikeys").status_code, 403)
            self.assertIsNone(state.totp_get(config.WEB_USER))

    def test_a_session_from_before_the_upgrade_ends(self):
        c = self.app.test_client()
        state.session_register("old-1", config.WEB_USER, "superadmin", "127.0.0.1", "ua")
        with c.session_transaction() as s:
            s.update(user=config.WEB_USER, role="superadmin", _suuid="old-1", _born=time.time())
        self.assertNotEqual(c.get("/api/local_users").status_code, 200)
        sock = self.app.sentinel_service.socketio.test_client(self.app, flask_test_client=c, headers={"Host": "localhost"})
        self.assertFalse(sock.is_connected())


class TestBasicWithoutRole(Base):
    def test_a_correct_password_is_not_a_failure(self):
        with mock.patch.object(utils.security, "register_failed_login") as failed:
            r = self.app.test_client().get("/api/status_check", auth=("stranger", "pw"))
            self.assertEqual(r.status_code, 403)
            self.assertIn("superadmin", r.get_data(as_text=True))
            self.app.sentinel_service.socketio.test_client(
                self.app, headers={"Host": "localhost", "Authorization": "Basic c3RyYW5nZXI6cHc="})
            failed.assert_not_called()


class TestOldKeys(Base):
    def make(self, name, owner, scope="read"):
        return state.create_api_key(name, scope, None, owner)

    def test_migration(self):
        state.set_user_role("boss", "superadmin")
        local_users.create("off", PW, "admin", "t")
        local_users.set_enabled("off", False)
        state.user_audit_login("left", "192.0.2.1", "ldap")          # was a person once
        keys = {"by-default-client": self.make("k-default", "admin"),
                "parent": self.make("robot", "boss", "admin"),
                "child": self.make("k-child", "robot"),
                "disabled": self.make("k-off", "off"),
                "removed": self.make("k-left", "left"),
                "erased": self.make("k-erased", "deleted-1a2b"),
                "unknown": self.make("k-unknown", "nobody-knows")}
        state.set_setting(auth.KEY_MIGRATION_FLAG, "")
        with mock.patch.object(config, "WEB_USER", "operator-account"), mock.patch.object(config, "LDAP_VIEWERS", []), \
                mock.patch.object(utils, "log_message") as log:
            auth.migrate_key_owners()
            owners = {k["name"]: k["created_by"] for k in state.list_api_keys()}
            self.assertEqual(owners["k-default"], auth.CLIENT_OWNER)
            self.assertEqual(owners["k-child"], "boss")                   # bounded by the parent's creator
            for name, owner in (("k-off", "off"), ("k-left", "left"), ("k-erased", "deleted-1a2b"),
                                ("k-unknown", "nobody-knows")):
                self.assertEqual(owners[name], owner)
                self.assertIsNone(auth.key_principal(state.verify_api_key(keys[{"k-off": "disabled", "k-left": "removed", "k-erased": "erased", "k-unknown": "unknown"}[name]])))
            said = " ".join(str(c) for c in log.call_args_list)
            for name in ("k-off", "k-left", "k-erased", "k-unknown"):
                self.assertIn(name, said)
            self.assertNotIn("WARNING: key 'k-default'", " ".join(c.args[0] for c in log.call_args_list))
            # once only: a later key with such a creator is not adopted
            late = self.make("k-late", "admin")
            auth.migrate_key_owners()
            self.assertIsNone(auth.key_principal(state.verify_api_key(late)))


if __name__ == "__main__":
    unittest.main()
