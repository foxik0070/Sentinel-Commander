"""API keys never outlive or exceed their creator, a key is never a person, and the other server findings of the
2026-12 audit (restricted accounts, blast radius, records from agents, unlisted LDAP accounts, removed ansible route)."""
import os
import sys
import time
import unittest
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import actions, auth, config, gdpr, local_users, permissions, sso, state, utils  # noqa: E402
from sentinel.routes import issues_analytics  # noqa: E402,F401
from sentinel.routes import sso as sso_routes  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

H = {"X-CSRF-Token": "T"}
PW = "Kx7#mPq2vR9!wL"


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig_db = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.service = cls.app.sentinel_service
        cls.app.register_blueprint(sso_routes.create_blueprint(cls.service))

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig_db
        os.unlink(cls._tmp)

    def setUp(self):
        for p in (mock.patch("sentinel.notifier.notify"),
                  mock.patch.object(utils.security, "check_rate_limit", return_value=True),
                  mock.patch.object(utils.security, "check_key_rate_limit", return_value=(True, 0)),
                  mock.patch.object(utils.security, "check_api_key_rate_limit", return_value=True)):
            p.start()
            self.addCleanup(p.stop)

    def person(self, user, role, src="ldap"):
        """A signed-in browser."""
        c = self.app.test_client()
        su = "s-%s-%s" % (user, time.time())
        state.session_register(su, user, role, "127.0.0.1", "ua")
        with c.session_transaction() as s:
            s.update(user=user, role=role, src=src, _suuid=su, _born=time.time(), csrf_token="T")
        return c

    def get(self, key, url):
        return self.app.test_client().get(url, headers={"X-API-Key": key})

    def post(self, key, url, body):
        return self.app.test_client().post(url, json=body, headers={"X-API-Key": key})

    def account(self, user, role):
        state.set_user_role(user, role)
        return user


class TestKeyFollowsCreator(Base):
    def test_removed_role_ends_the_key(self):
        key = state.create_api_key("k1", "admin", None, self.account("gone", "superadmin"))
        self.assertEqual(self.get(key, "/api/local_users").status_code, 200)
        state.delete_user_role("gone")
        self.assertNotEqual(self.get(key, "/api/status_check").status_code, 200)

    def test_demoted_creator_caps_the_key(self):
        key = state.create_api_key("k2", "admin", None, self.account("dem", "superadmin"))
        state.set_user_role("dem", "viewer")
        self.assertEqual(self.get(key, "/api/local_users").status_code, 403)
        self.assertEqual(self.get(key, "/api/status_check").status_code, 200)

    def test_read_root_needs_an_administrator(self):
        key = state.create_api_key("k3", "read:root", None, self.account("rr", "admin"))
        rec = state.verify_api_key(key)
        self.assertTrue(auth.key_principal(rec)["root"])
        state.set_user_role("rr", "viewer")
        self.assertFalse(auth.key_principal(rec)["root"])

    def test_disabled_and_deleted_local_account(self):
        local_users.create("loc", PW, "superadmin", "t")
        key = state.create_api_key("k4", "read", None, "loc")
        self.assertEqual(self.get(key, "/api/status_check").status_code, 200)
        local_users.set_enabled("loc", False)
        self.assertNotEqual(self.get(key, "/api/status_check").status_code, 200)
        local_users.set_enabled("loc", True)
        self.assertEqual(self.get(key, "/api/status_check").status_code, 200)
        boss = self.person(self.account("boss4", "superadmin"), "superadmin")
        self.assertEqual(boss.delete("/api/local_users/loc", headers=H).status_code, 200)
        self.assertEqual([k for k in state.list_api_keys() if k["created_by"] == "loc"], [])

    def test_a_new_account_does_not_revive_keys_of_an_earlier_namesake(self):
        """Keys left behind by an account deleted before keys were deleted with it."""
        raw = state.create_api_key("leftover-key", "read", created_by="reborn")
        other = state.create_api_key("other-key", "read", created_by="somebody")
        self.addCleanup(state.delete_api_keys_of, "somebody")
        local_users.create("reborn", PW, "admin", "su")
        self.addCleanup(local_users.delete, "reborn")
        self.assertIsNone(state.verify_api_key(raw))
        self.assertIsNotNone(state.verify_api_key(other))

    def test_creating_an_account_says_which_keys_it_removed(self):
        state.create_api_key("ci-of-ldap-person", "read", created_by="jdoe")
        with mock.patch.object(local_users.utils, "log_message") as log:
            self.assertEqual(local_users.create("jdoe", PW, "viewer", "su"), ["ci-of-ldap-person"])
        self.addCleanup(local_users.delete, "jdoe")
        self.assertIn("ci-of-ldap-person", str(log.call_args_list))

    def test_the_ui_route_reports_the_removed_keys(self):
        state.create_api_key("ci-ui", "read", created_by="jane2")
        boss = self.person(self.account("boss7", "superadmin"), "superadmin")
        r = boss.post("/api/local_users", headers=H, json={"username": "jane2", "password": PW, "role": "viewer"})
        self.addCleanup(local_users.delete, "jane2")
        self.assertEqual(r.get_json().get("removed_keys"), ["ci-ui"])

    def test_a_refused_create_keeps_the_keys(self):
        local_users.create("stays", PW, "viewer", "su")
        self.addCleanup(local_users.delete, "stays")
        raw = state.create_api_key("kept-key", "read", created_by="stays")
        self.addCleanup(state.delete_api_keys_of, "stays")
        with self.assertRaises(ValueError):
            local_users.create("stays", PW, "admin", "su")
        self.assertIsNotNone(state.verify_api_key(raw))

    def test_gdpr_erase_deletes_the_keys(self):
        key = state.create_api_key("k5", "read", None, self.account("erased", "admin"))
        gdpr.erase("erased", by="boss")
        self.assertIsNone(state.verify_api_key(key))

    def test_keys_of_the_config_account_and_the_client_key_work(self):
        for owner in (config.WEB_USER, auth.CLIENT_OWNER, ""):
            key = state.create_api_key("k6", "read", None, owner)
            self.assertEqual(self.get(key, "/api/status_check").status_code, 200, owner)

    def test_restrictions_of_the_creator_are_inherited(self):
        self.account("lim", "admin")
        permissions.put("lim", ["overview"], ["web*"])
        with mock.patch.object(config, "USER_SCOPE", {"enabled": True}, create=True):
            p = auth.key_principal(state.verify_api_key(state.create_api_key("k7", "read", None, "lim")))
            self.assertEqual(p["access"].perms, frozenset(["overview"]))
            self.assertTrue(p["access"].allows_host("web1", ""))
            self.assertFalse(p["access"].allows_host("db1", ""))
            both = auth.key_principal(state.verify_api_key(
                state.create_api_key("k8", "read", None, "lim", hosts=["*1"])))["access"]
            self.assertTrue(both.allows_host("web1", ""))
            self.assertFalse(both.allows_host("web2", ""))
            self.assertFalse(both.allows_host("db1", ""))
            key = state.create_api_key("k9", "read", None, "lim")
            self.assertEqual(self.get(key, "/api/incidents").status_code, 403)

    def test_a_read_key_does_not_gain_acting_from_its_creator(self):
        self.account("act", "admin")
        permissions.put("act", ["overview", "incidents.act"], [])
        with mock.patch.object(config, "USER_SCOPE", {"enabled": True}, create=True):
            p = auth.key_principal(state.verify_api_key(state.create_api_key("k10", "read", None, "act")))
            self.assertNotIn("incidents.act", p["access"].perms)


class TestKeyIsNotAPerson(Base):
    def test_identity_is_prefixed(self):
        self.account("victim", "superadmin")
        key = state.create_api_key("victim", "admin", None, self.account("adm", "superadmin"))
        with self.app.test_request_context(headers={"X-API-Key": key}):
            self.assertEqual(auth.socket_identity()[0], "apikey:victim")
        self.assertEqual(self.post(key, "/api/2fa/setup", {}).status_code, 403)
        self.assertIsNone(state.totp_get("victim"))
        self.assertIsNone(state.totp_get("apikey:victim"))

    def test_2fa_only_from_the_browser(self):
        key = state.create_api_key("x", "admin", None, self.account("adm2", "superadmin"))
        for url in ("/api/2fa/setup", "/api/2fa/enable"):
            self.assertEqual(self.post(key, url, {"code": "1"}).status_code, 403, url)
            r = self.app.test_client().post(url, json={"code": "1"}, auth=(config.WEB_USER, config.WEB_PASS))
            self.assertEqual(r.status_code, 403, url)
        conn = state._get_conn()           # an enabled factor: the browser gets past the check and is told so
        conn.execute("INSERT OR REPLACE INTO user_totp (username, totp_secret, enabled) VALUES ('adm2', 'S', 1)")
        conn.commit()
        conn.close()
        self.assertEqual(self.person("adm2", "superadmin").post("/api/2fa/setup", headers=H).status_code, 409)

    def test_names_of_accounts_are_refused(self):
        boss = self.person(self.account("boss", "superadmin"), "superadmin")
        for name in ("boss", "BOSS", config.WEB_USER, "apikey:x"):
            r = boss.post("/api/apikeys", json={"name": name, "scope": "read"}, headers=H)
            self.assertEqual(r.status_code, 400, name)
        r = boss.post("/api/apikeys", json={"name": "ha", "scope": "read"}, headers=H)
        self.assertEqual(r.status_code, 200)

    def test_a_key_does_not_create_or_delete_keys(self):
        key = state.create_api_key("maker", "admin", None, self.account("adm3", "superadmin"))
        self.assertEqual(self.post(key, "/api/apikeys", {"name": "child", "scope": "read"}).status_code, 403)
        r = self.app.test_client().delete("/api/apikeys/1", headers={"X-API-Key": key})
        self.assertEqual(r.status_code, 403)

    def test_the_client_key_still_creates_keys(self):
        with mock.patch.object(config, "CLIENT_API_KEY", "c" * 40):
            r = self.post("c" * 40, "/api/apikeys", {"name": "from-client", "scope": "read"})
            self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(self.get(r.get_json()["token"], "/api/status_check").status_code, 200)


class TestSso(Base):
    def _cfg(self):
        return mock.patch.multiple(config, create=True, SSO_ENABLED=True, SSO_SECRET="s" * 40, SSO_TTL=60,
                                   ALERT_URL="https://alert.example.org", USER_SCOPE={"enabled": True})

    def _role(self, user, perms):
        self.account(user, "admin")
        permissions.put(user, perms, None)
        with self._cfg():
            r = self.person(user, "admin").get("/api/sso/alert?format=json")
        self.assertEqual(r.status_code, 200, r.get_json())
        return sso.verify(r.get_json()["url"].split("ticket=", 1)[1], "s" * 40)["r"]

    def test_restricted_admin_only_reads_in_alert(self):
        self.account("r1", "admin")
        permissions.put("r1", ["overview"], None)
        with self._cfg():
            self.assertEqual(self.person("r1", "admin").get("/api/sso/alert?format=json").status_code, 403)
        self.assertEqual(self._role("r2", ["infra"]), "viewer")
        self.assertEqual(self._role("r3", ["infra", "reactions"]), "admin")

    def test_a_key_gets_no_ticket(self):
        key = state.create_api_key("s", "admin", None, self.account("adm4", "superadmin"))
        with self._cfg():
            self.assertEqual(self.get(key, "/api/sso/alert").status_code, 403)


class TestBlastRadius(Base):
    def test_only_registered_machines_are_polled(self):
        state.register_new_agent("h1", "a" * 64)
        state.register_new_agent("waiting", "b" * 64, approved=False)
        boss = self.person(self.account("boss5", "superadmin"), "superadmin")
        with mock.patch.object(actions, "run_ssh_command_real", return_value=(True, "STDOUT: x")) as ran:
            r = boss.get("/api/hosts/h1/blast_radius?hosts=10.9.9.9,h1,waiting")
        self.assertEqual(r.status_code, 200)
        self.assertEqual({c.args[0] for c in ran.call_args_list}, {"h1"})


class TestRecords(Base):
    def test_records_that_are_not_objects(self):
        state.register_new_agent("web01", "a" * 64)
        events = ["junk", {"plugin": "security_x", "status": "CRITICAL", "message": "m",
                           "records": ["1", None, {"ip": "192.0.2.1", "count": "x"}], "details": {"records": "no"}}]
        for url, body in (("/api/v1/agent/ingest", {"hostname": "web01", "events": events}),
                          ("/api/v1/ingest/bulk", {"alerts": [{"hostname": "web01", "token": "a" * 64, "events": events}]})):
            r = self.app.test_client().post(url, headers={"Authorization": "Bearer " + "a" * 64}, json=body)
            self.assertEqual(r.status_code, 200, (url, r.get_data()))
        stored = [i for i in state.get_active_issues() if "web01" in i.get("key", "")]
        self.assertTrue(stored)
        for i in stored:
            details = i.get("details") or {}
            for recs in (i.get("records"), details.get("records") if isinstance(details, dict) else None):
                self.assertTrue(all(isinstance(x, dict) for x in recs or []), recs)

    def test_listing_survives_bad_records_already_stored(self):
        for n, records in enumerate((["a", 1], "text", {"a": 1})):
            state.save_problem("AGENT|old%d|security_x" % n, {"status": "active", "host": "old%d" % n,
                               "plugin_name": "security_x", "channel_type": "security", "last_line": "m",
                               "details": {"records": records}})
        boss = self.person(self.account("boss6", "superadmin"), "superadmin")
        self.assertEqual(boss.get("/api/modal_issues/all").status_code, 200)


class TestLdapUnlisted(Base):
    def _ldap(self, default=""):
        return mock.patch.multiple(config, create=True, LDAP_ENABLED=True, LDAP_SUPERADMINS=["su"], LDAP_ADMINS=[],
                                   LDAP_OPERATORS=[], LDAP_VIEWERS=["seen"], LDAP_DEFAULT_ROLE=default)

    def test_role_of_an_account(self):
        with self._ldap():
            self.assertEqual(auth.account_role("su"), "superadmin")
            self.assertEqual(auth.account_role("seen"), "viewer")
            self.assertIsNone(auth.account_role("stranger"))
        with self._ldap("viewer"):
            self.assertEqual(auth.account_role("stranger"), "viewer")

    def test_login_of_an_unlisted_account(self):
        fake = mock.MagicMock()
        fake.Connection.return_value.entries = [mock.Mock(entry_dn="uid=stranger")]
        fake.Connection.return_value.bound = True
        fake.core.exceptions.LDAPBindError = type("E", (Exception,), {})
        with mock.patch.dict(sys.modules, {"ldap3": fake}), mock.patch("sentinel.ldap_tls.server"):
            with self._ldap():
                self.assertIsNone(auth.check_auth("stranger", "pw"))
                self.assertEqual(auth.check_auth("seen", "pw"), "viewer")
            with self._ldap("viewer"):
                self.assertEqual(auth.check_auth("stranger", "pw"), "viewer")

    def test_an_existing_session_ends(self):
        c = self.person("stranger2", "viewer")
        with self._ldap():
            self.assertNotEqual(c.get("/api/status_check").status_code, 200)
        c = self.person("seen", "viewer")
        with self._ldap():
            self.assertEqual(c.get("/api/status_check").status_code, 200)

    def test_namesake_of_a_local_account_takes_no_stored_role(self):
        """Also of a disabled one: the role belongs to the local account, not to an LDAP account named like it."""
        local_users.create("chief", PW, "superadmin", "su")
        self.addCleanup(local_users.delete, "chief")
        fake = mock.MagicMock()
        fake.Connection.return_value.entries = [mock.Mock(entry_dn="uid=chief")]
        fake.Connection.return_value.bound = True
        fake.core.exceptions.LDAPBindError = type("E", (Exception,), {})
        with mock.patch.dict(sys.modules, {"ldap3": fake}), mock.patch("sentinel.ldap_tls.server"):
            for enabled in (True, False):
                local_users.set_enabled("chief", enabled)
                for name in ("chief", "Chief"):
                    with self._ldap():
                        self.assertIsNone(auth.account_role(name, "ldap"), (name, enabled))
                        self.assertEqual(auth.check_credentials(name, "ldap-pw"), (None, None), name)
                    with self._ldap("viewer"):
                        self.assertEqual(auth.account_role(name, "ldap"), "viewer", name)
                self.assertTrue(auth.shadows_config_account("chief", "ldap"))
                self.assertFalse(auth.shadows_config_account("chief", "local"))

    def test_namesake_of_the_config_account_takes_no_stored_role(self):
        """A role row under the config account's name belongs to that account, not to an LDAP account named like it."""
        state.set_user_role("Root-Cfg", "superadmin")
        state.set_user_role("root-cfg", "superadmin")
        self.addCleanup(state.delete_user_role, "Root-Cfg")
        self.addCleanup(state.delete_user_role, "root-cfg")
        fake = mock.MagicMock()
        fake.Connection.return_value.entries = [mock.Mock(entry_dn="uid=root-cfg")]
        fake.Connection.return_value.bound = True
        fake.core.exceptions.LDAPBindError = type("E", (Exception,), {})
        with mock.patch.object(config, "WEB_USER", "root-cfg"), \
                mock.patch.dict(sys.modules, {"ldap3": fake}), mock.patch("sentinel.ldap_tls.server"):
            for name in ("root-cfg", "Root-Cfg"):
                with self._ldap():
                    self.assertIsNone(auth.account_role(name, "ldap"), name)
                    self.assertEqual(auth.check_credentials(name, "ldap-pw"), (None, None), name)
                with self._ldap("viewer"):
                    self.assertEqual(auth.account_role(name, "ldap"), "viewer", name)
                    self.assertEqual(auth.check_credentials(name, "ldap-pw"), ("viewer", "ldap"), name)
            self.assertEqual(auth.account_role("root-cfg", "config"), "superadmin")

    def test_config_value(self):
        self.assertEqual(config.ldap_default_role("viewer"), "viewer")
        for bad in (None, "", "admin", "superadmin", "x"):
            self.assertEqual(config.ldap_default_role(bad), "")


class TestAnsibleRouteIsGone(Base):
    def test_no_such_route(self):
        self.assertNotIn("/api/ansible/run", [r.rule for r in self.app.url_map.iter_rules()])


if __name__ == "__main__":
    unittest.main()
