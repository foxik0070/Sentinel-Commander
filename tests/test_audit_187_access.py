"""One decoder for finding keys, masked integration secrets, exact host prefixes, LDAP names, install docs."""
import base64
import json
import os
import sys
import unittest
from unittest import mock

from sentinel import auth, config, scope_policy, state
from sentinel.routes import integrations as integration_routes
from tests.test_audit_server2 import Base, H, MARK, _ROOT

ROOT_KEYS = ("ROOT|h1|x", "root_lower|h1|xy", "AGENT|h1|by_channel")      # by prefix (any case) and by channel
PLAIN = "AGENT|h1|disk"


def b64(key):
    return base64.b64encode(key.encode()).decode()


def forms(key):
    """Spellings of one key that a lenient decoder reads differently from the strict one."""
    s = b64(key)
    bare = s.rstrip("=")
    return [s + "----", s + "-_-_", "----" + s, s[:4] + "----" + s[4:], s + "%20%20%20%20", s + "!!!!",
            s + "====", bare + "=====", s + ".."]


class TestKeyDecoder(unittest.TestCase):
    def test_strict(self):
        for key in ("AGENT|h1|disk", "ROOT|h|ž", "a", "ab", "abc"):
            self.assertEqual(scope_policy.decode_key(b64(key)), key)
            self.assertEqual(scope_policy.decode_key(b64(key).rstrip("=")), key)
        for bad in forms("ROOT|h1|x") + forms("ab") + ["", "a", "_w==", None]:
            with self.assertRaises(ValueError, msg=repr(bad)):
                scope_policy.decode_key(bad)


class TestRootByKey(Base):
    def setUp(self):
        super().setUp()
        for key in ROOT_KEYS:
            state.save_problem(key, {"status": "active", "channel_type": "root" if key.startswith("AGENT") else "agent",
                                     "host": "h1", "plugin_name": "p", "last_line": MARK + " same words here"})
            state.add_issue_comment(key, "u", MARK)
            state.add_issue_tag(key, "rootmark9", "u")
        state.save_problem(PLAIN, {"status": "active", "channel_type": "agent", "host": "h1",
                                   "plugin_name": "p", "last_line": "plain same words here"})

    def _routes(self):
        for rule in self.app.url_map.iter_rules():
            if "<key_b64>" in rule.rule:
                for method in sorted(rule.methods - {"HEAD", "OPTIONS"}):
                    yield rule.rule, method

    def test_no_spelling_of_a_root_key_is_readable_below_admin(self):
        routes = list(self._routes())
        self.assertGreater(len(routes), 25)
        for user, role in (("v", "viewer"), ("o", "operator")):
            c = self.client(user, role)
            for rule, method in routes:
                for key in ROOT_KEYS:
                    for spelled in [b64(key), b64(key).rstrip("=")] + forms(key):
                        r = c.open(rule.replace("<key_b64>", spelled), method=method, headers=H, json={})
                        self.assertNotIn(MARK, r.get_data(as_text=True), (role, method, rule, spelled))
                        self.assertIn(r.status_code, (400, 403, 404, 405), (role, method, rule, spelled))

    def test_a_bad_key_is_refused_for_everybody(self):
        c = self.client("a", "admin")
        for rule, method in self._routes():
            r = c.open(rule.replace("<key_b64>", b64(PLAIN) + "----"), method=method, headers=H, json={})
            self.assertIn(r.status_code, (400, 404), (method, rule, r.status_code))

    def test_admin_still_reads(self):
        c = self.client("a", "admin")
        for spelled in (b64(ROOT_KEYS[0]), b64(ROOT_KEYS[0]).rstrip("=")):
            r = c.get("/api/issues/%s/comments" % spelled, headers=H)
            self.assertEqual(r.status_code, 200)
            self.assertIn(MARK, r.get_data(as_text=True))

    def test_lists_of_other_findings_leave_root_out(self):
        conn = state._get_conn()
        with conn:
            conn.execute("UPDATE problems SET depends_on=? WHERE key=?", (json.dumps([ROOT_KEYS[0]]), PLAIN))
            conn.execute("UPDATE problems SET depends_on=? WHERE key=?", (json.dumps([PLAIN]), ROOT_KEYS[0]))
            conn.execute("INSERT INTO issue_history (key, channel_type, host, plugin_name, last_line, resolved_at) "
                         "VALUES (?,?,?,?,?,datetime('now'))",
                         ("ROOT|h1|old", "root", "h1", "p", MARK + " plain same words here"))
        conn.close()
        c = self.client("v", "viewer")
        for what in ("depends", "blocked_by", "similar"):
            r = c.get("/api/issues/%s/%s" % (b64(PLAIN), what), headers=H)
            self.assertEqual(r.status_code, 200, what)
            text = r.get_data(as_text=True)
            self.assertNotIn(MARK, text, what)
            self.assertNotIn("ROOT|", text, what)


SECRETS = {"MQTT_HOST": "broker.example.org", "MQTT_USER": "mqttsecretuser", "SMTP_HOST": "mail.example.org",
           "SMTP_USER": "smtpsecretuser"}
HOOK = "https://hooks.example.org/SECRETTOKEN"


class TestIntegrationSecrets(Base):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.app.register_blueprint(integration_routes.create_blueprint(cls.service))

    def setUp(self):
        super().setUp()
        import tempfile
        fd, path = tempfile.mkstemp(suffix=".yaml")
        os.close(fd)
        self.addCleanup(os.unlink, path)
        self.path = path
        p = mock.patch.multiple(config, create=True, CONFIG_PATH=path, TEAMS_CHANNELS={"general": HOOK},
                                MQTT_PORT=1883, SMTP_PORT=587, SMTP_FROM="s@example.org", **SECRETS)
        p.start()
        self.addCleanup(p.stop)

    def _status(self, c, name):
        return c.get("/api/integrations/%s/status" % name, headers=H).get_json()

    def test_only_a_superadmin_reads_them(self):
        for role in ("viewer", "operator", "admin"):
            c = self.client(role, role)
            text = "".join(c.get("/api/integrations/%s/status" % n, headers=H).get_data(as_text=True)
                           for n in ("teams", "mqtt", "smtp"))
            text += c.get("/api/connection/status", headers=H).get_data(as_text=True)
            for secret in list(SECRETS.values()) + ["SECRETTOKEN"]:
                self.assertNotIn(secret, text, role)
        c = self.client("s", "superadmin")
        self.assertEqual(self._status(c, "teams")["general_webhook"], HOOK)
        self.assertEqual(self._status(c, "mqtt")["user"], SECRETS["MQTT_USER"])
        self.assertEqual(self._status(c, "smtp")["host"], SECRETS["SMTP_HOST"])

    def test_saving_the_masked_form_keeps_the_values(self):
        for role in ("admin", "superadmin"):
            c = self.client(role, role)
            masked = self._status(self.client("a2", "admin"), "mqtt")
            teams = self._status(self.client("a2", "admin"), "teams")
            smtp = self._status(self.client("a2", "admin"), "smtp")
            bodies = {"mqtt": {"enabled": False, "host": masked["host"], "port": 1884, "user": masked["user"]},
                      "teams": {"enabled": False, "webhook_url": teams["general_webhook"]},
                      "smtp": {"host": smtp["host"], "port": 25, "user": smtp["user"], "from": "n@example.org"}}
            for name, body in bodies.items():
                r = c.post("/api/integrations/%s/save" % name, json=body, headers=H)
                self.assertEqual(r.status_code, 200, (role, name, r.get_data(as_text=True)))
            for attr, value in SECRETS.items():
                self.assertEqual(getattr(config, attr), value, (role, attr))
            self.assertEqual(config.TEAMS_CHANNELS["general"], HOOK, role)
            with open(self.path) as f:
                self.assertNotIn("***", f.read())


class TestHostPrefix(Base):
    def setUp(self):
        super().setUp()
        for host in ("web_1", "webx1", "web%", "WEB_1"):
            state.save_problem("AGENT|%s|disk" % host, {"status": "active", "channel_type": "agent", "host": host,
                                                        "plugin_name": "p", "last_line": "m"})

    def test_a_report_closes_only_its_own_findings(self):
        with mock.patch.object(config, "AUTO_RESOLVE_MISSING_COUNT", 1, create=True):
            self.assertEqual(state.reconcile_agent_issues("web_1", set()), ["AGENT|web_1|disk"])
            self.assertEqual(state.reconcile_agent_issues("web%", set()), ["AGENT|web%|disk"])

    def test_the_findings_of_a_host_are_its_own(self):
        for host in ("web_1", "web%"):
            self.assertEqual([i["key"] for i in state.get_agent_issues(host)], ["AGENT|%s|disk" % host])

    def test_resolving_by_prefix(self):
        self.assertEqual(state.reconcile_detector_issues("AGENT|web_1", set(), threshold=1), ["AGENT|web_1|disk"])


class TestLdapName(Base):
    def _login(self, name, role_stored=None):
        fake = mock.MagicMock()
        fake.Connection.return_value.entries = [mock.Mock(entry_dn="uid=alice")]
        fake.Connection.return_value.bound = True
        fake.core.exceptions.LDAPBindError = type("E", (Exception,), {})
        with mock.patch.dict(sys.modules, {"ldap3": fake}), mock.patch("sentinel.ldap_tls.server"), \
                mock.patch.multiple(config, create=True, LDAP_ENABLED=True, LDAP_SUPERADMINS=[], LDAP_ADMINS=[],
                                    LDAP_OPERATORS=[], LDAP_VIEWERS=["Alice"], LDAP_DEFAULT_ROLE="operator"):
            return auth.check_credentials(name, "pw")

    def test_the_listed_role_holds_for_any_spelling(self):
        for name in ("alice", "ALICE", "alice ", " alice"):
            self.assertEqual(self._login(name), ("viewer", "ldap"), repr(name))

    def test_a_stored_role_holds_for_any_spelling(self):
        state.set_user_role("Bobby", "viewer")
        self.addCleanup(state.delete_user_role, "Bobby")
        for name in ("Bobby", "bobby", " BOBBY "):
            self.assertEqual(self._login(name), ("viewer", "ldap"), repr(name))

    def test_the_second_factor_is_asked_for_any_spelling(self):
        import pyotp
        secret = state.totp_setup("alice")
        state.totp_enable("alice", pyotp.TOTP(secret).now())
        self.addCleanup(state.totp_disable, "alice")
        for name in ("alice", "ALICE ", "\talice"):
            fake = mock.patch.object(auth, "check_credentials", return_value=("viewer", "ldap"))
            with fake, mock.patch("sentinel.routes.main.check_credentials", return_value=("viewer", "ldap")):
                c = self.app.test_client()
                page = c.post("/login", data={"username": name, "password": "pw"})
                with c.session_transaction() as s:
                    self.assertNotIn("user", s, repr(name))
                self.assertEqual(page.status_code, 200)
                r = self.app.test_client().get("/api/status_check", auth=(name, "pw"))
                self.assertEqual(r.status_code, 401, repr(name))


class TestInstallDocs(unittest.TestCase):
    def test_the_documented_config_is_readable_by_the_service_only(self):
        step = "install -m 640 -o root -g sentinel-commander /opt/sentinel-commander/config.yaml.example"
        for name in ("INSTALL.md", "README.md"):
            with open(os.path.join(_ROOT, name), encoding="utf-8") as f:
                text = f.read()
            self.assertIn(step, text, name)
            self.assertNotIn("chmod 600 /etc/sentinel/config.yaml", text, name)
            self.assertNotIn("cp /opt/sentinel-commander/config.yaml.example", text, name)


if __name__ == "__main__":
    unittest.main()
