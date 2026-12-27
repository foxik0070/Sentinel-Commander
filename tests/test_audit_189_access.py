"""Sign-in, sessions, live connections and the configuration behind them: signing key, second factor, bans, role taken
away, private rooms, {SECRET:} values and a broken config.yaml after a reload."""
import base64
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import auth, config, install_check, selfcheck, socket_scope, state, user_notify, utils  # noqa: E402
from tests.test_audit_server2 import H, Base  # noqa: E402

EXAMPLE = next(ln.split("secret_key:", 1)[1].strip() for ln in open(os.path.join(_ROOT, "config.yaml.example"))
               if "secret_key:" in ln)


SAMPLE_LOGIN = "-".join(("Correct", "horse", "9"))


class ConfigCase(unittest.TestCase):
    """Loads a config.yaml of its own and puts the running configuration back afterwards."""

    def setUp(self):
        before = {k: v for k, v in vars(config).items() if k.isupper()}
        security = dict(config.SECURITY)
        tmp = tempfile.TemporaryDirectory()

        def back():
            vars(config).update(before)
            config.SECURITY.clear()
            config.SECURITY.update(security)
            tmp.cleanup()
        self.addCleanup(back)
        self.path = Path(tmp.name) / "config.yaml"
        config.CONFIG_PATH = self.path

    def load(self, text):
        self.path.write_text(text)
        return config.load_config()


class TestSigningKey(ConfigCase):
    def test_the_example_and_a_short_key_are_replaced(self):
        for bad in (EXAMPLE, "CHANGE_ME", "abc123", "123456"):
            self.assertEqual(self.load(f"web: {{password: a-real-one-1234, secret_key: '{bad}'}}\n"), "")
            self.assertNotEqual(config.SECRET_KEY, bad)
            self.assertGreaterEqual(len(config.SECRET_KEY), 32)
            self.assertEqual(config.REFUSED_SECRET_KEY, bad)
            self.assertIn("weak_secret_key", install_check.check())
            self.assertTrue(any("secret_key" in w["message"] and w["level"] == "critical" for w in config.VALIDATION_WARNINGS))
        first = config.SECRET_KEY
        self.load("web: {password: a-real-one-1234, secret_key: CHANGE_ME}\n")
        self.assertEqual(config.SECRET_KEY, first)                     # the generated one is kept

    def test_an_own_key_is_used(self):
        for good in ("k" * 64, "sixteen-chars-ok"):
            self.load(f"web: {{password: a-real-one-1234, secret_key: '{good}'}}\n")
            self.assertEqual((config.SECRET_KEY, config.REFUSED_SECRET_KEY), (good, ""))
            self.assertNotIn("weak_secret_key", install_check.check())

    def test_what_the_refused_key_encrypted_stays_readable(self):
        with mock.patch.object(config, "SECRET_KEY", EXAMPLE):
            stored = user_notify._encrypt("webhook-token")
        self.load(f"web: {{password: a-real-one-1234, secret_key: '{EXAMPLE}'}}\n")
        self.assertEqual(user_notify._decrypt(stored), "webhook-token")


class TestReload(ConfigCase):
    def test_a_secret_from_the_environment_survives_a_reload(self):
        text = "web: {password: '{SECRET:AUDIT189_PW}'}\nldap: {bind_password: '{SECRET:AUDIT189_LDAP}'}\n"
        with mock.patch.dict(os.environ, {"AUDIT189_PW": "from-the-environment", "AUDIT189_LDAP": "ldap-pw"}):
            self.load(text)
            self.assertNotIn("AUDIT189_PW", os.environ)
            self.load(text)
        self.assertEqual((config.WEB_PASS, config.LDAP_BIND_PASSWORD), ("from-the-environment", "ldap-pw"))

    def test_a_broken_file_changes_nothing_and_is_reported(self):
        self.load("instance_name: one\nweb: {password: a-real-one-1234}\nsecurity: {login_max_attempts: 7}\n")
        for bad in ("instance_name: [", "instance_name: two\nsecurity: {login_max_attempts: 9}\nldap: nonsense\n"):
            error = self.load(bad)
            self.assertTrue(error, bad)
            self.assertEqual(config.INSTANCE_NAME, "one")
            self.assertEqual(config.SECURITY["login_max_attempts"], 7)
            self.assertIn("config_not_loaded", selfcheck.check())
            self.assertTrue(any("NOT loaded" in w["message"] for w in config.VALIDATION_WARNINGS))
        self.assertEqual(self.load("instance_name: three\nweb: {password: a-real-one-1234}\n"), "")
        self.assertEqual(config.INSTANCE_NAME, "three")
        self.assertNotIn("config_not_loaded", selfcheck.check())


class Web(Base):
    def setUp(self):
        super().setUp()
        utils.security.banned_ips.clear()
        utils.security.login_attempts.clear()
        getattr(utils.security, '_code_failures', {}).clear()
        for p in (mock.patch.object(utils.security, "_get_whitelist", return_value=[]),
                  mock.patch.object(utils.security, "_get_max_login", return_value=5)):
            p.start()
            self.addCleanup(p.stop)

    def account(self, name, role="superadmin", password=SAMPLE_LOGIN):
        from sentinel import local_users
        if local_users.is_enabled(name) is None:
            local_users.create(name, password, role, "tester")
        return password

    def second_factor(self, name):
        import pyotp
        secret = state.totp_setup(name)
        then = time.time() - 300                                 # the code used up for enabling is an old one
        with mock.patch("sentinel.state_issues_admin.time.time", return_value=then):
            self.assertTrue(state.totp_enable(name, pyotp.TOTP(secret).at(int(then))))
        self.addCleanup(state.totp_disable, name)
        return pyotp.TOTP(secret)

    def pending(self, name, ip="192.0.2.10", role="superadmin", src="local"):
        c = self.app.test_client()
        c.environ_base["REMOTE_ADDR"] = ip
        with c.session_transaction() as s:
            s["_totp_pending_user"] = {"user": name, "role": role, "src": src, "since": time.time()}
        return c


class TestSecondFactor(Web):
    def test_an_account_without_it_cannot_finish_this_way(self):
        self.account("plain1")
        c = self.pending("plain1")
        r = c.post("/login/totp", data={"totp_code": "000000"})
        self.assertTrue(r.headers["Location"].endswith("/login"))
        self.assertEqual(c.get("/api/2fa/status", headers=H).status_code, 302)

    def test_the_role_is_the_one_of_the_account(self):
        self.account("low1", "viewer")
        totp = self.second_factor("low1")
        c = self.pending("low1", role="superadmin")
        c.post("/login/totp", data={"totp_code": totp.now()})
        with c.session_transaction() as s:
            self.assertEqual((s["user"], s["role"]), ("low1", "viewer"))

    def test_wrong_codes_are_counted_per_account(self):
        self.account("many1")
        totp = self.second_factor("many1")
        for i in range(utils.security.CODE_ATTEMPTS):
            r = self.pending("many1", "198.51.100.%d" % (i + 1)).post("/login/totp", data={"totp_code": "000000"})
            self.assertEqual(r.status_code, 200)
        r = self.pending("many1", "198.51.100.200").post("/login/totp", data={"totp_code": totp.now()})
        self.assertEqual(r.status_code, 429)
        # the person's own address, where they are signed in, still works
        state.session_register("known-1", "many1", "superadmin", "192.0.2.77", "ua")
        r = self.pending("many1", "192.0.2.77").post("/login/totp", data={"totp_code": totp.now()})
        self.assertEqual(r.status_code, 302)

    def test_parallel_codes_do_not_pass_the_limit(self):
        self.account("race1")
        self.second_factor("race1")
        clients = [self.pending("race1") for _ in range(20)]
        seen, real = [], state.totp_verify

        def slow(*a):
            seen.append(1)
            time.sleep(0.02)
            return real(*a)
        with mock.patch.object(state, "totp_verify", slow):
            ts = [threading.Thread(target=c.post, args=("/login/totp",), kwargs={"data": {"totp_code": "000000"}})
                  for c in clients]
            [t.start() for t in ts]
            [t.join() for t in ts]
        self.assertEqual(len(seen), 5)

    def test_the_code_that_enabled_it_is_used_up(self):
        import pyotp
        self.account("once1")
        secret = state.totp_setup("once1")
        self.addCleanup(state.totp_disable, "once1")
        code = pyotp.TOTP(secret).now()
        self.assertTrue(state.totp_enable("once1", code))
        self.assertFalse(state.totp_verify("once1", code))


class TestBan(Web):
    def test_a_ban_does_not_reach_the_signed_in(self):
        c = self.client("tester", "admin")
        utils.security.banned_ips["198.51.100.5"] = time.time() + 300
        c.environ_base["REMOTE_ADDR"] = "198.51.100.5"
        self.assertEqual(c.get("/api/2fa/status", headers=H).status_code, 200)
        key = state.create_api_key("ban-key", "read", None, "tester")
        anon = self.app.test_client()
        anon.environ_base["REMOTE_ADDR"] = "198.51.100.5"
        self.assertEqual(anon.get("/api/2fa/status", headers={**H, "X-API-Key": key}).status_code, 200)
        self.assertEqual(anon.get("/api/2fa/status", headers=H).status_code, 403)
        basic = {"Authorization": "Basic " + base64.b64encode(b"x:y").decode()}
        self.assertEqual(anon.get("/api/2fa/status", headers={**H, **basic}).status_code, 403)

    def test_a_form_of_another_site_is_not_an_attempt(self):
        c = self.app.test_client()
        c.environ_base["REMOTE_ADDR"] = "198.51.100.6"
        for _ in range(6):
            r = c.post("/login", data={"username": "x", "password": "y"}, headers={"Sec-Fetch-Site": "cross-site"})
            self.assertEqual(r.status_code, 403)
        self.assertFalse(utils.security.is_ip_banned("198.51.100.6"))
        r = c.post("/login", data={"username": "x", "password": "y"}, headers={"Sec-Fetch-Site": "same-origin"})
        self.assertEqual(r.status_code, 200)

    def test_a_local_proxy_seen_as_a_mapped_address(self):
        with self.app.test_request_context("/", environ_base={"REMOTE_ADDR": "::ffff:127.0.0.1"},
                                           headers={"X-Forwarded-For": "203.0.113.61"}):
            self.assertEqual(auth.get_real_ip(), "203.0.113.61")
        with self.app.test_request_context("/", environ_base={"REMOTE_ADDR": "::ffff:203.0.113.62"}):
            self.assertEqual(auth.get_real_ip(), "203.0.113.62")

    def test_other_letters_in_a_key_are_a_wrong_key(self):
        c = self.app.test_client()
        with mock.patch.object(config, "CLIENT_API_KEY", "k" * 40):
            r = c.get("/api/2fa/status", headers={**H, "X-API-Key": "kl\u00ed\u010d".encode().decode("latin-1")})
        self.assertEqual(r.status_code, 302)                     # to the sign-in page, not an error
        c = self.client("tester", "admin")
        r = c.post("/api/user/theme", json={}, headers={**H, "X-CSRF-Token": "\u00e9"})
        self.assertEqual(r.status_code, 403)


class TestLdapName(unittest.TestCase):
    def test_compatibility_characters(self):
        self.assertEqual(auth.ldap_name("\u212aarl"), "Karl")

    def test_the_directory_must_know_the_person_under_that_name(self):
        ok = auth._directory_agrees
        self.assertTrue(ok("jan", ["jan"]) and ok("JAN", ["jan"]) and ok("jan", []) and ok("b", ["a", "B"]))
        self.assertTrue(ok("jan", [b"jan"]))
        self.assertFalse(ok("j\u00e1n", ["jan"]) or ok("J\u00c1N", ["j\u00e1n"]))


class TestRoleTakenAway(Web):
    def test_an_old_cookie_does_not_bring_the_role_back(self):
        c = self.client("downgraded", "admin")
        old = c.get_cookie("session").value
        with mock.patch.object(auth, "_role_for_user", return_value="viewer"):
            self.assertEqual(c.get("/api/2fa/status", headers=H).status_code, 200)
            replay = self.app.test_client()
            for _ in range(2):
                replay.set_cookie("session", old)
                self.assertEqual(replay.get("/api/config/view", headers=H).status_code, 403)


class TestLiveConnections(Web):
    def sock(self, **kw):
        return self.service.socketio.test_client(self.app, **kw)

    def basic(self, name, password):
        return self.sock(headers={"Authorization": "Basic " + base64.b64encode(f"{name}:{password}".encode()).decode()})

    def test_a_disabled_account_loses_its_connection(self):
        from sentinel import local_users
        s = self.basic("sock1", self.account("sock1", "admin"))
        self.assertTrue(s.is_connected())
        socket_scope.sweep(self.service.socketio)
        self.assertTrue(s.is_connected())
        local_users.set_enabled("sock1", False)
        socket_scope.sweep(self.service.socketio)
        self.assertFalse(s.is_connected())

    def test_a_session_past_its_limit_loses_it_too(self):
        c = self.client("tester", "admin")
        s = self.sock(flask_test_client=c)
        self.assertTrue(s.is_connected())
        with mock.patch.dict(config.SECURITY, {"session_max_hours": -1}):
            socket_scope.sweep(self.service.socketio)
        self.assertFalse(s.is_connected())

    def test_a_connection_that_never_signs_in(self):
        eio = mock.MagicMock(sockets={"e1": 1, "e2": 1})
        server = mock.MagicMock(eio=eio)
        server.manager.sid_from_eio_sid.side_effect = lambda e, ns: "sid" if e == "e2" else None
        sio = mock.MagicMock(server=server)
        socket_scope.sweep(sio, now=1000)
        eio.disconnect.assert_not_called()
        socket_scope.sweep(sio, now=1000 + socket_scope.SIGN_IN_SECONDS)
        eio.disconnect.assert_called_once_with("e1")

    def test_a_role_may_be_bound_to_addresses(self):
        with mock.patch.object(config, "IP_WHITELIST", {"admin": ["198.51.100.0/24"]}, create=True):
            self.assertFalse(self.basic("sock2", self.account("sock2", "admin")).is_connected())

    def test_a_private_message_reaches_only_its_person(self):
        now = time.time()
        others = mock.patch.dict(auth.global_active_clients, clear=True)          # what other tests left there
        others.start()
        self.addCleanup(others.stop)
        with auth.global_active_clients_lock:
            auth.global_active_clients["dev-victim"] = {"user": "victim (Mobil)", "ip": "192.0.2.4", "device_id": "dev-victim",
                                                        "connected_since": now, "last_seen": now}
        spy = self.client("spy", "viewer")
        spy.get("/api/2fa/status", headers={**H, "X-Device-ID": "dev-victim"})
        self.assertEqual(auth.global_active_clients["dev-victim"]["user"], "victim (Mobil)")
        self.service.metrics["start_timestamp"] = now
        with mock.patch.object(self.service, "get_detailed_metrics", return_value={}, create=True):
            ids = [x["device_id"] for x in spy.get("/api/metrics", headers=H).get_json()["system"]["active_clients"]]
        self.assertNotIn("dev-victim", ids)
        s = self.sock(flask_test_client=spy)
        with mock.patch.dict(auth.global_active_clients, clear=True):
            s.emit("join_private", {"room_id": "dev-victim"})                     # before the device was seen
        boss = self.sock(headers={"X-API-Key": state.create_api_key("boss-key", "write", None, "tester")})
        boss.emit("send_private_msg", {"target": "dev-victim", "message": "hello", "sender": "somebody"})
        self.assertEqual([m for m in s.get_received() if m["name"] == "receive_private_msg"], [])
        victim = self.sock(flask_test_client=self.client("victim", "viewer"))
        victim.emit("join_private", {"room_id": "dev-victim"})
        boss.emit("send_private_msg", {"target": "dev-victim", "message": "hello", "sender": "somebody"})
        got = [m for m in victim.get_received() if m["name"] == "receive_private_msg"]
        self.assertEqual(got[0]["args"][0]["sender"], "apikey:boss-key")
        boss.emit("send_private_msg", {"target": "auth", "message": "to all"})
        self.assertEqual([m for m in victim.get_received() if m["name"] == "receive_private_msg"], [])


if __name__ == "__main__":
    unittest.main()
