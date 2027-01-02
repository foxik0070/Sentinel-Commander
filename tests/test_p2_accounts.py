"""S-068..S-073: sign-in from somewhere new, forgotten keys and accounts, the password again before what cannot be
taken back, keys limited to networks, a webhook token per source."""
import os
import sys
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from flask import Flask, g, session

from sentinel import auth, config, local_users, new_sign_in, selfcheck, state
from sentinel.routes import integrations


def _iso(days):
    return (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()


def _app():
    app = Flask(__name__)
    app.secret_key = "t"
    return app


class TestNewSignIn(unittest.TestCase):
    def test_only_what_was_not_seen_before(self):
        agent = "Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0"
        self.assertEqual(new_sign_in.unseen("p2-user", "192.0.2.1", agent), [])         # nothing to compare with
        self.assertEqual(new_sign_in.unseen("p2-user", "192.0.2.1", agent.replace("130.0", "131.0")), [])
        self.assertEqual(new_sign_in.unseen("p2-user", "198.51.100.7", agent), ["address"])
        self.assertEqual(new_sign_in.unseen("p2-user", "198.51.100.7", "curl/8.1"), ["device"])

    def test_a_new_place_is_recorded(self):
        said = []
        new_sign_in.note("p2-other", "192.0.2.1", "a", lambda *a, **k: said.append(a))
        with mock.patch.object(new_sign_in.background, "submit") as submit:
            new_sign_in.note("p2-other", "192.0.2.2", "a", lambda *a, **k: said.append(a))
        self.assertEqual([s[0] for s in said], ["auth_new_place"])
        self.assertTrue(submit.called)


class TestForgotten(unittest.TestCase):
    def _keys(self, *keys):
        rows = [{"name": n, "expires_at": e, "last_used": u, "created_at": c} for n, e, u, c in keys]
        return mock.patch.object(state, "list_api_keys", return_value=rows)

    def test_keys(self):
        with self._keys(("endless", None, _iso(0), _iso(-200)), ("unused", _iso(100), None, _iso(-100)),
                        ("soon", _iso(5), _iso(0), _iso(-1)), ("mobile-x", None, None, _iso(-400)),
                        ("long-gone", _iso(-100), None, _iso(-400))):
            self.assertEqual(selfcheck._api_keys_old(),
                             ("low", "API keys without an expiry: endless; not used for 90 days: unused"))
            sev, text = selfcheck._api_key_ending()
        self.assertEqual(sev, "medium")
        self.assertIn("1 API key(s) end or ended within 14 days: soon (", text)

    def test_accounts(self):
        users = [{"username": "old", "enabled": True, "last_login": _iso(-91), "created_at": _iso(-300)},
                 {"username": "never", "enabled": True, "last_login": None, "created_at": _iso(-91)},
                 {"username": "off", "enabled": False, "last_login": None, "created_at": _iso(-300)},
                 {"username": "new", "enabled": True, "last_login": None, "created_at": _iso(-2)}]
        with mock.patch.object(local_users, "list_users", return_value=users):
            self.assertEqual(selfcheck._accounts_idle(),
                             ("low", "2 local account(s) without a sign-in for 90 days: old, never"))


class TestFreshSession(unittest.TestCase):
    def _refused(self, headers=None, **values):
        with _app().test_request_context(headers=headers or {}):
            session.update(values)
            return auth.reauth_refusal()

    def test_only_an_old_session_is_asked(self):
        old = time.time() - 3600
        self.assertEqual(self._refused(user="a", _born=old)[1], 403)
        self.assertEqual(self._refused(user="a")[1], 403)
        self.assertIsNone(self._refused(user="a", _born=time.time()))
        self.assertIsNone(self._refused(user="a", _born=old, _reauth=time.time()))
        self.assertIsNone(self._refused())                                              # Basic, no session
        self.assertIsNone(self._refused({"X-API-Key": "k"}, user="a", _born=old))


class TestKeyNetworks(unittest.TestCase):
    def test_a_key_works_only_from_its_networks(self):
        raw = state.create_api_key("p2-net", "read", created_by="t", networks=["192.0.2.0/24"])
        self.assertTrue(state.verify_api_key(raw))                                      # no request, no address
        for address, works in (("192.0.2.9", True), ("198.51.100.9", False)):
            with _app().test_request_context(environ_base={"REMOTE_ADDR": address}):
                self.assertEqual(bool(state.verify_api_key(raw)), works, address)
        open_key = state.create_api_key("p2-any", "read", created_by="t")
        with _app().test_request_context(environ_base={"REMOTE_ADDR": "198.51.100.9"}):
            self.assertTrue(state.verify_api_key(open_key))


class TestWebhookTokens(unittest.TestCase):
    def _accepts(self, source, token):
        with _app().test_request_context(method="POST", headers={"Authorization": "Bearer " + token}, data=b"{}"):
            return integrations._verify_webhook_auth(source)

    def test_a_source_with_its_own_token_takes_no_other(self):
        with mock.patch.object(config, "INBOUND_WEBHOOK_TOKEN", "common~1"), \
                mock.patch.object(config, "INBOUND_WEBHOOK_TOKENS", {"grafana": "graf~1", "zabbix": ""}), \
                mock.patch.object(config, "INBOUND_WEBHOOK_REQUIRE_SIGNED", False):
            self.assertTrue(self._accepts("grafana", "graf~1"))
            self.assertFalse(self._accepts("grafana", "common~1"))
            self.assertTrue(self._accepts("alertmanager", "common~1"))
            self.assertFalse(self._accepts("alertmanager", "graf~1"))
            self.assertFalse(self._accepts("zabbix", "common~1"))


if __name__ == "__main__":
    unittest.main()
