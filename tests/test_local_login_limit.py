"""Password guessing by a local account of the server.

Loopback is exempt from bans and is where the reverse proxy connects from, so such an account could try
passwords without limit (and name any address in X-Forwarded-For). Its failures are counted against its
user ID instead, which leaves the proxy and everyone behind it untouched.
"""
import base64
import http.client
import json
import os
import socket
import sys
import threading
import time
import unittest
from unittest import mock

from werkzeug.serving import make_server

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import auth, config, state, utils  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

PROXY, LOCAL_USER = 40001, 40002        # client ports of the two kinds of loopback connection
UIDS = {PROXY: 33, LOCAL_USER: 1001}


class TestLocalLoginLimit(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._orig_db = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.socketio = cls.app.sentinel_service.socketio

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig_db
        os.unlink(cls._tmp)

    def setUp(self):
        utils.security.banned_ips.clear()
        utils.security.login_attempts.clear()
        self.uids = dict(UIDS)
        p = mock.patch.object(auth, '_loopback_peer_uid', lambda addr, port: self.uids.get(port))
        p.start()
        self.addCleanup(p.stop)

    tearDown = setUp

    def _login(self, port, password, xff=None):
        return self.app.test_client().post(
            '/login', data={'username': config.WEB_USER, 'password': password},
            environ_overrides={'REMOTE_ADDR': '127.0.0.1', 'REMOTE_PORT': port},
            headers={'X-Forwarded-For': xff} if xff else {})

    def _guess(self, port, n=8, xff=None):
        for i in range(n):
            self._login(port, f'wrong{i}', xff)

    def test_local_user_is_blocked_even_with_the_right_password(self):
        self._guess(LOCAL_USER)
        self.assertEqual(self._login(LOCAL_USER, config.WEB_PASS).status_code, 429)

    def test_forged_forwarding_header_does_not_help(self):
        for i in range(8):
            self._login(LOCAL_USER, 'wrong', f'198.51.100.{i}')
        self.assertEqual(self._login(LOCAL_USER, config.WEB_PASS, '203.0.113.9').status_code, 429)

    def test_local_user_cannot_get_somebody_elses_address_banned(self):
        self._guess(LOCAL_USER, xff='203.0.113.5')
        self.assertFalse(utils.security.is_ip_banned('203.0.113.5'))

    def test_users_behind_the_proxy_are_not_locked_out(self):
        self._guess(LOCAL_USER)
        self.assertEqual(self._login(PROXY, config.WEB_PASS, '203.0.113.5').status_code, 302)

    def test_address_behind_the_proxy_is_still_banned(self):
        self._guess(PROXY, xff='203.0.113.7')
        self.assertEqual(self._login(PROXY, config.WEB_PASS, '203.0.113.7').status_code, 429)
        self.assertEqual(self._login(PROXY, config.WEB_PASS, '203.0.113.8').status_code, 302)

    def test_whitelist_entry_exempts_a_local_proxy(self):
        with mock.patch.dict(config.SECURITY, {'whitelist': ['127.0.0.1', 'local-uid:1001']}):
            self._guess(LOCAL_USER, xff='203.0.113.5')
            self.assertEqual(self._login(LOCAL_USER, config.WEB_PASS, '203.0.113.6').status_code, 302)

    def _basic(self, password):
        return {'Authorization': 'Basic ' + base64.b64encode(f'{config.WEB_USER}:{password}'.encode()).decode()}

    def test_basic_auth_is_limited_too(self):
        env = {'REMOTE_ADDR': '127.0.0.1', 'REMOTE_PORT': LOCAL_USER}
        c = self.app.test_client()
        for i in range(8):
            c.get('/api/status_check', headers=self._basic(f'wrong{i}'), environ_overrides=env)
        r = c.get('/api/status_check', headers=self._basic(config.WEB_PASS), environ_overrides=env)
        self.assertEqual(r.status_code, 403)

    def test_socket_basic_auth_is_limited_too(self):
        with mock.patch.object(auth, 'local_account_key', lambda: 'local-uid:1001'):
            for i in range(8):
                self.socketio.test_client(self.app, headers=self._basic(f'wrong{i}'))
            self.assertFalse(self.socketio.test_client(self.app, headers=self._basic(config.WEB_PASS)).is_connected())

    def test_totp_step_is_limited_too(self):
        c = self.app.test_client()
        env = {'REMOTE_ADDR': '127.0.0.1', 'REMOTE_PORT': LOCAL_USER}
        with mock.patch.object(state, 'totp_get', lambda u: {'enabled': True}), \
                mock.patch.object(state, 'totp_verify', lambda u, code: code == '123456'):
            c.post('/login', data={'username': config.WEB_USER, 'password': config.WEB_PASS}, environ_overrides=env)
            for _ in range(8):
                c.post('/login/totp', data={'totp_code': '000000'}, environ_overrides=env)
            c.post('/login/totp', data={'totp_code': '123456'}, environ_overrides=env)
        with c.session_transaction() as s:
            self.assertNotIn('user', s)

    def test_only_accounts_of_people_and_nobody_get_a_key(self):
        for uid, expected in ((0, None), (33, None), (999, None), (61200, None), (None, None),
                              (-1, 'local-uid:unknown'),
                              (1000, 'local-uid:1000'), (65534, 'local-uid:65534')):
            self.uids[LOCAL_USER] = uid
            with self.app.test_request_context(environ_base={'REMOTE_ADDR': '127.0.0.1', 'REMOTE_PORT': LOCAL_USER}):
                self.assertEqual(auth.local_account_key(), expected, uid)
        with self.app.test_request_context(environ_base={'REMOTE_ADDR': '192.0.2.1', 'REMOTE_PORT': LOCAL_USER}):
            self.assertIsNone(auth.local_account_key())


@unittest.skipUnless(os.path.exists('/proc/net/tcp'), 'Linux only')
class TestRealServer(unittest.TestCase):
    """Real sockets and the real lookup; only our own user ID is presented as a login account."""

    @classmethod
    def setUpClass(cls):
        cls._orig_db, cls._orig_port = state.DB_FILE, config.WEB_PORT
        cls.app, cls._tmp = _create_test_app()
        auth.identify_local_callers(cls.app)        # as ChatService does
        cls.server = make_server('127.0.0.1', 0, cls.app, threaded=True)
        config.WEB_PORT = cls.server.server_port
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        state.DB_FILE, config.WEB_PORT = cls._orig_db, cls._orig_port
        os.unlink(cls._tmp)

    def setUp(self):
        utils.security.banned_ips.clear()
        utils.security.login_attempts.clear()
        real = auth._loopback_peer_uid

        def _as_person(addr, port):
            uid = real(addr, port)
            return 1001 if uid == os.getuid() else uid
        p = mock.patch.object(auth, '_loopback_peer_uid', _as_person)
        p.start()
        self.addCleanup(p.stop)

    tearDown = setUp

    def _request(self, method, path, body=None, password=None):
        """One request on its own connection, closed afterwards."""
        headers = {}
        if password is not None:
            cred = base64.b64encode(f'{config.WEB_USER}:{password}'.encode()).decode()
            headers['Authorization'] = 'Basic ' + cred
        if body:
            headers['Content-Type'] = 'text/plain;charset=UTF-8'
        c = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=20)
        try:
            c.request(method, path, body, headers)
            r = c.getresponse()
            return r.status, r.read().decode()
        finally:
            c.close()

    def _socket_connect(self, password):
        """Polling: the password goes with the handshake, the connect packet over another connection."""
        base = '/socket.io/?EIO=4&transport=polling'
        hello = self._request('GET', base, password=password)[1]
        sid = json.loads(hello[1:])['sid']
        time.sleep(0.05)                                # the handshake connection is gone by now
        self._request('POST', f'{base}&sid={sid}', b'40')
        return self._request('GET', f'{base}&sid={sid}')[1]

    def test_socketio_polling_is_counted_and_blocked(self):
        self.assertTrue(self._socket_connect(config.WEB_PASS).startswith('40'))
        for i in range(8):
            self._socket_connect(f'wrong{i}')
        self.assertIn('local-uid:1001', utils.security.banned_ips)
        self.assertNotIn('127.0.0.1', utils.security.login_attempts)
        self.assertFalse(self._socket_connect(config.WEB_PASS).startswith('40'))

    def test_rest_basic_is_counted_and_blocked(self):
        for i in range(8):
            self._request('GET', '/api/status_check', password=f'wrong{i}')
        self.assertEqual(self._request('GET', '/api/status_check', password=config.WEB_PASS)[0], 403)


@unittest.skipUnless(os.path.exists('/proc/net/tcp'), 'Linux only')
class TestLoopbackPeerUid(unittest.TestCase):

    def _check(self, family, host, connect_to=None):
        with socket.socket(family) as srv:
            srv.bind((host, 0))
            srv.listen(1)
            port = srv.getsockname()[1]
            with socket.socket(socket.AF_INET if connect_to else family) as cli:
                cli.connect((connect_to or host, port))
                conn, peer = srv.accept()
                with conn, mock.patch.object(config, 'WEB_PORT', port):
                    self.assertEqual(auth._loopback_peer_uid(peer[0], peer[1]), os.getuid())
                    self.assertEqual(auth._loopback_peer_uid(peer[0], 1), -1)
                    self.assertIsNone(auth._loopback_peer_uid(peer[0], 0))

    def test_ipv4(self):
        self._check(socket.AF_INET, '127.0.0.1')

    def test_ipv6(self):
        self._check(socket.AF_INET6, '::1')

    def test_ipv4_client_of_a_dual_stack_server(self):
        self._check(socket.AF_INET6, '::', connect_to='127.0.0.1')


if __name__ == '__main__':
    unittest.main()
