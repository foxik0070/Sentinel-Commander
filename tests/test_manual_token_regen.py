"""A token replaced by a person must stop working at once: after an automatic rotation the previous token
stays valid for a while, and whoever reports with it is handed the current one."""
import base64
import os
import sys
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import config, state  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402


class TestManualTokenReplacement(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._orig_db = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig_db
        os.unlink(cls._tmp)

    def _post(self, url):
        auth = base64.b64encode(f'{config.WEB_USER}:{config.WEB_PASS}'.encode()).decode()
        r = self.app.test_client().post(url, headers={'Authorization': 'Basic ' + auth})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return r.get_json()

    def _rotated(self, host, category=None):
        state.register_new_agent(host, 'first', category=category)
        state.rotate_agent_token(host, 'second')
        self.assertEqual(state.agent_token_candidates(host), ['second', 'first'])

    def test_regenerate(self):
        self._rotated('node-a')
        new = self._post('/api/agents/node-a/regenerate-token')['token']
        self.assertEqual(state.agent_token_candidates('node-a'), [new])

    def test_rotate_all(self):
        self._rotated('node-b')
        rotated = {r['hostname']: r['token'] for r in self._post('/api/agents/rotate_all_tokens')['rotated']}
        self.assertEqual(state.agent_token_candidates('node-b'), [rotated['node-b']])

    def test_revoke_alert_and_hw(self):
        for host, url, category in (('sentinel-alert-t', '/api/sentinel-alert/sentinel-alert-t/revoke-token', None),
                                    ('sentinel-hw-t', '/api/sentinel-hw/sentinel-hw-t/revoke-token', 'hw')):
            self._rotated(host, category)
            new = self._post(url)['token']
            self.assertEqual(state.agent_token_candidates(host), [new])

    def test_registering_again(self):
        self._rotated('node-c')
        state.register_new_agent('node-c', 'third')
        self.assertEqual(state.agent_token_candidates('node-c'), ['third'])


if __name__ == '__main__':
    unittest.main()
