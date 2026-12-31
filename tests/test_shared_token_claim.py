"""The shared registration token must not claim an approved record, even one that never used its own token."""
import json
import os
import sys
import unittest
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import agent_protocol, agent_signing, config, state  # noqa: E402
from sentinel.routes import overwatch as ow_routes  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

PATH = "/api/v1/agent/ingest"
SHARED = "shared-" + "c" * 40
OWN = "own-" + "d" * 40


class TestApprovedRecordCannotBeClaimed(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.app.register_blueprint(ow_routes.create_blueprint(None))
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        os.unlink(cls._tmp)

    def setUp(self):
        agent_protocol.reset()
        for p in (patch.object(config, "AUTO_REGISTER_TOKEN", SHARED),
                  patch("sentinel.utils.security.check_rate_limit", return_value=True),
                  patch("threading.Thread")):
            p.start()
            self.addCleanup(p.stop)

    def _post(self, host, bearer=None, sign_with=None, path=PATH, payload=None, header="Authorization"):
        body = json.dumps(payload or {"hostname": host, "events": []}).encode()
        headers = {"Content-Type": "application/json"}
        if bearer:
            headers[header] = "Bearer " + bearer if header == "Authorization" else bearer
        if sign_with:
            headers["X-Sentinel-Signature"] = agent_signing.sign(sign_with, "POST", path, body)
        return self.client.post(path, data=body, headers=headers)

    def _assert_untouched(self, host):
        self.assertEqual(state.agent_token_candidates(host), [OWN])
        self.assertEqual(self._post(host, bearer=OWN).status_code, 200)

    def test_bearer_shared_token_is_refused(self):
        state.register_new_agent("by-admin", OWN)
        r = self._post("by-admin", bearer=SHARED)
        self.assertEqual(r.status_code, 401)
        self.assertNotIn("issued_token", r.get_json())
        self._assert_untouched("by-admin")

    def test_signature_with_shared_token_is_refused(self):
        state.register_new_agent("by-admin-sig", OWN)
        r = self._post("by-admin-sig", sign_with=SHARED)
        self.assertEqual(r.status_code, 401)
        self._assert_untouched("by-admin-sig")

    def test_overwatch_endpoint_refuses_it_for_an_approved_reporter(self):
        state.register_new_agent("reporter-by-admin", OWN, category="overwatch")
        r = self._post("reporter-by-admin", bearer=SHARED, header="X-Overwatch-Token", path="/api/overwatch/ingest",
                       payload={"host": "reporter-by-admin", "nalezy": []})
        self.assertEqual(r.status_code, 401)
        self.assertEqual(state.agent_token_candidates("reporter-by-admin"), [OWN])

    def test_pending_machine_that_lost_the_answer_still_gets_a_token(self):
        first = self._post("lost-answer", bearer=SHARED).get_json()["issued_token"]
        r = self._post("lost-answer", sign_with=SHARED)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        second = r.get_json()["issued_token"]
        self.assertNotEqual(first, second)
        self.assertFalse(state.is_agent_approved("lost-answer"))

    def test_deleting_the_record_lets_a_reinstall_register_again(self):
        state.register_new_agent("reinstalled", OWN)
        self.assertEqual(self._post("reinstalled", bearer=SHARED).status_code, 401)
        state.delete_agent("reinstalled")
        r = self._post("reinstalled", bearer=SHARED)
        self.assertEqual(r.get_json().get("status"), "pending_approval")
        self.assertTrue(r.get_json().get("issued_token"))


if __name__ == "__main__":
    unittest.main()
