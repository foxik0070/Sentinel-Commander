"""The matrix of rights: every registered route has its least role (route_matrix.txt) and its permission and machine class
(scope_policy.RULES, tests/test_scope_policy.py). A new route fails here until both are decided; what the matrix says is
refused is asked for real."""
import base64
import os
import re
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import config, local_users, scope_policy, state, utils  # noqa: E402
from tests.test_scope_policy import _full_app  # noqa: E402

LEVELS = ("public", "token", "user", "admin", "superadmin")
PASSWORD = "Test-secret-key-42"
MATRIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "route_matrix.txt")


def matrix():
    out = {}
    with open(MATRIX, encoding="utf-8") as f:
        for line in f:
            if line.strip() and not line.startswith("#"):
                level, method, rule = line.split()
                out[(method, rule)] = level
    return out


def _path(rule):
    return re.sub(r"<(?:([a-z]+):)?([a-z_0-9]+)>",
                  lambda m: "1" if m.group(1) == "int" else "eHx4" if m.group(2) == "key_b64" else "x", rule)


class TestRouteMatrix(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _full_app()
        cls.client = cls.app.test_client()
        local_users.create("probe-admin", PASSWORD, "admin", "test")
        cls.routes = sorted((m, r.rule) for r in cls.app.url_map.iter_rules() if not r.rule.startswith("/static")
                            for m in r.methods - {"HEAD", "OPTIONS"})

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        os.unlink(cls._tmp)

    def setUp(self):
        # a route that lost its check must not reach this machine or the network while it is being asked
        blocked = RuntimeError("blocked in the test of the rights")
        patches = [mock.patch(t, side_effect=blocked) for t in (
            "subprocess.Popen", "os.system", "os.execv", "os.kill", "os._exit",
            "requests.sessions.Session.request", "urllib.request.urlopen", "socket.create_connection")]
        patches += [mock.patch.object(config, "WEB_VIEWER_USER", "viewer"),
                    mock.patch.object(config, "WEB_VIEWER_PASS", PASSWORD),
                    mock.patch.object(utils.security, "is_ip_banned", return_value=False)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def test_every_route_has_a_role_and_a_scope(self):
        listed = matrix()
        self.assertEqual([r for r in self.routes if r not in listed], [], "new routes: add them to tests/route_matrix.txt")
        self.assertEqual([r for r in listed if r not in self.routes], [], "routes that no longer exist")
        self.assertEqual(sorted({v for v in listed.values() if v not in LEVELS}), [])
        self.assertEqual([r for r in self.routes if scope_policy.classify(r[1], r[0]) is None], [])

    def _refused(self, user, levels, codes):
        headers = {"Authorization": "Basic " + base64.b64encode(f"{user}:{PASSWORD}".encode()).decode()} if user else {}
        listed, wrong = matrix(), []
        for method, rule in self.routes:
            if listed.get((method, rule)) not in levels:
                continue
            r = self.client.open(_path(rule), method=method, headers=headers,
                                 **({} if method == "GET" else {"json": {}}))
            if r.status_code not in codes:
                wrong.append("%s %s -> %d" % (method, rule, r.status_code))
            r.close()
        self.assertEqual(wrong, [])

    def test_without_a_login(self):
        self._refused(None, ("token", "user", "admin", "superadmin"), (302, 401, 403))

    def test_a_viewer(self):
        self._refused("viewer", ("admin", "superadmin"), (403,))

    def test_an_administrator(self):
        self._refused("probe-admin", ("superadmin",), (403,))


if __name__ == "__main__":
    unittest.main()
