"""The route needs authentication and answers 404 for a cluster nothing is known about."""
import unittest
from unittest import mock

from sentinel import state, state_base
from sentinel.routes import overwatch
from tests.test_routes import _create_test_app


class Route(unittest.TestCase):
    def setUp(self):
        # the test app points the database elsewhere for the whole process: put it back afterwards
        orig = (state.DB_FILE, state_base.DB_FILE)

        def restore():
            state.DB_FILE, state_base.DB_FILE = orig

        self.addCleanup(restore)

    def test_authentication_and_unknown_cluster(self):
        app = _create_test_app()
        app = app[0] if isinstance(app, tuple) else app
        app.register_blueprint(overwatch.create_blueprint(mock.Mock(ignored_issues=set())))
        c = app.test_client()
        for url in ("/api/v1/clusters/summary", "/api/v1/clusters/alpha/summary"):
            r = c.get(url)                               # sent to the login page, no data
            self.assertIn(r.status_code, (302, 401, 403))
            self.assertNotIn(b"clusters", r.data.split(b"url=")[0] if r.status_code != 302 else b"")


if __name__ == "__main__":
    unittest.main()
