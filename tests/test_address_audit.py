"""Address audit: nothing leaves the server on GET, a broken registry does not break the rest, only administrators."""
import os
import shutil
import subprocess
import sys
import unittest
from unittest import mock

os.environ.setdefault("SENTINEL_LOG_DIR", "/tmp")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sentinel import address_audit as aa  # noqa: E402

IP = "8.8.4.4"
RDAP = {"name": "EXAMPLE-NET", "startAddress": "8.8.4.0", "endAddress": "8.8.4.255", "country": "NL", "entities": [
    {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Org"], ["kind", {}, "text", "org"]]],
     "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@example.org"]]]}]}, "x"],
    "events": [{"eventAction": "registration", "eventDate": "2003-01-01T00:00:00Z"}]}


class TestOnline(unittest.TestCase):
    def setUp(self):
        aa._cache.clear()

    def test_answers_are_combined_and_remembered(self):
        def get(url):
            if "rdap" in url:
                return RDAP
            if "prefix-overview" in url:
                return {"data": {"resource": "8.8.4.0/24", "announced": True, "asns": [{"asn": 64500, "holder": "EXAMPLE"}]}}
            if "abuse" in url:
                return {"data": {"abuse_contacts": ["abuse@example.org"]}}
            return {"data": {"located_resources": [{"locations": [{"country": "NL", "city": "Town", "latitude": 1.5}]}]}}
        with mock.patch.object(aa, "_get", side_effect=get) as g, mock.patch.object(aa, "_alert", return_value=None):
            out = aa.online(IP)
            aa.online(IP)
        self.assertEqual(g.call_count, 4)
        self.assertEqual((out["registry"]["owner"], out["registry"]["abuse"]), ("Example Org", "abuse@example.org"))
        self.assertEqual(out["network"]["asns"], [{"asn": "64500", "holder": "EXAMPLE"}])
        self.assertEqual((out["geo"]["city"], out["reputation"]), ("Town", {}))

    def test_a_failing_registry_is_marked_and_not_remembered(self):
        with mock.patch.object(aa, "_get", side_effect=OSError("down")), mock.patch.object(aa, "_alert", return_value=None):
            out = aa.online(IP)
        self.assertEqual(out["registry"], {"error": "OSError"})
        self.assertEqual(aa._cache, {})

    def test_malformed_answers(self):
        for body in ({}, {"entities": [None, {"vcardArray": "x", "roles": ["abuse"]}], "events": "x"}):
            with mock.patch.object(aa, "_get", return_value=body), mock.patch.object(aa, "_alert", return_value=None):
                self.assertIn("registry", aa.online(IP))
            aa._cache.clear()

    def test_private_address_never_leaves(self):
        with mock.patch.object(aa, "_get", side_effect=AssertionError("sent out")):
            for ip in ("192.168.1.1", "10.0.0.1", "fe80::1", "127.0.0.1"):
                self.assertRaises(ValueError, aa.online, ip)

    def test_redirect_must_keep_tls(self):
        r = mock.MagicMock(is_redirect=True, headers={"location": "http://192.0.2.1/x"})
        r.__enter__.return_value = r
        with mock.patch.object(aa.requests, "get", return_value=r) as g:
            self.assertRaises(ValueError, aa._get, "https://rdap.org/ip/" + IP)
        self.assertEqual(g.call_count, 1)


class TestRoute(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from tests.test_routes import _create_test_app
        from sentinel.routes import aegis
        cls.app, cls.db = _create_test_app()
        if "aegis" not in cls.app.blueprints:
            cls.app.register_blueprint(aegis.create_blueprint(cls.app.sentinel_service))

    def call(self, method, role, ip=IP):
        from flask import g
        from sentinel.routes import aegis  # noqa: F401
        view = self.app.view_functions["aegis.aegis_address"].__wrapped__
        with self.app.test_request_context("/", method=method):
            g.user_role, g.username = role, "demo"
            r = view(ip)
            return self.app.make_response(r)

    def test_get_asks_nobody_outside(self):
        with mock.patch.object(aa, "_get", side_effect=AssertionError("sent out")):
            r = self.call("GET", "admin")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["ip"], IP)

    def test_roles_and_input(self):
        with mock.patch.object(aa, "online", return_value={}) as on:
            self.assertEqual(self.call("GET", "viewer").status_code, 403)
            self.assertEqual(self.call("POST", "operator").status_code, 403)
            self.assertEqual(self.call("GET", "admin", "8.8.4.4/../x").status_code, 400)
            self.assertEqual(self.call("POST", "admin", "10.0.0.1").status_code, 400)
            on.assert_not_called()
            self.assertEqual(self.call("POST", "admin").status_code, 200)

    def test_findings_match_the_whole_address(self):
        texts = ["from 8.8.4.4: x", "from 8.8.4.40", "from 18.8.4.4", "8.8.4.4", "8.8.4.4.5", "end 8.8.4.4."]
        with mock.patch.object(aa.state, "get_active_issues", return_value=[{"last_line": t} for t in texts]):
            found = [f["text"] for f in aa._findings(IP)]
        self.assertEqual(found, ["from 8.8.4.4: x", "8.8.4.4", "end 8.8.4.4."])


@unittest.skipUnless(shutil.which("node"), "needs node")
class TestExport(unittest.TestCase):
    def test_csv_quoting_and_formulas(self):
        here = os.path.dirname(os.path.abspath(__file__))
        r = subprocess.run(["node", os.path.join(here, "blacklist_export.js"),
                            os.path.join(here, "..", "sentinel", "static", "script-aegis.js")],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.stdout.strip(), "OK", r.stderr)


if __name__ == "__main__":
    unittest.main()
