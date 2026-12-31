"""Adding a new dashboard: who may, what must be proved before a key leaves, and what stays behind when it fails."""
import base64
import hashlib
import hmac
import json
import os
import shutil
import ssl
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import auth, config, dashboard_find, dashboard_link, local_users, state, utils  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

pytestmark = pytest.mark.skipif(not shutil.which("openssl"), reason="openssl makes the test certificate")
PRIVATE = dashboard_find.private
PASSWORD = "Test-secret-key-42"
CODE = "ABCDEFGH"


@pytest.fixture(scope="module")
def app():
    before = state.DB_FILE
    application, tmp = _create_test_app()
    from sentinel.routes import dashboard as routes
    application.register_blueprint(routes.create_blueprint(mock.MagicMock()))
    for name, role in (("aboss", "admin"), ("aview", "viewer")):
        local_users.create(name, PASSWORD, role, "test")
    yield application
    state.DB_FILE = before
    os.unlink(tmp)


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    d = tmp_path_factory.mktemp("tls")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost", "-keyout", str(d / "key.pem"), "-out", str(d / "cert.pem")],
                   check=True, capture_output=True)
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(d / "cert.pem", d / "key.pem")
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert((d / "cert.pem").read_text())).hexdigest()
    return context, pin


class Fake:
    """A waiting dashboard behind TLS with its own certificate."""

    def __init__(self, context, pin):
        self.code, self.proved_pin, self.answer, self.claims, self.paths = CODE, pin, (200, {"linked": "x"}), [], []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"           # one connection for the proof and the claim, as aiohttp keeps it
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                fake.paths.append(self.path)
                if self.path == "/v1/claim/challenge":
                    proofs = []
                    if fake.code.startswith(body["selector"]):
                        key = dashboard_find.derive(fake.code, f"fp:{fake.proved_pin}")
                        proofs = [hmac.new(key, body["nonce"].encode(), hashlib.sha256).hexdigest()]
                    status, data = 200, {"bound": "fp", "proofs": proofs}
                else:
                    fake.claims.append(body)
                    status, data = fake.answer
                raw = json.dumps(data).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.address = f"localhost:{self.server.server_address[1]}"


@pytest.fixture
def fake(certificate):
    one = Fake(*certificate)
    yield one
    one.server.shutdown()
    one.server.server_close()


@pytest.fixture(autouse=True)
def clean(app, fake):
    utils.security.banned_ips.clear()
    utils.security.login_attempts.clear()
    with mock.patch.object(auth, "_loopback_peer_uid", lambda addr, port: 33), mock.patch.object(config, "DASHBOARD_URL", ""), \
            mock.patch.object(dashboard_find, "private", lambda a: a.startswith("127.")), \
            mock.patch.object(dashboard_find, "_addresses", lambda host, port: ["127.0.0.1"]), \
            mock.patch.object(dashboard_find, "browse", lambda: [("127.0.0.1", fake.server.server_address[1])]):
        yield
    utils.security.banned_ips.clear()
    utils.security.login_attempts.clear()


def person(app, name="aboss", role="admin"):
    client = app.test_client()
    with client.session_transaction() as s:
        s.update(user=name, role=role, src="local", _suuid="add-" + name, csrf_token="t")
    state.session_register("add-" + name, name, role, "192.0.2.1", "test")
    return client


def add(client, **change):
    return client.post("/dashboard/link", data={"csrf_token": "t", "code": "abcd-efgh", "days": "90", "password": PASSWORD,
                                                "own": "https://sentinel.example.org", **change})


def display_keys():
    return [k for k in state.list_api_keys() if k["scope"] == "read:display"]


def test_found_in_the_network(app, fake):
    before = len(display_keys())
    r = add(person(app))
    assert r.status_code == 200 and fake.claims, r.get_data(as_text=True)
    sent = fake.claims[0]
    assert sent["code"] == CODE and sent["url"] == "https://sentinel.example.org"
    record = state.verify_api_key(sent["key"])
    assert record["scope"] == "read:display" and record["created_by"] == "aboss"
    assert next(k for k in display_keys() if k["id"] == record["id"])["expires_at"]
    assert len(display_keys()) == before + 1
    target = next(t for t in dashboard_link.targets() if t[2] == sent["approval"])
    assert target[1].startswith("https://127.0.0.1:")


@pytest.mark.parametrize("web,browser,spoken", [("cs", "en-US,en", "cs"), ("en", "cs-CZ,cs", "en"), (None, "cs", "cs")])
def test_the_display_speaks_the_language_of_the_web_interface(app, fake, web, browser, spoken):
    """The interface is Czech until somebody switches it, so the page's script often has nothing stored to send; the
    cookie of the interface then says it, not the language of the browser."""
    client = person(app)
    if web:
        client.set_cookie("sentinel_lang", web)
    r = client.post("/dashboard/link", headers={"Accept-Language": browser},
                    data={"csrf_token": "t", "code": CODE, "days": "90", "password": PASSWORD, "ui_lang": "",
                          "own": "https://sentinel.example.org"})
    assert r.status_code == 200 and fake.claims[0]["lang"] == spoken
    assert f'<html lang="{spoken}">' in r.get_data(as_text=True)


def test_wrong_code_gets_nothing(app, fake):
    before = len(display_keys())
    r = add(person(app), code="AAAA-AAAA")
    assert r.status_code == 400 and not fake.claims and len(display_keys()) == before
    assert 'name="address"' in add(person(app), code="AAAA-AAAA", address=fake.address).get_data(as_text=True)


def test_a_proof_of_another_certificate_gets_nothing(app, fake):
    """A machine that passes the challenge on to the real dashboard: the proof is bound to the other certificate."""
    fake.proved_pin = "0" * 64
    before = len(display_keys())
    assert add(person(app), address=fake.address).status_code == 400
    assert fake.paths == ["/v1/claim/challenge"] and len(display_keys()) == before


def test_failed_hand_over_leaves_no_key(app, fake):
    fake.answer = (502, {"error": "certificate"})
    before = len(display_keys())
    r = add(person(app), address=fake.address)
    assert r.status_code == 502 and len(display_keys()) == before


def test_who_may_not(app, fake):
    assert add(person(app, "aview", "viewer")).status_code == 403
    assert add(person(app), password="test-secret-key-wrong").status_code == 403
    assert add(person(app), csrf_token="x").status_code == 403
    assert add(person(app), own="http://sentinel.example.org").status_code == 400
    for scope in ("admin", "read"):
        key = state.create_api_key("add " + scope, scope, created_by="aboss")
        assert app.test_client().get("/dashboard/link", headers={"X-API-Key": key}).status_code in (401, 403)
    assert not fake.paths
    with mock.patch.object(config, "DASHBOARD_PAIRING", False):
        assert person(app).get("/dashboard/link").status_code == 404
    assert b"/login" in app.test_client().get("/dashboard/link?code=" + CODE).data     # a phone not signed in yet


def test_only_private_addresses(app):
    for address in ("8.8.8.8", "127.0.0.1", "169.254.169.254", "0.0.0.0", "::1", "::ffff:8.8.8.8", "224.0.0.1"):
        assert not PRIVATE(address), address
    assert PRIVATE("192.0.2.5") and PRIVATE("fd00::1")
    line = "=;eth0;IPv4;Dashboard;_sentinel-dashboard._tcp;local;pi.local;192.0.2.5;5059;"
    with mock.patch.object(dashboard_find, "private", PRIVATE):
        assert dashboard_find.parse(line + "\n" + line.replace("192.0.2.5", "8.8.8.8")) == [("192.0.2.5", 5059)]
    assert dashboard_find.typed("192.0.2.5") == ("192.0.2.5", 5059)
    assert dashboard_find.typed("https://display.example.org") == ("display.example.org", 443)
    for bad in ("http://192.0.2.5", "https://u@host", "https://host/path", "file:///etc/passwd", "a b"):
        with pytest.raises(dashboard_find.Refused):
            dashboard_find.typed(bad)


def test_key_for_the_application(app):
    basic = {"Authorization": "Basic " + base64.b64encode(f"aboss:{PASSWORD}".encode()).decode()}
    body = {"url": "https://192.0.2.5:5059", "days": 30}
    r = app.test_client().post("/api/dashboard/display-key", json=body, headers=basic)
    assert r.status_code == 200
    got = r.get_json()
    assert state.verify_api_key(got["key"])["scope"] == "read:display" and len(got["secret"]) >= 32 and got["id"]
    for bad in ({**body, "url": "http://x.example.org"}, {**body, "days": 9999}, {}):
        assert app.test_client().post("/api/dashboard/display-key", json=bad, headers=basic).status_code == 400
    key = state.create_api_key("add admin 2", "admin", created_by="aboss")
    assert app.test_client().post("/api/dashboard/display-key", json=body, headers={"X-API-Key": key}).status_code == 403
    viewer = {"Authorization": "Basic " + base64.b64encode(f"aview:{PASSWORD}".encode()).decode()}
    assert app.test_client().post("/api/dashboard/display-key", json=body, headers=viewer).status_code == 403
    session = person(app)                                       # a session says the password again, with its token
    assert session.post("/api/dashboard/display-key", json=body, headers={"X-CSRF-Token": "t"}).status_code == 403
    r = session.post("/api/dashboard/display-key", json={**body, "password": PASSWORD}, headers={"X-CSRF-Token": "t"})
    assert r.status_code == 200
