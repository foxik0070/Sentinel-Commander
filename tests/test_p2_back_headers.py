"""allowed_hosts, isolation headers and no-store of API answers (S-060, S-061, S-062)."""
from flask import Flask, jsonify

from sentinel import auth, config
from sentinel.routes.errors import isolation_headers


def test_hosts_and_headers(monkeypatch):
    app = Flask(__name__)
    app.add_url_rule("/api/x", "x", lambda: jsonify({}))
    app.add_url_rule("/page", "page", lambda: "ok")
    app.after_request(isolation_headers)
    auth.restrict_hosts(app)
    c = app.test_client()

    def get(host, path="/api/x", **kw):
        return c.get(path, base_url=f"{kw.get('scheme', 'http')}://{host}")
    monkeypatch.setattr(config, "ALLOWED_HOSTS", [])
    assert get("evil.example.org").status_code == 200
    monkeypatch.setattr(config, "ALLOWED_HOSTS", ["sentinel.example.org", "2001:db8::1"])
    for ok in ("sentinel.example.org", "Sentinel.Example.org:5050", "sentinel.example.org.", "[2001:db8::1]:5050",
               "localhost:5050", "127.0.0.1", "[::1]"):
        assert get(ok).status_code == 200, ok
    for bad in ("evil.example.org", "sentinel.example.org.evil.example.org", "192.0.2.5:5050"):
        assert get(bad).status_code == 421, bad
        assert get(bad, "/socket.io/").status_code == 421

    r = get("sentinel.example.org")
    assert r.headers["Cache-Control"] == "no-store" and r.headers["Cross-Origin-Resource-Policy"] == "same-origin"
    assert "Cross-Origin-Opener-Policy" not in r.headers
    assert get("sentinel.example.org", scheme="https").headers["Cross-Origin-Opener-Policy"] == "same-origin"
    assert "Cache-Control" not in get("sentinel.example.org", "/page").headers
