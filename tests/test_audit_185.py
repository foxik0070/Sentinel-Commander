"""Fixes of 2026.12.185: TLS with forward secrecy only, no versions in the Server header,
a two-factor code works once."""
import socket
import ssl
import subprocess
import threading
import time

import pytest
import requests
from flask import Flask
from werkzeug.serving import make_server

from sentinel import state, tls_server


@pytest.fixture
def cert(tmp_path):
    cert, key = str(tmp_path / "c.pem"), str(tmp_path / "k.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
                    "-days", "1", "-subj", "/CN=localhost"], check=True, capture_output=True)
    return cert, key


def _serve(ssl_context):
    app = Flask(__name__)
    app.add_url_rule("/", "root", lambda: "ok")
    srv = make_server("127.0.0.1", 0, app, threaded=True, ssl_context=ssl_context,
                      request_handler=tls_server.HandshakeRequestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _handshake(port, **limits):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers(limits["ciphers"])
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw, ctx.wrap_socket(raw) as s:
        return s.cipher()[0]


def test_tls12_offers_forward_secrecy_with_aead_only(cert):
    srv = _serve(tls_server.server_context(*cert))
    try:
        for weak in ("AES256-GCM-SHA384", "ECDHE-RSA-AES256-SHA384", "ECDHE-RSA-AES128-SHA"):
            with pytest.raises(OSError):
                _handshake(srv.server_port, ciphers=weak)
        assert _handshake(srv.server_port, ciphers="ECDHE-RSA-AES256-GCM-SHA384")
        assert _handshake(srv.server_port, ciphers="ECDHE-RSA-CHACHA20-POLY1305")
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize("tls", [True, False])
def test_server_header_names_no_versions(cert, tls):
    srv = _serve(tls_server.server_context(*cert) if tls else None)
    try:
        url = "%s://127.0.0.1:%d/" % ("https" if tls else "http", srv.server_port)
        assert requests.get(url, verify=False, timeout=5).headers["Server"] == "Sentinel"
    finally:
        srv.shutdown()
        srv.server_close()


def test_the_web_server_always_uses_the_handler_without_versions():
    import pathlib
    src = (pathlib.Path(tls_server.__file__).parent / "chat_service.py").read_text(encoding="utf-8")
    assert '"request_handler": tls_server.HandshakeRequestHandler' in src.split("ssl_ctx, tls_options = None")[1].split(
        "if config.HTTPS_ENABLED")[0]
    assert "include_server_header = False" in src


def test_a_totp_code_works_once(monkeypatch):
    import pyotp
    now = 1_800_000_000
    monkeypatch.setattr(time, "time", lambda: now)
    state.totp_disable("replay")
    totp = pyotp.TOTP(state.totp_setup("replay"))
    assert state.totp_enable("replay", totp.at(now - 30))       # used up by this
    assert state.totp_verify("replay", totp.at(now))
    assert not state.totp_verify("replay", totp.at(now))        # the same code again
    assert not state.totp_verify("replay", totp.at(now - 30))   # nor an older one
    assert state.totp_verify("replay", totp.at(now + 30))       # the next one
    assert not state.totp_verify("replay", "000000" if totp.at(now) != "000000" else "111111")
    totp2 = pyotp.TOTP(state.totp_setup("replay"))             # a new secret starts afresh
    assert state.totp_enable("replay", totp2.at(now - 30))
    assert state.totp_verify("replay", totp2.at(now))
    state.totp_disable("replay")
