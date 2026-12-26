"""TLS handshake in the request thread: a silent client must not stop the server from accepting others."""
import socket
import subprocess
import threading
import time

import pytest
import requests
import socketio
from flask import Flask
from flask_socketio import SocketIO
from werkzeug.serving import make_server

from sentinel import tls_server


@pytest.fixture
def served(tmp_path):
    cert, key = str(tmp_path / "c.pem"), str(tmp_path / "k.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
                    "-days", "1", "-subj", "/CN=localhost"], check=True, capture_output=True)
    app = Flask(__name__)
    sio = SocketIO(app, async_mode="threading")
    app.add_url_rule("/", "root", lambda: "ok")
    sio.on_event("ping_me", lambda data: sio.emit("pong_you", data))
    srv = make_server("127.0.0.1", 0, app, threaded=True, ssl_context=tls_server.server_context(cert, key),
                      request_handler=tls_server.HandshakeRequestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield "https://127.0.0.1:%d" % srv.server_port, srv.server_port
    srv.shutdown()
    srv.server_close()


def test_a_silent_client_blocks_nobody_and_is_dropped(served, monkeypatch):
    monkeypatch.setattr(tls_server, "HANDSHAKE_TIMEOUT", 1)
    url, port = served
    with socket.create_connection(("127.0.0.1", port)) as silent:
        time.sleep(0.2)
        assert requests.get(url + "/", verify=False, timeout=3).text == "ok"
        silent.settimeout(10)
        assert silent.recv(10) == b""          # closed by the server after the handshake limit


def test_a_plain_http_client_is_refused_and_the_server_goes_on(served):
    url, _ = served
    with pytest.raises(requests.RequestException):
        requests.get(url.replace("https", "http") + "/", timeout=3)
    assert requests.get(url + "/", verify=False, timeout=3).text == "ok"


def test_socketio_over_websocket_survives_the_handshake_limit(served, monkeypatch):
    monkeypatch.setattr(tls_server, "HANDSHAKE_TIMEOUT", 1)
    url, _ = served
    got = threading.Event()
    client = socketio.Client(ssl_verify=False)
    client.on("pong_you", lambda data: got.set())
    client.connect(url, transports=["websocket"])
    try:
        time.sleep(1.5)                        # an idle connection outlives the handshake limit
        client.emit("ping_me", {"n": 1})
        assert got.wait(5)
        assert client.transport() == "websocket"
    finally:
        client.disconnect()
