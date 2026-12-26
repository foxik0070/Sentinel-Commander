"""TLS for the werkzeug server with the handshake in the request thread.

Werkzeug wraps the listening socket, so by default the handshake runs inside accept(): one TCP client that
connects and sends nothing stops the server from accepting anybody else. Here accept() only wraps the socket
and the handshake, with a time limit, runs in the thread that serves the connection.
"""
import ssl

from werkzeug.serving import WSGIRequestHandler

HANDSHAKE_TIMEOUT = 10  # seconds
# TLS 1.2 with forward secrecy and authenticated encryption only; TLS 1.3 suites have both by design.
TLS12_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20"


class DeferredHandshakeContext(ssl.SSLContext):
    def wrap_socket(self, sock, *args, **kwargs):
        kwargs["do_handshake_on_connect"] = False
        return super().wrap_socket(sock, *args, **kwargs)


class HandshakeRequestHandler(WSGIRequestHandler):
    """Used for plain HTTP too: the Server header does not name the Werkzeug and Python versions."""

    def version_string(self):
        return "Sentinel"

    def setup(self):
        self._tls_ok = True
        if isinstance(self.request, ssl.SSLSocket):
            previous = self.request.gettimeout()
            self.request.settimeout(HANDSHAKE_TIMEOUT)
            try:
                self.request.do_handshake()
                self.request.settimeout(previous)
            except (OSError, ValueError):
                self._tls_ok = False  # silent or broken client: close without reading
        super().setup()

    def handle(self):
        if self._tls_ok:
            super().handle()


def server_context(cert_file, key_file):
    ctx = DeferredHandshakeContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers(TLS12_CIPHERS)
    ctx.load_cert_chain(cert_file, key_file)
    return ctx
