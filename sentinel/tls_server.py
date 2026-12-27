"""TLS for the werkzeug server with the handshake in the request thread.

Werkzeug wraps the listening socket, so by default the handshake runs inside accept(): one TCP client that
connects and sends nothing stops the server from accepting anybody else. Here accept() only wraps the socket
and the handshake, with a time limit, runs in the thread that serves the connection.

Every connection holds a thread and a file descriptor, so one that asks for nothing is closed after a while and one
address may hold only so many at a time.
"""
import ipaddress
import ssl
import threading

from werkzeug.serving import WSGIRequestHandler

HANDSHAKE_TIMEOUT = 10  # seconds
HEAD_TIMEOUT = 20       # the client has to send its request
BODY_TIMEOUT = 120      # a pause in sending the body or in taking the answer
MAX_PER_ADDRESS = 128   # open connections of one address; security.max_connections_per_address (0 = no limit)
_open = {}              # address -> open connections
_open_lock = threading.Lock()
_logged = set()
# TLS 1.2 with forward secrecy and authenticated encryption only; TLS 1.3 suites have both by design.
TLS12_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20"


class DeferredHandshakeContext(ssl.SSLContext):
    def wrap_socket(self, sock, *args, **kwargs):
        kwargs["do_handshake_on_connect"] = False
        return super().wrap_socket(sock, *args, **kwargs)


def raise_file_limit(want=8192):
    """The usual soft limit of 1024 descriptors is less than what the threads of the service can hold."""
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        want = want if hard == resource.RLIM_INFINITY else min(want, hard)
        if soft != resource.RLIM_INFINITY and soft < want:
            resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
    except (ImportError, OSError, ValueError):
        pass


def _address(client_address):
    """The address the limit counts, None for this machine and for a trusted proxy (many people behind one address)."""
    from . import config
    try:
        ip = ipaddress.ip_address(client_address[0].partition('%')[0])
        ip = getattr(ip, 'ipv4_mapped', None) or ip
    except (ValueError, TypeError, IndexError, AttributeError):
        return None
    if ip.is_loopback:
        return None
    for net in getattr(config, 'TRUSTED_PROXIES', None) or []:
        try:
            if ip in ipaddress.ip_network(net, strict=False):
                return None
        except ValueError:
            continue
    return str(ip)


def _admit(address) -> bool:
    from . import config, utils
    try:
        limit = int(config.SECURITY.get('max_connections_per_address', MAX_PER_ADDRESS))
    except (TypeError, ValueError):
        limit = MAX_PER_ADDRESS
    with _open_lock:
        n = _open.get(address, 0)
        if limit <= 0 or n < limit:
            _open[address] = n + 1
            return True
        first = address not in _logged and len(_logged) < 1000
        _logged.add(address) if first else None
    if first:
        utils.log_message(f"Security: {address} holds {n} open connections, further ones are closed. A reverse proxy "
                          "belongs to trusted_proxies; the limit is security.max_connections_per_address.")
    return False


def _release(address):
    with _open_lock:
        n = _open.get(address, 0) - 1
        if n > 0:
            _open[address] = n
        else:
            _open.pop(address, None)


class HandshakeRequestHandler(WSGIRequestHandler):
    """Used for plain HTTP too: the Server header does not name the Werkzeug and Python versions."""

    def version_string(self):
        return "Sentinel"

    def setup(self):
        self._tls_ok = True
        address = _address(self.client_address)
        self._counted = address if address and _admit(address) else None
        if address and not self._counted:
            self._tls_ok = False
        elif isinstance(self.request, ssl.SSLSocket):
            self.request.settimeout(HANDSHAKE_TIMEOUT)
            try:
                self.request.do_handshake()
            except (OSError, ValueError):
                self._tls_ok = False  # silent or broken client: close without reading
        self.request.settimeout(HEAD_TIMEOUT)
        super().setup()

    def finish(self):
        try:
            super().finish()
        finally:
            if self._counted:
                _release(self._counted)
                self._counted = None

    def handle(self):
        if self._tls_ok:
            super().handle()

    def run_wsgi(self):
        # a WebSocket is silent for as long as nothing happens; Engine.IO looks after it with its own ping
        upgraded = 'websocket' in self.headers.get('Upgrade', '').lower()
        self.request.settimeout(None if upgraded else BODY_TIMEOUT)
        super().run_wsgi()


def server_context(cert_file, key_file):
    ctx = DeferredHandshakeContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers(TLS12_CIPHERS)
    ctx.load_cert_chain(cert_file, key_file)
    return ctx
