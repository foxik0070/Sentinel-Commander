"""Requests to an address somebody has entered: the service of the phone application (notify_app.py) and the receivers of
personal notifications (notify_web.py).

The name is looked up once, every address it leads to is checked and the connection goes to exactly that address, so an
answer of the name server that changes in between leads nowhere. Inner addresses are refused, except the hosts the
administrator lists in notify_internal_hosts. The whole request, the lookup included, has one deadline.
"""
import ipaddress
import logging
import os
import socket
import threading
import time
from threading import Thread, Timer

import requests
import requests.adapters
import urllib3

from . import config

# At the debug level urllib3 writes the path of every request, and the path of a webhook is its secret.
logging.getLogger("urllib3.connectionpool").setLevel(logging.INFO)

_request = threading.local()


class Refused(Exception):
    """`code`: "unknown" (no such name) or "private" (an inner address)."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class Deadline:
    """Ends the connection of a request that takes too long. The timeouts of requests are for one read, so a service that
    sends a byte a second (of the TLS greeting, of a header, of the body) would hold the thread for hours.
    here: the request goes to a service on this very machine."""

    def __init__(self, seconds, here=False):
        self.over, self.here, self._sock, self._lock = False, here, None, threading.Lock()
        self._end_at = time.monotonic() + seconds
        self._timer = Timer(seconds, self._end)
        self._timer.daemon = True

    def __enter__(self):
        _request.deadline = self
        self._timer.start()
        return self

    def __exit__(self, *_exc):
        self._timer.cancel()
        _request.deadline = None
        with self._lock:
            sock, self._sock = self._sock, None
        if sock:
            sock.close()

    def left(self) -> float:
        return max(0.0, self._end_at - time.monotonic())

    def watch(self, sock):
        with self._lock:
            if self._sock:
                self._sock.close()            # another address of the same name is being tried
            self._sock = sock.dup()           # shutdown of the copy ends the original too, also inside TLS
            if self.over:
                _shut(self._sock)

    def _end(self):
        with self._lock:
            self.over = True
            if self._sock:
                _shut(self._sock)


def _shut(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def lookup(host: str, port: int, seconds: float = 5, here: bool = False) -> list:
    """Every address of the name, all of them allowed. A name server that does not answer cannot be interrupted, so the
    question is asked in a thread that is left behind."""
    from .routes.system_tools import _is_private_ip
    found = []

    def ask():
        try:
            found.append(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
        except (OSError, UnicodeError):
            found.append([])
    asking = Thread(target=ask, daemon=True, name="lookup")
    asking.start()
    asking.join(seconds)
    if not found:
        raise TimeoutError("the name server does not answer")
    if not found[0]:
        raise Refused("unknown")
    if not here and host.lower() not in config.NOTIFY_INTERNAL_HOSTS and \
            any(_is_private_ip(ipaddress.ip_address(f[4][0].split("%")[0])) for f in found[0]):
        raise Refused("private")
    return found[0]


def _checked(pool):
    class Connection(pool.ConnectionCls):
        def _new_conn(self):
            deadline, error = _request.deadline, None
            for family, kind, proto, _name, address in lookup(self.host, self.port, deadline.left(), deadline.here)[:4]:
                if deadline.over:
                    break
                sock = socket.socket(family, kind, proto)
                try:
                    sock.settimeout(5)
                    deadline.watch(sock)
                    sock.connect(address)     # the address just checked; the name is not asked again
                    return sock
                except OSError as e:
                    error = e
                    sock.close()
            raise error or OSError("no address")
    return type(pool.__name__, (pool,), {"ConnectionCls": Connection})


_POOLS = {"http": _checked(urllib3.HTTPConnectionPool), "https": _checked(urllib3.HTTPSConnectionPool)}


class _Adapter(requests.adapters.HTTPAdapter):
    def init_poolmanager(self, *a, **k):
        super().init_poolmanager(*a, **k)
        self.poolmanager.pool_classes_by_scheme = _POOLS


def session() -> requests.Session:
    """For requests inside `with Deadline(…)`. Without a proxy: that one would look the name up itself."""
    s = requests.Session()
    s.trust_env = False                       # .netrc would add a password as well
    s.verify = os.environ.get("REQUESTS_CA_BUNDLE") or os.environ.get("CURL_CA_BUNDLE") or True
    s.mount("http://", _Adapter())
    s.mount("https://", _Adapter())
    return s
