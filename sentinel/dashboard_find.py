"""Hands a Sentinel over to a new dashboard (sentinel-dashboard) in the local network.

A dashboard that waits announces itself by mDNS; the administrator typed the code it shows. Before anything is sent it
must prove that it knows that code, bound to the certificate of this very connection, so a machine that only pretends to
be a new dashboard gets nothing. Only private addresses, two fixed paths, no redirects, short timeouts.
The same protocol is in sentinel-dashboard (`claim.py`); change both together.
"""
import hashlib
import hmac
import http.client
import ipaddress
import json
import re
import secrets
import socket
import ssl
import subprocess
from urllib.parse import urlsplit

SERVICE = "_sentinel-dashboard._tcp"
ITERATIONS, SELECTOR = 200_000, 2
PORT, MAX_FOUND, MAX_ANSWER = 5059, 8, 4096
TIMEOUT_S, CLAIM_TIMEOUT_S = 4, 25          # the claim: the dashboard asks this Sentinel before it answers
ERRORS = ("address", "public", "notfound", "unreachable", "code", "certificate", "refused_key", "known", "many", "answer")


class Refused(Exception):
    """The argument is one of ERRORS."""


def derive(code, salt):
    return hashlib.pbkdf2_hmac("sha256", code.encode(), salt.encode(), ITERATIONS)


def parse(output):
    """(address, port) announced, from `avahi-browse --parsable --resolve`; at most MAX_FOUND."""
    out = []
    for line in output.splitlines()[:500]:
        fields = line.split(";", 9)
        if len(fields) != 10 or fields[0] != "=" or fields[4] != SERVICE or not re.fullmatch(r"[0-9]{1,5}", fields[8]):
            continue
        found = (fields[7], int(fields[8]))
        if private(found[0]) and 0 < found[1] < 65536 and found not in out and len(out) < MAX_FOUND:
            out.append(found)
    return out


def browse():
    """[] also when this machine cannot look (no avahi-browse): the person then types the address."""
    try:
        output = subprocess.run(["avahi-browse", "--parsable", "--resolve", "--terminate", "--no-db-lookup", SERVICE],
                                capture_output=True, timeout=6).stdout
    except subprocess.TimeoutExpired as e:
        output = e.stdout or b""
    except OSError:
        return []
    return parse(output[:200_000].decode("utf-8", "replace"))


def private(address):
    """An address of a local network: not of the internet, not this machine, not a link-local one."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ip.is_private and not (ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast)


def typed(text):
    """What a person wrote -> (host, port). Without a port it is that of the dashboard."""
    text = str(text).strip().rstrip("/")
    try:
        p = urlsplit(text if "://" in text else "https://" + text)
        port = p.port or (443 if "://" in text else PORT)
    except ValueError:
        raise Refused("address") from None
    if p.scheme != "https" or not p.hostname or p.username is not None or p.path or p.query or p.fragment \
            or len(text) > 200 or not re.fullmatch(r"[A-Za-z0-9.:-]+", p.hostname):
        raise Refused("address")
    return p.hostname, port


def _addresses(host, port):
    try:
        found = [i[4][0] for i in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]
    except (OSError, UnicodeError):
        raise Refused("unreachable") from None
    if not all(private(a) for a in found):          # one public address is enough to refuse the name
        raise Refused("public")
    return found


class Dashboard:
    """One TLS connection; what is asked and what is sent go through the same one."""

    def __init__(self, host, port):
        address = _addresses(host, port)[0]           # connected by number: the name is not looked up again
        name = f"[{host}]" if ":" in host else host
        self.netloc = name if port == 443 else f"{name}:{port}"
        self.verified, sock = True, None
        try:
            try:
                sock = self._open(ssl.create_default_context(), address, port, host)
            except ssl.SSLCertVerificationError:       # its own certificate: the proof is bound to it
                context = ssl.create_default_context()
                context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
                self.verified, sock = False, self._open(context, address, port, host)
        except OSError:
            raise Refused("unreachable") from None
        self.pin = hashlib.sha256(sock.getpeercert(binary_form=True)).hexdigest()
        self.connection = http.client.HTTPConnection(host, port)
        self.connection.sock, self.connection.auto_open = sock, 0      # never a new one, least of all without TLS

    @staticmethod
    def _open(context, address, port, host):
        raw = socket.create_connection((address, port), timeout=TIMEOUT_S)
        try:
            return context.wrap_socket(raw, server_hostname=host)
        except BaseException:
            raw.close()
            raise

    def post(self, path, body, timeout=TIMEOUT_S):
        try:
            self.connection.sock.settimeout(timeout)
            self.connection.request("POST", path, json.dumps(body), {"Content-Type": "application/json", "Host": self.netloc})
            r = self.connection.getresponse()
            raw = r.read(MAX_ANSWER + 1)
            data = json.loads(raw) if len(raw) <= MAX_ANSWER and r.status in (200, 502) else {}
            return r.status, data if isinstance(data, dict) else {}
        except (OSError, http.client.HTTPException, AttributeError):
            raise Refused("unreachable") from None
        except (ValueError, RecursionError):
            raise Refused("answer") from None

    def knows(self, code):
        nonce = secrets.token_urlsafe(24)
        status, data = self.post("/v1/claim/challenge", {"nonce": nonce, "selector": code[:SELECTOR]})
        proofs, bound = data.get("proofs"), data.get("bound")
        if status != 200 or not isinstance(proofs, list):
            return False
        if bound == "fp":
            salt = f"fp:{self.pin}"
        elif bound == "host" and self.verified:     # behind a proxy: its name must be proved by a certificate
            salt = f"host:{self.netloc.lower()}"
        else:
            return False
        expected = hmac.new(derive(code, salt), nonce.encode(), hashlib.sha256).hexdigest()
        return any(hmac.compare_digest(expected.encode(), str(p).encode()) for p in proofs[:5])

    def close(self):
        self.connection.close()


def find(code, address=""):
    """-> the Dashboard that shows `code`: at the typed address, else among those announced."""
    code = str(code or "").upper().replace("-", "").replace(" ", "")
    if not re.fullmatch(r"[A-Z0-9]{8}", code):
        raise Refused("code")
    candidates = [typed(address)] if str(address).strip() else browse()
    problem = "notfound"
    for host, port in candidates:
        try:
            dashboard = Dashboard(host, port)
            if dashboard.knows(code):
                return dashboard, code
            dashboard.close()
            problem = "code"
        except Refused as e:
            if address:
                raise
            problem = "notfound" if str(e) == "unreachable" else problem
    raise Refused(problem)


def hand_over(dashboard, code, url, key, approval, fingerprint, name, lang):
    status, data = dashboard.post("/v1/claim", {"code": code, "url": url, "key": key, "approval": approval,
                                                "fingerprint": fingerprint, "name": name, "lang": lang}, CLAIM_TIMEOUT_S)
    if status == 200:
        return
    error = data.get("error")
    raise Refused(error if error in ERRORS else "code" if status == 403 else "answer")
