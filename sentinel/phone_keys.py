"""Superadmin actions confirmed by a signature of a phone's key (docs/phone-signature.md).

A phone registers its public key once, after a full sign-in of the person. Each action is then signed over its method,
path, body and a one-time number of this server. Only the routes of ROUTES take such a signature.
"""
import base64
import hashlib
import secrets
import threading
import time
from collections import Counter, defaultdict, deque

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from . import config, state

# (method, rule of the route). Each one explicit: nothing is made, restored, downloaded or configured with a signature.
ROUTES = frozenset({
    ("POST", "/api/agents/approve"), ("POST", "/api/agents/delete"), ("POST", "/api/agents/ignore_offline"),
    ("GET", "/api/me/sessions"), ("DELETE", "/api/me/sessions/<int:sid>"),
    ("GET", "/api/apikeys"), ("DELETE", "/api/apikeys/<int:key_id>"),     # as in the web: own ones, a superadmin all
    ("GET", "/api/me/phones"), ("POST", "/api/me/phones/<phone_id>/test"), ("DELETE", "/api/me/phones/<phone_id>"),
    ("POST", "/api/me/notify/test"),
    ("GET", "/api/backups"), ("POST", "/api/backups"),
    ("GET", "/api/dashboard/displays"), ("PUT", "/api/dashboard/displays/<int:key_id>"),
})
_NO_BODY = ("GET", "DELETE")        # may come without a Content-Length
HEADERS = ("X-Phone-Key", "X-Phone-Nonce", "X-Phone-Expires", "X-Phone-Signature")
LIFETIME = 60                       # seconds a nonce is good for
MAX_PER_USER = 5
MAX_BODY = 4096
_OPEN_PER_KEY = 5
_OPEN_ALL = 500
ASKS = (30, 60)                     # nonces per address and seconds
FAILURES = (10, 600)                # refused signatures per address and seconds

_lock = threading.Lock()
_nonces: dict = {}                  # nonce -> (expires, key id, address that asked)
_asked: dict = defaultdict(deque)
_failed: dict = defaultdict(deque)     # (address, key id; '' for an unknown one) -> times


class Refused(Exception):
    def __init__(self, code, status=403):
        super().__init__(code)
        self.code, self.status = code, status


def _recent(book, address, window):
    old = time.time() - window
    if len(book) > 1000:            # addresses come and go
        for k in [k for k, v in book.items() if not v or v[-1] < old]:
            del book[k]
    times = book[address]
    while times and times[0] < old:
        times.popleft()
    return times


def read_public_key(text):
    """The key in the only form accepted, or Refused."""
    try:
        der = base64.b64decode(str(text), validate=True)
        key = serialization.load_der_public_key(der)
    except Exception:
        raise Refused("public_key", 400)
    if len(der) > 200 or not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
        raise Refused("public_key", 400)
    return base64.b64encode(der).decode()


def stamp(username, source):
    """Changes with every change of the password or of the second factor of the account. An LDAP password cannot be seen."""
    from . import local_users
    secret = ""
    if source == "config":
        secret = str(config.WEB_PASS if username == config.WEB_USER else config.WEB_VIEWER_PASS)
    elif source == "local":
        secret = local_users.password_hash(username)
    totp = state.totp_get(username)
    second = totp["totp_secret"] if totp and totp.get("enabled") else ""
    return hashlib.sha256(f"{source}\0{secret}\0{second}".encode()).hexdigest()


# ── the keys ──────────────────────────────────────────────────────────────

_FIELDS = "id, username, source, name, public_key, stamp, created_at, last_used"


def _query(sql, args=()):
    with state.db_lock:
        conn = state._get_conn()
        try:
            cur = conn.execute(sql, args)
            rows = [dict(zip([c[0] for c in cur.description], r)) for r in cur.fetchall()] if cur.description else cur.rowcount
            conn.commit()
            return rows
        finally:
            conn.close()


def add(username, source, name, public_key, replaces=""):
    """-> (the id of the new key, the records of the keys removed for it).

    Removed: keys of the account that stopped working, the one named by `replaces`, and at the limit the oldest one that
    never signed anything (an application installed again leaves such keys behind)."""
    public_key = read_public_key(public_key)
    mine = of(username)
    now_stamp = stamp(username, source)
    gone = [r for r in mine if (r["source"] == source and r["stamp"] != now_stamp) or r["id"] == replaces]
    left = [r for r in mine if r not in gone]
    if len(left) >= MAX_PER_USER:
        unused = next((r for r in left if not r["last_used"]), None)
        if not unused:
            raise Refused("too_many", 409)
        gone.append(unused)
    if _query("SELECT 1 AS x FROM phone_keys WHERE public_key=?", (public_key,)):
        raise Refused("registered", 409)
    for r in gone:
        delete(r["id"])
    key_id = secrets.token_urlsafe(18)
    _query("INSERT INTO phone_keys (id, username, source, name, public_key, stamp) VALUES (?,?,?,?,?,?)",
           (key_id, username, source, str(name or "").strip()[:60] or "phone", public_key, now_stamp))
    return key_id, gone


def get(key_id):
    rows = _query(f"SELECT {_FIELDS} FROM phone_keys WHERE id=?", (str(key_id or "")[:64],))
    return rows[0] if rows else None


def of(username=None):
    """The keys of one person, of everybody without a name."""
    where, args = ("WHERE username=? COLLATE NOCASE", (username,)) if username is not None else ("", ())
    return _query(f"SELECT {_FIELDS} FROM phone_keys {where} ORDER BY username, created_at, rowid", args)


def delete(key_id):
    return bool(_query("DELETE FROM phone_keys WHERE id=?", (key_id,)))


def purge_config_accounts():
    """Removes keys of accounts of config.yaml whose password or name changed there (at start and after a reload): a
    password set back later must not revive them."""
    for r in of():
        if r["source"] == "config" and (r["username"] not in (config.WEB_USER, config.WEB_VIEWER_USER)
                                        or stamp(r["username"], "config") != r["stamp"]):
            delete(r["id"])


# ── signing ───────────────────────────────────────────────────────────────

def challenge(key_id, address):
    """-> (nonce, expires)"""
    with _lock:
        asked = _recent(_asked, address, ASKS[1])
        if len(asked) >= ASKS[0]:
            raise Refused("too_many", 429)
        asked.append(time.time())
    if not get(key_id):
        raise Refused("phone_key_unknown", 404)
    nonce, now = secrets.token_urlsafe(32), int(time.time())
    with _lock:
        for k in [k for k, v in _nonces.items() if v[0] < now]:
            del _nonces[k]
        # the challenge is not signed in: one address can only push out its own numbers, never those of the phone
        mine = [k for k, v in _nonces.items() if v[1:] == (key_id, address)]
        for k in mine[:max(0, len(mine) - _OPEN_PER_KEY + 1)]:
            del _nonces[k]
        while len(_nonces) >= _OPEN_ALL:        # full: the address holding the most loses its oldest
            held = Counter(v[2] for v in _nonces.values())
            most = max(held, key=lambda a: (held[a], a == address))
            del _nonces[next(k for k, v in _nonces.items() if v[2] == most)]
        _nonces[nonce] = (now + LIFETIME, key_id, address)
    return nonce, now + LIFETIME


def message(method, path, body, nonce, expires, key_id):
    return "\n".join(("sentinel-phone-v1", method, path, hashlib.sha256(body).hexdigest(), nonce, str(expires), key_id)).encode()


def _check(headers, method, path, body):
    key_id, nonce, expires, signature = (headers.get(h) or "" for h in HEADERS)
    with _lock:
        entry = _nonces.pop(nonce, None)            # spent by this try, whatever follows
    record = get(key_id)
    if not record:
        raise Refused("phone_key_unknown")
    if not entry or entry[1] != key_id or str(entry[0]) != expires or entry[0] < time.time():
        raise Refused("phone_signature")
    try:
        key = serialization.load_der_public_key(base64.b64decode(record["public_key"]))
        key.verify(base64.b64decode(signature, validate=True), message(method, path, body, nonce, expires, key_id),
                   ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        raise Refused("phone_signature")
    return record


def verify(headers, method, rule, path, query, length, read_body, address):
    """-> (record of the key, role of its account now), or Refused. The body is read only once everything else fits."""
    # counted per address and key: junk sent from behind the same address does not lock out the phone of the owner
    claimed = headers.get(HEADERS[0]) or ""
    bucket = (address, claimed if get(claimed) else "")
    with _lock:
        if len(_recent(_failed, bucket, FAILURES[1])) >= FAILURES[0]:
            raise Refused("too_many", 429)
    try:
        if (method, rule) not in ROUTES or query:
            raise Refused("phone_route")
        if length is None and method in _NO_BODY and not headers.get("Transfer-Encoding"):
            length, read_body = 0, bytes
        if length is None or length > MAX_BODY:
            raise Refused("phone_signature")
        record = _check(headers, method, path, read_body())
    except Refused:
        with _lock:
            _failed[bucket].append(time.time())
        raise
    from . import auth
    name, source = record["username"], record["source"]
    role = auth.account_role(name, source)
    if not role or auth.shadows_config_account(name, source) or stamp(name, source) != record["stamp"]:
        delete(record["id"])        # disabled, deleted, password or second factor changed: it never works again
        raise Refused("phone_key_unknown")
    _query("UPDATE phone_keys SET last_used=datetime('now') WHERE id=?", (record["id"],))
    return record, role


def forget_all():
    """For tests."""
    with _lock:
        _nonces.clear()
        _asked.clear()
        _failed.clear()
