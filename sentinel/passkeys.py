"""Passkeys (WebAuthn) as the second step of the web sign-in, in place of the TOTP code. Never in place of the password.

No WebAuthn library: with attestation "none" the browser hands over the public key as SPKI (getPublicKey()) and the
authenticator data (getAuthenticatorData()), so there is no CBOR to read.

The origin: no request header is trusted for it (behind a reverse proxy, Host and X-Forwarded-* say what somebody sent).
A passkey is stored with the origin it was made at, by a signed-in person who also gave their password, and every
sign-in must be signed for exactly that origin. The browser itself keeps the key from every other site.
"""
import base64
import hashlib
import hmac
import ipaddress
import json
import secrets
import threading
import time
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

ALGORITHMS = (-7, -257)            # ES256 (phones, security keys), RS256 (Windows Hello)
LIFETIME = 300                     # seconds a challenge is good for
MAX_PER_USER = 10
_OPEN_PER_USER = 5
_UP, _UV, _AT = 0x01, 0x04, 0x40   # user present, user verified, credential data attached
_lock = threading.Lock()
# Kept here and not in the session: that is a cookie, and an earlier copy of it can be sent again.
_challenges: dict = {}             # ticket -> (expires, purpose, user, challenge)


class Refused(ValueError):
    pass


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def unb64(text) -> bytes:
    if not isinstance(text, str) or len(text) > 8192:
        raise Refused("not base64url")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError:
        raise Refused("not base64url")


def new_challenge(purpose: str, user: str) -> tuple:
    """-> (ticket for the session, challenge for the browser)"""
    ticket, challenge = secrets.token_urlsafe(18), secrets.token_bytes(32)
    now = time.time()
    with _lock:
        for k in [k for k, v in _challenges.items() if v[0] < now]:
            del _challenges[k]
        mine = [k for k, v in _challenges.items() if v[1:3] == (purpose, user.lower())]
        for k in mine[:max(0, len(mine) - _OPEN_PER_USER + 1)]:
            del _challenges[k]
        _challenges[ticket] = (now + LIFETIME, purpose, user.lower(), challenge)
    return ticket, challenge


def take_challenge(ticket, purpose: str, user: str) -> bytes:
    """The challenge of this ticket, once: it is gone after this call whatever follows."""
    with _lock:
        entry = _challenges.pop(ticket, None) if isinstance(ticket, str) else None
    if not entry or entry[0] < time.time() or entry[1:3] != (purpose, user.lower()):
        raise Refused("the challenge is used or expired")
    return entry[3]


def rp_id(origin) -> str:
    """The host name a passkey of this origin belongs to. HTTPS only (http just for localhost), and a name, not an address."""
    if not isinstance(origin, str) or len(origin) > 300:
        raise Refused("bad origin")
    try:
        parts = urlsplit(origin)
        host, _ = parts.hostname or "", parts.port
    except ValueError:
        raise Refused("bad origin")
    if not host or origin != "%s://%s" % (parts.scheme, parts.netloc) or "@" in parts.netloc:
        raise Refused("bad origin")
    if not (parts.scheme == "https" or (parts.scheme == "http" and host == "localhost")):
        raise Refused("passkeys need HTTPS")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host
    raise Refused("passkeys need a host name, not an address")


def _client_data(raw: bytes, kind: str, challenge: bytes) -> dict:
    try:
        data = json.loads(raw.decode("utf-8"))
        sent = data["challenge"]
        if data["type"] != kind:
            raise Refused("wrong type")
    except (ValueError, KeyError, TypeError) as e:
        raise e if isinstance(e, Refused) else Refused("bad client data")
    if not isinstance(sent, str) or not hmac.compare_digest(sent.encode(), b64(challenge).encode()):
        raise Refused("wrong challenge")
    if data.get("crossOrigin") not in (None, False):
        raise Refused("made inside another site")
    return data


def _authenticator_data(raw: bytes, host: str) -> tuple:
    """-> (flags, signature counter)"""
    if len(raw) < 37 or not hmac.compare_digest(raw[:32], hashlib.sha256(host.encode()).digest()):
        raise Refused("made for another site")
    flags = raw[32]
    if not flags & _UP or not flags & _UV:
        raise Refused("the user was not verified")
    return flags, int.from_bytes(raw[33:37], "big")


def _public_key(spki: bytes, alg: int):
    try:
        key = serialization.load_der_public_key(spki)
    except Exception:
        raise Refused("bad public key")
    if alg == -7 and isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name == "secp256r1":
        return key
    if alg == -257 and isinstance(key, rsa.RSAPublicKey) and key.key_size >= 2048:
        return key
    raise Refused("unsupported public key")


def _fields(credential, *names) -> list:
    if not isinstance(credential, dict):
        raise Refused("no credential")
    return [unb64(credential.get(n)) for n in names]


def verify_registration(credential, challenge: bytes) -> dict:
    """What to store for a new passkey."""
    cred_id, client_raw, auth, spki = _fields(credential, "id", "clientDataJSON", "authenticatorData", "publicKey")
    origin = _client_data(client_raw, "webauthn.create", challenge).get("origin")
    host = rp_id(origin)
    flags, count = _authenticator_data(auth, host)
    size = int.from_bytes(auth[53:55], "big")
    if not flags & _AT or not 0 < len(cred_id) <= 1023 or size != len(cred_id) or auth[55:55 + size] != cred_id:
        raise Refused("bad credential data")
    alg = credential.get("alg")
    _public_key(spki, alg)
    return {"cred_id": b64(cred_id), "public_key": b64(spki), "alg": alg, "origin": origin, "sign_count": count}


def verify_assertion(credential, challenge: bytes, stored: dict) -> int:
    """The new signature counter, when the stored passkey signed this challenge at its own origin."""
    client_raw, auth, signature = _fields(credential, "clientDataJSON", "authenticatorData", "signature")
    if _client_data(client_raw, "webauthn.get", challenge).get("origin") != stored["origin"]:
        raise Refused("wrong origin")
    _, count = _authenticator_data(auth, rp_id(stored["origin"]))
    key = _public_key(unb64(stored["public_key"]), stored["alg"])
    signed = auth + hashlib.sha256(client_raw).digest()
    how = (ec.ECDSA(hashes.SHA256()),) if stored["alg"] == -7 else (padding.PKCS1v15(), hashes.SHA256())
    try:
        key.verify(signature, signed, *how)
    except InvalidSignature:
        raise Refused("wrong signature")
    # Many authenticators always say 0. One that counts must go up, or the key exists twice.
    if (count or stored["sign_count"]) and count <= stored["sign_count"]:
        raise Refused("the signature counter did not go up (a copy of the key?)")
    return count
