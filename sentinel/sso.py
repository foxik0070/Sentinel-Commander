"""Single sign-on to Sentinel Alert: a signed, short-lived, one-time ticket.

A person logged in to Sentinel opens Alert through `/api/sso/alert`; Sentinel signs a ticket (who, which role in Alert,
until when, a unique id) with a secret shared with Alert and redirects the browser there. Alert checks the signature
locally, accepts the id once and starts its own session. No call between the two servers is needed, and a ticket that
leaks is useless after `ttl` seconds or after its first use (Alert remembers ids).

Format: `v1.<payload>.<signature>`, both base64url, signature = HMAC-SHA256 over `v1.<payload>`.
The same format is implemented by sentinel-alert (`sso.py` there); change both together.
"""
import base64
import hashlib
import hmac
import json
import logging
import os
import time

VERSION = "v1"
AUDIENCE = "sentinel-alert"
REVOKE_AUDIENCE = "sentinel-alert-revoke"
SKEW = 30            # seconds of clock difference tolerated between the two servers
MIN_SECRET = 32      # characters; a short shared secret is refused instead of used
MAX_TICKET = 2048


def _b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def alert_role(sentinel_role):
    """Role in Alert: admin and superadmin may write and block there, everybody else only reads."""
    return "admin" if sentinel_role in ("admin", "superadmin") else "viewer"


def end_alert_sessions(user):
    """The account was deleted, disabled, changed or logged out here: end its sessions in Alert too. In the background; an
    Alert older than 2026.12.085 answers 404, its sessions then last until they expire."""
    from . import background, config
    if config.SSO_ENABLED and config.ALERT_URL and len(config.SSO_SECRET or "") >= MIN_SECRET:
        background.submit("sync", _end_alert_sessions, user)


def _end_alert_sessions(user):
    import requests
    from . import config
    from .aegis_block import _alert_url
    ticket = issue(user, "", config.SSO_SECRET, aud=REVOKE_AUDIENCE)
    r = requests.post(_alert_url() + "/api/sso/revoke", json={"ticket": ticket}, timeout=10, allow_redirects=False)
    if r.status_code != 200:
        logging.getLogger(__name__).warning("Alert did not end the sessions of '%s': HTTP %s", user, r.status_code)


def issue(user, role, secret, ttl=60, now=None, aud=AUDIENCE):
    if not isinstance(secret, str) or len(secret) < MIN_SECRET:
        raise ValueError("the SSO secret must have at least %d characters" % MIN_SECRET)
    now = int(time.time() if now is None else now)
    payload = {"u": str(user)[:128], "r": role, "aud": aud, "iat": now, "exp": now + int(ttl), "jti": _b64(os.urandom(12))}
    body = VERSION + "." + _b64(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(secret.encode(), body.encode(), hashlib.sha256).digest()
    return body + "." + _b64(sig)


def verify(ticket, secret, now=None):
    """The payload of a valid ticket, otherwise None. Does not know about replay: the receiver remembers `jti`."""
    try:
        if not isinstance(ticket, str) or len(ticket) > MAX_TICKET or not isinstance(secret, str) or len(secret) < MIN_SECRET:
            return None
        head, body, sig = ticket.split(".")
        if head != VERSION:
            return None
        want = hmac.new(secret.encode(), (head + "." + body).encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(want, _unb64(sig)):
            return None
        d = json.loads(_unb64(body))
        now = int(time.time() if now is None else now)
        if d.get("aud") != AUDIENCE or int(d["exp"]) + SKEW < now or int(d["iat"]) - SKEW > now:
            return None
        if not d.get("u") or d.get("r") not in ("admin", "viewer") or not d.get("jti"):
            return None
        return d
    except Exception:
        return None
