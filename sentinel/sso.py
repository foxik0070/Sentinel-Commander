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
import threading
import time

VERSION = "v1"
AUDIENCE = "sentinel-alert"
REVOKE_AUDIENCE = "sentinel-alert-revoke"
GLOBE_AUDIENCE = "sentinel-alert-globe"      # the globe in the phone application: a short session that only reads it
SKEW = 30            # seconds of clock difference tolerated between the two servers
MIN_SECRET = 32      # characters; a short shared secret is refused instead of used
MAX_TICKET = 2048
logger = logging.getLogger(__name__)


def _b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def alert_role(sentinel_role):
    """Role in Alert: admin and superadmin may write and block there, everybody else only reads."""
    return "admin" if sentinel_role in ("admin", "superadmin") else "viewer"


def key_account(key_id, name):
    """The name of an API key in Alert: the id first, because two keys may have the same name."""
    return "apikey:%s:%s" % (key_id, name or key_id)


# Ends of sessions that Alert has not confirmed yet: {name in Alert: {"at": when it was asked for, "tries", "next"}}. In
# kv_settings, so that a restart does not lose them; after END_FOR_S the sessions have expired by themselves.
ENDS = "sso_alert_ends"
END_FOR_S = 8 * 3600
END_PAUSES = (30, 60, 120, 300, 900)
ENDS_MAX = 500
_ends = None                         # read once, then kept here too
_ends_lock = threading.RLock()
_sending = threading.Lock()


def _configured():
    from . import config
    return bool(config.SSO_ENABLED and config.ALERT_URL and len(config.SSO_SECRET or "") >= MIN_SECRET)


def _waiting_ends():
    global _ends
    if _ends is None:
        from . import state
        try:
            stored = json.loads(state.get_setting(ENDS) or "{}")
            _ends = {str(u): {"at": float(z["at"]), "tries": int(z["tries"]), "next": float(z["next"])} for u, z in stored.items()}
        except (ValueError, TypeError, KeyError, AttributeError):
            _ends = {}
    return _ends


def _keep_ends():
    from . import state
    state.set_setting(ENDS, json.dumps(_ends))


def end_alert_sessions(*users):
    """These accounts were deleted, disabled, changed or logged out here: end their sessions in Alert too. In the background,
    repeated until Alert confirms it."""
    from . import background
    if not users or not _configured():
        return
    now = time.time()
    with _ends_lock:
        ends = _waiting_ends()
        for user in users:
            ends.pop(user, None)
            if len(ends) >= ENDS_MAX:
                old = min(ends, key=lambda u: ends[u]["at"])
                del ends[old]
                logger.error("Too many accounts wait for Alert, the sessions of '%s' there end only when they expire", old)
            ends[user] = {"at": now, "tries": 0, "next": 0.0}
        _keep_ends()
    background.submit("sync", _send_ends)


def tick(now):
    """From the thread that sends messages (notifier): hands over what is due."""
    from . import background
    with _ends_lock:
        due = any(_due(z, now) for z in _waiting_ends().values())
    if due and _configured() and not _sending.locked():
        background.submit("sync", _send_ends)


def _due(z, now):
    return z["next"] <= now or z["next"] > now + END_PAUSES[-1]          # far ahead: the clock was corrected


def _send_ends():
    if not _sending.acquire(blocking=False):                             # the one that runs takes the new ones too
        return
    try:
        while True:
            now = time.time()
            with _ends_lock:
                ends = _waiting_ends()
                old = [u for u, z in ends.items() if now - z["at"] >= END_FOR_S]
                for u in old:
                    del ends[u]
                    logger.warning("Alert did not confirm the end of the sessions of '%s' within %d hours, they have expired by now",
                                   u, END_FOR_S // 3600)
                if old:
                    _keep_ends()
                user = next((u for u, z in ends.items() if _due(z, now)), None)
                if user is None:
                    return
                at = ends[user]["at"]
            answer = _end_alert_sessions(user, at)
            with _ends_lock:
                if answer in (200, 404):                                 # 404: an Alert older than 2026.12.085 cannot do it
                    if ends.get(user, {}).get("at") == at:               # not asked for again in the meantime
                        del ends[user]
                else:
                    # without an answer the others would only wait for the same timeout
                    for u in [user] if answer else [u for u, z in ends.items() if _due(z, now)]:
                        z = ends.get(u)
                        if z:
                            z["next"] = time.time() + END_PAUSES[min(z["tries"], len(END_PAUSES) - 1)]
                            z["tries"] += 1
                _keep_ends()
    finally:
        _sending.release()


def _end_alert_sessions(user, at=None):
    """One attempt -> the HTTP status, 0 = no answer. Each has its own id; `iat` stays the time of the removal, so that a later
    ticket of the same person is not refused, and `ago` (seconds since then, the clocks may differ) says the same about
    the sessions."""
    import requests
    from . import config
    from .aegis_block import _alert_url
    now = time.time()
    at = now if at is None else min(at, now)
    ticket = issue(user, "", config.SSO_SECRET, ttl=60 + int(now) - int(at), now=at, aud=REVOKE_AUDIENCE, ago=int(now - at))
    try:
        status = requests.post(_alert_url() + "/api/sso/revoke", json={"ticket": ticket}, timeout=10, allow_redirects=False).status_code
    except requests.RequestException as e:
        logger.warning("Alert did not answer, the sessions of '%s' are ended later: %s", user, type(e).__name__)
        return 0
    if status != 200:
        logger.warning("Alert did not end the sessions of '%s': HTTP %s", user, status)
    return status


def issue(user, role, secret, ttl=60, now=None, aud=AUDIENCE, **more):
    if not isinstance(secret, str) or len(secret) < MIN_SECRET:
        raise ValueError("the SSO secret must have at least %d characters" % MIN_SECRET)
    now = int(time.time() if now is None else now)
    payload = {"u": str(user)[:128], "r": role, "aud": aud, "iat": now, "exp": now + int(ttl), "jti": _b64(os.urandom(12)), **more}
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
