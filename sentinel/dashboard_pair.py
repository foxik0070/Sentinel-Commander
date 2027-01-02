"""Approval of a new wall display (sentinel-dashboard): a signed, short-lived assertion.

A person signed in to Sentinel types the code the display shows, chooses what the display gets and gives the password
again. Sentinel signs that with a secret shared with the dashboard service; the person's browser carries it there. The
two servers do not call each other. It is never a sign-in to Sentinel.

Format: `sdp1.<payload>.<signature>`, both base64url, signature = HMAC-SHA256 over `sdp1.<payload>`.
The same format is checked by sentinel-dashboard (`approval.py` there); change both together.
"""
import base64
import hashlib
import hmac
import json
import time
from urllib.parse import urlsplit

VERSION = "sdp1"
TTL = 180
MIN_SECRET = 32
ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"        # the codes of the dashboard: without 0 O 1 I L
MODES, LANGS, LAYOUTS = ("full", "public"), ("cs", "en"), ("auto", "landscape", "portrait")


class Refused(ValueError):
    """The argument is the name of the field that is wrong."""


def address_ok(url: str) -> bool:
    """The address of the dashboard: https (http only for this machine), nothing but host, port and path."""
    try:
        p = urlsplit(url)
        p.port
    except ValueError:
        return False
    if p.username is not None or p.query or p.fragment or not p.hostname or any(c <= " " or c in '"<>\\' for c in url):
        return False
    return p.scheme == "https" or (p.scheme == "http" and p.hostname in ("localhost", "127.0.0.1", "::1"))


def options(data) -> dict:
    """What the person chose, checked. `data` is the form (or JSON) of the request."""
    text = lambda name: str(data.get(name) or "").strip()
    code = text("code").upper().replace("-", "").replace(" ", "")
    if len(code) != 8 or set(code) - set(ALPHABET):
        raise Refused("code")
    name = text("name")
    if not name or len(name) > 60 or not name.isprintable():
        raise Refused("name")
    chosen = {"code": code, "name": name}
    for key, allowed, default in (("mode", MODES, ""), ("lang", LANGS, "cs"), ("layout", LAYOUTS, "auto")):
        chosen[key] = text(key) or default              # the mode has no default: who sees the screen?
        if chosen[key] not in allowed:
            raise Refused(key)
    night = text("night") or "22-6"
    if night != "off":
        hours = night.split("-")
        if len(hours) != 2 or not all(h.isascii() and h.isdigit() and len(h) <= 2 and int(h) <= 23 for h in hours) \
                or int(hours[0]) == int(hours[1]):
            raise Refused("night")
    chosen["night"] = night
    chosen["sound"], chosen["weak"] = bool(data.get("sound")), bool(data.get("weak"))
    return chosen


def sign(chosen: dict, approver: str, secret: str, now: float = None) -> str:
    payload = {**chosen, "by": approver[:60], "exp": int(now or time.time()) + TTL}
    b64 = lambda raw: base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    body = VERSION + "." + b64(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    return body + "." + b64(hmac.new(secret.encode(), body.encode(), hashlib.sha256).digest())
