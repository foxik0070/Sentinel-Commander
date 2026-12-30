"""Server side of the agent protocol extras: replay protection for signed requests, capabilities, token rotation.

Signatures are described in agent_signing.py. A signed request is accepted once: its nonce is remembered for twice
the allowed clock skew, so a copied request cannot be played again.
"""
import ipaddress
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone

from . import agent_relay, agent_signing, config

INGEST_PATH = "/api/v1/agent/ingest"
MAX_SKEW = 300
_NONCE_TTL = 2 * MAX_SKEW
_MAX_NONCES = 50000
GRACE_SECONDS = 3600            # the previous token stays valid this long after a rotation

_nonces = {}                    # (hostname, nonce) -> expiry
_nonce_lock = threading.Lock()
_capabilities = {}              # hostname -> set of capability names, from the last report
_signed = {}                    # hostname -> was its last request signed


def reset():
    """For tests."""
    with _nonce_lock:
        _nonces.clear()
    _capabilities.clear()
    _signed.clear()


def mode():
    """'off' (signatures are not looked at), 'verify' (checked when present; the default) or 'require'."""
    m = str(getattr(config, "AGENT_SIGNATURE_MODE", "verify") or "verify").lower()
    return m if m in ("off", "verify", "require") else "verify"


def seen_before(hostname, nonce, now=None):
    """True when this nonce was already used by this host; otherwise remembers it."""
    now = time.time() if now is None else now
    with _nonce_lock:
        if len(_nonces) > _MAX_NONCES:                      # never grows without bound
            for k in [k for k, exp in _nonces.items() if exp < now]:
                del _nonces[k]
            if len(_nonces) > _MAX_NONCES:
                for k in list(_nonces)[:_MAX_NONCES // 2]:   # the oldest; all of them would let everything be played again
                    del _nonces[k]
        key = (hostname, nonce)
        if _nonces.get(key, 0) > now:
            return True
        _nonces[key] = now + _NONCE_TTL
        return False


def forget_nonce(hostname, nonce):
    """The request was not stored after all: a proxy may deliver the same one again."""
    with _nonce_lock:
        _nonces.pop((hostname, nonce), None)


def open_envelope(request, body):
    """(envelope or None, value for the answer header or None) of a request that came through a proxy."""
    from . import state
    value = request.headers.get(agent_relay.HEADER)
    if not value:
        return None, None
    named = agent_relay.parse(value)
    if not named:
        return None, "refused bad"
    try:
        ipaddress.ip_address(named.addr)
    except ValueError:
        return None, "refused bad"
    keys = []
    if named.id in config.AGENT_RELAYS and state.is_agent_approved(named.id):
        keys = state.agent_token_candidates(named.id)
    if not keys:
        return None, "refused unknown"
    env, why = agent_relay.verify(value, keys, request.path, body,
                                  request.headers.get(agent_relay.SIGNATURE), int(time.time()),
                                  config.AGENT_RELAY_MAX_AGE_HOURS * 3600)
    return env, "ok" if env else "refused " + why


def check(hostname, header, body, tokens, now=None, stored=None):
    """(token that matched, None) for a valid, fresh request or (None, reason): malformed / skew / bad / replay.
    `stored` = the envelope of a request that waited in a proxy: its time is compared with the time the proxy received it."""
    parsed = agent_signing.parse(header)
    if not parsed:
        return None, "malformed"
    reason = "bad"
    for t in tokens:
        reason = agent_signing.verify(t, "POST", INGEST_PATH, body, header, now=stored.recv if stored else now, max_skew=MAX_SKEW)
        if reason is None:
            if stored:
                from . import state
                if state.relay_nonce_known(hostname, parsed[1]):
                    return None, "replay"
            if seen_before(hostname, parsed[1], now):
                return None, "replay"
            return t, None
    return None, reason


def note_capabilities(hostname, caps):
    """What the agent said in ITS LAST report. A report without the field (an older agent, or a different one that
    took over the name) clears it: a feature is used only for an agent that announces it every time."""
    if isinstance(caps, list):
        _capabilities[hostname] = {str(c)[:40] for c in caps[:20]}
    else:
        _capabilities.pop(hostname, None)


def note_signed(hostname, signed):
    """Whether the last request of this machine carried a valid signature (kept in memory; a restart of Sentinel
    refills it within a minute)."""
    _signed[hostname] = bool(signed)


def unsigned_hosts():
    return sorted(h for h, ok in _signed.items() if not ok)


def has(hostname, capability):
    return capability in _capabilities.get(hostname, ())


def rotation_days():
    try:
        return max(0, int(getattr(config, "AGENT_TOKEN_ROTATE_DAYS", 0) or 0))
    except (TypeError, ValueError):
        return 0


def rotation_due(rotated_at, issued_ok, now=None):
    """True when the agent's token is older than the configured number of days (0 = never)."""
    days = rotation_days()
    if not days or not issued_ok:
        return False
    now = now or datetime.now(timezone.utc)
    try:
        last = datetime.fromisoformat(rotated_at) if rotated_at else None
    except ValueError:
        last = None
    return last is None or now - last >= timedelta(days=days)


def new_token():
    return secrets.token_hex(32)
