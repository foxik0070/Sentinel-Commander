"""The envelope of a relayed request and the signature of an agent (PROTOCOL.md, sections 2 and 3).

    X-Sentinel-Relay: v1 id=<name> ts=<sent> recv=<received> stored=<0|1> addr=<client address> sig=<64 hex>

Only the standard library, no import from the rest of the program: the server is meant to have a copy of this file.
"""
import hashlib
import hmac
import os
import re
from collections import namedtuple

HEADER = "X-Sentinel-Relay"
SIGNATURE = "X-Sentinel-Signature"
MAX_SKEW = 300

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", re.ASCII)
_ENVELOPE = re.compile(r"v1 id=([A-Za-z0-9][A-Za-z0-9._-]{0,127}) ts=(\d{9,12}) recv=(\d{9,12}) stored=([01]) "
                       r"addr=([0-9a-fA-F.:]{2,45}) sig=([0-9a-f]{64})", re.ASCII)
_AGENT = re.compile(r"v1 ts=(\d{9,12}) nonce=([0-9a-f]{16,64}) sig=([0-9a-f]{64})", re.ASCII)

Envelope = namedtuple("Envelope", "id ts recv stored addr sig")
AgentSignature = namedtuple("AgentSignature", "ts nonce sig")


def _hmac(key, *lines):
    return hmac.new(key.encode(), "\n".join(lines).encode(), hashlib.sha256).hexdigest()


def _signature(key, name, ts, recv, stored, addr, path, body, agent_signature):
    return _hmac(key, "relay-v1", name, str(ts), str(recv), str(int(stored)), addr, "POST", path,
                 hashlib.sha256(body).hexdigest(), hashlib.sha256((agent_signature or "").encode()).hexdigest())


def seal(key, name, ts, recv, stored, addr, path, body, agent_signature):
    """The value of the header."""
    sig = _signature(key, name, ts, recv, stored, addr, path, body, agent_signature)
    return f"v1 id={name} ts={ts} recv={recv} stored={int(stored)} addr={addr} sig={sig}"


def parse(value):
    m = _ENVELOPE.fullmatch(value or "")
    return Envelope(m[1], int(m[2]), int(m[3]), m[4] == "1", m[5], m[6]) if m else None


def verify(value, keys, path, body, agent_signature, now, max_age):
    """(envelope, None) or (None, reason): bad, skew or old. `keys` are the valid tokens of the proxy named in it."""
    e = parse(value)
    if not e or not any(hmac.compare_digest(e.sig, _signature(k, e.id, e.ts, e.recv, e.stored, e.addr, path, body,
                                                              agent_signature)) for k in keys):
        return None, "bad"
    if abs(now - e.ts) > MAX_SKEW or e.recv > e.ts:
        return None, "skew"
    if e.stored and now - e.recv > max_age:
        return None, "old"
    return e, None


def parse_agent(value):
    m = _AGENT.fullmatch((value or "").strip())
    return AgentSignature(int(m[1]), m[2], m[3]) if m else None


def sign_agent(token, path, body, ts, nonce=None):
    """The signature of an agent, the same as in sentinel-agent (signing.py)."""
    nonce = nonce or os.urandom(8).hex()
    return f"v1 ts={ts} nonce={nonce} sig=" + _hmac(token, "v1", str(ts), nonce, "POST", path, hashlib.sha256(body).hexdigest())
