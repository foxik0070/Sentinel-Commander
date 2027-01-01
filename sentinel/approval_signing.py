"""Signed approvals of agent reactions (see agent_proposals.py).

The agent asks its root helper to lock an account or to end AI sessions; the helper does not take the unprivileged agent's word that a
person approved it. The server signs the decision with its own ECDSA P-256 key and the helper verifies it with the
public half, which an administrator copies to each host (/etc/sentinel/approval.pub). The private key is created once
in the data directory, readable by the server's user only; a backup holds it too (backup.py).
"""
import base64
import json
import logging
import os
import tempfile
from datetime import datetime

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from . import config

logger = logging.getLogger("sentinel.chat")
PRIVATE = "approval_signing.key"
PUBLIC = "approval_signing.pub"
VALID_SECONDS = 24 * 3600          # after the decision; the agent's own max_age_hours may be shorter


def _write(path, data, mode):
    """Atomically, never over an existing file (two requests at once must end with one key)."""
    # a temporary file of its own for every caller: the threads of one process must not share it
    fd, tmp = tempfile.mkstemp(prefix=os.path.basename(path) + ".", dir=os.path.dirname(path) or ".")
    with os.fdopen(fd, "wb") as f:
        os.fchmod(f.fileno(), mode)
        f.write(data)
    try:
        os.link(tmp, path)
    except FileExistsError:
        pass
    finally:
        os.unlink(tmp)


def _load():
    path = os.path.join(config.DATA_DIR, PRIVATE)
    if not os.path.exists(path):
        key = ec.generate_private_key(ec.SECP256R1())
        _write(path, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()), 0o600)
        logger.info("[reaction] created the key that signs approvals: %s", path)
    with open(path, "rb") as f:
        key = serialization.load_pem_private_key(f.read(), password=None)
    public = os.path.join(config.DATA_DIR, PUBLIC)
    if not os.path.exists(public):
        _write(public, key.public_key().public_bytes(serialization.Encoding.PEM,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo), 0o644)
    return key


def ensure_key():
    """The key, or None when it cannot be made or read (it is then not replaced: hosts trust the old public half)."""
    try:
        return _load()
    except (OSError, ValueError, TypeError) as e:
        logger.error("[reaction] approvals are not signed: %s: %s", type(e).__name__, e)
        return None


def _epoch(iso):
    return int(datetime.fromisoformat(iso).timestamp())


def sign(host, row):
    """{"data", "sig"} for an approved proposal, or None when it cannot be bound to exactly one account."""
    try:
        steps = json.loads(row["steps"] or "[]")
        users = {s.get("user") for s in steps}
        if len(users) != 1 or not isinstance(next(iter(users)), str):
            return None
        issued = _epoch(row["decided_at"])
        claims = {"v": 1, "purpose": "sentinel-approval", "host": host, "id": row["id"], "kind": row["kind"],
                  "trigger": row["trigger"], "account": users.pop(), "steps": sorted({str(s["step"]) for s in steps}),
                  "proposed": _epoch(row["created_at"]), "issued": issued, "expires": issued + VALID_SECONDS}
    except (ValueError, TypeError, KeyError, AttributeError):
        return None
    key = ensure_key()
    if key is None:
        return None
    data = json.dumps(claims, sort_keys=True, separators=(",", ":"))
    sig = key.sign(data.encode(), ec.ECDSA(hashes.SHA256()))
    return {"data": data, "sig": base64.b64encode(sig).decode()}
