"""Local accounts managed in the UI (alongside LDAP and the config.yaml account).

The password is stored only as a bcrypt hash. The role is kept in `user_roles` —
the same as for LDAP users, so the existing role management shows and changes it.

The config.yaml account (web.username) is the mandatory superadmin and emergency
access: it is not in this table, it cannot be deleted or have its role changed
from the UI, and a local account with the same name cannot be created (login
would be ambiguous).
"""
import re
from datetime import datetime, timezone

from . import config, utils
from .state_base import _get_conn, db_lock, logger

ROLE = ("viewer", "operator", "admin", "superadmin")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$")
MIN_LENGTH = 12


def _now():
    return datetime.now(timezone.utc).isoformat()


def reserved_names():
    return {x for x in (config.WEB_USER, getattr(config, 'WEB_VIEWER_USER', '')) if x}


def check_username(username):
    """None = OK, otherwise the reason for rejection."""
    if not username or not _NAME_RE.match(username):
        return "username: 2-64 characters, letters, digits, . _ - (must not start with a symbol)"
    if username in reserved_names():
        return "the username belongs to the config.yaml account"
    return None


def check_password(password, username=""):
    """None = strong enough, otherwise the reason. At least 12 characters and 3 of 4
    classes (lower, upper, digits, other); must not contain the account name."""
    if not password or len(password) < MIN_LENGTH:
        return "the password must have at least %d characters" % MIN_LENGTH
    classes = sum(bool(re.search(v, password)) for v in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
    if classes < 3 and len(password) < 20:
        return "the password must contain at least 3 of 4: lowercase, uppercase letters, digits, other characters (or have 20+ characters)"
    if username and username.lower() in password.lower():
        return "the password must not contain the account name"
    return None


def _hash(password):
    import bcrypt
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()


def verify(username, password):
    """True when the local account exists, is enabled and the password matches."""
    if not username or not password:
        return False
    with db_lock:
        conn = _get_conn()
        try:
            r = conn.execute("SELECT password_hash, enabled FROM local_users WHERE username = ?",
                             (username,)).fetchone()
        finally:
            conn.close()
    if not r or not r[1]:
        return False
    try:
        import bcrypt
        ok = bcrypt.checkpw(password.encode(), str(r[0]).encode())
    except Exception as e:
        logger.error("local_users: password verification failed: %s", e)
        return False
    if ok:
        with db_lock:
            conn = _get_conn()
            try:
                conn.execute("UPDATE local_users SET last_login = ? WHERE username = ?", (_now(), username))
                conn.commit()
            finally:
                conn.close()
    return ok


def password_hash(username):
    """The stored hash, '' without such an account."""
    with db_lock:
        conn = _get_conn()
        try:
            r = conn.execute("SELECT password_hash FROM local_users WHERE username = ?", (username,)).fetchone()
        finally:
            conn.close()
    return str(r[0]) if r else ""


def _forget_phones(conn, username):
    """Phone keys of the account: they stop with the password, a disabled or a deleted account."""
    conn.execute("DELETE FROM phone_keys WHERE username = ? COLLATE NOCASE", (username,))


def is_enabled(username):
    """True/False for a local account, None when there is no local account of that name."""
    with db_lock:
        conn = _get_conn()
        try:
            r = conn.execute("SELECT enabled FROM local_users WHERE username = ?", (username,)).fetchone()
        finally:
            conn.close()
    return None if r is None else bool(r[0])


def name_taken(username):
    """Is there a local account of this name, ignoring case?"""
    with db_lock:
        conn = _get_conn()
        try:
            return bool(conn.execute("SELECT 1 FROM local_users WHERE lower(username) = lower(?)",
                                     (username,)).fetchone())
        finally:
            conn.close()


def list_users():
    with db_lock:
        conn = _get_conn()
        try:
            rows = conn.execute(
                "SELECT u.username, COALESCE(r.role, 'viewer'), u.enabled, u.created_at, u.created_by, "
                "u.password_changed_at, u.last_login, u.note FROM local_users u "
                "LEFT JOIN user_roles r ON r.username = u.username ORDER BY u.username").fetchall()
        finally:
            conn.close()
    k = ("username", "role", "enabled", "created_at", "created_by", "password_changed_at", "last_login", "note")
    return [dict(zip(k, x), enabled=bool(x[2])) for x in rows]


def _set_role(conn, username, role, actor):
    conn.execute("INSERT INTO user_roles (username, role) VALUES (?, ?) "
                 "ON CONFLICT(username) DO UPDATE SET role = excluded.role, updated_at = datetime('now')",
                 (username, role))


def _forget_messages(conn, username):
    import secrets

    from . import people_messages
    people_messages.forget(conn, username, "deleted-" + secrets.token_hex(4))


def create(username, password, role, actor, note=""):
    reason = check_username(username) or check_password(password, username)
    if reason:
        raise ValueError(reason)
    if role not in ROLE:
        raise ValueError("unknown role")
    h = _hash(password)
    with db_lock:
        conn = _get_conn()
        try:
            if conn.execute("SELECT 1 FROM local_users WHERE username = ?", (username,)).fetchone():
                raise ValueError("account already exists")
            now = _now()
            conn.execute("INSERT INTO local_users (username, password_hash, enabled, created_at, created_by, "
                         "password_changed_at, note) VALUES (?, ?, 1, ?, ?, ?, ?)",
                         (username, h, now, actor, now, (note or "")[:200]))
            _set_role(conn, username, role, actor)
            # keys left by an earlier account of this name must not start working for the new one
            removed = [r[0] for r in conn.execute("SELECT name FROM api_keys WHERE created_by = ? ORDER BY name",
                                                  (username,)).fetchall()]
            conn.execute("DELETE FROM api_keys WHERE created_by = ?", (username,))
            _forget_phones(conn, username)
            _forget_messages(conn, username)           # nor the messages of that person be read by the new one
            conn.commit()
        finally:
            conn.close()
    if removed:
        utils.log_message("[local_users] creating '%s' removed API keys created under that name before (an LDAP "
                          "person or an earlier account): %s" % (username, ", ".join(removed)))
    return removed


def change_password(username, password):
    reason = check_password(password, username)
    if reason:
        raise ValueError(reason)
    h = _hash(password)
    with db_lock:
        conn = _get_conn()
        try:
            n = conn.execute("UPDATE local_users SET password_hash = ?, password_changed_at = ? WHERE username = ?",
                             (h, _now(), username)).rowcount
            if n:
                _forget_phones(conn, username)
            conn.commit()
        finally:
            conn.close()
    if not n:
        raise LookupError("account does not exist")


def set_enabled(username, enable):
    with db_lock:
        conn = _get_conn()
        try:
            n = conn.execute("UPDATE local_users SET enabled = ? WHERE username = ?",
                             (1 if enable else 0, username)).rowcount
            if n and not enable:
                _forget_phones(conn, username)
            conn.commit()
        finally:
            conn.close()
    if not n:
        raise LookupError("account does not exist")


def delete(username):
    with db_lock:
        conn = _get_conn()
        try:
            n = conn.execute("DELETE FROM local_users WHERE username = ?", (username,)).rowcount
            if n:                  # without a local account the row is the role of an LDAP or config user
                conn.execute("DELETE FROM user_roles WHERE username = ?", (username,))
                conn.execute("DELETE FROM user_notify WHERE username = ?", (username,))          # its alerts stop with it
                _forget_messages(conn, username)
                _forget_phones(conn, username)
            conn.commit()
        finally:
            conn.close()
    if not n:
        raise LookupError("account does not exist")
