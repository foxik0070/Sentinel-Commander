"""Config snapshots, sessions, API keys, TOTP, thresholds, custom patterns, sentinel errors, AI sessions.

Part of the state_issues split; everything is re-exported from sentinel.state_issues."""
import hmac
import ipaddress
import sqlite3
import time
import json
from datetime import datetime, timedelta, timezone
from . import config
from .state_base import logger, db_lock, _get_conn
from .state_issues_lifecycle import (
    mark_resolved,
)
from .state_issues_problems import (
    save_problem,
)


# ── Config History ────────────────────────────────────────────────────────────

def save_config_snapshot(content: str):
    """Saves a snapshot of config.yaml to the DB, keeps at most the last 5."""
    import hashlib as _hl
    content_hash = _hl.md5(content.encode()).hexdigest()
    with db_lock:
        try:
            conn = _get_conn()
            # Do not store a duplicate (same hash)
            exists = conn.execute(
                "SELECT 1 FROM config_history WHERE content_hash=? ORDER BY timestamp DESC LIMIT 1",
                (content_hash,)
            ).fetchone()
            if not exists:
                conn.execute(
                    "INSERT INTO config_history (content, content_hash) VALUES (?,?)",
                    (content, content_hash)
                )
                # Prune — ponechat max 5
                conn.execute(
                    "DELETE FROM config_history WHERE id NOT IN "
                    "(SELECT id FROM config_history ORDER BY timestamp DESC LIMIT 5)"
                )
                conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"save_config_snapshot: {e}")

def get_config_history() -> list:
    try:
        conn = _get_conn()
        rows = conn.execute(
            "SELECT id, timestamp, content_hash FROM config_history ORDER BY timestamp DESC LIMIT 5"
        ).fetchall()
        conn.close()
        return [{"id": r[0], "timestamp": r[1], "hash": r[2]} for r in rows]
    except Exception as e:
        logger.error(f"get_config_history: {e}")
        return []

def get_config_snapshot(snapshot_id: int) -> str | None:
    try:
        conn = _get_conn()
        row = conn.execute("SELECT content FROM config_history WHERE id=?", (snapshot_id,)).fetchone()
        conn.close()
        return row[0] if row else None
    except Exception as e:
        logger.error(f"get_config_snapshot: {e}")
        return None

# ── Session Management ────────────────────────────────────────────────────────

def session_register(session_uuid: str, username: str, role: str, ip: str, user_agent: str):
    with db_lock:
        try:
            conn = _get_conn()
            now = datetime.now(timezone.utc).isoformat()
            conn.execute(
                "INSERT OR REPLACE INTO active_sessions (session_uuid, username, role, ip, user_agent, created_at, last_seen) VALUES (?,?,?,?,?,?,?)",
                (session_uuid, username, role, ip, user_agent[:200], now, now)
            )
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"session_register: {e}")

def session_from_address(username: str, ip: str) -> bool:
    """Is this account signed in from this address already?"""
    try:
        conn = _get_conn()
        try:
            return conn.execute("SELECT 1 FROM active_sessions WHERE username=? COLLATE NOCASE AND ip=? LIMIT 1",
                                (username, ip)).fetchone() is not None
        finally:
            conn.close()
    except Exception as e:
        logger.error(f"session_from_address: {e}")
        return False

def session_exists(session_uuid: str) -> bool:
    """True while the login is still registered. Logout, revocation and a password
    reset delete the row, so a copied cookie stops working — also after a restart,
    when the in-memory blacklist is empty. On a DB error the session is let through
    (an unavailable DB must not log everyone out)."""
    try:
        conn = _get_conn()
        try:
            return conn.execute("SELECT 1 FROM active_sessions WHERE session_uuid=?",
                                (session_uuid,)).fetchone() is not None
        finally:
            conn.close()
    except Exception as e:
        logger.error(f"session_exists: {e}")
        return True

def session_touch(session_uuid: str):
    try:
        conn = _get_conn()
        conn.execute("UPDATE active_sessions SET last_seen=datetime('now') WHERE session_uuid=?", (session_uuid,))
        conn.commit()
        conn.close()
    except Exception: pass

def session_remove(session_uuid: str):
    with db_lock:
        try:
            conn = _get_conn()
            # Before deleting, compute how long the session lasted — otherwise that
            # information disappears with the row and "how long was online" cannot be found.
            row = conn.execute(
                "SELECT username, created_at, last_seen FROM active_sessions WHERE session_uuid=?",
                (session_uuid,)
            ).fetchone()
            conn.execute("DELETE FROM active_sessions WHERE session_uuid=?", (session_uuid,))
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"session_remove: {e}")
            return
    if row:
        try:
            from .state_agents import user_audit_add_online
            start = datetime.fromisoformat(str(row[1]).replace('Z', '+00:00'))
            end = datetime.fromisoformat(str(row[2]).replace('Z', '+00:00'))
            user_audit_add_online(row[0], int((end - start).total_seconds()))
        except Exception as e:
            logger.debug(f"session_remove: session duration cannot be computed: {e}")

def list_sessions() -> list:
    try:
        conn = _get_conn()
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, session_uuid, username, role, ip, user_agent, created_at, last_seen "
            "FROM active_sessions ORDER BY last_seen DESC"
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as e:
        logger.error(f"list_sessions: {e}")
        return []

def revoke_session(session_id: int) -> str | None:
    """Deletes the session from the DB and returns session_uuid for the blacklist."""
    with db_lock:
        try:
            conn = _get_conn()
            row = conn.execute("SELECT session_uuid FROM active_sessions WHERE id=?", (session_id,)).fetchone()
            if row:
                conn.execute("DELETE FROM active_sessions WHERE id=?", (session_id,))
                conn.commit()
                conn.close()
                return row[0]
            conn.close()
        except Exception as e:
            logger.error(f"revoke_session: {e}")
        return None

def prune_stale_sessions(hours: int = 24):
    """Removes sessions inactive for longer than N hours."""
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM active_sessions WHERE julianday(last_seen) < julianday('now', ?)", (f'-{hours} hours',))
            conn.commit()
            conn.close()
        except Exception: pass

def prune_revoked_sessions(days: int = 30):
    """No-op: revoked sessions are already deleted by revoke_session()."""
    pass

# ── Agent Thresholds ───────────────────────────────────────────────────────────

def get_agent_thresholds(hostname: str) -> list:
    try:
        conn = _get_conn()
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM agent_thresholds WHERE hostname=? ORDER BY created_at ASC", (hostname,)
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as e:
        logger.error(f"get_agent_thresholds: {e}")
        return []

def set_agent_threshold(hostname: str, metric_pattern: str, above=None, below=None,
                        channel: str = 'agent', created_by: str = '') -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute(
                "INSERT INTO agent_thresholds (hostname, metric_pattern, above, below, channel, created_by) VALUES (?,?,?,?,?,?)",
                (hostname, metric_pattern, above, below, channel, created_by)
            )
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"set_agent_threshold: {e}")
            return False

def delete_agent_threshold(threshold_id: int) -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM agent_thresholds WHERE id=?", (threshold_id,))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"delete_agent_threshold: {e}")
            return False

def check_agent_thresholds(hostname: str, metrics_dict: dict):
    """Evaluate per-agent threshold rules against incoming metric values.
    Creates an issue when a threshold is exceeded; resolves it when OK again.
    Skips rules whose metric_pattern doesn't match any key in metrics_dict."""
    import fnmatch as _fnm
    try:
        rules = get_agent_thresholds(hostname)
    except Exception:
        return
    for rule in rules:
        pattern = rule.get('metric_pattern', '*')
        above   = rule.get('above')
        below   = rule.get('below')
        channel = rule.get('channel') or 'agent'
        rid     = rule.get('id')
        unique_key = f"THRESH|{hostname}|{rid}"

        matched_metric = None
        val_f = None
        for metric, val in metrics_dict.items():
            if _fnm.fnmatch(metric, pattern):
                try:
                    val_f = float(val)
                    matched_metric = metric
                    break
                except (ValueError, TypeError):
                    continue
        if matched_metric is None:
            continue  # metric absent from payload — leave issue state unchanged

        triggered = False
        direction = ''
        thresh_val = None
        if above is not None and val_f > float(above):
            triggered = True
            direction = 'above'
            thresh_val = above
        elif below is not None and val_f < float(below):
            triggered = True
            direction = 'below'
            thresh_val = below

        if triggered:
            msg = f"Threshold [{direction} {thresh_val}]: {matched_metric} = {val_f:.2f}"
            try:
                save_problem(unique_key, {
                    "status": "active",
                    "channel_type": channel,
                    "host": hostname,
                    "last_line": msg,
                    "plugin_name": "agent_threshold",
                    "last_seen": datetime.now(timezone.utc).isoformat(),
                    "missing_count": 0,
                })
            except Exception as e:
                logger.error(f"check_agent_thresholds save_problem: {e}")
        else:
            try:
                mark_resolved(unique_key)
            except Exception:
                pass

# ── Custom Patterns ────────────────────────────────────────────────────────────

def get_custom_patterns() -> list:
    try:
        conn = _get_conn()
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM custom_patterns ORDER BY name ASC").fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as e:
        logger.error(f"get_custom_patterns: {e}")
        return []

def add_custom_pattern(name: str, plugin: str, pattern: str, channel: str = 'agent', created_by: str = '') -> bool:
    from .plugin_manager import _compile_ok            # also refuses nested repetition, which can hang on a line
    if not _compile_ok(pattern.strip()):
        return False
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute(
                "INSERT INTO custom_patterns (name, plugin, pattern, channel, created_by) VALUES (?,?,?,?,?)",
                (name.strip(), plugin.strip(), pattern.strip(), channel.strip(), created_by)
            )
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"add_custom_pattern: {e}")
            return False

def delete_custom_pattern(pattern_id: int) -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM custom_patterns WHERE id=?", (pattern_id,))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"delete_custom_pattern: {e}")
            return False

def toggle_custom_pattern(pattern_id: int) -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("UPDATE custom_patterns SET enabled=1-enabled WHERE id=?", (pattern_id,))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"toggle_custom_pattern: {e}")
            return False

# ── Sentinel Error Log ─────────────────────────────────────────────────────────

def log_sentinel_error(source: str, message: str, level: str = 'ERROR', traceback: str = None):
    try:
        conn = _get_conn()
        conn.execute(
            "INSERT INTO sentinel_errors (source, level, message, traceback) VALUES (?,?,?,?)",
            (source[:64], level, message[:1000], (traceback or '')[:2000])
        )
        conn.commit()
        conn.close()
    except Exception:
        pass  # Must not raise — called from error handlers

def get_sentinel_errors(limit: int = 50) -> list:
    try:
        conn = _get_conn()
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, timestamp, source, level, message FROM sentinel_errors ORDER BY timestamp DESC LIMIT ?",
            (limit,)
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as e:
        logger.error(f"get_sentinel_errors: {e}")
        return []

def prune_sentinel_errors(days: int = 7):
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM sentinel_errors WHERE timestamp < datetime('now', ?)", (f'-{days} days',))
            conn.commit()
            conn.close()
        except Exception: pass

# ── API Keys ───────────────────────────────────────────────────────────────────

import hashlib as _hashlib

def _hash_api_key(raw_key: str) -> str:
    return _hashlib.sha256(raw_key.encode()).hexdigest()

PHONE_KEY = "mobile-"               # the app makes a key of this name for itself; it ends unless the phone keeps renewing it
PHONE_KEY_DAYS = 90


def phone_key_end(name, wanted=None):
    """When a key of this name ends: one of a phone after 90 days at the latest, any other as it was asked for."""
    if not str(name).startswith(PHONE_KEY):
        return wanted
    latest = datetime.now(timezone.utc) + timedelta(days=PHONE_KEY_DAYS)
    end = parse_expiry(wanted) if wanted else None
    return wanted if end and end < latest else latest.isoformat(timespec="seconds")


def renew_phone_key(key_id: int):
    """(end, was it moved) of a key of a phone, None when it is not one. Nothing but the end changes."""
    with db_lock:
        conn = _get_conn()
        try:
            row = conn.execute("SELECT name, expires_at FROM api_keys WHERE id=?", (key_id,)).fetchone()
            if not row or not str(row[0]).startswith(PHONE_KEY):
                return None
            end = parse_expiry(row[1]) if row[1] else None
            if end and end - datetime.now(timezone.utc) > timedelta(days=PHONE_KEY_DAYS - 7):       # renewed this week: no write
                return row[1], False
            new = phone_key_end(row[0])
            conn.execute("UPDATE api_keys SET expires_at=? WHERE id=?", (new, key_id))
            return new, True
        finally:
            conn.close()


def api_key_alive(key_id: int) -> bool:
    conn = _get_conn()
    try:
        row = conn.execute("SELECT expires_at FROM api_keys WHERE id=?", (key_id,)).fetchone()
    finally:
        conn.close()
    end = row and row[0] and parse_expiry(row[0])
    return bool(row) and not (end and datetime.now(timezone.utc) > end)


def create_api_key(name: str, scope: str = 'read', expires_at=None, created_by: str = '', hosts=None, messages=False,
                   networks=None) -> str:
    """Creates a new API key, returns the raw token (shown only once)."""
    import secrets as _sec
    raw = _sec.token_hex(32)
    key_hash = _hash_api_key(raw)
    expires_at = phone_key_end(name, expires_at)
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute(
                "INSERT INTO api_keys (name, key_hash, scope, expires_at, created_by, hosts, messages, networks) VALUES (?,?,?,?,?,?,?,?)",
                (name, key_hash, scope, expires_at, created_by, json.dumps([str(h).strip()[:120] for h in (hosts or []) if str(h).strip()][:100]), int(bool(messages)),
                 ','.join(networks or []))
            )
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"DB Error create_api_key: {e}")
            return ''
    return raw

def list_api_keys() -> list:
    try:
        conn = _get_conn()
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, name, scope, expires_at, created_by, created_at, last_used, COALESCE(hosts, '[]') AS hosts, COALESCE(messages, 0) AS messages, COALESCE(networks, '') AS networks FROM api_keys ORDER BY created_at DESC"
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as e:
        logger.error(f"DB Error list_api_keys: {e}")
        return []

def delete_api_key(key_id: int) -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM api_keys WHERE id=?", (key_id,))
            conn.execute("DELETE FROM dashboard_links WHERE key_id=?", (key_id,))
            conn.execute("DELETE FROM display_settings WHERE key_id=?", (key_id,))
            conn.execute("DELETE FROM client_reports WHERE key_id=?", (key_id,))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"DB Error delete_api_key: {e}")
            return False

def set_api_key_messages(key_id: int, owner: str, on: bool) -> bool:
    """The right to messages, of the owner's own key only."""
    with db_lock:
        conn = _get_conn()
        try:
            n = conn.execute("UPDATE api_keys SET messages=? WHERE id=? AND created_by=? AND created_by!=''", (int(on), key_id, owner)).rowcount
            conn.commit()
            return bool(n)
        finally:
            conn.close()

def set_api_key_owner(key_id: int, owner: str) -> None:
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("UPDATE api_keys SET created_by=? WHERE id=?", (owner, key_id))
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"DB Error set_api_key_owner: {e}")

def delete_api_keys_of(username: str) -> int:
    """Removes every key a person created (their account is being deleted)."""
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM display_settings WHERE key_id IN (SELECT id FROM api_keys WHERE created_by=?)", (username,))
            conn.execute("DELETE FROM client_reports WHERE key_id IN (SELECT id FROM api_keys WHERE created_by=?)", (username,))
            n = conn.execute("DELETE FROM api_keys WHERE created_by=?", (username,)).rowcount
            conn.commit()
            conn.close()
            return n
        except Exception as e:
            logger.error(f"DB Error delete_api_keys_of: {e}")
            return 0

def api_key_name_taken(name: str) -> bool:
    """A key must not carry the name of an account (or of the identity of a key)."""
    n = name.strip().lower()
    from . import config
    names = {"admin", str(config.WEB_USER), str(getattr(config, "WEB_VIEWER_USER", "") or "")}
    for attr in ("LDAP_SUPERADMINS", "LDAP_ADMINS", "LDAP_OPERATORS", "LDAP_VIEWERS"):
        names.update(str(x) for x in getattr(config, attr, None) or [])
    conn = _get_conn()
    try:
        for table in ("local_users", "user_roles", "user_audit"):
            names.update(str(r[0]) for r in conn.execute("SELECT username FROM %s" % table))
    finally:
        conn.close()
    return n.startswith(("apikey:", "@")) or n in {x.lower() for x in names if x}

_unreadable_expiry: set = set()             # logged once each


def parse_expiry(value):
    """The end of validity of a key as an aware datetime, None when the text cannot be read. A date alone = its end."""
    v = str(value or "").strip()
    for fmt in (None, "%d.%m.%Y", "%d. %m. %Y"):
        try:
            exp = datetime.fromisoformat(v.replace("Z", "+00:00")) if fmt is None else datetime.strptime(v, fmt)
        except ValueError:
            continue
        if fmt or len(v) == 10:
            exp += timedelta(days=1)
        return exp if exp.tzinfo else exp.replace(tzinfo=timezone.utc)
    return None


def _from_networks(networks: str) -> bool:
    """Is the request in hand from one of these networks? Without a request there is no address to judge."""
    from flask import has_request_context
    if not has_request_context():
        return True
    from .auth import get_real_ip
    try:
        ip = ipaddress.ip_address(get_real_ip())
        return any(ip in ipaddress.ip_network(n) for n in networks.split(','))
    except ValueError:                          # unreadable: a restricted key is not widened
        return False


def verify_api_key(raw_key: str) -> dict | None:
    """Returns key record if valid and not expired, else None. Updates last_used."""
    key_hash = _hash_api_key(raw_key)
    try:
        conn = _get_conn()
        row = conn.execute(
            "SELECT id, name, scope, expires_at, COALESCE(hosts, '[]'), COALESCE(created_by, ''), COALESCE(messages, 0), COALESCE(networks, '') FROM api_keys WHERE key_hash=?",
            (key_hash,)
        ).fetchone()
        if not row:
            conn.close()
            return None
        # Check expiry
        if row[3]:
            exp = parse_expiry(row[3])
            if exp is None and row[0] not in _unreadable_expiry:
                _unreadable_expiry.add(row[0])           # still accepted: cutting it off could stop something in use
                logger.warning("API key %s: its expiry %r cannot be read, so it never expires. Create a new one.", row[0], row[3])
            if exp is not None and datetime.now(timezone.utc) > exp:
                conn.close()
                return None
        if row[7] and not _from_networks(row[7]):
            conn.close()
            logger.warning("API key %s refused: used from outside its networks", row[0])
            return None
        now = datetime.now(timezone.utc).isoformat()
        conn.execute("UPDATE api_keys SET last_used=? WHERE id=?", (now, row[0]))
        conn.commit()
        conn.close()
        try:
            _hosts = [str(h) for h in json.loads(row[4] or "[]")]
        except ValueError:
            _hosts = []
        return {"id": row[0], "name": row[1], "scope": row[2], "hosts": _hosts, "created_by": row[5], "messages": bool(row[6])}
    except Exception as e:
        logger.error(f"DB Error verify_api_key: {e}")
        return None

# ── Agent issue lookup ─────────────────────────────────────────────────────────


# ── TOTP 2FA (346) ────────────────────────────────────────────────────────────

def totp_get(username: str) -> dict | None:
    """Returns the TOTP record for the user or None. When it cannot be read it raises: "no second factor" would let
    the password alone in."""
    conn = _get_conn()
    try:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM user_totp WHERE username=? COLLATE NOCASE ORDER BY enabled DESC, username=? DESC",
                           (username, username)).fetchone()
        return dict(row) if row else None
    except sqlite3.Error as e:
        logger.error(f"totp_get: {e}")
        raise
    finally:
        conn.close()

def _forget_phone_keys(conn, username):
    """Phone keys sign instead of a password and a code (phone_keys.py): a change of the second factor ends them. Removed
    at once, not at their next use: turned on and off again, the account would look as before."""
    conn.execute("DELETE FROM phone_keys WHERE username=? COLLATE NOCASE", (username,))


def totp_setup(username: str) -> str:
    """Generates a new TOTP secret (disabled until confirmed). Returns the secret."""
    import pyotp
    secret = pyotp.random_base32()
    with db_lock:
        try:
            conn = _get_conn()
            if conn.execute("SELECT 1 FROM user_totp WHERE username=? AND enabled=1", (username,)).fetchone():
                _forget_phone_keys(conn, username)
            conn.execute(
                "INSERT INTO user_totp (username, totp_secret, enabled) VALUES (?,?,0) "
                "ON CONFLICT(username) DO UPDATE SET totp_secret=excluded.totp_secret, enabled=0, last_step=0",
                (username, secret)
            )
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"totp_setup: {e}")
    return secret

def totp_enable(username: str, code: str) -> bool:
    """Verifies the TOTP code and activates 2FA. Returns True on success."""
    try:
        record = totp_get(username)
        if not record:
            return False
        step = _totp_step(record['totp_secret'], code)
        if step is None:
            return False
        with db_lock:
            conn = _get_conn()
            conn.execute("UPDATE user_totp SET enabled=1, last_step=? WHERE username=?",      # the code is used up
                         (step, record['username']))
            _forget_phone_keys(conn, record['username'])
            conn.commit()
            conn.close()
        return True
    except Exception as e:
        logger.error(f"totp_enable: {e}")
        return False

def totp_disable(username: str) -> bool:
    """Deactivates 2FA for the user. Passkeys go with it: they are only another way through the same step."""
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM user_passkeys WHERE username=? COLLATE NOCASE", (username,))
            conn.execute("DELETE FROM user_totp WHERE username=? COLLATE NOCASE", (username,))
            _forget_phone_keys(conn, username)
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"totp_disable: {e}")
            return False

def _totp_step(secret: str, code) -> int | None:
    """The time step this code belongs to (now, the one before or after), None when it is wrong."""
    import pyotp
    totp = pyotp.TOTP(secret)
    now = int(time.time()) // totp.interval
    return next((s for s in (now - 1, now, now + 1)
                 if hmac.compare_digest(totp.at(s * totp.interval).encode(), str(code).encode())), None)

def totp_verify(username: str, code: str) -> bool:
    """Verifies a TOTP code. Returns True if 2FA is not active or the code is correct and newer than the
    last accepted one (a code seen or overheard cannot be used again)."""
    try:
        record = totp_get(username)
        if not record or not record.get('enabled'):
            return True
        step = _totp_step(record['totp_secret'], code)
        if step is None:
            return False
        with db_lock:
            conn = _get_conn()
            used = conn.execute("UPDATE user_totp SET last_step=? WHERE username=? AND COALESCE(last_step,0)<?",
                                (step, record['username'], step)).rowcount
            conn.commit()
            conn.close()
        return used == 1
    except Exception as e:
        logger.error(f"totp_verify: {e}")
        return False

def passkey_list(username: str) -> list:
    """The passkeys of the user, oldest first. Raises when they cannot be read."""
    conn = _get_conn()
    try:
        conn.row_factory = sqlite3.Row
        return [dict(r) for r in conn.execute(
            "SELECT * FROM user_passkeys WHERE username=? COLLATE NOCASE ORDER BY created_at, rowid", (username,))]
    finally:
        conn.close()

def passkey_add(username: str, name: str, record: dict) -> bool:
    """False when this credential is registered already (to anybody)."""
    with db_lock:
        conn = _get_conn()
        try:
            conn.execute("INSERT INTO user_passkeys (cred_id, username, name, public_key, alg, origin, sign_count) "
                         "VALUES (?,?,?,?,?,?,?)", (record['cred_id'], username, name, record['public_key'], record['alg'],
                                                    record['origin'], record['sign_count']))
            conn.commit()
            return True
        except sqlite3.IntegrityError:
            return False
        finally:
            conn.close()

def passkey_used(cred_id: str, old_count: int, new_count: int) -> bool:
    """Notes a sign-in. False when the passkey is gone or another sign-in moved its counter meanwhile."""
    with db_lock:
        conn = _get_conn()
        try:
            n = conn.execute("UPDATE user_passkeys SET sign_count=?, last_used=datetime('now') WHERE cred_id=? AND sign_count=?",
                             (new_count, cred_id, old_count)).rowcount
            conn.commit()
            return n == 1
        finally:
            conn.close()

def passkey_delete(username: str, cred_id: str) -> bool:
    with db_lock:
        conn = _get_conn()
        try:
            n = conn.execute("DELETE FROM user_passkeys WHERE cred_id=? AND username=? COLLATE NOCASE",
                             (cred_id, username)).rowcount
            conn.commit()
            return n == 1
        finally:
            conn.close()

def get_user_last_login(username: str) -> str | None:
    """262: Returns the timestamp of the user's last login."""
    try:
        with _get_conn() as conn:
            row = conn.execute(
                "SELECT MAX(last_seen) FROM active_sessions WHERE username=?",
                (username,)
            ).fetchone()
        return row[0] if row else None
    except Exception as e:
        logger.warning(f"get_user_last_login: {e}")
        return None

def save_ai_sessions(host, sessions):
    """Saves a snapshot of one machine's AI sessions and closes those no longer reported.

    Session identity is `(host, pid, started_at)` — the pid alone is recycled after a machine
    restart, while the process start time does not change between polls. A repeated
    poll therefore just confirms the existing row (`last_seen`), it does not create a new one; exactly
    this way `root_audit` once grew to 101 thousand rows.

    `started_at` is missing for a process that disappeared before /proc/<pid>/stat
    could be read. It is stored as an empty string, not NULL — in SQLite
    two NULLs in a UNIQUE index are not equal, so such a session could not be
    deduplicated and every cycle would add a row.
    """
    now = datetime.now(timezone.utc).isoformat()
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("BEGIN IMMEDIATE")          # one commit for the whole snapshot
            seen = []
            for s in sessions:
                pid = s.get("pid")
                if pid is None:
                    continue
                started = s.get("started_at") or ''
                seen.append(f"{pid}|{started}")
                conn.execute(
                    "INSERT INTO ai_sessions "
                    "(host, username, tool, category, model, pid, cwd, cmdline, remote,"
                    " started_at, first_seen, last_seen, ended_at, is_active) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,NULL,1) "
                    "ON CONFLICT(host, pid, started_at) DO UPDATE SET "
                    "  last_seen = excluded.last_seen,"
                    "  model     = excluded.model,"
                    "  cwd       = excluded.cwd,"
                    "  cmdline   = excluded.cmdline,"
                    "  remote    = excluded.remote,"
                    "  ended_at  = NULL,"
                    "  is_active = 1",
                    (host, s.get("user") or '', s.get("tool") or '', s.get("category") or '',
                     s.get("model") or '', int(pid), s.get("cwd") or '', s.get("cmdline") or '',
                     s.get("remote") or '', started, now, now))

            # What the agent stopped reporting has ended. An empty list is a legitimate
            # claim "nothing is running" and closes everything.
            if seen:
                marks = ",".join("?" * len(seen))
                conn.execute(
                    f"UPDATE ai_sessions SET is_active = 0, ended_at = ? "
                    f"WHERE host = ? AND is_active = 1 "
                    f"AND (CAST(pid AS TEXT) || '|' || COALESCE(started_at,'')) NOT IN ({marks})",
                    [now, host] + seen)
            else:
                conn.execute("UPDATE ai_sessions SET is_active = 0, ended_at = ? "
                             "WHERE host = ? AND is_active = 1", (now, host))

            # A session from a machine whose agent stopped reporting completely would stay
            # active forever: only what was not in the machine's last snapshot is closed,
            # and that will not arrive anymore. The same is solved for root sessions by
            # ROOT_AUDIT_STALE_MINUTES.
            stale = int(getattr(config, 'AI_SESSIONS_STALE_MINUTES', 30))
            conn.execute("UPDATE ai_sessions SET is_active = 0, ended_at = COALESCE(ended_at, last_seen) "
                         "WHERE is_active = 1 AND julianday(last_seen) < julianday('now', ?)",
                         (f'-{stale} minutes',))

            # Retention: ended sessions older than N days, and a cap per machine. Active ones
            # always pass — they are why a person looks into the modal.
            days = int(getattr(config, 'AI_SESSIONS_RETENTION_DAYS', 30))
            conn.execute("DELETE FROM ai_sessions WHERE is_active = 0 "
                         "AND julianday(last_seen) < julianday('now', ?)", (f'-{days} days',))
            cap = int(getattr(config, 'AI_SESSIONS_HISTORY_PER_HOST', 30))
            conn.execute(
                "DELETE FROM ai_sessions WHERE id IN ("
                "  SELECT id FROM ("
                "    SELECT id, ROW_NUMBER() OVER (ORDER BY last_seen DESC) AS rn"
                "    FROM ai_sessions WHERE host = ? AND is_active = 0"
                "  ) WHERE rn > ?)",
                (host, cap))
            conn.commit()
        except Exception as e:
            logger.error(f"save_ai_sessions ({host}): {e}")
        finally:
            try:
                conn.close()
            except Exception:
                pass
