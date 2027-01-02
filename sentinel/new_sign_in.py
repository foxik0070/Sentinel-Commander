"""Tells a person about a sign-in to the web from an address or a device their account has not used before.

A device is the kind of browser and system (the User-Agent without its version numbers), so an update is not a new one.
The first sign-in that is remembered says nothing: there is nothing to compare it with."""
import logging
import re
from datetime import datetime, timezone

from . import background, config, notifier, notify_log, user_notify
from .state_base import db_lock, _get_conn

logger = logging.getLogger("sentinel.new_sign_in")
KEPT = 50          # of each kind per account


def unseen(username: str, ip: str, agent: str) -> list:
    """Remembers both; returns what of them is new, 'address' and/or 'device'."""
    values = {"address": ip or "", "device": re.sub(r"[\d._]+", "", agent or "")[:200]}
    now, new = datetime.now(timezone.utc).isoformat(), []
    with db_lock:
        conn = _get_conn()
        try:
            known = conn.execute("SELECT 1 FROM login_seen WHERE username=?", (username,)).fetchone()
            for kind, value in values.items():
                if known and not conn.execute("SELECT 1 FROM login_seen WHERE username=? AND kind=? AND value=?",
                                              (username, kind, value)).fetchone():
                    new.append(kind)
                conn.execute("INSERT OR REPLACE INTO login_seen (username, kind, value, seen) VALUES (?,?,?,?)",
                             (username, kind, value, now))
                conn.execute("DELETE FROM login_seen WHERE username=? AND kind=? AND value NOT IN (SELECT value FROM "
                             "login_seen WHERE username=? AND kind=? ORDER BY seen DESC LIMIT ?)",
                             (username, kind, username, kind, KEPT))
            conn.commit()
        finally:
            conn.close()
    return new


def _tell(username: str, ip: str, agent: str) -> None:
    """One message by one way of the person (the app if it is set up); without any the audit log still has it."""
    found = next(((s, enc) for u, _role, s, enc in user_notify._all_users() if u == username), None)
    ready = user_notify._ready(found[0], found[1], username) if found else []       # a viewer too: it is their account
    if not ready:
        return
    way = "app" if "app" in ready else ready[0]
    s, fn = found[0], user_notify._way(way, found[0], found[1], username)
    en, instance = s.get("lang") == "en", getattr(config, "INSTANCE_NAME", "Sentinel")
    title = "🔑 [%s] %s" % (instance, "Sign-in from somewhere new" if en else "Přihlášení z nového místa")
    body = ("Your account %s signed in from %s (%s). If it was not you, change the password and end the other sessions."
            if en else
            "K vašemu účtu %s se někdo přihlásil z %s (%s). Pokud jste to nebyli vy, změňte heslo a ukončete ostatní relace."
            ) % (username, ip, (agent or "?")[:120])
    notifier._send_to_target((username, way, "security"), notify_log.wrap_logged(fn, username, way, "incident", "security", "high"),
                             title, body, "high")


def note(username: str, ip: str, agent: str, log_event) -> None:
    """After a successful sign-in to the web; never stands in its way."""
    try:
        new = unseen(username, ip, agent)
        if new:
            log_event("auth_new_place", "User %s signed in from a new %s: %s" % (username, " and ".join(new), ip))
            background.submit("notify", _tell, username, ip, agent)
    except Exception as e:                   # noqa: BLE001
        logger.warning("new sign-in check: %s: %s", type(e).__name__, e)
