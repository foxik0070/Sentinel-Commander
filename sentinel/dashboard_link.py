"""The key of a new wall display service (sentinel-dashboard).

An administrator hands it over: in the web (dashboard_find.py carries it to the dashboard in the local network) or with
the application (which gets it here and carries it itself). The dashboard gets a `read:display` key and, when its address
is known, the secret for approving further screens (dashboard_pair.py).
"""
import secrets
from datetime import datetime, timedelta, timezone

from . import config, state
from .state_base import _get_conn, db_lock

EXPIRY_DAYS = (365, 90, 30)


def grant(url, approver, days):
    """-> {id, key, secret, expires_at} or None. `url` is the https address of the dashboard."""
    expires = (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()
    host = url.split("//")[-1].split("/")[0]
    key = state.create_api_key(f"dashboard {host[:60]} {secrets.token_hex(3)}", "read:display", expires, approver)
    record = key and state.verify_api_key(key)
    if not record:
        return None
    secret = secrets.token_urlsafe(32)
    with db_lock:
        conn = _get_conn()
        conn.execute("INSERT INTO dashboard_links (key_id, url, secret) VALUES (?, ?, ?)", (record["id"], url, secret))
        conn.commit()
        conn.close()
    return {"id": record["id"], "key": key, "secret": secret, "expires_at": expires}


def targets():
    """The dashboards a screen can be approved for: [(id, url, secret)]; "" is the one of config.yaml.
    A linked one is gone with its key (revoked or expired)."""
    out = [("", config.DASHBOARD_URL, config.DASHBOARD_SECRET)] if config.DASHBOARD_URL else []
    try:
        with db_lock:
            conn = _get_conn()
            rows = conn.execute("SELECT k.id, k.expires_at, d.url, d.secret FROM dashboard_links d "
                                "JOIN api_keys k ON k.id = d.key_id ORDER BY k.id DESC").fetchall()
            conn.close()
    except Exception as e:                                  # the menu must not fail for this
        state.logger.error(f"DB Error dashboard_links: {e}")
        return out
    now = datetime.now(timezone.utc)
    for key_id, expires, url, secret in rows:
        until = state.parse_expiry(expires) if expires else None
        if until is None or until > now:
            out.append((str(key_id), url, secret))
    return out
