"""Settings of the wall displays (sentinel-dashboard), made in the web and read by the dashboard with GET /api/display.

A display is its `read:display` key. The dashboard only reads: what it gets are the fields that differ from "as set on the
display", so nothing changes until somebody chooses something. `public` can only make a display stricter.
"""
import json
import re

from . import state
from .state_base import _get_conn, db_lock

PANELS = ("clock", "findings", "attacks", "duty", "machines", "details")
DEFAULTS = {"name": "", "lang": "auto", "size": "auto", "globe": True, "pulses": True, "weak": "auto", "hide": [],
            "public": False, "night": "auto", "sound": "auto"}
CHOICES = {"lang": ("auto", "cs", "en"), "size": ("auto", "larger", "smaller"), "weak": ("auto", True, False),
           "sound": ("auto", True, False)}
_NIGHT = re.compile(r"(\d|1\d|2[0-3])-(\d|1\d|2[0-3])")


def validate(data):
    """-> the settings to store (only what differs from the default); ValueError names the wrong field."""
    if not isinstance(data, dict) or set(data) - set(DEFAULTS):
        raise ValueError("settings")
    out = {}
    for key, value in data.items():
        if key == "name":
            ok = isinstance(value, str)
            value = re.sub(r"[\x00-\x1f\x7f]+", " ", value).strip()[:60] if ok else value
        elif key == "hide":
            ok = isinstance(value, list) and all(v in PANELS for v in value)
            value = [p for p in PANELS if p in value] if ok else value
        elif key in ("globe", "pulses", "public"):
            ok = isinstance(value, bool)
        elif key == "night":
            match = _NIGHT.fullmatch(value) if isinstance(value, str) else None
            ok = value in ("auto", "off") or bool(match and match[1] != match[2])
        else:
            ok = any(value is c or isinstance(value, str) and value == c for c in CHOICES[key])
        if not ok:
            raise ValueError(key)
        if value != DEFAULTS[key]:
            out[key] = value
    return out


def _row(conn, key_id):
    return conn.execute("SELECT settings, controls, version FROM display_settings WHERE key_id=?", (key_id,)).fetchone()


def for_display(key_id, controls, version):
    """What the dashboard of this key is told, and a note of what it says about itself (written only when it changed).
    None when nothing was ever set, or it cannot be read: the dashboard keeps what it had, so a public display does not
    turn full."""
    controls = None if controls not in ("0", "1") else int(controls)
    version = version[:20] if re.fullmatch(r"[0-9A-Za-z.~+-]{0,40}", version or "") else ""
    try:
        conn = _get_conn()
        try:
            row = _row(conn, key_id)
            if (row is None and version) or (row is not None and (row[1], row[2]) != (controls, version)):
                with db_lock:
                    conn.execute("INSERT INTO display_settings (key_id, controls, version) VALUES (?, ?, ?) ON CONFLICT(key_id) "
                                 "DO UPDATE SET controls=excluded.controls, version=excluded.version", (key_id, controls, version))
                    conn.commit()
        finally:
            conn.close()
        if not row or row[0] is None:                        # never set here: nothing is said
            return None
        out = json.loads(row[0])
    except Exception as e:                                   # noqa: BLE001 - the display must get its data anyway
        state.logger.error(f"DB Error display_settings: {e}")
        return None
    out.pop("name", None)
    return out


def listing():
    """The displays: every key of the scope read:display that still works."""
    now = state.datetime.now(state.timezone.utc)
    conn = _get_conn()
    try:
        rows = {k: _row(conn, k) for k in [r[0] for r in conn.execute("SELECT id FROM api_keys WHERE scope='read:display'")]}
        urls = dict(conn.execute("SELECT key_id, url FROM dashboard_links").fetchall())
    finally:
        conn.close()
    out = []
    for key in state.list_api_keys():
        until = state.parse_expiry(key["expires_at"]) if key.get("expires_at") else None
        if key["id"] not in rows or (until and until <= now):
            continue
        row = rows[key["id"]]
        out.append({"id": key["id"], "key_name": key["name"], "owner": key["created_by"], "url": urls.get(key["id"], ""),
                    "last_seen": key["last_used"], "expires_at": key["expires_at"],
                    "controls": None if not row or row[1] is None else bool(row[1]), "version": (row and row[2]) or "",
                    "settings": {**DEFAULTS, **json.loads((row and row[0]) or "{}")}})
    return out


def save(key_id, data) -> bool:
    """False when there is no such display."""
    settings = json.dumps(validate(data), ensure_ascii=False)
    with db_lock:
        conn = _get_conn()
        try:
            if not conn.execute("SELECT 1 FROM api_keys WHERE id=? AND scope='read:display'", (key_id,)).fetchone():
                return False
            conn.execute("INSERT INTO display_settings (key_id, settings) VALUES (?, ?) "
                         "ON CONFLICT(key_id) DO UPDATE SET settings=excluded.settings", (key_id, settings))
            conn.commit()
        finally:
            conn.close()
    return True
