"""Clients of this Sentinel for the Devices window: wall displays, phones, watches, Beacon, the console, other API keys.

Most of it is what the server keeps anyway (API keys, paired displays, phones of notifications, signing keys). What it
cannot know (version of the application, the watch) a client says itself: POST /api/clients/self (docs/client-report.md),
or for Beacon and the console its User-Agent. A client that is silent is only shown so: nothing here makes a finding.
"""
import json
import re
import time
from datetime import datetime, timezone

from . import display_settings, notify_app, phone_keys, state
from .state_base import _get_conn, db_lock

KINDS = ("app", "beacon", "console", "other")
MAX_BODY = 4096
MAX_PER_USER = 20           # reports of one person signed in with a password (a device id is chosen by the client)
MAX_WATCHES = 4
ONLINE_S, RECENT_S = 600, 7 * 86400
AGAIN_S = 6 * 3600          # how often a client is asked to report
_FRESH_S = 600              # an unchanged report is written at most this often
_FORGET_S = 180 * 86400

_VERSION = re.compile(r"[0-9A-Za-z.~+_-]{1,40}")
_AGENT = re.compile(r"sentinel-(beacon|console|app)/([0-9A-Za-z.~+_-]{1,40})(?:\s|$)")
_ID = re.compile(r"[\w.:-]{1,64}")
_noted: dict = {}           # key id -> (kind, version): a client that says the same is not written again


def _text(value, limit=60):
    if not isinstance(value, str):
        raise ValueError
    return "".join(c for c in value if c.isprintable()).strip()[:limit]


def validate(data):
    """-> the fields of a report; ValueError names the wrong one. Unknown fields are ignored (a newer client)."""
    if not isinstance(data, dict) or data.get("client") not in KINDS:
        raise ValueError("client")
    out = {"kind": data["client"]}
    for field, rule in (("version", _VERSION), ("device_id", _ID), ("notify_device", _ID), ("phone_key", _ID)):
        value = data.get(field, "")
        if value and not (isinstance(value, str) and rule.fullmatch(value)):
            raise ValueError(field)
        out[field] = value or ""
    for field in ("name", "platform"):
        try:
            out[field] = _text(data.get(field, ""))
        except ValueError:
            raise ValueError(field) from None
    watches = data.get("watches")
    if watches is None:                 # not said (the watch could not be asked): what was known stays
        out["watches"] = None
        return out
    if not isinstance(watches, list) or len(watches) > MAX_WATCHES:
        raise ValueError("watches")
    out["watches"] = []
    for w in watches:
        try:
            name, version = _text(w.get("name", "")), w.get("version", "") or ""
        except (AttributeError, ValueError):
            raise ValueError("watches") from None
        if version and not (isinstance(version, str) and _VERSION.fullmatch(version)):
            raise ValueError("watches")
        out["watches"].append({"name": name, "version": version, "app": w.get("app") is not False})
    return out


def report(username, key_id, data):
    """Stores what a client says about itself. `key_id` of its API key, None for a person signed in with a password, who
    must name the device. ValueError names the wrong field."""
    r = validate(data)
    if key_id is None and not r["device_id"]:
        raise ValueError("device_id")
    ident = f"key:{key_id}" if key_id is not None else f"user:{username.casefold()}:{r['device_id']}"
    now = time.time()
    with db_lock:
        conn = _get_conn()
        try:
            old = conn.execute("SELECT username, kind, version, platform, name, device_id, notify_id, phone_key_id, watches, "
                               "last_seen FROM client_reports WHERE ident=?", (ident,)).fetchone()
            watches = json.dumps(r["watches"], ensure_ascii=False) if r["watches"] is not None else (old[8] if old else "[]")
            new = (username, r["kind"], r["version"], r["platform"], r["name"], r["device_id"], r["notify_device"],
                   r["phone_key"], watches)
            if old and tuple(old[:9]) == new and now - old[9] < _FRESH_S:
                return
            conn.execute("INSERT OR REPLACE INTO client_reports (ident, key_id, username, kind, version, platform, name, "
                         "device_id, notify_id, phone_key_id, watches, last_seen) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                         (ident, key_id, *new, now))
            if r["device_id"] and username:     # the same device signed in another way before
                conn.execute("DELETE FROM client_reports WHERE username=? COLLATE NOCASE AND device_id=? AND ident!=?",
                             (username, r["device_id"], ident))
            if key_id is None:
                conn.execute("DELETE FROM client_reports WHERE key_id IS NULL AND (last_seen<? OR ident IN (SELECT ident FROM "
                             "client_reports WHERE key_id IS NULL AND username=? COLLATE NOCASE ORDER BY last_seen DESC "
                             "LIMIT -1 OFFSET ?))", (now - _FORGET_S, username, MAX_PER_USER))
            conn.commit()
        finally:
            conn.close()


def note_agent(key_id, owner, user_agent):
    """Beacon and the console name themselves in the User-Agent; written only when it differs from what is known."""
    found = _AGENT.match(user_agent or "")
    if not found or _noted.get(key_id) == found.groups():
        return
    kind, version = found.groups()
    try:
        with db_lock:
            conn = _get_conn()
            try:
                conn.execute("INSERT INTO client_reports (ident, key_id, username, kind, version, last_seen) VALUES (?,?,?,?,?,?) "
                             "ON CONFLICT(ident) DO UPDATE SET kind=excluded.kind, version=excluded.version, "
                             "last_seen=excluded.last_seen", (f"key:{key_id}", key_id, owner, kind, version, time.time()))
                conn.commit()
            finally:
                conn.close()
        _noted[key_id] = found.groups()
    except Exception as e:                                  # noqa: BLE001 - the request itself must not fail
        state.logger.error(f"DB Error client_reports: {e}")


def forget_user(username):
    with db_lock:
        conn = _get_conn()
        try:
            conn.execute("DELETE FROM client_reports WHERE username=? COLLATE NOCASE", (username,))
            conn.commit()
        finally:
            conn.close()


# ── the list ──────────────────────────────────────────────────────────────

def _epoch(value):
    """Seconds of a time as the database keeps it (ISO, or UTC of SQLite), None when there is none."""
    if not value:
        return None
    try:
        when = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return (when if when.tzinfo else when.replace(tzinfo=timezone.utc)).timestamp()


def _state(seen, now):
    if seen is None:
        return "never"
    return "online" if now - seen <= ONLINE_S else "recent" if now - seen <= RECENT_S else "quiet"


def _item(kind, via, name, owner, seen, now, version="", platform="", state_="", action="", expires=""):
    return {"type": kind, "via": via, "name": name, "owner": owner or "", "version": version or "",
            "platform": platform or "", "last_seen": int(seen) if seen else None, "state": state_ or _state(seen, now),
            "action": action, "expires_at": expires or ""}


def listing(username, everybody):
    """What `username` may see: their own, with `everybody` (a superadmin) all. Reads only."""
    now = time.time()

    def mine(owner):
        return everybody or str(owner or "").casefold() == str(username).casefold()

    conn = _get_conn()
    try:
        cols = ("ident", "key_id", "username", "kind", "version", "platform", "name", "device_id", "notify_id",
                "phone_key_id", "watches", "last_seen")
        reports = [dict(zip(cols, r)) for r in conn.execute("SELECT %s FROM client_reports" % ", ".join(cols))]
    finally:
        conn.close()
    by_key = {r["key_id"]: r for r in reports if r["key_id"] is not None}
    notify = {p["id"]: p for p in notify_app._phones() if mine(p["username"])}
    signing = {k["id"]: k for k in phone_keys.of(None) if mine(k["username"])}
    seen_by_service = notify_app.seen_phones() if notify else {}
    out, used_notify, used_signing = [], set(), set()

    def add_report(r, owner, via, name, key_seen, action, expired, expires):
        seen = max((t for t in (key_seen, r["last_seen"]) if t), default=None)
        # only what belongs to the same person is joined: the ids come from the client
        for ref, book, used in (("notify_id", notify, used_notify), ("phone_key_id", signing, used_signing)):
            other = book.get(r[ref])
            if other and other["username"].casefold() == str(owner).casefold():
                used.add(r[ref])
        kind = {"app": "phone", "beacon": "beacon", "console": "console"}.get(r["kind"], "other")
        out.append(_item(kind, via, r["name"] or name, owner, seen, now, r["version"], r["platform"],
                         "expired" if expired else "", action, expires))
        for w in json.loads(r["watches"] or "[]"):
            # a watch is known only from the report, not from what the key of the phone did since
            out.append(_item("watch", "phone" if w["app"] else "no_app", w["name"], owner, r["last_seen"], now, w["version"],
                             state_="expired" if expired else "", action=""))
            out[-1]["phone"] = r["name"] or name

    displays = {d["id"]: d for d in display_settings.listing()}
    for d in displays.values():
        if mine(d["owner"]):
            out.append(_item("display", "display", d["settings"]["name"] or d["key_name"], d["owner"], _epoch(d["last_seen"]),
                             now, d["version"], action="displays", expires=d["expires_at"]))
    for key in state.list_api_keys():
        owner = key.get("created_by") or ""
        if key["id"] in displays or key.get("scope") == "read:display" or not mine(owner):
            continue
        r, phone = by_key.get(key["id"]), str(key["name"]).startswith("mobile-")
        seen = _epoch(key.get("last_used"))
        if not (r or phone or seen):            # a key nobody has used is not a client
            continue
        until = state.parse_expiry(key["expires_at"]) if key.get("expires_at") else None
        expired = bool(until and until.timestamp() <= now)
        if r:
            add_report(r, owner, "api_key", key["name"], seen, "apikeys", expired, key.get("expires_at"))
        else:
            out.append(_item("phone" if phone else "api", "api_key", key["name"], owner, seen, now,
                             state_="expired" if expired else "", action="apikeys", expires=key.get("expires_at")))
    for r in reports:
        if r["key_id"] is None and mine(r["username"]):
            add_report(r, r["username"], "password", r["device_id"], None, "", False, "")
    for ident, p in notify.items():
        connected, seen = seen_by_service.get(ident, (False, None))
        if ident in used_notify:
            continue
        own = p["username"].casefold() == str(username).casefold()
        out.append(_item("phone", "notify", p["name"], p["username"], now if connected else seen, now,
                         state_="" if connected or seen else "paired", action="notify" if own else ""))
    for ident, k in signing.items():
        if ident not in used_signing:
            out.append(_item("phone", "phone_key", k["name"], k["username"], _epoch(k["last_used"]), now, action="phonekeys"))
    order = {"display": 0, "phone": 1, "watch": 2, "beacon": 3, "console": 4, "other": 5, "api": 6}
    return sorted(out, key=lambda i: (order[i["type"]], i["owner"].casefold(), i["name"].casefold()))
