"""Per-user notifications: every admin/superadmin sets up their own targets
(Home Assistant, e-mail, phones with the application: notify_app.py, a webhook, ntfy and Teams: notify_web.py) and filters (categories, severity, quiet hours,
hosts/clusters, report subscriptions).

There used to be one Home Assistant for the whole instance and global category
switches — when anyone toggled them, they toggled them for everyone.

The Home Assistant token is stored encrypted (Fernet, key derived from the
instance SECRET_KEY) and the API never returns it.
"""
import base64
import contextlib
import fnmatch
import hashlib
import json
import re
import logging
import secrets
import threading
from datetime import datetime, timezone

import requests

from . import config, utils

logger = logging.getLogger("sentinel.user_notify")

CATEGORIES = ("security", "root", "agent", "infra", "sentinel", "autonomy", "maintenance", "prediction", "seccenter", "messages")
# "sentinel": what Sentinel says about itself (its self-check). Until 2026.12.197 a part of "infra"; see _about_sentinel().
SELF_PLUGIN = "sentinel_self_check"
# "messages": between people (people_notify.py), no findings. It is on unless it is in "categories_off".
# Categories that by default go only to the daily digest (until the user
# explicitly enables them in "categories"): maintenance is no reason for a notification.
DIGEST_CATEGORIES = ("maintenance", "prediction", "seccenter")
LANGUAGES = ("cs", "en")
SEVERITIES = ("low", "medium", "high", "critical")
REPORTS = ("daily", "weekly", "ai_digest")
NOTIFY_ROLES = ("admin", "superadmin")        # findings, digests, duties, reports
MESSAGE_ROLES = ("viewer", "operator") + NOTIFY_ROLES     # messages between people; the first two get nothing else
# Ways a message can reach a person, the preferred one first; each has its switch "<way>_on". A further way is
# added here, in _ready() and in _way().
WAYS = ("ha", "email", "app", "webhook", "ntfy", "teams_me")
WAY_NAMES = {"ha": ("Home Assistant",) * 2, "email": ("E-mail",) * 2, "app": ("Aplikace v telefonu", "Phone application"),
             "webhook": ("Webhook",) * 2, "ntfy": ("ntfy",) * 2, "teams_me": ("Teams",) * 2}       # (cs, en)
# These are older than the table: a category without a choice in it goes both of them, as it always did. Any other way
# gets only what the table says, or everything when it is the only way.
BEFORE_TABLE = ("ha", "email")
# Ways to an address entered by the person. Each receiver has its own queue, a slow one holds nobody else.
OUTSIDE = ("webhook", "ntfy", "teams_me")
# Messages about no single category; they always go one way and have no backup.
LONG_MESSAGES = ("digest", "reports")

_SEV = {s: i for i, s in enumerate(SEVERITIES, start=1)}

DEFAULTS = {
    "ha_on": False, "ha_url": "", "ha_webhook_set": False,
    "email_on": False, "email": "",
    "app_on": False,
    "webhook_on": False, "ntfy_on": False, "ntfy_server": "", "teams_me_on": False,
    "page": "",          # the address this person opens Sentinel at, for the links in messages
    "categories": ["security", "autonomy"], "min_severity": "low",
    "quiet_from": "", "quiet_to": "",
    "hosts": [], "reports": [],
    "mute": [],          # critical only: ["security:agent_root_session_monitor", ...]
    "off": [],           # detector turned off completely, even critical: ["infra:detector_icinga"]
    "digest": [],        # ordinary reports to the daily digest, critical immediately
    "categories_off": [],  # category turned off completely, even critical
    "categories_known": [],  # "sentinel" once the person has decided about that category themselves
    "lang": "cs",          # notification language (finding texts, categories, severity)
    # My servers: rules with their own choice of categories and minimum severity,
    # take precedence over the default settings. [{pattern, categories, min_severity}]
    "servers": [],
    # Other servers (outside "My servers"): suppress everything below this severity
    # ("" = default settings only).
    "others_min_severity": "",
    # Which way each category goes: {category: {"main": way or "" (nothing is sent), "backup": way or ""}}.
    # A category that is not here goes every way that is on, as before the table existed. "digest" and "reports"
    # may be here too (main only); without it they go by e-mail, or the first way that is on when e-mail is off.
    "routes": {},
}


# ── storage ─────────────────────────────────────────────────────────────────

def _conn():
    # The table is created by state_base.init_db — nothing is written here, because this
    # is called from the notification thread on every new issue.
    from .state_base import _get_conn
    return _get_conn()


def _fernet(secret=None):
    try:
        from cryptography.fernet import Fernet
    except ImportError:
        return None
    key_bytes = hashlib.sha256(("user_notify:" + str(secret or config.SECRET_KEY)).encode()).digest()
    return Fernet(base64.urlsafe_b64encode(key_bytes))


def _encrypt(token: str) -> str:
    f = _fernet()
    if f is None:
        raise RuntimeError("the cryptography library is missing — the token cannot be stored securely")
    return f.encrypt(token.encode()).decode()


def _decrypt(enc: str) -> str:
    if not enc:
        return ""
    f = _fernet()
    if f is None:
        return ""
    try:
        return f.decrypt(enc.encode()).decode()
    except Exception:
        # stored while the now refused example key was in use; saving the settings again encrypts it with the new one
        old = getattr(config, "REFUSED_SECRET_KEY", "")
        if old:
            try:
                return _fernet(old).decrypt(enc.encode()).decode()
            except Exception:
                pass
        logger.warning("user_notify: token cannot be decrypted (did SECRET_KEY change?)")
        return ""


def _routes(raw) -> dict:
    """The stored table without anything unknown: a damaged entry falls back to every way that is on, not to silence."""
    out = {}
    for key, r in raw.items() if isinstance(raw, dict) else ():
        if key not in CATEGORIES + LONG_MESSAGES or not isinstance(r, dict):
            continue
        main, backup = r.get("main"), r.get("backup")
        if main in WAYS:
            out[key] = {"main": main, "backup": backup if backup in WAYS and backup != main and key in CATEGORIES else ""}
        elif main == "" and key in CATEGORIES:
            out[key] = {"main": "", "backup": ""}
    return out


def route_errors(routes, s: dict) -> list:
    """Validation of the table before saving, against the ways switched on in the settings `s`."""
    if not isinstance(routes, dict):
        return ["Invalid table of ways"]
    e = []
    on = [w for w in WAYS if s[w + "_on"]]
    for key, r in routes.items():
        if key not in CATEGORIES + LONG_MESSAGES:
            e.append(f"Unknown category: {str(key)[:40]}")
        elif not isinstance(r, dict) or r.get("main") not in WAYS + ("",) or r.get("backup", "") not in WAYS + ("",):
            e.append(f"Unknown way for {key}")
        elif key in LONG_MESSAGES and (not r["main"] or r.get("backup")):
            e.append(f"Exactly one way is needed for {key}")
        elif r.get("backup") and (not r["main"] or r["backup"] == r["main"]):
            e.append(f"The backup way for {key} must differ from the main one")
        elif on and any(w and w not in on for w in (r["main"], r.get("backup"))):
            e.append(f"The way chosen for {key} is switched off")
    return e


def _normalize(s: dict) -> dict:
    out = dict(DEFAULTS)
    s = s or {}
    out["ha_on"] = bool(s.get("ha_on"))
    out["ha_url"] = str(s.get("ha_url") or "").strip().rstrip("/")
    out["email_on"] = bool(s.get("email_on"))
    out["email"] = str(s.get("email") or "").strip()
    for w in ("app",) + OUTSIDE:
        out[w + "_on"] = bool(s.get(w + "_on"))
    out["ntfy_server"] = str(s.get("ntfy_server") or "").strip().rstrip("/")[:300]
    page = str(s.get("page") or "").strip()
    out["page"] = page if re.match(r"^https?://[A-Za-z0-9.:\[\]-]{1,255}(/[A-Za-z0-9/._~-]{0,200})?$", page) else ""
    out["categories"] = [k for k in (s.get("categories") or []) if k in CATEGORIES]
    sev = str(s.get("min_severity") or "low").lower()
    out["min_severity"] = sev if sev in _SEV else "low"
    for k in ("quiet_from", "quiet_to"):
        v = str(s.get(k) or "").strip()
        try:
            datetime.strptime(v, "%H:%M")
        except ValueError:
            v = ""
        out[k] = v
    out["hosts"] = [str(h).strip() for h in (s.get("hosts") or []) if str(h).strip()][:50]
    out["reports"] = [r for r in (s.get("reports") or []) if r in REPORTS]
    def _detectors(values):
        return sorted({str(m).strip().lower() for m in (values or [])
                       if ":" in str(m) and str(m).split(":", 1)[0].strip().lower() in CATEGORIES})[:300]
    out["mute"] = _detectors(s.get("mute"))
    out["off"] = _detectors(s.get("off"))
    # A detector has one state; precedence: off > critical only > digest.
    out["mute"] = [m for m in out["mute"] if m not in out["off"]]
    out["digest"] = [m for m in _detectors(s.get("digest"))
                     if m not in out["off"] and m not in out["mute"]]
    out["categories_off"] = [k for k in (s.get("categories_off") or [])
                             if k in CATEGORIES and k not in out["categories"]]
    out["categories_known"] = ["sentinel"] if "sentinel" in (s.get("categories_known") or []) else []
    lang = str(s.get("lang") or "cs").lower()
    out["lang"] = lang if lang in LANGUAGES else "cs"
    servers = []
    for r in (s.get("servers") or [])[:50]:
        if not isinstance(r, dict):
            continue
        pattern = str(r.get("pattern") or "").strip()[:100]
        if not pattern:
            continue
        sev_r = str(r.get("min_severity") or "low").lower()
        servers.append({"pattern": pattern,
                        "categories": [k for k in (r.get("categories") or []) if k in CATEGORIES],
                        "min_severity": sev_r if sev_r in _SEV else "low"})
    out["servers"] = servers
    others = str(s.get("others_min_severity") or "").lower()
    out["others_min_severity"] = others if others in _SEV else ""
    out["routes"] = _routes(s.get("routes"))
    return out


def _about_sentinel(s: dict, role: str) -> dict:
    """The settings with the category "sentinel" filled in for a person who has not decided about it: whatever they chose
    for "infra", where these findings used to belong. A superadmin who chose nothing there gets them from medium up."""
    if "sentinel" in s["categories_known"]:
        return s
    s = dict(s, **{k: list(s[k]) for k in ("categories", "categories_off", "mute", "off", "digest")})
    state = next((k for k in ("categories", "categories_off") if "infra" in s[k]), "")
    s["sentinel_default"] = not state and role == "superadmin"
    if state or s["sentinel_default"]:
        s[state or "categories"].append("sentinel")
    for k in ("mute", "off", "digest"):
        if f"infra:{SELF_PLUGIN}" in s[k]:
            s[k].append(f"sentinel:{SELF_PLUGIN}")
    s["servers"] = [dict(r, categories=r["categories"] + ["sentinel"]) if "infra" in r["categories"] else r for r in s["servers"]]
    return s


def _keep_unknown(s: dict, before: dict) -> None:
    """A client that does not say it knows the category "sentinel" changes nothing about it."""
    s["categories_known"] = before["categories_known"]
    for k in ("categories", "categories_off"):
        s[k] = [c for c in s[k] if c != "sentinel"] + ["sentinel"] * ("sentinel" in before[k])


def validation_errors(s: dict) -> list:
    """Validation before saving — returns a list of messages (empty = OK)."""
    e = []
    if s.get("ha_on"):
        if not str(s.get("ha_url", "")).startswith(("http://", "https://")):
            e.append("The Home Assistant address must start with http:// or https://")
    if s.get("email_on") and "@" not in str(s.get("email", "")):
        e.append("Invalid e-mail address")
    return e


def _stored(raw, username: str) -> dict:
    """Stored settings of one user. Damaged ones count as none, so that they do not stop the messages of everybody."""
    try:
        return _normalize(json.loads(raw or "{}"))
    except Exception as e:                                # noqa: BLE001 - the text of the error may hold what is stored
        logger.warning(f"user_notify: stored settings of {username} cannot be read: {type(e).__name__}")
        return _normalize({})


def _secrets(enc: str) -> dict:
    """The stored addresses, topics and tokens of notify_web."""
    try:
        stored = json.loads(_decrypt(enc) or "{}")
    except ValueError:
        return {}
    return stored if isinstance(stored, dict) else {}


def _flags(ha_enc: str, secrets_enc: str) -> dict:
    """What is stored, without the values: {"ha_webhook_set": …, "webhook_url_set": …}."""
    from . import notify_web
    stored = _secrets(secrets_enc)
    return {"ha_webhook_set": bool(ha_enc), **{n + "_set": bool(stored.get(n)) for n in notify_web.SECRETS}}


def load_settings(username: str) -> dict:
    """Settings for the UI. Secrets are not returned, only the flags <name>_set."""
    c = _conn()
    try:
        r = c.execute("SELECT settings, ha_token_enc, secrets_enc, role FROM user_notify WHERE username=?",
                      (username,)).fetchone()
    finally:
        c.close()
    role = _current_role(username, r[3] if r else "")
    if not r:
        return {**_about_sentinel(DEFAULTS, role), **_flags("", "")}
    return {**_about_sentinel(_stored(r[0], username), role), **_flags(r[1], r[2])}


# The settings before the last save, for "Undo": {username: (token, stored row or None)}. Kept here and not in the
# browser, which never gets the webhook ID.
_before_save = {}


def _write(c, username, role, settings, enc, secrets_enc):
    c.execute("""INSERT INTO user_notify (username, role, settings, ha_token_enc, secrets_enc, updated_at)
                 VALUES (?, ?, ?, ?, ?, datetime('now'))
                 ON CONFLICT(username) DO UPDATE SET role=excluded.role,
                   settings=excluded.settings, ha_token_enc=excluded.ha_token_enc,
                   secrets_enc=excluded.secrets_enc, updated_at=excluded.updated_at""",
              (username, role, settings, enc, secrets_enc))


def undo_save(username: str, role: str, token: str) -> bool:
    """Puts back what was stored before the save that returned `token`. False when that is no longer the last save."""
    last = _before_save.get(username)
    if not last or not token or last[0] != token:
        return False
    c = _conn()
    try:
        if last[1] is None:
            c.execute("DELETE FROM user_notify WHERE username=?", (username,))
        else:
            _write(c, username, role or "", *last[1])
        c.commit()
    finally:
        c.close()
    _before_save.pop(username, None)
    return True


def _one_way_each(s: dict, before: dict) -> None:
    """Whoever switches on a second way gets one main way and a backup, not every message twice. Whoever had both on
    already keeps what they have."""
    on = [w for w in WAYS if s[w + "_on"]]
    had = [w for w in on if before[w + "_on"]]
    if len(on) > 1 and len(had) < 2:
        main = (had or on)[0]
        backup = next(w for w in on if w != main)
        s["routes"] = {**{k: {"main": main, "backup": backup} for k in CATEGORIES}, **s["routes"]}


def ha_hosts() -> list:
    """The setting notify_ha_hosts; an installation without it goes on with notify_internal_hosts."""
    return config.NOTIFY_INTERNAL_HOSTS if config.NOTIFY_HA_HOSTS is None else config.NOTIFY_HA_HOSTS


def ha_refused(role: str, url: str) -> bool:
    """Operators and viewers send only to servers the administrator lists in notify_ha_hosts, or the server could be
    made to knock on doors of the inner network. The path belongs to Home Assistant, so theirs is a bare address."""
    if role in NOTIFY_ROLES:
        return False
    m = re.fullmatch(r"https?://([A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\])(:\d{1,5})?/?", str(url or ""))
    return not m or m[1].strip("[]").lower() not in ha_hosts()


def _send_ha_of(user: str, stored_role: str, url: str, webhook_id: str, title: str, body: str) -> None:
    """The rule is asked again at every message: the role or the list may have changed since the settings were saved."""
    if ha_refused(_current_role(user, stored_role), url):
        from . import notify_web
        raise notify_web.WayError("ha_host")
    send_ha(url, webhook_id, title, body)


# What a person without findings may choose; the rest of what is stored stays as it is.
_MESSAGE_KEYS = tuple(w + "_on" for w in WAYS) + ("ha_url", "email", "ntfy_server", "page", "quiet_from", "quiet_to", "lang")


def _messages_only(data: dict, before: dict) -> dict:
    """The settings to save for a role that gets only messages: an administrator who became an operator loses nothing, and
    nobody prepares anything about findings."""
    out = {**data, **before, **{k: data[k] for k in _MESSAGE_KEYS if data.get(k) is not None}}
    off = data.get("categories_off")
    if isinstance(off, list):
        out["categories"] = [k for k in before["categories"] if k != "messages"]       # on unless it is off
        out["categories_off"] = [k for k in before["categories_off"] if k != "messages"] + ["messages"] * ("messages" in off)
    # a way switched off now must not stay chosen for a category this person does not see
    out["routes"] = {k: r for k, r in before["routes"].items() if k != "messages" and all(not w or out[w + "_on"] for w in r.values())}
    asked = data.get("routes") if data.get("routes") is not None else before["routes"]
    if isinstance(asked, dict) and "messages" in asked:
        out["routes"]["messages"] = asked["messages"]
    return out


def save_settings(username: str, role: str, data: dict) -> dict:
    """Saves the settings. ha_webhook: non-empty = new ID, missing = keep,
    ha_webhook_clear = delete; the secrets of notify_web likewise. What a client may not know yet (routes, page, the
    ways younger than the table) is kept when it is missing."""
    from . import notify_web
    c = _conn()
    try:
        r = c.execute("SELECT settings, ha_token_enc, secrets_enc FROM user_notify WHERE username=?",
                      (username,)).fetchone()
        enc, secrets_enc = r[1:] if r else ("", "")
        before = _stored(r[0] if r else "", username)
        if role not in NOTIFY_ROLES:
            data = _messages_only(data, before)
        s = _normalize(data)
        if "sentinel" not in s["categories_known"]:
            _keep_unknown(s, before)
        if (s["ha_on"] or s["ha_url"] not in ("", before["ha_url"])) and ha_refused(role, s["ha_url"]):
            raise notify_web.WayError("ha_host")
        for k in ["app_on", "ntfy_server", "page"] + [w + "_on" for w in OUTSIDE]:
            if data.get(k) is None:
                s[k] = before[k]
        if s["app_on"] and not before["app_on"]:
            from . import notify_app
            if not notify_app.has_phone(username):
                raise ValueError("Add a phone first")
        routes = data["routes"] if data.get("routes") is not None else before["routes"]
        errors = route_errors(routes, s)
        if errors:
            raise ValueError(" · ".join(errors[:5]))
        s["routes"] = _routes(routes)
        _one_way_each(s, before)
        if data.get("ha_webhook_clear"):
            enc = ""
        elif str(data.get("ha_webhook") or "").strip():
            secret = str(data["ha_webhook"]).strip()
            if not _WEBHOOK_RE.match(secret):
                raise ValueError("The webhook ID may contain only letters, digits, - and _ (at least 16 characters)")
            enc = _encrypt(secret)
        if s["ha_on"] and not enc:
            raise ValueError("Home Assistant requires a webhook ID")
        old = _secrets(secrets_enc)
        new = notify_web.changed(old, data, s, before["ntfy_server"])
        if new != old:
            secrets_enc = _encrypt(json.dumps(new)) if new else ""
        s.pop("ha_webhook_set", None)
        _write(c, username, role or "", json.dumps(s, ensure_ascii=False), enc, secrets_enc)
        c.commit()
    finally:
        c.close()
    token = secrets.token_hex(8)
    _before_save[username] = (token, tuple(r) if r else None)
    notify_web.forget(username)
    return {**s, **_flags(enc, secrets_enc), "undo": token}


# What one_reading() has read for the message this thread is working on; nothing outside of it.
_message = threading.local()


@contextlib.contextmanager
def one_reading():
    """The people, their settings, roles and permissions are read once for everything asked inside. For choosing who gets
    ONE message, not for sending it: the next message reads again, so a changed setting or a removed right applies at once."""
    from . import notify_app
    _message.people, _message.rights = _read_people()
    _message.phones = {p["username"] for p in notify_app._phones()} if notify_app.ready() else set()
    try:
        yield
    finally:
        del _message.people, _message.rights, _message.phones


def phone_owners():
    """Who has an active phone, as read for this message; None = not read."""
    return getattr(_message, "phones", None)


def _read_people():
    """([(username, stored role, settings, ha_token_enc)] without the disabled accounts, {username: (role, (perms, scope, applies))})."""
    try:
        c = _conn()
    except Exception:
        return [], {}
    try:
        rows = c.execute(
            "SELECT n.username, n.role, n.settings, n.ha_token_enc, n.secrets_enc, r.role, p.perms, p.scope, p.applies FROM user_notify n "
            "LEFT JOIN local_users l ON l.username = n.username LEFT JOIN user_roles r ON r.username = n.username "
            "LEFT JOIN user_perms p ON p.username = n.username COLLATE NOCASE "
            "WHERE l.enabled IS NULL OR l.enabled != 0").fetchall()     # a disabled account: nothing more goes to this person
    except Exception:
        rows = []   # the table does not exist yet (old DB before init) — nothing for anyone
    finally:
        c.close()
    return ([(u, role, {**_stored(s, u), "secrets_enc": secrets_enc, "stored_role": role}, enc) for u, role, s, enc, secrets_enc, *_ in rows],
            {r[0]: (r[5], tuple(r[6:9])) for r in rows})


def _all_users():
    people = getattr(_message, "people", None)
    return _read_people()[0] if people is None else people


def _decided(person):
    """One of _all_users() with the category "sentinel" filled in."""
    u, stored_role, s, enc = person
    if "sentinel" in s.get("categories_known", ("sentinel",)):
        return person
    return u, stored_role, _about_sentinel(s, _current_role(u, stored_role)), enc


def _rights(username: str) -> tuple:
    """(role, (perms, scope, applies)) as read for this message; () = not read."""
    return getattr(_message, "rights", {}).get(username, ())


_known_rights = {}                            # username -> (perms, scope, applies) as read the last time


def _access(username: str, role: str):
    """What the person may see now. Raises when it cannot be read, unless they had no limits the last time."""
    from . import permissions
    if role == "superadmin" or not permissions.enabled():
        return permissions.resolve(username, role)
    rights = _rights(username)[1:]
    try:
        stored = _known_rights[username] = rights[0] if rights else permissions.stored(username)
    except Exception:                                     # noqa: BLE001 - whatever the reason
        stored = _known_rights.get(username)
        if stored is None or not permissions.resolve(username, role, stored).unrestricted:
            raise
    return permissions.resolve(username, role, stored)


def _access_or_none(username: str, role: str):
    """None = the limits cannot be read: nothing may be sent to this person now."""
    try:
        return _access(username, role)
    except Exception as e:                                # noqa: BLE001 - one person must not stop the others
        logger.warning("user_notify: limits of %s cannot be read (%s), nothing is sent to them", username, type(e).__name__)
        return None


def all_hosts(hosts) -> str:
    """The machines of a message about several findings, for wrap_logged(hosts=). "?" is a finding without a machine."""
    return ", ".join(dict.fromkeys(str(h) or "?" for h in hosts))


def language(username: str) -> str:
    """The language of the messages for this person."""
    s = next((s for u, _role, s, _enc in getattr(_message, "people", ()) if u == username), None)
    return (load_settings(username) if s is None else s).get("lang", "cs")


def role_changed(username: str, role) -> None:
    """The role stored with the settings counts when no other is known, so it must not be an older, higher one."""
    c = _conn()
    try:
        c.execute("UPDATE user_notify SET role=? WHERE username=?", (role or "", username))
        c.commit()
    finally:
        c.close()


def _current_role(username: str, stored_role: str) -> str:
    try:
        from .auth import _role_for_user, account_role
        known = _rights(username)
        r = known[0] if known else _role_for_user(username)
        if r:
            return r
        if config.LDAP_ENABLED:               # the lists in config.yaml may have changed since the settings were saved
            return account_role(username) or ""
    except Exception:
        pass
    if username == getattr(config, "WEB_USER", None):
        return "superadmin"
    return stored_role or ""


# ── filters ─────────────────────────────────────────────────────────────────

def channel_category(channel: str) -> str:
    ch = (channel or "").lower()
    if ch in CATEGORIES:
        return ch
    return "infra"   # info, clusters, general, … as before


def personal_channel(channel: str, plugin: str) -> str:
    """The channel as the settings of a person know it: what the self-check found is a category of its own."""
    return "sentinel" if str(plugin or "").lower() == SELF_PLUGIN and channel_category(channel) == "infra" else channel


def derive_severity(channel: str, severity=None, status=None) -> str:
    s = str(severity or "").lower()
    if s in _SEV:
        return s
    if str(status or "").upper() == "CRITICAL":
        return "critical"
    if channel_category(channel) in ("security", "root"):
        return "high"
    if channel_category(channel) == "maintenance":
        # Maintenance INFO is a low-priority note; a WARNING (a pending update with an Important
        # advisory, or a kernel update) is a real exposure until installed, so not "low".
        return "medium" if str(status or "").upper() == "WARNING" else "low"
    return "medium"


# Failures the machine reports as a mere warning (the agent keeps CRITICAL for signs of an attack) that nobody would hear
# of with the default "critical only": they count as critical.
_SERIOUS = {plugin: re.compile(pattern, re.I) for plugin, pattern in {
    "agent_offline": r"",
    "aegis_sensor": r"",
    "agent_raid_monitor": r"degraded",
    "agent_storage_capacity_monitor": r"critical capacity",
    "agent_disk_health_monitor": r"FAILED",
    "agent_ssd_wearout_monitor": r"failing sectors|critical depletion",
    "agent_filesystem_readonly_monitor": r"read-only",
    "agent_mounts_monitor": r"missing or detached",
    "agent_services_monitor": r"unexpected state",
    "agent_backup_repos": r"stale or missing",
    "agent_backup_pbs": r"stale or missing",
    "sentinel_self_check": r"^Sentinel health \[(disk_low|db_integrity|backup_old|backup_unverified|backup_failed|notify_app_down|notify_app_phones)\]|^Nenačetlo se |^Detektor \S+: zpracovani",
}.items()}


def notify_severity(channel: str, severity=None, status=None, plugin: str = "", message: str = "") -> str:
    """The severity of a new finding: its own, or critical for the few failures above. Of a stored one: finding_severity()."""
    sev = derive_severity(channel, severity, status)
    pattern = _SERIOUS.get(str(plugin or "").lower())
    if sev != "critical" and str(severity or "").lower() != "low" and pattern and pattern.search(str(message or "")):
        return "critical"
    return sev


def finding_severity(channel: str, stored, reported=None, plugin: str = "", message: str = "") -> str:
    """The one severity of a stored finding, the same in lists, the detail, exports and messages.
    stored: the severity column; reported: what the source sent last (the details column, JSON or a dict). A severity
    that differs from the reported one was set by a person or an escalation and holds."""
    if isinstance(reported, (str, bytes)):
        try:
            reported = json.loads(reported)
        except (ValueError, RecursionError):
            reported = None
    reported = reported if isinstance(reported, dict) else {}
    stored, said = str(stored or "").lower(), str(reported.get("severity") or "").lower()
    if stored in _SEV and stored != said:
        return stored
    return notify_severity(channel, said, reported.get("status"), plugin, message)


def _as_wanted(s: dict, channel: str, plugin: str, severity: str, own_severity: str) -> str:
    """Whoever set this very detector to "critical only" or to the daily digest keeps that choice: for them a failure
    counts with its own severity, not with the raised one."""
    detector = f"{channel_category(channel)}:{str(plugin or '').lower()}"
    if own_severity and (detector in s.get("mute", []) or detector in s.get("digest", [])):
        return own_severity
    return severity


def _scope_allows(username: str, role: str, channel: str, host: str, cluster: str = "") -> bool:
    """A person's permissions and machine scope (permissions.py) limit what they are told about: a finding of a machine
    outside their scope, a ROOT finding without the root permission, or anything without incident access is not sent."""
    a = _access_or_none(username, role)
    if a is None:
        return False
    if a.unrestricted:
        return True
    if not a.has("incidents.read") or (channel_category(channel) == "root" and not a.has("root")):
        return False
    if a.scope is not None and "," in str(host):         # one message about several machines: only when all of them are theirs
        return all(a.allows_host(h.strip()) for h in host.split(","))
    return a.scope is None or a.allows_host(host, cluster)


def still_allowed(username: str, channel: str, host: str, kind: str = "incident") -> bool:
    """May the person still be told what waits in the outbox? A message that names no machine asks only for the permission."""
    for u, stored_role, _s, _enc in _all_users():
        if u == username:
            role = _current_role(u, stored_role)
            if host and not kind.startswith("report:"):
                return _scope_allows(u, role, channel, host, None)
            a = _access_or_none(u, role)
            if a is None:
                return False
            return a.scope is None and a.has("reports") if kind.startswith("report:") else a.has("incidents.read")
    return True


def _in_quiet_hours(s: dict, now: datetime) -> bool:
    start, end = s.get("quiet_from"), s.get("quiet_to")
    if not start or not end:
        return False
    t = now.strftime("%H:%M")
    return (start <= t < end) if start < end else (t >= start or t < end)


def _machine_names(host: str, cluster: str, patterns: list) -> list:
    """What a pattern of a machine is compared with: its name, its cluster and, for "label:…" patterns, its labels
    ("label:env=prod" or "label:prod")."""
    names = [x.lower() for x in (host, cluster) if x]
    if any(p.startswith("label:") for p in patterns):
        from . import state
        for one in str(host).split(","):                          # one message about several machines
            for k, v in state.get_agent_labels(one.strip()).items():
                names += ["label:%s=%s" % (str(k).lower(), str(v).lower()), "label:" + str(v).lower()]
    return names


def _host_matches(s: dict, host: str, cluster: str) -> bool:
    patterns = [str(p).lower() for p in s.get("hosts") or []]
    if not patterns:
        return True
    return any(fnmatch.fnmatch(k, v) for k in _machine_names(host, cluster, patterns) for v in patterns)


def _server_rule(s: dict, host: str, cluster: str = ""):
    """The first rule from "My servers" that matches the machine (or cluster)."""
    rules = [(str(r.get("pattern") or "").lower(), r) for r in s.get("servers") or []]
    candidates = _machine_names(host, cluster, [p for p, _ in rules])
    for pattern, r in rules:
        if pattern and any(fnmatch.fnmatch(k, pattern) for k in candidates):
            return r
    return None


def _route(s: dict, key: str):
    """The user's choice for a category: {"main", "backup"}; None = not made yet, every way that is on.
    What Sentinel says about itself goes the way of the infrastructure until it has a choice of its own."""
    routes = s.get("routes") or {}
    return routes.get(key, routes.get("infra") if key == "sentinel" else None)


def _no_way(s: dict, category: str) -> bool:
    r = _route(s, category)
    return r is not None and not r["main"]


def wants_incident(s: dict, role: str, channel: str, severity: str,
                  host: str, cluster: str = "", now: datetime = None, plugin: str = "") -> bool:
    """Should the user receive the incident?

    Visibility (ROOT only for admin and superadmin) and the host restriction always
    apply — that is the scope the user is responsible for. Every category and detector
    has three states: on / critical only / off. "Critical only" is the default for
    an unselected category and a muted detector — so critical does not get lost. Turning
    it off completely (even critical) must be chosen explicitly by the user for a specific
    category or detector: e.g. Icinga with its own alerting would otherwise arrive
    all the time, because its CRITICAL passed every filter.
    """
    if role not in NOTIFY_ROLES:
        return False
    category = channel_category(channel)
    if category == "root" and role not in ("admin", "superadmin"):
        return False
    if not _host_matches(s, host, cluster):
        return False
    if category in s.get("categories_off", []) or _no_way(s, category):
        return False
    if plugin and f"{category}:{plugin.lower()}" in s.get("off", []):
        return False
    if severity == "critical":
        return True
    if category == "sentinel" and severity == "low" and s.get("sentinel_default"):
        return False   # on by itself, not by their choice: only what matters
    if plugin and f"{category}:{plugin.lower()}" in s.get("digest", []):
        return False   # goes to the daily digest (chce_do_souhrnu)
    rule = _server_rule(s, host, cluster)
    if rule:
        # My server: its own categories (empty = like default) and severity.
        if category not in (rule.get("categories") or s.get("categories", [])):
            return False
        if plugin and f"{category}:{plugin.lower()}" in s.get("mute", []):
            return False
        if _SEV.get(severity, 2) < _SEV.get(rule.get("min_severity", "low"), 1):
            return False
        return not _in_quiet_hours(s, now or datetime.now())
    others = s.get("others_min_severity")
    if others and _SEV.get(severity, 2) < _SEV.get(others, 1):
        return False   # other servers: only from the selected severity
    if category in DIGEST_CATEGORIES and category not in s.get("categories", []):
        return False   # maintenance by default only to the digest
    if category not in s.get("categories", []):
        return False
    if plugin and f"{category}:{plugin.lower()}" in s.get("mute", []):
        return False
    if _SEV.get(severity, 2) < _SEV.get(s.get("min_severity", "low"), 1):
        return False
    if _in_quiet_hours(s, now or datetime.now()):
        return False
    return True


def wants_digest(s: dict, role: str, channel: str, severity: str,
                    host: str, cluster: str = "", plugin: str = "") -> bool:
    """Does the report belong in the user's daily digest? Only ordinary (not critical)
    reports of a detector the user switched to "Daily digest"."""
    if role not in NOTIFY_ROLES or not plugin or severity == "critical":
        return False
    category = channel_category(channel)
    if category == "root" and role not in ("admin", "superadmin"):
        return False
    if not _host_matches(s, host, cluster) or category in s.get("categories_off", []) or _no_way(s, category):
        return False
    rule = _server_rule(s, host, cluster)
    if rule and category in (rule.get("categories") or s.get("categories", [])):
        return False   # my server wants this category immediately, not in the digest
    default_digest = category in DIGEST_CATEGORIES and category not in s.get("categories", [])
    if f"{category}:{plugin.lower()}" not in s.get("digest", []) and not default_digest:
        return False
    return _SEV.get(severity, 2) >= _SEV.get(s.get("min_severity", "low"), 1)


def add_to_digest(channel: str, severity: str, host: str, cluster: str, plugin: str,
               title: str, body: str, lok=None, finding: str = "", own_severity: str = "", instead=(), told=()) -> int:
    """Queues the report into the daily digest for everyone who wants it there. Returns the count.
    lok: optional function lang -> (title, text) — the text is stored in the user's language.
    finding: notification key; when a finding stands behind it, send_digests() drops the report once it is over.
    instead: users who get it here instead of a message. told: those who get the message, so not here again."""
    records = []
    for u, stored_role, s, _ in _all_users():
        try:
            s = _decided((u, stored_role, s, _))[2]
            _role = _current_role(u, stored_role)
            wanted = u in instead or (u not in told and wants_digest(s, _role, channel, _as_wanted(s, channel, plugin, severity, own_severity), host, cluster, plugin) and _scope_allows(u, _role, channel, host, cluster))
        except Exception as e:                            # noqa: BLE001 - one damaged account must not silence the others
            logger.warning("user_notify: no digest for %s, their settings cannot be used: %s", u, type(e).__name__)
            continue
        if wanted:
            t_u, b_u = title or "", body or ""
            if lok:
                try:
                    t_u, b_u = lok(s.get("lang", "cs"))
                except Exception:
                    pass
            records.append((u, plugin, t_u[:200], b_u[:500], str(host or "")[:128]))
    if not records:
        return 0
    c = _conn()
    try:
        finding = finding.rsplit("|more|", 1)[0]       # a further change of an open finding
        # an event that is not a finding (it was never stored as one) is always reported
        if not c.execute("SELECT 1 FROM problems WHERE key=? UNION SELECT 1 FROM issue_history WHERE key=?",
                         (finding, finding)).fetchone():
            finding = ""
    finally:
        c.close()
    # said nowhere else, so it is told even when the finding is closed by then
    return queue_digest(records, "" if instead else finding)


def queue_digest(records, finding: str = "") -> int:
    """Stores [(username, detector, title, body, machine)] for the next daily digest."""
    c = _conn()
    try:
        c.executemany("INSERT INTO notify_digest (username, plugin, title, body, host, finding) VALUES (?,?,?,?,?,?)",
                      [r + (finding,) for r in records])
        c.commit()
    finally:
        c.close()
    return len(records)


def _digest_hosts(hosts: dict, lang: str) -> str:
    """' — web-1, web-2 (3×) and 4 more': which machines the reports of one detector are about."""
    if not hosts:
        return ""
    order = sorted(hosts.items(), key=lambda x: (-x[1], x[0]))
    more = len(order) - 5
    return " — " + ", ".join(h + (f" ({n}×)" if n > 1 else "") for h, n in order[:5]) + (
        "" if more <= 0 else f" and {more} more" if lang == "en" else f" a další ({more})")


def send_digests() -> int:
    """One message per user with the collected reports (by detector).
    It goes the way chosen for the digest. Returns the number of messages.
    Reports about findings that are resolved by now are dropped from the queue without being sent."""
    c = _conn()
    try:
        rows = c.execute("SELECT id, username, plugin, host, body FROM notify_digest ORDER BY id").fetchall()
        over = [r[0] for r in c.execute(
            "SELECT id FROM notify_digest d WHERE COALESCE(d.finding, '') != '' AND NOT EXISTS (SELECT 1 FROM "
            "problems p WHERE p.key = d.finding AND COALESCE(p.status, '') != 'resolved')").fetchall()]
        if over:
            c.executemany("DELETE FROM notify_digest WHERE id=?", [(i,) for i in over])
            c.commit()
            rows = [r for r in rows if r[0] not in set(over)]
    finally:
        c.close()
    if not rows:
        return 0
    by_user = {}
    for rid, u, pl, ho, bo in rows:
        by_user.setdefault(u, []).append((rid, pl, ho, bo))
    instance = getattr(config, "INSTANCE_NAME", "Sentinel")
    sent, done = 0, []
    people = _all_users()
    settings, roles = {u: (s, enc) for u, _, s, enc in people}, {u: role for u, role, _s, _enc in people}
    for u, items in by_user.items():
        s, enc = settings.get(u, (None, ""))
        done += [p[0] for p in items]
        if not s or _current_role(u, roles[u]) not in NOTIFY_ROLES:
            continue
        a = _access_or_none(u, _current_role(u, roles[u]))   # may have been limited since the report was put aside
        if a is None:
            done = [h for h in done if h not in {p[0] for p in items}]       # try next time
            continue
        items = [p for p in items if a.has("incidents.read") and (a.scope is None or all(a.allows_host(h.strip()) for h in str(p[2]).split(",")))]
        if not items:
            continue
        groups = {}
        for _, pl, ho, bo in items:
            g = groups.setdefault(pl or "?", {"n": 0, "last": "", "hosts": {}})
            g["n"] += 1
            if ho:
                g["hosts"][ho] = g["hosts"].get(ho, 0) + 1
            g["last"] = (bo or "").strip().splitlines()[0][:140] if (bo or "").strip() else g["last"]
        from . import finding_text
        lang = s.get("lang", "cs")
        lines = [f"• {finding_text.detector_name(pl, lang)} ×{g['n']}{_digest_hosts(g['hosts'], lang)}" + (f"\n  {g['last']}" if g["last"] else "")
                 for pl, g in sorted(groups.items(), key=lambda x: -x[1]["n"])]
        title = (f"📋 [{instance}] Daily digest — {len(items)} reports" if lang == "en"
                 else f"📋 [{instance}] Denní souhrn — {len(items)} hlášení")
        body = "\n".join(lines)[:3500]
        try:
            if not _send_logged(u, s, enc, title, body, "digest", all_hosts(p[2] for p in items)):
                continue
            sent += 1
        except Exception as e:
            logger.warning(f"user_notify: daily digest for {u} was not sent: {e}")
            done = [h for h in done if h not in {p[0] for p in items}]   # try next time
    if done:
        c = _conn()
        try:
            c.executemany("DELETE FROM notify_digest WHERE id=?", [(h,) for h in done])
            c.commit()
        finally:
            c.close()
    return sent


def remind_ignored(days: int = 30) -> int:
    """Once a month: ignored findings that have been ignored for longer than `days`
    and were still reported in the last week. Ignoring a real problem
    (faulty disk, failed service) would otherwise disappear forever. Returns the number of messages."""
    from . import finding_text, finding_view, state
    now = datetime.now(timezone.utc)
    items = []
    for row in state.list_ignored():
        try:
            created = datetime.fromisoformat(str(row.get("created_at") or "").replace(" ", "T"))
            created = created if created.tzinfo else created.replace(tzinfo=timezone.utc)
            last_hit = datetime.fromisoformat(str(row.get("last_hit") or ""))
        except ValueError:
            continue
        if (now - created).days >= days and (now - last_hit).days < 7:
            items.append(row)
    if not items:
        return 0
    instance = getattr(config, "INSTANCE_NAME", "Sentinel")
    sent = 0
    for u, stored_role, s, enc in _all_users():
        role = _current_role(u, stored_role)
        if role not in NOTIFY_ROLES:
            continue
        lang = s.get("lang", "cs")
        visible = [r for r in items if not (str(r["key"]).upper().startswith("ROOT") and role not in ("admin", "superadmin"))]
        a = _access_or_none(u, role)
        if a is None:
            continue
        if not a.unrestricted:                             # the reminder lists ignored findings: only those they may see
            from . import scope_policy
            visible = [r for r in visible if a.has("incidents.read") and (a.has("root") or not scope_policy.is_root({"key": r["key"]})) and (
                a.scope is None or (lambda h: bool(h) and a.allows_host(h))(scope_policy.issue_host(str(r["key"]))))]
        if not visible:
            continue
        lines = []
        for r in visible[:30]:
            parts = str(r["key"]).split("|")
            plugin = utils.key_plugin(r["key"]) if len(parts) >= 3 else ""
            host = parts[1] if len(parts) >= 3 else ""
            lines.append("• %s%s: %s" % (finding_text.detector_name(plugin, lang) if plugin else r["key"],
                                          (" · " + host) if host else "",
                                          finding_view.view(r.get("last_line"), lang, plugin=plugin, key=r.get("key"))["title"]))
        if lang == "en":
            title = f"🙈 [{instance}] Ignored but still reported: {len(visible)}"
            body = "Ignored for over %d days and still reported in the last week — is ignoring still right?\n" % days
        else:
            title = f"🙈 [{instance}] Ignorované a stále hlášené: {len(visible)}"
            body = "Ignorováno déle než %d dní a za poslední týden se pořád hlásí — platí ignorování ještě?\n" % days
        if len(visible) > 30:
            lines.append(("… and %d more" if lang == "en" else "… a dalších %d") % (len(visible) - 30))
        body = (body + "\n".join(lines))[:3500]
        try:
            if not _send_logged(u, s, enc, title, body, "reminder"):
                continue
            sent += 1
        except Exception as e:
            logger.warning(f"user_notify: reminder of ignored findings for {u} was not sent: {e}")
    return sent


def _send_logged(u, s, enc, title, body, kind, hosts=""):
    """Digest / reminder: the way chosen for the digest. Recorded in notify_log.
    Returns False when the user has no target; lets the exception propagate."""
    from . import notify_log
    way = _long_way(s, enc, "digest", u)
    if not way:
        return False
    fn = notify_log.wrap_logged(_way(way, s, enc, u), u, way, kind, "", "", hosts=hosts)
    if way == "app" or way in OUTSIDE:        # these go through the outbox and wait there when they fail
        from . import notifier
        notifier._with_retry(fn, title, body)
    else:
        fn(title, body)
    return True


def reporting_detectors(role: str, days: int = 30) -> dict:
    """Detectors that reported something in the last `days` days, by category
    (for the switches in the UI). {category: [{"plugin", "count"}]}"""
    out = {k: {} for k in CATEGORIES}
    try:
        c = _conn()
        try:
            start = f"-{int(days)} days"
            rows = c.execute("SELECT channel_type, plugin_name, COUNT(*), host FROM problems "
                             "WHERE plugin_name IS NOT NULL AND plugin_name != '' GROUP BY 1,2,4").fetchall()
            rows += c.execute("SELECT channel_type, plugin_name, COUNT(*), host FROM issue_history "
                              "WHERE plugin_name IS NOT NULL AND plugin_name != '' "
                              "AND resolved_at >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?) GROUP BY 1,2,4",
                              (start,)).fetchall()
        finally:
            c.close()
    except Exception:
        rows = []
    from . import scope_policy
    for ch, pl, n, host in rows:
        k = channel_category(personal_channel(ch, pl))
        if not scope_policy.allow_row(host) or k == "root" and (role not in ("admin", "superadmin") or scope_policy.root_hidden()):
            continue
        pl = str(pl).lower()
        out[k][pl] = out[k].get(pl, 0) + int(n or 0)
    from . import finding_text
    return {k: [{"plugin": p, "count": n, "name_cs": finding_text.detector_name(p, "cs"), "name_en": finding_text.detector_name(p, "en")}
                for p, n in sorted(v.items(), key=lambda x: -x[1])]
            for k, v in out.items() if v}


# ── sending ─────────────────────────────────────────────────────────────────

_WEBHOOK_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")


def send_ha(url: str, webhook_id: str, title: str, body: str, extra: dict = None) -> None:
    """POST to /api/webhook/<id> — without a token. Whoever obtains the ID can only trigger
    that one automation (notification). The Home Assistant long-lived token is
    deliberately not used: it cannot be restricted and has the full rights of its user, so
    a compromise of the Sentinel server would mean control over the whole HA.
    `extra` adds fields to the payload (e.g. notification actions)."""
    if not _WEBHOOK_RE.match(webhook_id or ""):
        raise RuntimeError("Invalid webhook ID")
    # No redirects: the address is entered by the user, the server must not jump elsewhere.
    r = requests.post(f"{url.rstrip('/')}/api/webhook/{webhook_id}",
                      json=dict(extra or {}, title=title, message=body),
                      headers={"Content-Type": "application/json"},
                      timeout=8, allow_redirects=False)
    if r.status_code >= 300:
        raise RuntimeError(f"Home Assistant HTTP {r.status_code}")


def send_email(address: str, title: str, body: str) -> None:
    host = getattr(config, "SMTP_HOST", "")
    if not host:
        raise RuntimeError("The instance SMTP server is not configured (admin: Settings → SMTP)")
    import smtplib
    from email.mime.text import MIMEText
    m = MIMEText(f"{body}\n\n-- Sentinel ({getattr(config, 'INSTANCE_NAME', 'Sentinel')})", "plain", "utf-8")
    m["Subject"] = title
    m["From"] = getattr(config, "SMTP_FROM", "") or "sentinel@localhost"
    m["To"] = address
    port = int(getattr(config, "SMTP_PORT", 587) or 587)
    u, p = getattr(config, "SMTP_USER", ""), getattr(config, "SMTP_PASS", "")
    if port == 465:
        srv = smtplib.SMTP_SSL(host, port, timeout=15)
    else:
        srv = smtplib.SMTP(host, port, timeout=15)
    with srv:
        srv.ehlo()
        if port == 587:
            srv.starttls()
        if u and p:
            srv.login(u, p)
        srv.sendmail(m["From"], [address], m.as_string())


def _ready(s: dict, enc: str, user: str) -> list:
    """The ways of the user that are switched on and completely set up."""
    from . import notify_app, notify_web
    ready = {"ha": bool(s["ha_on"] and s["ha_url"] and _decrypt(enc)
                        and not (ha_refused("", s["ha_url"]) and ha_refused(_current_role(user, s.get("stored_role", "")), s["ha_url"]))), "email": bool(s["email_on"] and s["email"]),
             "app": bool(s.get("app_on") and notify_app.has_phone(user))}
    if any(s.get(w + "_on") for w in OUTSIDE):
        stored = _secrets(s.get("secrets_enc"))
        ready.update({w: bool(s.get(w + "_on") and notify_web.is_set(w, s, stored)) for w in OUTSIDE})
    return [w for w in WAYS if ready.get(w)]


def ready_ways(username: str) -> list:
    for u, _role, s, enc in _all_users():
        if u == username:
            return _ready(s, enc, u)
    return []


def _way(way: str, s: dict, enc: str, user: str):
    """callable(title, body) that sends one of the ways of _ready()."""
    if way == "app":
        from . import notify_app

        def to_phones(ti, bo, about=None):
            notify_app.send(user, ti, bo, about)
        to_phones.wants_about = True              # notify_log.wrap_logged tells it what the message is about
        return to_phones
    if way in OUTSIDE:
        from . import notify_web
        stored = _secrets(s.get("secrets_enc"))

        def outside(ti, bo, about=None):
            notify_web.send(user, way, s, stored, ti, bo, about)
        outside.wants_about = True
        return outside
    if way == "ha":
        wid = _decrypt(enc)
        return lambda ti, bo: _send_ha_of(user, s.get("stored_role", ""), s["ha_url"], wid, ti, bo)
    return lambda ti, bo: send_email(s["email"], ti, bo)


def _long_way(s: dict, enc: str, key: str, user: str) -> str:
    """The one way of a report or a digest: the chosen one; otherwise e-mail takes precedence (longer text)."""
    ready = _ready(s, enc, user)
    chosen = (_route(s, key) or {}).get("main")
    return next((w for w in (chosen, "email") + WAYS if w in ready), "")


def _incident_ways(s: dict, enc: str, category: str, severity: str, user: str) -> list:
    """The main way of the category; when it is not set up any more, a critical message takes the backup. Without a backup it
    takes any other way when the person still wants the main one and only the server cannot use it."""
    ready, r = _ready(s, enc, user), _route(s, category)
    if r is None:
        return [w for w in ready if w in BEFORE_TABLE] or ready[:1]
    if r["main"] in ready:
        return [r["main"]]
    if severity != "critical":
        return []
    if r["backup"] in ready:
        return [r["backup"]]
    return ready[:1] if r["main"] and s.get(r["main"] + "_on") else []


def backup_way(username: str, failed: str, channel: str) -> str:
    """Where a critical message goes when sending it the way `failed` did not succeed; "" = nowhere else."""
    for u, _role, s, _enc in _all_users():
        if u == username:
            s = _decided((u, _role, s, _enc))[2]
            r = _route(s, channel_category(channel))
            if r and not r["main"]:           # nothing goes for this category, only the duty used another main way
                r = next((x for k, x in s["routes"].items() if k in CATEGORIES and x["main"] == failed), None)
            return r["backup"] if r and r["main"] == failed else ""
    return ""


def _targets_of(person, kind, channel, severity, host, cluster, plugin, own_severity) -> list:
    """The part of recipients() about one person."""
    u, stored_role, s, enc = person
    role = _current_role(u, stored_role)
    if kind.startswith("report:"):
        if role not in NOTIFY_ROLES or kind[7:] not in s["reports"]:
            return []
        a = _access_or_none(u, role)
        if a is None or a.scope is not None or not a.has("reports"):
            return []                                 # a report covers every machine: not for a person with a machine scope
        way = _long_way(s, enc, "reports", u)
        targets = [way] if way else []
    else:
        wanted = _as_wanted(s, channel, plugin, severity, own_severity)
        # the phone has a schedule of its own and decides itself, so quiet hours hold back only the other ways
        if not wants_incident({**s, "quiet_from": ""}, role, channel, wanted, host, cluster, plugin=plugin) or not _scope_allows(u, role, channel, host, cluster):
            return []
        category = channel_category(channel)
        targets = _incident_ways(s, enc, category, severity, u)
        if plugin == "aegis_ids":
            # sent by aegis_block to HA with the Block / Analyze actions
            from . import aegis_block
            if _route(s, category) is None:
                targets = [t for t in targets if t != "ha" or not aegis_block.ha_takes_over(role)]
            elif "ha" in _ready(s, enc, u) and aegis_block.sends_attacks(u, role, host):
                targets = []
        if wanted != "critical" and _in_quiet_hours(s, datetime.now()):
            targets = [t for t in targets if t == "app"]
    return [(u, t, _way(t, s, enc, u)) for t in targets]


def recipients(kind: str, channel: str, severity: str, host: str, cluster: str = "", plugin: str = "",
               own_severity: str = ""):
    """Targets to send to: [(username, type, callable(title, body))]."""
    out = []
    for person in _all_users():
        try:
            out += _targets_of(_decided(person), kind, channel, severity, host, cluster, plugin, own_severity)
        except Exception as e:                            # noqa: BLE001 - one damaged account must not silence the others
            logger.warning("user_notify: no message for %s, their settings cannot be used: %s", person[0], type(e).__name__)
    if kind == "incident" and getattr(config, "DUTY", None):
        try:
            out += _duty_recipients(channel, severity, host, cluster, plugin, {t[0] for t in out})
        except Exception as e:                            # noqa: BLE001 - the others must get theirs whatever is wrong with the duty
            logger.warning("user_notify: the people on duty are not known: %s", type(e).__name__)
    return out


def _duty_recipients(channel, severity, host, cluster, plugin, told) -> list:
    """People on duty now (duty.py) who would not be told otherwise: their own settings do not limit the
    duty, their role and machine scope do. Not a second copy for those who are told already."""
    from . import aegis_block, duty
    names = set(duty.on_duty(severity)) - {duty.duty_people.same(u) for u in told}
    out = []
    for u, stored_role, s, enc in _all_users() if names else ():
        name = duty.duty_people.same(u)
        if name not in names:
            continue
        try:
            role = _current_role(u, stored_role)
            if role not in NOTIFY_ROLES or not _scope_allows(u, role, channel, host, cluster):
                continue
            if plugin == "aegis_ids" and aegis_block.sends_attacks(u, role, host) and u in [r[0] for r in aegis_block._recipients(host, severity)]:
                continue                      # aegis_block sends it with buttons
            ways = duty_ways(_decided((u, stored_role, s, enc))[2], enc, channel_category(channel), severity, u)
            mine = [(u, w, _way(w, s, enc, u)) for w in ways]
        except Exception as e:                            # noqa: BLE001
            logger.warning("user_notify: no message of the duty for %s, their settings cannot be used: %s", u, type(e).__name__)
            continue
        if mine:
            names.discard(name)               # another spelling of the same login gets no copy
            out += mine
    return out


def duty_ways(s: dict, enc: str, category: str, severity: str, user: str) -> list:
    """The ways of the category; when it goes nowhere, the main way of another one."""
    ready = _ready(s, enc, user)
    mains = [r["main"] for k, r in s["routes"].items() if k in CATEGORIES]
    return _incident_ways(s, enc, category, severity, user) or [w for w in mains + ready if w in ready][:1]


def sender(username: str, target: str):
    """callable(title, body) for a stored message of the user, by their settings now; None when the target is gone."""
    for u, stored_role, s, enc in _all_users():
        if u != username or _current_role(u, stored_role) not in NOTIFY_ROLES:
            continue
        if target in _ready(s, enc, u):
            return _way(target, s, enc, u)
    return None


def test(username: str, target: str) -> str:
    """Test message to one of the user's targets. Returns a description, raises on error."""
    s = load_settings(username)
    en, instance = s["lang"] == "en", getattr(config, "INSTANCE_NAME", "Sentinel")
    ti = "✅ Sentinel — test notification" if en else "✅ Sentinel — test notifikace"
    bo = (f"Personal notifications of the account {username} work ({instance})." if en else
          f"Osobní notifikace účtu {username} fungují ({instance}).")
    if target in OUTSIDE:
        from . import notify_log, notify_web
        c = _conn()
        try:
            r = c.execute("SELECT secrets_enc FROM user_notify WHERE username=?", (username,)).fetchone()
        finally:
            c.close()
        stored = _secrets(r[0] if r else "")
        if not notify_web.is_set(target, s, stored):
            raise notify_web.WayError(target)

        def now(title, body, about):
            notify_web.send(username, target, s, stored, title, body, about, test=True)
        now.wants_about = True
        notify_log.wrap_logged(now, username, target, "test", "", "info")(ti, bo)
        return "The receiver took the message." if en else "Příjemce zprávu převzal."
    if target == "ha":
        c = _conn()
        try:
            r = c.execute("SELECT ha_token_enc, role FROM user_notify WHERE username=?", (username,)).fetchone()
        finally:
            c.close()
        wid = _decrypt(r[0] if r else "")
        if not (wid and s["ha_url"]):
            raise RuntimeError("Home Assistant is not fully configured (address, webhook ID)")
        _send_ha_of(username, r[1], s["ha_url"], wid, ti, bo)
        return "Sent to the Home Assistant webhook" if en else "Odesláno na webhook Home Assistantu"
    if target == "email":
        if not s["email"]:
            raise RuntimeError("E-mail address is missing")
        send_email(s["email"], ti, bo)
        return ("Sent to " if en else "Odesláno na ") + s["email"]
    if target == "app":
        from . import notify_app
        notify_app.test(username)
        return "Sent to your phones" if en else "Odesláno na vaše telefony"
    raise ValueError("unknown target")


def add_autonomy_category() -> int:
    """One-off: whoever has security enabled also gets the new autonomy
    category — automatic interventions are its consequence. Returns the number of accounts."""
    from .state_agents import get_setting, set_setting
    if get_setting("user_notify.autonomy_added") == "1":
        return 0
    n = 0
    c = _conn()
    try:
        rows = c.execute("SELECT username, settings FROM user_notify").fetchall()
        for u, s in rows:
            d = json.loads(s or "{}")
            category = d.get("categories") or []
            if "security" in category and "autonomy" not in category:
                d["categories"] = category + ["autonomy"]
                c.execute("UPDATE user_notify SET settings=? WHERE username=?",
                          (json.dumps(d, ensure_ascii=False), u))
                n += 1
        c.commit()
    except Exception as e:
        logger.warning(f"user_notify: adding autonomy failed: {e}")
    finally:
        c.close()
    set_setting("user_notify.autonomy_added", "1")
    return n


# ── moving away from Home Assistant tokens ──────────────────────────────────

def drop_ha_tokens() -> int:
    """One-off: previously HA was sent to with a long-lived token (stored in the
    same column). It is deleted and HA is turned off until the user enters a
    webhook ID. Returns the number of affected accounts."""
    from .state_agents import get_setting, set_setting
    if getattr(config, "HA_TOKEN", ""):
        logger.warning("user_notify: config.yaml contains homeassistant.token — Sentinel does "
                       "not use it, delete it (HA notifications go via webhook)")
    if get_setting("user_notify.ha_tokens_dropped") == "1":
        return 0
    n = 0
    c = _conn()
    try:
        for u, raw_settings, enc in c.execute("SELECT username, settings, ha_token_enc FROM user_notify").fetchall():
            if not enc:
                continue
            s = json.loads(raw_settings or "{}")
            s["ha_on"] = False
            c.execute("UPDATE user_notify SET ha_token_enc='', settings=? WHERE username=?",
                      (json.dumps(s, ensure_ascii=False), u))
            n += 1
        c.commit()
    finally:
        c.close()
    set_setting("user_notify.ha_tokens_dropped", "1")
    if n:
        logger.warning(f"user_notify: deleted {n} Home Assistant tokens — HA is turned off for these "
                       "accounts until they enter a webhook ID")
    return n
