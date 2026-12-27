"""Per-user notifications: every admin/superadmin sets up their own targets
(Home Assistant, e-mail) and filters (categories, severity, quiet hours,
hosts/clusters, report subscriptions).

There used to be one Home Assistant for the whole instance and global category
switches — when anyone toggled them, they toggled them for everyone.

The Home Assistant token is stored encrypted (Fernet, key derived from the
instance SECRET_KEY) and the API never returns it.
"""
import base64
import fnmatch
import hashlib
import json
import re
import logging
import secrets
from datetime import datetime, timezone

import requests

from . import config, utils

logger = logging.getLogger("sentinel.user_notify")

CATEGORIES = ("security", "root", "agent", "infra", "autonomy", "maintenance", "prediction", "seccenter")
# Categories that by default go only to the daily digest (until the user
# explicitly enables them in "categories"): maintenance is no reason for a notification.
DIGEST_CATEGORIES = ("maintenance", "prediction", "seccenter")
LANGUAGES = ("cs", "en")
SEVERITIES = ("low", "medium", "high", "critical")
REPORTS = ("daily", "weekly", "ai_digest")
NOTIFY_ROLES = ("admin", "superadmin")
# Ways a message can reach a person, the preferred one first; each has its switch "<way>_on". A further way (the phone
# app) is added here, in _ready() and in _way().
WAYS = ("ha", "email")
# Messages about no single category; they always go one way and have no backup.
LONG_MESSAGES = ("digest", "reports")

_SEV = {s: i for i, s in enumerate(SEVERITIES, start=1)}

DEFAULTS = {
    "ha_on": False, "ha_url": "", "ha_webhook_set": False,
    "email_on": False, "email": "",
    "categories": ["security", "autonomy"], "min_severity": "low",
    "quiet_from": "", "quiet_to": "", "quiet_allow_critical": True,
    "hosts": [], "reports": [],
    "mute": [],          # critical only: ["security:agent_root_session_monitor", ...]
    "off": [],           # detector turned off completely, even critical: ["infra:detector_icinga"]
    "digest": [],        # ordinary reports to the daily digest, critical immediately
    "categories_off": [],  # category turned off completely, even critical
    "lang": "cs",          # notification language (finding texts, categories, severity)
    # My servers: rules with their own choice of categories and minimum severity,
    # take precedence over the default settings. [{pattern, categories, min_severity}]
    "servers": [],
    # Other servers (outside "My servers"): suppress everything below this severity
    # ("" = default settings only).
    "others_min_severity": "",
    # Which way each category goes: {category: {"main": way or "" (nothing is sent), "backup": way or ""}}.
    # A category that is not here goes every way that is on, as before the table existed. "digest" and "reports"
    # may be here too (main only); without it they go by e-mail, or to Home Assistant when e-mail is off.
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
    out["quiet_allow_critical"] = bool(s.get("quiet_allow_critical", True))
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
    except (ValueError, TypeError, AttributeError) as e:
        logger.warning(f"user_notify: stored settings of {username} cannot be read: {e}")
        return _normalize({})


def load_settings(username: str) -> dict:
    """Settings for the UI. The webhook ID is not returned, only the ha_webhook_set flag."""
    c = _conn()
    try:
        r = c.execute("SELECT settings, ha_token_enc FROM user_notify WHERE username=?",
                      (username,)).fetchone()
    finally:
        c.close()
    if not r:
        return dict(DEFAULTS)
    s = _stored(r[0], username)
    s["ha_webhook_set"] = bool(r[1])
    return s


# The settings before the last save, for "Undo": {username: (token, stored row or None)}. Kept here and not in the
# browser, which never gets the webhook ID.
_before_save = {}


def _write(c, username, role, settings, enc):
    c.execute("""INSERT INTO user_notify (username, role, settings, ha_token_enc, updated_at)
                 VALUES (?, ?, ?, ?, datetime('now'))
                 ON CONFLICT(username) DO UPDATE SET role=excluded.role,
                   settings=excluded.settings, ha_token_enc=excluded.ha_token_enc,
                   updated_at=excluded.updated_at""", (username, role, settings, enc))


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


def save_settings(username: str, role: str, data: dict) -> dict:
    """Saves the settings. ha_webhook: non-empty = new ID, missing = keep,
    ha_webhook_clear = delete. routes: missing = keep (a client that does not know them)."""
    s = _normalize(data)
    c = _conn()
    try:
        r = c.execute("SELECT settings, ha_token_enc FROM user_notify WHERE username=?",
                      (username,)).fetchone()
        enc = r[1] if r else ""
        before = _stored(r[0] if r else "", username)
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
        s.pop("ha_webhook_set", None)
        _write(c, username, role or "", json.dumps(s, ensure_ascii=False), enc)
        c.commit()
    finally:
        c.close()
    token = secrets.token_hex(8)
    _before_save[username] = (token, tuple(r) if r else None)
    out = dict(s)
    out["ha_webhook_set"] = bool(enc)
    out["undo"] = token
    return out


def _all_users():
    try:
        c = _conn()
    except Exception:
        return
    try:
        rows = c.execute("SELECT username, role, settings, ha_token_enc FROM user_notify").fetchall()
    except Exception:
        rows = []   # the table does not exist yet (old DB before init) — nothing for anyone
    finally:
        c.close()
    from . import local_users
    for u, role, s, enc in rows:
        if local_users.is_enabled(u) is False:          # a disabled account: nothing more goes to this person
            continue
        yield u, role, _stored(s, u), enc


def _current_role(username: str, stored_role: str) -> str:
    try:
        from .auth import _role_for_user
        r = _role_for_user(username)
        if r:
            return r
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
# of with the default "critical only": they are announced as critical. The finding itself keeps its severity.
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
    "sentinel_self_check": r"^Sentinel health \[(disk_low|db_integrity|backup_old|backup_unverified)\]|^Nenačetlo se |^Detektor \S+: zpracovani",
}.items()}


def notify_severity(channel: str, severity=None, status=None, plugin: str = "", message: str = "") -> str:
    """The severity a finding is announced with: its own, or critical for the few failures above."""
    sev = derive_severity(channel, severity, status)
    pattern = _SERIOUS.get(str(plugin or "").lower())
    if sev != "critical" and str(severity or "").lower() != "low" and pattern and pattern.search(str(message or "")):
        return "critical"
    return sev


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
    try:
        from . import permissions
        a = permissions.resolve(username, role)
    except Exception:                                     # noqa: BLE001 - the check itself must not stop notifications of everybody
        return True
    if a.unrestricted:
        return True
    if not a.has("incidents.read"):
        return False
    if channel_category(channel) == "root" and not a.has("root"):
        return False
    return a.scope is None or a.allows_host(host, cluster)


def _in_quiet_hours(s: dict, now: datetime) -> bool:
    start, end = s.get("quiet_from"), s.get("quiet_to")
    if not start or not end:
        return False
    t = now.strftime("%H:%M")
    return (start <= t < end) if start < end else (t >= start or t < end)


def _host_matches(s: dict, host: str, cluster: str) -> bool:
    patterns = s.get("hosts") or []
    if not patterns:
        return True
    candidates = [x.lower() for x in (host, cluster) if x]
    return any(fnmatch.fnmatch(k, v.lower()) for v in patterns for k in candidates)


def _server_rule(s: dict, host: str, cluster: str = ""):
    """The first rule from "My servers" that matches the machine (or cluster)."""
    candidates = [x.lower() for x in (host, cluster) if x]
    for r in s.get("servers") or []:
        pattern = str(r.get("pattern") or "").lower()
        if pattern and any(fnmatch.fnmatch(k, pattern) for k in candidates):
            return r
    return None


def _route(s: dict, key: str):
    """The user's choice for a category: {"main", "backup"}; None = not made yet, every way that is on."""
    return (s.get("routes") or {}).get(key)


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
               title: str, body: str, lok=None, finding: str = "", own_severity: str = "", instead=()) -> int:
    """Queues the report into the daily digest for everyone who wants it there. Returns the count.
    lok: optional function lang -> (title, text) — the text is stored in the user's language.
    finding: notification key; when a finding stands behind it, send_digests() drops the report once it is over.
    instead: users who get it here instead of a message."""
    records = []
    for u, stored_role, s, _ in _all_users():
        _role = _current_role(u, stored_role)
        if u in instead or (wants_digest(s, _role, channel, _as_wanted(s, channel, plugin, severity, own_severity), host, cluster, plugin) and _scope_allows(u, _role, channel, host, cluster)):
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
    E-mail takes precedence (longer text), otherwise Home Assistant. Returns the number of messages.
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
    settings = {u: (s, enc) for u, _, s, enc in _all_users()}
    for u, items in by_user.items():
        s, enc = settings.get(u, (None, ""))
        done += [p[0] for p in items]
        if not s:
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
            if not _send_logged(u, s, enc, title, body, "digest"):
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
    from . import finding_text, state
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
        try:
            from . import permissions, scope_policy
            _acc = permissions.resolve(u, role)
            if not _acc.unrestricted:                      # the reminder lists ignored findings: only those of their machines
                visible = [r for r in visible if _acc.has("incidents.read") and (_acc.scope is None or (
                    (lambda h: bool(h) and _acc.allows_host(h))(scope_policy.issue_host(str(r["key"])))))]
        except Exception:                                  # noqa: BLE001
            pass
        if not visible:
            continue
        lines = []
        for r in visible[:30]:
            parts = str(r["key"]).split("|")
            plugin = utils.key_plugin(r["key"]) if len(parts) >= 3 else ""
            host = parts[1] if len(parts) >= 3 else ""
            lines.append("• %s%s: %s" % (finding_text.detector_name(plugin, lang) if plugin else r["key"],
                                          (" · " + host) if host else "",
                                          finding_text.text(r.get("last_line") or "", lang, plugin=plugin, key=r.get("key"))[:160]))
        if lang == "en":
            title = f"🙈 [{instance}] Ignored but still reported: {len(visible)}"
            body = "Ignored for over %d days and still reported in the last week — is ignoring still right?\n" % days
        else:
            title = f"🙈 [{instance}] Ignorované a stále hlášené: {len(visible)}"
            body = "Ignorováno déle než %d dní a za poslední týden se pořád hlásí — platí ignorování ještě?\n" % days
        body = (body + "\n".join(lines))[:3500]
        try:
            if not _send_logged(u, s, enc, title, body, "reminder"):
                continue
            sent += 1
        except Exception as e:
            logger.warning(f"user_notify: reminder of ignored findings for {u} was not sent: {e}")
    return sent


def _send_logged(u, s, enc, title, body, kind):
    """Digest / reminder: the way chosen for the digest. Recorded in notify_log.
    Returns False when the user has no target; lets the exception propagate."""
    from . import notify_log
    way = _long_way(s, enc, "digest")
    if not way:
        return False
    notify_log.wrap_logged(_way(way, s, enc), u, way, kind, "", "")(title, body)
    return True


def reporting_detectors(role: str, days: int = 30) -> dict:
    """Detectors that reported something in the last `days` days, by category
    (for the switches in the UI). {category: [{"plugin", "count"}]}"""
    out = {k: {} for k in CATEGORIES}
    try:
        c = _conn()
        try:
            start = f"-{int(days)} days"
            rows = c.execute("SELECT channel_type, plugin_name, COUNT(*) FROM problems "
                             "WHERE plugin_name IS NOT NULL AND plugin_name != '' GROUP BY 1,2").fetchall()
            rows += c.execute("SELECT channel_type, plugin_name, COUNT(*) FROM issue_history "
                              "WHERE plugin_name IS NOT NULL AND plugin_name != '' "
                              "AND resolved_at >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?) GROUP BY 1,2",
                              (start,)).fetchall()
        finally:
            c.close()
    except Exception:
        rows = []
    for ch, pl, n in rows:
        k = channel_category(ch)
        if k == "root" and role not in ("admin", "superadmin"):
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


def _ready(s: dict, enc: str) -> list:
    """The ways of the user that are switched on and completely set up."""
    ready = {"ha": bool(s["ha_on"] and s["ha_url"] and _decrypt(enc)), "email": bool(s["email_on"] and s["email"])}
    return [w for w in WAYS if ready.get(w)]


def _way(way: str, s: dict, enc: str):
    """callable(title, body) that sends one of the ways of _ready()."""
    if way == "ha":
        wid = _decrypt(enc)
        return lambda ti, bo: send_ha(s["ha_url"], wid, ti, bo)
    return lambda ti, bo: send_email(s["email"], ti, bo)


def _long_way(s: dict, enc: str, key: str) -> str:
    """The one way of a report or a digest: the chosen one; otherwise e-mail takes precedence (longer text)."""
    ready = _ready(s, enc)
    chosen = (_route(s, key) or {}).get("main")
    return next((w for w in (chosen, "email", "ha") if w in ready), "")


def _incident_ways(s: dict, enc: str, category: str, severity: str) -> list:
    """The main way of the category; when it is not set up any more, a critical message takes the backup."""
    ready, r = _ready(s, enc), _route(s, category)
    if r is None:
        return ready
    if r["main"] in ready:
        return [r["main"]]
    return [r["backup"]] if severity == "critical" and r["backup"] in ready else []


def backup_way(username: str, failed: str, channel: str) -> str:
    """Where a critical message goes when sending it the way `failed` did not succeed; "" = nowhere else."""
    for u, _role, s, _enc in _all_users():
        if u == username:
            r = _route(s, channel_category(channel))
            return r["backup"] if r and r["main"] == failed else ""
    return ""


def recipients(kind: str, channel: str, severity: str, host: str, cluster: str = "", plugin: str = "",
               own_severity: str = ""):
    """Targets to send to: [(username, type, callable(title, body))]."""
    out = []
    for u, stored_role, s, enc in _all_users():
        role = _current_role(u, stored_role)
        if kind.startswith("report:"):
            if role not in NOTIFY_ROLES or kind[7:] not in s["reports"]:
                continue
            try:
                from . import permissions
                if permissions.resolve(u, role).scope is not None:
                    continue                              # a report covers every machine: not for a person with a machine scope
            except Exception:                             # noqa: BLE001
                pass
            way = _long_way(s, enc, "reports")
            targets = [way] if way else []
        else:
            if not wants_incident(s, role, channel, _as_wanted(s, channel, plugin, severity, own_severity), host, cluster, plugin=plugin) or not _scope_allows(u, role, channel, host, cluster):
                continue
            category = channel_category(channel)
            targets = _incident_ways(s, enc, category, severity)
            if plugin == "aegis_ids":
                # sent by aegis_block to HA with the Block / Analyze actions
                from . import aegis_block
                if _route(s, category) is None:
                    targets = [t for t in targets if t != "ha" or not aegis_block.ha_takes_over(role)]
                elif "ha" in _ready(s, enc) and aegis_block.sends_attacks(u, role, host):
                    targets = []
        out += [(u, t, _way(t, s, enc)) for t in targets]
    return out


def sender(username: str, target: str):
    """callable(title, body) for a stored message of the user, by their settings now; None when the target is gone."""
    for u, stored_role, s, enc in _all_users():
        if u != username or _current_role(u, stored_role) not in NOTIFY_ROLES:
            continue
        if target in _ready(s, enc):
            return _way(target, s, enc)
    return None


def test(username: str, target: str) -> str:
    """Test message to one of the user's targets. Returns a description, raises on error."""
    s = load_settings(username)
    ti = "✅ Sentinel — test notifikace"
    bo = f"Osobní notifikace účtu {username} fungují ({getattr(config, 'INSTANCE_NAME', 'Sentinel')})."
    if target == "ha":
        c = _conn()
        try:
            r = c.execute("SELECT ha_token_enc FROM user_notify WHERE username=?", (username,)).fetchone()
        finally:
            c.close()
        wid = _decrypt(r[0] if r else "")
        if not (wid and s["ha_url"]):
            raise RuntimeError("Home Assistant is not fully configured (address, webhook ID)")
        send_ha(s["ha_url"], wid, ti, bo)
        return "Odesláno na webhook Home Assistantu"
    if target == "email":
        if not s["email"]:
            raise RuntimeError("E-mail address is missing")
        send_email(s["email"], ti, bo)
        return f"Odesláno na {s['email']}"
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
