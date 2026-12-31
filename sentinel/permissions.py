"""Permissions and machine scope of a user (what they may see, and on which machines).

Two axes, both set by a superadmin per user (table `user_perms`):
  * permissions: which windows and functions (PERMS below). `None` = everything their role allows.
  * scope: patterns of machine names (`login*`) and clusters (`cluster:alpha`). `None` = every machine, `[]` = no machine.

Resolution (resolve):
  switched off (user_scope.enabled: false)              -> everything, for everybody
  superadmin                                            -> everything, always
  a row in user_perms                                   -> what the row says
  no row, any role                                      -> everything
A row stored by a version older than 2026.12.198 does not apply until a superadmin saves it again (column `applies`): the feature
was off then, and an upgrade must not limit anybody by itself. Only where the config says `enabled: true` it has always applied.
New users see everything; with `user_scope.new_users: minimal` they get a minimal row at their first login (ensure_minimal).
Personal things (own notifications, 2FA, theme, language, own sessions) never depend on any of this.
"""
import fnmatch
import json
import logging
import sqlite3
from datetime import datetime, timezone

from . import config

logger = logging.getLogger("sentinel.permissions")
PERMS = ("overview", "incidents.read", "incidents.act", "agents", "vulns", "root", "infra", "reports", "ai", "export", "reactions", "forensics", "admin")
MINIMAL = ("overview", "incidents.read")
# Named sets to start from in the window of a user
SETS = {
    "minimal": MINIMAL,
    "cluster_admin": ("overview", "incidents.read", "incidents.act", "agents", "vulns", "reports"),
    "everything": PERMS,
}
MAX_SCOPE = 500                          # patterns of one user


def _setting(name):
    c = getattr(config, "USER_SCOPE", None)
    return c.get(name) if isinstance(c, dict) else None


def enabled():
    """On unless `user_scope.enabled` says no. Until every route is filtered (scope_policy.COMPLETE) it also needs
    `allow_incomplete: true`, so that a half-finished protection cannot be mistaken for a complete one."""
    if str(_setting("enabled")).strip().lower() in ("false", "no", "off", "0"):
        return False
    from . import scope_policy
    return scope_policy.COMPLETE or _setting("allow_incomplete") is True


def new_users_minimal():
    return _setting("new_users") == "minimal"


class Access:
    """What one request may see. perms/scope `None` mean "everything"."""
    __slots__ = ("perms", "scope", "role", "also")

    def __init__(self, perms=None, scope=None, role="", also=None):
        self.perms, self.scope, self.role = perms, scope, role
        self.also = also          # second set of patterns a machine must match too (a scoped key of a scoped person)

    @property
    def unrestricted(self):
        return self.perms is None and self.scope is None

    def has(self, perm):
        return self.perms is None or perm in self.perms

    def allows_host(self, host, cluster=None):
        if self.also is not None and not Access(scope=self.also).allows_host(host, cluster):
            return False
        if self.scope is None:
            return True
        h = str(host or "").lower()
        if not h:
            return False
        for p in self.scope:
            p = str(p).lower()
            if p.startswith("cluster:"):
                c = cluster if cluster is not None else cluster_of(host)
                if c and fnmatch.fnmatchcase(str(c).lower(), p[8:]):
                    return True
            elif fnmatch.fnmatchcase(h, p):
                return True
        return False


FULL = Access()


def cluster_of(host):
    try:
        from . import api as _api
        return _api.get_cluster_from_host(host, fallback="") or ""
    except Exception:                                      # noqa: BLE001
        return ""


# ── storage ─────────────────────────────────────────────────────────────
def _conn():
    from . import state
    return state._get_conn()


def _read(username):
    c = _conn()
    try:
        r = c.execute("SELECT perms, scope, applies, updated_at, updated_by FROM user_perms WHERE username = ? COLLATE NOCASE", (username,)).fetchone()
    finally:
        c.close()
    return _row(*r) if r else None


def get(username):
    """-> {perms: [..] or None, scope: [..] or None, applies, updated_at, updated_by} or None."""
    try:
        return _read(username)
    except sqlite3.Error:
        return None


def _row(perms, scope, applies=0, updated_at="", updated_by=""):
    try:
        perms, scope = json.loads(perms or "[]"), json.loads(scope or "[]")
        perms = None if perms is None else [p for p in perms if p in PERMS]
        scope = None if scope is None else [str(x)[:120] for x in scope][:MAX_SCOPE]
    except (TypeError, ValueError):                        # damaged: nothing rather than everything
        perms, scope = [], []
    return {"perms": perms, "scope": scope, "applies": bool(applies), "updated_at": updated_at, "updated_by": updated_by}


def clean_scope(scope):
    return list(dict.fromkeys(str(x).strip()[:120] for x in scope if str(x).strip()))[:MAX_SCOPE]


def put(username, perms, scope, by=""):
    """None = everything (perms), every machine (scope); an empty list = nothing, no machine."""
    perms = None if perms is None else [p for p in dict.fromkeys(perms) if p in PERMS]
    scope = None if scope is None else clean_scope(scope)
    c = _conn()
    try:
        with c:
            c.execute("INSERT INTO user_perms (username, perms, scope, applies, updated_at, updated_by) VALUES (?,?,?,1,?,?) ON CONFLICT(username) "
                      "DO UPDATE SET perms=excluded.perms, scope=excluded.scope, applies=1, updated_at=excluded.updated_at, updated_by=excluded.updated_by",
                      (username, json.dumps(perms), json.dumps(scope), datetime.now(timezone.utc).isoformat(timespec="seconds"), str(by)[:64]))
    finally:
        c.close()
    return {"perms": perms, "scope": scope}


def delete(username):
    c = _conn()
    try:
        with c:
            return c.execute("DELETE FROM user_perms WHERE username = ? COLLATE NOCASE", (username,)).rowcount
    finally:
        c.close()


def listing():
    try:
        c = _conn()
        try:
            rows = c.execute("SELECT username FROM user_perms ORDER BY username").fetchall()
        finally:
            c.close()
    except sqlite3.Error:
        return {}
    return {r[0]: get(r[0]) for r in rows}


def ensure_minimal(username):
    """First login of a new user: the minimal set and no machines, until a superadmin adds some. Only when switched on."""
    if not (enabled() and new_users_minimal()) or get(username) is not None:
        return False
    put(username, MINIMAL, [], by="system")
    return True


# ── resolution ──────────────────────────────────────────────────────────
def stored(username):
    """(perms, scope, applies) for resolve(), (None, None, None) = no row. Raises when it cannot be read."""
    c = _conn()
    try:
        return tuple(c.execute("SELECT perms, scope, applies FROM user_perms WHERE username = ? COLLATE NOCASE", (username,)).fetchone() or (None, None, None))
    finally:
        c.close()


def in_force(row):
    return row["applies"] or _setting("enabled") is True


def resolve(username, role, stored=None):
    """stored: (perms, scope, applies) of the row in user_perms when the caller has read it just now, (None, None, None) = no row."""
    if not enabled() or role == "superadmin":
        return Access(role=role)
    try:
        row = _read(username) if stored is None else (_row(*stored) if stored[0] is not None else None)
    except sqlite3.Error as e:                             # whether they are limited is not known: nothing rather than everything
        logger.error("user_perms of %s cannot be read, access refused: %s", username, e)
        return Access(perms=frozenset(), scope=[], role=role)
    if row is None or not in_force(row):
        return Access(role=role)
    perms, scope = row["perms"], row["scope"]
    if not row["applies"] and not scope and role == "admin":
        scope = None                                       # rows of older versions: no scope of an administrator meant every machine
    return Access(perms=None if perms is None else frozenset(perms), scope=scope, role=role)


# ── what there is to choose from ────────────────────────────────────────
def machines():
    """Names of the machines the server knows: with an agent, or with an open finding. For a superadmin only: not filtered."""
    c = _conn()
    try:
        names = [r[0] for r in c.execute("SELECT hostname FROM agents UNION SELECT host FROM problems WHERE COALESCE(status, '') != 'resolved'")]
    finally:
        c.close()
    return sorted({n for n in names if n and n.lower() not in ("sentinel", "unknown", "none") and "," not in n}, key=str.lower)


def clusters():
    """Names of the clusters: from host_cluster_rules and from Overwatch."""
    from . import state_overwatch
    names = {str(r.get("cluster") or config.DEFAULT_CLUSTER or "").upper() for r in config.HOST_CLUSTER_RULES or []} | {str(config.DEFAULT_CLUSTER or "").upper()}
    names |= {c["cluster"] for c in state_overwatch.summary()["clustery"] if str(c["cluster"]).upper() not in names}
    return sorted(n for n in names if n)


def preview(scope):
    """What somebody with this scope would see, decided by the same function that enforces it."""
    from . import state_overwatch
    access = Access(scope=None if scope is None else clean_scope(scope))
    names = machines()
    hosts = [h for h in names if access.allows_host(h)]
    nodes = {c["cluster"]: c["uzlu"] for c in state_overwatch.summary()["clustery"] if access.allows_host(c["cluster"], c["cluster"])}
    idle = [p for p in access.scope or [] if not any(Access(scope=[p]).allows_host(h) for h in names)
            and not any(Access(scope=[p]).allows_host(c, c) for c in nodes)]
    return {"hosts": hosts, "count": len(hosts), "of": len(names), "nodes": sum(nodes.values()), "without_machine": idle}


def role_allows_restriction(role):
    """A superadmin cannot be restricted: it would protect nothing (they can lift it)."""
    return role != "superadmin"
