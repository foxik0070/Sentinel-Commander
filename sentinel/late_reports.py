"""Critical findings that a proxy delivered only after an outage and that their machine has not repeated.

A stored report that is older than what the machine has said since goes only to the history (PROTOCOL.md, section 3).
But a machine that was taken over during the outage will not repeat its last alarm. So such criticals wait here for a
while; those the machine does not repeat by itself end in ONE finding per machine, which only a person closes. The
findings they speak about are not touched.
"""
import logging
import threading
from datetime import datetime, timezone

from . import utils
from .state_base import _get_conn, db_lock

logger = logging.getLogger("sentinel.state")

PLUGIN = "proxy_late_critical"
WAIT = 600                    # a machine reports every minute; so long it may repeat them itself
KEEP = 8 * 86400              # longer than a report may wait in a proxy (at most 7 days)
MAX_WAITING = 200             # of one machine
SHOWN = 10

_waiting = None               # machines with something waiting; None = not read since the start
_waiting_lock = threading.Lock()


def _hosts():
    global _waiting
    with _waiting_lock:
        if _waiting is None:
            conn = _get_conn()
            try:
                _waiting = {r[0] for r in conn.execute("SELECT DISTINCT host FROM agent_late_criticals WHERE done_at IS NULL")}
            finally:
                conn.close()
        return _waiting


def reset():
    """For tests: as after a start."""
    global _waiting
    _waiting = None


def is_critical(event):
    return "CRITICAL" in (str(event.get("status")).strip().upper(), str(event.get("severity")).strip().upper())


def _what(host, event):
    plugin = str(event.get("plugin", event.get("check_name", ""))).lower()
    return utils.agent_issue_key(host, plugin, event.get("target")), str(event.get("target") or "")[:200], plugin


def pick(host, events):
    """The critical ones that a person has neither ignored nor closed."""
    from .state_issues_ignore import is_ignored, not_covered
    from .state_issues_lifecycle import event_closed
    out = {}
    for e in events:
        key, target, plugin = _what(host, e)
        if is_critical(e) and (not is_ignored(key) or not_covered(key, e)) and not event_closed(key, e.get("message", ""), e.get("event_ids")):
            out[key, target, str(e.get("message") or "")[:1000]] = plugin
    return [(*what, plugin) for what, plugin in out.items()]


def store(conn, host, picked, signed_at, proxy, now):
    """Within the transaction (and db_lock) that accepts the stored request. The same words are one thing, however many
    reports carried them, until they are dealt with; signed after that they are a new occurrence."""
    n = conn.execute("SELECT COUNT(*) FROM agent_late_criticals WHERE host = ? AND done_at IS NULL", (host,)).fetchone()[0]
    for key, target, message, plugin in picked[:max(0, MAX_WAITING - n)]:
        conn.execute(
            "INSERT INTO agent_late_criticals (host, key, target, message, plugin, proxy, signed_at, came_at, done_at, told) "
            "VALUES (?,?,?,?,?,?,?,?,NULL,0) ON CONFLICT(host, key, target, message) DO UPDATE SET signed_at = excluded.signed_at, "
            "came_at = excluded.came_at, proxy = excluded.proxy, done_at = NULL, told = 0 WHERE excluded.signed_at > done_at",
            (host, key, target, message, plugin, proxy, signed_at, now))
    conn.execute("DELETE FROM agent_late_criticals WHERE MAX(signed_at, COALESCE(done_at, 0)) < ?", (now - KEEP,))
    if picked:
        _hosts().add(host)


def repeated(host, events, now):
    """Live events of a machine: a critical one that waits here is known to people by the usual way."""
    if host not in _hosts():
        return
    said = {_what(host, e)[:2] for e in events if is_critical(e)}
    if said:
        with db_lock:
            conn = _get_conn()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.executemany("UPDATE agent_late_criticals SET done_at = ? WHERE host = ? AND key = ? AND target = ? AND done_at IS NULL",
                                 [(now, host, *what) for what in said])
                conn.commit()
            finally:
                conn.close()


def _told_before(conn, key, message, signed_at):
    """Was it announced live before the stored copy arrived? The agent sends what it held once the server is back."""
    from .user_notify import finding_severity
    row = conn.execute("SELECT channel_type, severity, details, plugin_name, last_line FROM problems WHERE key = ? "
                       "AND status IN ('active','validating','acknowledged') AND instr(last_line, ?) > 0", (key, message)).fetchone()
    if row and finding_severity(row[0] or "", *row[1:]) == "critical":
        return True
    since = datetime.fromtimestamp(signed_at, timezone.utc).isoformat()
    return conn.execute("SELECT 1 FROM issue_history WHERE key = ? AND resolved_at >= ? AND instr(last_line, ?) > 0",
                        (key, since, message)).fetchone() is not None


def announce(now):
    """Called by the watchdog: the finding of every machine whose criticals have waited long enough."""
    if not _hosts():
        return
    found = {}
    with db_lock:
        conn = _get_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            for rowid, host, key, message, signed_at in conn.execute(
                    "SELECT rowid, host, key, message, signed_at FROM agent_late_criticals WHERE done_at IS NULL AND came_at <= ?",
                    (now - WAIT,)).fetchall():
                told = not _told_before(conn, key, message, signed_at)
                conn.execute("UPDATE agent_late_criticals SET done_at = ?, told = ? WHERE rowid = ?", (now, int(told), rowid))
                if told:
                    found[host] = []
            for host in found:
                # an open finding grows, after a closed one only what is new is listed
                row = conn.execute("SELECT first_seen FROM problems WHERE key = ? AND status IN ('active','validating','acknowledged')",
                                   (key_of(host),)).fetchone()
                since = datetime.fromisoformat(row[0]).timestamp() - 60 if row and row[0] else now
                found[host] = conn.execute("SELECT plugin, message, signed_at, proxy FROM agent_late_criticals WHERE host = ? AND told = 1 "
                                           "AND done_at >= ? ORDER BY signed_at DESC", (host, int(since))).fetchall()
            left = {r[0] for r in conn.execute("SELECT DISTINCT host FROM agent_late_criticals WHERE done_at IS NULL")}
            conn.commit()
            _hosts().intersection_update(left)
        finally:
            conn.close()
    for host, rows in found.items():
        try:
            stored = _save(host, rows)
        except Exception as e:
            logger.error("late criticals of %s: %s", host, e)
            stored = False
        if not stored:
            _again(host, now)


def _again(host, now):
    """The finding could not be written: what it was to say waits for the next round."""
    logger.error("late criticals of %s could not be stored, trying again", host)
    _hosts().add(host)
    with db_lock:
        conn = _get_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("UPDATE agent_late_criticals SET done_at = NULL, told = 0 WHERE host = ? AND told = 1 AND done_at = ?", (host, now))
            conn.commit()
        except Exception as e:
            logger.error("late criticals of %s: %s", host, e)
        finally:
            conn.close()


def key_of(host):
    return f"RELAY|{host}|{PLUGIN}"


def _save(host, rows):
    from .finding_text import late_criticals
    from .state_issues import get_problem, save_problem, set_issue_severity
    from .state_issues_ignore import is_ignored
    items = []
    for plugin, message, signed_at, _ in rows[:SHOWN]:
        # who may not see logins of root must not read about them here
        root = utils.channel_for_plugin(plugin) == "root"
        items.append({"plugin": plugin, "message": "" if root else message,
                      "at": datetime.fromtimestamp(signed_at, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")})
    params = {"host": host, "count": len(rows), "proxy": rows[0][3], "items": items}
    save_problem(key_of(host), {
        "status": "CRITICAL", "severity": "critical", "channel_type": "security", "host": host, "plugin_name": PLUGIN,
        "last_line": late_criticals(params, "cs"), "last_seen": datetime.now(timezone.utc).isoformat(),
        "details": {"code": PLUGIN, "params": params, "status": "CRITICAL", "severity": "critical"}})
    set_issue_severity(key_of(host), "critical")
    # save_problem only logs an error of the database
    known = get_problem(key_of(host))
    return is_ignored(key_of(host)) or bool(known) and known["details"]["params"]["count"] == len(rows)
