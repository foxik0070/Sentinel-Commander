"""Host card: agent, active incidents, AI sessions and telemetry charts.

Agents currently do not send continuous metrics (CPU, RAM, disk) as a time
series — they only report exceeded thresholds. The charts therefore show the
telemetry series that exist for the host (temperatures, AI session counts,
Home Assistant sensors...).
"""
import logging
from datetime import datetime, timedelta, timezone

from . import config, scope_policy
from .state_base import like_text

logger = logging.getLogger("sentinel.host_card")


def _ts(v):
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00").replace(" ", "T"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


TIMELINE_DAYS, TIMELINE_ITEMS = 7, 60


def timeline(host: str, admin: bool) -> list:
    """One time axis of a machine: findings opened and closed, changes of its packages and kernel, and for an
    administrator the commands run on it. Newest first: [{at, kind, text}]."""
    from . import vulndb
    from .routes.issues_helpers import _view_issue
    from .state_base import _get_conn
    since = datetime.now(timezone.utc) - timedelta(days=TIMELINE_DAYS)
    out = []

    def add(at, kind, text, **more):
        t = _ts(at)
        if t and t > since:
            out.append({"at": t.isoformat(), "kind": kind, "text": str(text or "")[:160], **more})

    c = _get_conn()
    try:
        no_root = not admin or scope_policy.root_hidden()       # permissions may take ROOT away from an administrator
        for table, closed in (("problems", "NULL, '', details"), ("issue_history", "resolved_at, resolved_by, NULL")):
            for key, ch, line, first, done, by, details, plugin in c.execute(
                    "SELECT key, channel_type, last_line, first_seen, %s, plugin_name FROM %s WHERE host = ? COLLATE NOCASE "
                    "ORDER BY first_seen DESC LIMIT 300" % (closed, table), (host,)).fetchall():
                if no_root and scope_policy.is_root({"key": key, "channel_type": ch}):
                    continue
                title = _view_issue({"key": key, "last_line": line, "details": details, "plugin_name": plugin})["title"]
                add(first, "found", title)
                add(done, "resolved", title, by=by or "")
        if admin:
            for at, command, who in c.execute("SELECT executed_at, command, actor FROM ssh_execute_log WHERE "
                                              "hostname = ? COLLATE NOCASE ORDER BY executed_at DESC LIMIT 100", (host,)):
                add(at, "command", command, by=who or "")
            for at, command, status in c.execute("SELECT executed_at, command, status FROM actions WHERE "
                                                 "node = ? COLLATE NOCASE AND executed_at > '' ORDER BY executed_at DESC LIMIT 100", (host,)):
                add(at, "command", command, by=status or "")
    finally:
        c.close()
    try:
        for at, change in vulndb.changes_of(host, since.strftime("%Y-%m-%dT%H:%M:%SZ")):
            if change.get("kernel"):
                add(at, "kernel", change["kernel"])
            packages = {k: v for k, v in change.items() if k != "kernel"}
            if packages:
                add(at, "packages", ", ".join(sorted({n for v in packages.values() for n in v["names"]})),
                    counts={k: v["count"] for k, v in packages.items()})
    except Exception as e:                      # noqa: BLE001 - the card without this part is still worth showing
        logger.warning("host card: package changes: %s", e)
    return sorted(out, key=lambda x: x["at"], reverse=True)[:TIMELINE_ITEMS]


def data(host: str, role: str) -> dict:
    from . import state, user_notify
    from .state_base import _get_conn
    h = host.lower()
    now = datetime.now(timezone.utc)

    agent = None
    for a in state.get_all_agents():
        if str(a.get("hostname") or "").lower() == h:
            t = _ts(a.get("last_seen"))
            limit = int(a.get("heartbeat_timeout") or getattr(config, "AGENT_HEARTBEAT_TIMEOUT", 180))
            agent = {k: a.get(k) for k in ("hostname", "last_seen", "registered_at", "agent_version", "os_name",
                                           "category", "agent_group", "maintenance_until", "ip_addresses", "via_proxy")}
            agent["pending"] = state.is_waiting(a)
            agent["online"] = not agent["pending"] and bool(t and (now - t).total_seconds() <= limit)
            break

    hidden = scope_policy.without("incidents.read")
    sees_root = role in ("admin", "superadmin")
    from .routes.issues_helpers import _view_issue
    issues = []
    for i in [] if hidden else state.get_active_issues():
        if str(i.get("host") or "").lower() != h:
            continue
        ch = str(i.get("channel_type") or "").lower()
        if ch == "root" and not sees_root:
            continue
        issues.append({"key": i.get("key"), "channel": ch, "plugin": i.get("plugin_name"),
                          "severity": user_notify.derive_severity(ch, i.get("severity"), i.get("status")),
                          "text": _view_issue(i)["title"], "last_seen": i.get("last_seen")})
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    issues.sort(key=lambda x: rank.get(x["severity"], 9))

    since = (now - timedelta(hours=24)).isoformat()
    state.write_telemetry()
    c = _get_conn()
    try:
        try:
            ai = c.execute("SELECT COUNT(*) FROM ai_sessions WHERE lower(host)=? AND is_active=1", (h,)).fetchone()[0]
        except Exception:
            ai = None
        # Telemetry series: category = host, or the metric contains the host name
        # as a separate segment (temp.web1 yes, temp.web1x no).
        series_rows = c.execute(
            "SELECT category, metric, COUNT(*) FROM telemetry WHERE timestamp > ? AND "
            "(lower(category)=? OR lower(metric)=? OR lower(metric) LIKE ? ESCAPE '\\' OR lower(metric) LIKE ? ESCAPE '\\') "
            "GROUP BY 1,2 ORDER BY 3 DESC LIMIT 6",
            (since, h, h, f"%.{like_text(h)}", f"%.{like_text(h)}.%")).fetchall()
        charts = []
        for cat, metric, _ in series_rows:
            body = c.execute("SELECT timestamp, value FROM telemetry WHERE category=? AND metric=? AND timestamp > ? "
                             "ORDER BY timestamp", (cat, metric, since)).fetchall()
            step = max(1, len(body) // 48)   # at most ~48 points per chart
            charts.append({"name": metric, "points": [[t, v] for t, v in body[::step]]})
    finally:
        c.close()

    return {"host": host, "timeline": [] if hidden else timeline(host, sees_root), "agent": agent, "issues": issues, "issues_hidden": hidden, "ai_sessions": ai, "series": charts}
