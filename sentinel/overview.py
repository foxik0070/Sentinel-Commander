"""Landing overview: status tiles, trend, "what's new" and a host heatmap.

One request from the UI (/api/overview) instead of ten. Severity is derived the same
way as for notifications (user_notify.odvod_zavaznost), so the dashboard shows
the same thing that would reach the phone. ROOT is visible to admin and superadmin.
"""
from datetime import datetime, timedelta, timezone

from . import config

HEATMAP_CATEGORIES = ("security", "agent", "infra", "root")
_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _ts(v):
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00").replace(" ", "T"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


TODO_ROWS = 8


def _todo(issues, window_start) -> dict:
    """The list "what to deal with now": the most severe findings first, among equals those that go on, then the oldest.

    Each filter of the UI gets its own first rows, so that switching a filter needs no request and only a few texts
    are translated, however many findings there are. Ignored and acknowledged findings are left out: somebody has
    already dealt with them."""
    from . import state
    from .routes.issues_helpers import _detector_name, _view_issue
    rows = [x for x in issues if x[0].get("status") != "acknowledged" and not state.is_ignored(x[0].get("key"))]
    rows.sort(key=lambda x: (-_RANK.get(x[2], 0), bool(x[0].get("cleared_at")), str(x[0].get("first_seen") or "")))
    filters = {"all": rows,
               "security": [x for x in rows if x[1] in ("security", "root")],
               "ops": [x for x in rows if x[1] not in ("security", "root")],
               "new": [x for x in rows if (_ts(x[0].get("first_seen")) or window_start) > window_start]}
    items, keys = {}, {}
    for name, part in filters.items():
        keys[name] = [x[0].get("key") for x in part[:TODO_ROWS]]
        for i, ch, sev in part[:TODO_ROWS]:
            if i.get("key") not in items:
                items[i.get("key")] = {"key": i.get("key"), "host": i.get("host"), "channel": ch, "severity": sev,
                                       "text": _view_issue(i)["title"], "detector": _detector_name(i.get("plugin_name")),
                                       "first_seen": i.get("first_seen"), "cleared_at": i.get("cleared_at") or ""}
    return {"items": list(items.values()), "filters": keys, "totals": {k: len(v) for k, v in filters.items()}}


def data(role: str, since: str = "", access=None) -> dict:
    """access: assigned permissions of the person (permissions.Access), None = the role alone decides."""
    from . import state, user_notify
    from .state_base import _get_conn
    now = datetime.now(timezone.utc)
    sees_root = role in ("admin", "superadmin") and (access is None or access.has("root"))
    may_read = access is None or access.has("incidents.read")          # without it only numbers, no texts

    # Same classification as the toolbar and incident windows (channels.issue_list). RT tickets
    # have their own list — they are not counted in incidents (previously 123 "critical"
    # RT that the incident window did not show).
    from . import channels, rt_view
    issues = []
    rt = {"celkem": 0, "kriticke": 0}
    for i in rt_view.expand(state.get_active_issues()):
        ch = channels.issue_list(i)
        if ch == "rt":
            # RT has its own list and its own tile (critical = past SLA or high priority)
            rt["celkem"] += 1
            if user_notify.derive_severity("infra", i.get("severity"), i.get("status")) == "critical":
                rt["kriticke"] += 1
            continue
        if ch == "root" and not sees_root:
            continue
        sev = user_notify.derive_severity(str(i.get("channel_type") or ""), i.get("severity"), i.get("status"))
        issues.append((i, ch, sev))

    by_sev = {k: 0 for k in _RANK}
    by_channel = {}
    for _, ch, sev in issues:
        by_sev[sev] = by_sev.get(sev, 0) + 1
        by_channel[ch] = by_channel.get(ch, 0) + 1

    # Agents: offline = last contact older than the heartbeat timeout (ignored ones excluded)
    limit = int(getattr(config, "AGENT_HEARTBEAT_TIMEOUT", 180))
    # Satellite devices (alert, hw) are not shown in the agent list — the overview
    # does not count them either, otherwise "5/13 offline" vs "5 of 12" in the list.
    machines = state.get_all_agents()
    waiting = [a.get("hostname") for a in machines if state.is_waiting(a)]          # every kind: each needs a person
    agents = [a for a in machines if not state.is_waiting(a) and a.get("category") not in ("alert", "hw", "overwatch")]
    offline = []
    for a in agents:
        t = _ts(a.get("last_seen"))
        if not a.get("ignore_offline") and (t is None or (now - t).total_seconds() > limit):
            offline.append(a.get("hostname"))

    # Trend of new findings per hour over 24 h (active + resolved)
    window_start = now - timedelta(hours=24)
    hourly = [0] * 24
    from . import scope_policy
    scoped = scope_policy.allow_fn() is not None            # a machine scope: the history is counted from their findings only
    c = _get_conn()
    try:
        if scoped:
            rows = [(r[0], r[1]) for r in c.execute(
                "SELECT first_seen, channel_type, key, host FROM problems WHERE first_seen > ? "
                "UNION ALL SELECT first_seen, channel_type, key, host FROM issue_history WHERE first_seen > ?",
                (window_start.isoformat(), window_start.isoformat())).fetchall() if scope_policy.item_ok({"key": r[2], "host": r[3]})]
        else:
            rows = c.execute("SELECT first_seen, channel_type FROM problems WHERE first_seen > ? "
                              "UNION ALL SELECT first_seen, channel_type FROM issue_history WHERE first_seen > ?",
                              (window_start.isoformat(), window_start.isoformat())).fetchall()
        resolved_24h = 0
        new_since = resolved_since = 0
        recent_new = []
        s = _ts(since) if since else None
        def _resolved(since_dt):
            sql = ("SELECT key, host FROM issue_history WHERE resolved_at > ?" +
                   ("" if sees_root else " AND lower(coalesce(channel_type,'')) != 'root'"))
            if scoped:
                return sum(1 for k, h in c.execute(sql, (since_dt.isoformat(),)).fetchall() if scope_policy.item_ok({"key": k, "host": h}))
            return c.execute(sql.replace("SELECT key, host", "SELECT COUNT(*)"), (since_dt.isoformat(),)).fetchone()[0]
        if s:
            resolved_since = _resolved(s)
        resolved_24h = _resolved(window_start)
    finally:
        c.close()
    for fs, ch in rows:
        if str(ch or "").lower() == "root" and not sees_root:
            continue
        t = _ts(fs)
        if t and t > window_start:
            hourly[min(23, int((t - window_start).total_seconds() // 3600))] += 1

    if s:
        new_items = [(i, ch, sev) for i, ch, sev in issues if (_ts(i.get("first_seen")) or now) > s]
        new_since = len(new_items)
        new_items.sort(key=lambda x: (-_RANK.get(x[2], 0), str(x[0].get("first_seen") or "")), reverse=False)
        from .routes.issues_helpers import _view_issue
        recent_new = [{"key": i.get("key"), "host": i.get("host"), "channel": ch, "severity": sev,
                          "text": _view_issue(i)["title"], "first_seen": i.get("first_seen")}
                         for i, ch, sev in new_items[:30]]

    # Heatmap: worst severity per (host, category), 15 hosts with the most findings
    heat = {}
    for i, ch, sev in issues:
        cat = user_notify.channel_category(ch)
        if cat not in HEATMAP_CATEGORIES:
            continue
        h = str(i.get("host") or "?")[:40]
        b = heat.setdefault(h, {"n": 0})
        b["n"] += 1
        if _RANK.get(sev, 0) > _RANK.get(b.get(cat, ""), 0):
            b[cat] = sev
    hosts = sorted(heat.items(), key=lambda x: (-max((_RANK.get(v, 0) for k, v in x[1].items() if k != "n"), default=0), -x[1]["n"]))[:15]

    autonomy_info = None
    if getattr(config, "AUTONOMY_ENABLED", False) and not scoped:
        from . import autonomy
        h24 = [z for z in autonomy.history(200) if (_ts(z.get("ts")) or window_start) > window_start]
        autonomy_info = {"zasahu": len(h24), "chyb": sum(1 for z in h24 if z.get("success") is False)}

    return {
        "issues": {"celkem": len(issues), "podle_sev": by_sev, "podle_kanalu": by_channel},
        "rt": rt,
        "agenti": {"celkem": len(agents), "offline": len(offline), "offline_hosty": sorted(offline)[:10],
                   "cekaji": len(waiting), "cekaji_hosty": sorted(waiting)[:10]},
        "trend": {"nove_po_hodinach": hourly, "vyreseno_24h": resolved_24h},
        "od_posledne": {"since": since, "nove": new_since, "vyresene": resolved_since, "polozky": recent_new if may_read else []} if s else None,
        "heatmapa": {"kategorie": [k for k in HEATMAP_CATEGORIES if k != "root" or sees_root],
                     "hosty": [{"host": h, **v} for h, v in hosts]},
        "autonomie": autonomy_info,
        "todo": _todo(issues if may_read else [], window_start),
        "nove_24h": {"critical": sum(1 for i, _, sev in issues if sev == "critical" and (_ts(i.get("first_seen")) or window_start) > window_start),
                     "security": sum(1 for i, ch, _ in issues if ch == "security" and (_ts(i.get("first_seen")) or window_start) > window_start)},
    }
