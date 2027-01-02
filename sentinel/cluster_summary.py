"""One document per cluster for tools that report on it: scheduler nodes, login and management hosts, open findings.

Only what Sentinel already holds. A section without fresh data says "unknown" (never "ok"), so a reader can tell
"nothing is wrong" from "nothing is known". Hosts belong to a cluster by their name: `login1.<cluster>...`,
`mgmt2.<cluster>...`.
"""
import re
from datetime import datetime, timezone

from . import state, state_overwatch

_HOST = re.compile(r"^(?P<role>login|mgmt)\d*\.(?P<cluster>[a-z0-9_-]+)(\.|$)", re.IGNORECASE)
_UNITS = re.compile(r"Failed systemd units?:\s*(?P<u>.+)", re.IGNORECASE | re.DOTALL)


def _age(value, now):
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return (now - (t if t.tzinfo else t.replace(tzinfo=timezone.utc))).total_seconds()


def _finding(issue, lang):
    from . import finding_view
    return {"severity": issue.get("severity") or issue.get("db_severity") or "", "plugin": issue.get("plugin_name") or "",
            "title": finding_view.of_issue(issue, lang)["title"], "text": str(issue.get("last_line") or "")[:500], "since": issue.get("first_seen")}


def _cluster_of(value):
    """The inventory is named by the configured cluster, or by the management host that reports it."""
    value = str(value or "").lower()
    m = _HOST.match(value)
    return m.group("cluster") if m else value


def _slurm(cluster, nodes, issues, agents, now):
    # field names of state_overwatch.nodes(): stav, duvod, zdravy, ignorovany, prvni_viden, naposledy
    own = [n for n in nodes if _cluster_of(n.get("cluster")) == cluster]
    checked = max((str(n.get("naposledy") or "") for n in own), default="") or None
    # the age of the inventory itself: the reporter stays online (heartbeat) when sinfo stops answering
    age = _age(checked, now)
    # an unchanged inventory comes only hourly: between two of them the heartbeat of its reporter says it is current
    by = {str(n.get("hlasil") or "").lower() for n in own}
    beats = [_age(a.get("last_seen"), now) for a in agents if str(a.get("hostname", "")).lower() in by]
    alive = any(b is not None and b <= state_overwatch.REPORTER_OFFLINE_S for b in beats + [age])
    down = any(str(i.get("plugin_name", "")) == "overwatch_slurm_slurmctld"
               and _cluster_of(i.get("host")) == cluster for i in issues)
    if age is None or age > INVENTORY_STALE_S or not alive:
        # stale numbers would read as the present state, so none are given
        return {"state": "down" if down else "unknown", "checked": checked, "nodes": None, "unavailable": []}
    by_state, groups = {}, {}
    for n in own:
        by_state[n.get("stav") or "?"] = by_state.get(n.get("stav") or "?", 0) + 1
        if not n.get("zdravy") and not n.get("ignorovany"):
            g = groups.setdefault((n.get("stav") or "?", n.get("duvod") or ""), {"count": 0, "since": n.get("prvni_viden")})
            g["count"] += 1
            g["since"] = min(str(g["since"] or ""), str(n.get("prvni_viden") or "")) or None
    unavailable = [{"state": st, "planned": st.endswith("$") or st == "maint", "reason": r, "count": g["count"], "since": g["since"]}
                   for (st, r), g in sorted(groups.items(), key=lambda kv: -kv[1]["count"])]
    return {"state": "down" if down else "up", "checked": checked, "nodes": by_state, "unavailable": unavailable}


INVENTORY_STALE_S = 3600 + state_overwatch.REPORTER_OFFLINE_S

CLUSTER_HOST_STALE_S = 1800        # 3x the check's own default interval (300s): older than this reads as unknown


def _cluster_host(name, now):
    """The agent's own cluster_host report for `name`, each section re-marked unknown once it is too old to trust."""
    row = state.get_cluster_host(name)
    if not row:
        return None
    age = _age(row.get("updated_at"), now)
    if age is None or age > CLUSTER_HOST_STALE_S:
        return {k: {"state": "unknown", "checked": (v or {}).get("checked")} for k, v in (row.get("data") or {}).items()}
    return row.get("data")


def _host(agent, role, issues, now, lang="cs"):
    name = str(agent.get("hostname", ""))
    age = _age(agent.get("last_seen"), now)
    online = str(agent.get("status", "")).upper() == "ONLINE"
    mine = [i for i in issues if str(i.get("host", "")).lower() == name.lower()]
    units = []
    for i in mine:
        m = _UNITS.search(str(i.get("last_line") or ""))
        if m and i.get("plugin_name") == "agent_systemd_global_monitor":
            units += [u.strip() for u in re.split(r"[;,]", re.sub(r"\b(critical|high|medium|low):", "", m.group("u"))) if u.strip()]
    state_ = "unknown" if not online else ("problem" if mine else "ok")
    out = {"name": name, "role": role, "agent": "online" if online else "offline", "state": state_,
           "last_seen": agent.get("last_seen"), "age_s": None if age is None else int(age),
           "failed_units": units, "findings": [_finding(i, lang) for i in mine]}
    ch = _cluster_host(name, now)
    if ch is not None:
        out["cluster_host"] = ch
    return out


def build(cluster=None, now=None, see_root=False, ignored=(), lang="cs"):
    """{"generated": ..., "clusters": [...]}; with `cluster` only that one (None when nothing is known about it)."""
    now = now or datetime.now(timezone.utc)
    nodes = state_overwatch.nodes(limit=20000)
    agents = state.get_all_agents()
    # the ROOT channel is its own permission; findings somebody hid stay hidden here too
    issues = [i for i in state.get_active_issues(include_snoozed=True)   # a postponed problem is still a problem
              if (see_root or str(i.get("channel_type", "")).upper() != "ROOT") and i.get("key") not in ignored]
    hosts = {}
    for a in agents:
        if state.is_waiting(a):              # its name was chosen by whoever registered it
            continue
        m = _HOST.match(str(a.get("hostname", "")))
        if m:
            hosts.setdefault(m.group("cluster").lower(), []).append((a, m.group("role").lower()))
    names = set(hosts) | {_cluster_of(n.get("cluster")) for n in nodes}
    names.discard("")
    if cluster is not None:
        cluster = cluster.lower()
        if cluster not in names:
            return None
        names = {cluster}
    out = []
    for name in sorted(names):
        out.append({"cluster": name, "slurm": _slurm(name, nodes, issues, agents, now),
                    "hosts": [_host(a, role, issues, now, lang) for a, role in sorted(hosts.get(name, []), key=lambda h: h[0]["hostname"])]})
    return {"generated": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "clusters": out}
