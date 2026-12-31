"""GET /api/display: everything a wall display (sentinel-dashboard) shows, in one small answer.

Only the fields built here leave; addresses are taken out of every text. A part the account of the key may not see (its
permissions, its machine scope) is left out. The ROOT channel is never shown on a wall.
"""
import hashlib
import ipaddress
import json
import logging
import re
import time
from datetime import date, timedelta

from . import aegis_block, alert_view, channels, config, duty, rt_view, state, user_notify

logger = logging.getLogger(__name__)

TOP = 5
NOT_MACHINES = ("alert", "hw", "overwatch")
ALERT_BUDGET_S = 5           # the display waits 10 s: what Alert has not said by then comes next time
_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# detector -> the fixed word a public display may say; everything not here is "other"
KINDS = {kind: tuple(names.split()) for kind, names in {
    "disk": "agent_storage_capacity_monitor agent_ssd_wearout_monitor agent_disk_health_monitor agent_filesystem_readonly_monitor "
            "agent_raid_monitor agent_mounts_monitor agent_kernel_io_monitor capacity_detector",
    "offline": "agent_offline heartbeat_monitor overwatch_nodes availability_detector agent_server_route",
    "backup": "agent_backup_repos agent_backup_pbs agent_backup_pbs_access sentinel_alert_backup",
    "service": "agent_services_monitor agent_service_restarts agent_systemd_global_monitor services_detector service_monitor "
               "agent_network_http_monitor agent_network_reachability",
    "vulnerability": "agent_security_vulnerability_scan agent_security_kernel_cve seccenter",
    "login": "agent_security_root_monitor root_login agent_security_auth_failures agent_security_auth_ban "
             "agent_security_auth_ban_failed agent_security_priv_groups",
    "files": "agent_security_file_change file_integrity_monitor agent_security_network_suid agent_security_package_integrity "
             "agent_security_user_ssh_keys agent_log_integrity",
    "attack": "aegis_ids agent_decoy_read sentinel_alert_decoy sentinel_alert_maze agent_security_suspicious_activity "
              "agent_security_outbound_monitor agent_self_tamper port_security fail2ban_honeypot fail2ban",
}.items()}
_KIND_OF = {name: kind for kind, names in KINDS.items() for name in names}

_MAC = re.compile(r"(?<![0-9A-Fa-f])(?:(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4})(?![0-9A-Fa-f])")
_OCTET = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
_DASHED = re.compile(rf"(?<!\d)(?<!\d-)(?:{_OCTET}-){{3}}{_OCTET}(?!-?\d)")     # an address in a machine name
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?!\.?\d)")
_IPV6 = re.compile(r"[0-9A-Fa-f]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f.]*(?:%\w+)?(?:/\d{1,3})?")
_MAIL = re.compile(r"[^\s@<>()]+@[^\s@<>()]+")


def _ipv6(match):
    """Only what really is an address: "12:30:00" stays."""
    text = match.group(0)
    # "ip:2001:db8::1", "source:2001:…": the label's colon (and its last letters) are matched with the address
    for start in (0, text.index(":") + 1):
        for candidate in (text[start:], text[start:].rstrip(":.")):
            try:
                ipaddress.IPv6Address(candidate.partition("/")[0].partition("%")[0])
            except ValueError:
                continue
            return text[:start] + "…" + text[start + len(candidate):]
    return text


def clean(value, limit=160) -> str:
    text = str(value or "")
    for pattern in (_MAIL, _MAC):
        text = pattern.sub("…", text)
    return _DASHED.sub("…", _IPV4.sub("…", _IPV6.sub(_ipv6, text)))[:limit]


def _issues():
    """[(finding, list, severity)] the caller may see, without RT tickets and the ROOT channel."""
    out = []
    for i in rt_view.expand(state.get_active_issues()):
        ch = channels.issue_list(i)
        if ch not in ("rt", "root"):
            out.append((i, ch, user_notify.derive_severity(str(i.get("channel_type") or ""), i.get("severity"), i.get("status"))))
    return out


def _overview(issues, may_read):
    from .overview import _ts
    from .routes.issues_helpers import _view_issue
    counts = dict.fromkeys(_RANK, 0)
    for _i, _ch, sev in issues:
        counts[sev] = counts.get(sev, 0) + 1
    serious = [x for x in issues if may_read and x[2] in ("critical", "high") and x[0].get("status") != "acknowledged"
               and not state.is_ignored(x[0].get("key"))]
    serious.sort(key=lambda x: str(x[0].get("key")))
    serious.sort(key=lambda x: (_ts(x[0].get("first_seen")).timestamp() if _ts(x[0].get("first_seen")) else 0), reverse=True)
    serious.sort(key=lambda x: _RANK[x[2]])                 # critical first, the newest first among equals
    items = [{"id": hashlib.sha256(str(i.get("key")).encode()).hexdigest()[:16], "host": clean(i.get("host"), 60), "severity": sev,
              "text": clean(_view_issue(i)["title"]), "kind": _KIND_OF.get(str(i.get("plugin_name") or "").lower(), "other"),
              "first_seen": i.get("first_seen")} for i, _ch, sev in serious[:TOP]]
    return {"issues": {"podle_sev": counts}, "todo": {"items": items}}


def _agents(issues, may_read):
    worst = {}
    for i, _ch, sev in issues if may_read else []:
        host = str(i.get("host") or "").lower()
        if _RANK.get(sev, 9) < _RANK.get(worst.get(host), 9):
            worst[host] = sev
    try:
        load = state.last_load()
    except Exception as e:                                   # noqa: BLE001 - the machines must not depend on it
        logger.error("last_load: %s", e)
        load = {}
    out = []
    for a in state.get_all_agents():
        name = str(a.get("hostname") or "")
        if state.is_waiting(a) or a.get("category") in NOT_MACHINES:
            continue
        mine = load.get(name) or {}
        out.append({"hostname": clean(name, 60), "status": a.get("status"), "ignore_offline": bool(a.get("ignore_offline")),
                    "issues": {"worst": worst.get(name.lower())},
                    "load": {k: clean(mine[k], 60) if k == "disk_path" else mine[k] for k in ("disk", "disk_path", "temp_cpu") if k in mine}})
    return out


def _history():
    """The last snapshot of every hour of the last day: machines online."""
    hours = {}
    for r in state.get_health_history(1):
        hours[str(r.get("ts"))[:13]] = {"ts": r.get("ts"), "online": r.get("online"), "total": r.get("total")}
    return list(hours.values())


def _duty(username):
    def one(d):
        if not d:
            return None
        return {"note": clean(d.get("note"), 60),
                **{level: {"name": clean((d.get(level) or {}).get("name"), 60)} for level in ("l1", "l2")}}
    plan = duty.view(username)
    tomorrow = (date.fromisoformat(plan["today"]) + timedelta(days=1)).isoformat()
    days = plan["days"] if tomorrow[:7] == plan["month"] else duty.view(username, tomorrow[:7])["days"]
    return {"today": plan["today"], "current": one(plan["current"]), "tomorrow": one(next((d for d in days if d["day"] == tomorrow), None)),
            "nobody": plan["nobody"], "state": plan["state"]}


def _rows(data, fields, limit):
    rows = data.get("rows") if isinstance(data.get("rows"), list) else []
    return [{k: clean(r.get(k), 60) if isinstance(r.get(k), str) else r.get(k) for k in fields} for r in rows[:limit] if isinstance(r, dict)]


# view of Alert -> what of its answer goes on: a field Alert adds later stays behind
_ALERT = {
    "summary": lambda d: {k: d.get(k) for k in ("attacks_today", "attacks_yesterday_same_time", "attacks_last_hour", "spark_24h")},
    "countries": lambda d: _rows(d, ("country", "n"), 20),
    "places": lambda d: _rows(d, ("code", "lat", "lon", "n"), 40),
    "services": lambda d: _rows(d, ("name", "state", "since", "uptime_24h", "uptime_30d"), 200),
}


def _alert(out):
    """Numbers of Alert. "unread" names the views that did not answer now; one an older Alert does not know is just missing."""
    started, unread = time.monotonic(), []
    for name, keep in _ALERT.items():
        if time.monotonic() - started > ALERT_BUDGET_S:
            unread.append(name)
            continue
        try:
            data = json.loads(alert_view.get(name))["data"]
            out[name] = keep(data)
        except alert_view.Unavailable as e:
            if e.code != "old_alert":
                unread.append(name)
    if unread:
        out["unread"] = unread


def data(access, username, alert_allowed) -> dict:
    """access: permissions.Access of the caller; alert_allowed: the same rule as for Alert in the application."""
    issues = _issues()
    may_read, whole = access.has("incidents.read"), access.scope is None
    out = {"v": 1}
    if access.has("overview"):
        out["overview"] = _overview(issues, may_read)
    if access.has("agents"):
        out["agents"] = _agents(issues, may_read)
    if config.DUTY:
        try:
            out["duty"] = _duty(username)
        except Exception as e:                               # noqa: BLE001 - a broken plan must not take the wall down
            logger.warning("duty for the display: %s", type(e).__name__)
    if whole and access.has("reports"):                      # counted over all machines
        out["history"] = _history()
    if alert_allowed and aegis_block.router_configured():
        _alert(out)
    return out
