import logging
import math
import threading
import sqlite3
import os
import re
import ipaddress
import json
import secrets
import time
from datetime import datetime, timezone, timedelta
from flask import Blueprint, request, jsonify, g, current_app
from ..auth import actor, requires_auth, get_real_ip, int_param, machine_ip, _hw_sessions, _hw_sessions_lock, _hw_get_session
from .. import privilege
from ..state_base import prefix_range, like_text, note_write_error, write_failed_since
from ..state_issues_lifecycle import _target_of
from .. import state, config, utils, actions, channels, agent_protocol, agent_proposals, agent_relay, agent_signing, audit, late_reports, root_logins, scope_policy, user_notify
from .errors import api_failure, body_int
from .. import agent_coverage

logger = logging.getLogger("sentinel.chat")

_GEO_CACHE: dict = {}  # ip → {lat, lon, country, city, ts}; pruned hourly by daily_cleanup_loop

# 240: Hostname validation — only safe characters allowed
_HOSTNAME_RE = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$')


# hostname|plugin -> (status, message) of the last logged report
_LAST_LOGGED_REPORT = {}

# Series of one host: its own category, or a metric named after it ("temp.<host>"). A substring match gave
# the detail of "node1" the data of "node10" as well.
_HOST_SERIES = "(category = ? OR metric = ? OR substr(metric, -length(?)) = ? OR substr(metric, -length(?)) = ?)"


def _host_series_args(host):
    return (host, host, "." + host, "." + host, ":" + host, ":" + host)


def _privilege_of(agent):
    """What the component measured and reported. Alert and HW nodes are not covered: nothing is shown for them."""
    if agent.get('category') in ('alert', 'hw'):
        return None
    return privilege.shown(agent.get('privilege'))


def _ingest_severity(channel, status, alert):
    """The severity the sender states; without one a CRITICAL security event is critical. Most attack signals send
    only the status, and an unmarked finding would be closed by the next "ok"."""
    stated = str(alert.get("severity") or "").strip().lower()
    stated = stated if stated in ("low", "medium", "high", "critical") else ""
    if not stated and channel == 'security' and str(status).strip().upper() == "CRITICAL":
        return "critical"
    return stated


def _numbers_only(events) -> list:
    """What the machine sends ends up in the UI: events and records must be objects, record counters numbers."""
    cleaned = [e for e in events if isinstance(e, dict)] if isinstance(events, list) else []
    for event in cleaned:
        for field in ("plugin", "check_name", "status", "message"):       # texts, whatever the sender made of them
            if field in event and not isinstance(event[field], str):
                if event[field] is None:
                    del event[field]
                else:
                    event[field] = str(event[field])
        if "message" in event:
            event["message"] = utils.cut_message(event["message"])
        for holder in (event, event.get("details")):
            if not isinstance(holder, dict) or "records" not in holder:
                continue
            records = holder["records"]
            holder["records"] = [r for r in records if isinstance(r, dict)] if isinstance(records, list) else []
            for record in holder["records"]:
                if "count" in record:
                    try:
                        record["count"] = int(record["count"])
                    except (TypeError, ValueError, OverflowError):
                        record["count"] = 1
    return cleaned


# An agent keeps at most 500 events while the server is away and adds those of the current cycle. More than this from one
# machine is a fault or an attack: every event costs a write, and the other machines wait for the same lock.
_MAX_EVENTS = 1000


def _finite_metrics(metrics) -> dict:
    """Without Infinity and NaN: they are no measurement and break every sum and chart they get into."""
    out = {}
    for name, value in metrics.items():
        try:
            if not math.isfinite(float(value)):
                continue
        except (TypeError, ValueError, OverflowError):
            pass                                 # not a number: left to the readers, as before
        out[name] = value
    return out


def _last_load() -> dict:
    try:
        return state.last_load()
    except Exception as e:                       # the list of machines must not depend on it
        logger.error(f"last_load: {e}")
        return {}


def _limited(events, hostname):
    """At most _MAX_EVENTS different events, the critical ones first in line, in the order they came."""
    if len(events) <= _MAX_EVENTS:
        return events
    seen, critical, rest = set(), [], []
    for i, e in enumerate(events):
        same = (e.get("plugin"), str(e.get("target")), e.get("status"), e.get("message"))
        if same not in seen:
            seen.add(same)
            (critical if str(e.get("status")).upper() == "CRITICAL" else rest).append(i)
    kept = sorted((critical + rest)[:_MAX_EVENTS])
    logger.warning("[-] Agent '%s' sent %d events in one report, %d are processed", hostname, len(events), len(kept))
    return [events[i] for i in kept]


def _pending_refresh(new=""):
    try:
        from .. import selfcheck
        selfcheck.refresh_pending(new)
    except Exception as e:                                   # noqa: BLE001
        logger.warning("pending agents finding: %s", e)


def _in_maintenance_now(hostname):
    """True while the machine is in maintenance: what it reports then is not stored as a finding."""
    try:
        c = state._get_conn()
        row = c.execute("SELECT maintenance_until FROM agents WHERE hostname=?", (hostname,)).fetchone()
        c.close()
        if row and row[0]:
            until = datetime.fromisoformat(row[0])
            if until.tzinfo is None:
                until = until.replace(tzinfo=timezone.utc)
            return until > datetime.now(timezone.utc)
    except Exception:
        pass
    return False


def _shared_token_may_claim(hostname):
    """True for a machine without a record, or one that still waits for approval and has no token of its own yet.
    An approved record belongs to whoever an administrator accepted: the shared registration token cannot take it."""
    c = state._get_conn()
    try:
        row = c.execute("SELECT COALESCE(token_issued,0), COALESCE(approved,1) FROM agents WHERE hostname=?",
                        (hostname,)).fetchone()
    except Exception:
        return False
    finally:
        c.close()
    return row is None or not (row[0] or row[1])


_MAX_UNPACKED = 8 * 1024 * 1024
_MAX_UNKNOWN = 64 * 1024                 # a body of a sender who has not proven anything yet
_MAX_BULK_UNKNOWN = 1024 * 1024          # bulk ingest carries the tokens inside, so the body has to be read first
_NAME_RX = re.compile(rb'"hostname"\s*:\s*"([A-Za-z0-9._-]{1,253})"')


def _unpack(raw, limit):
    """gzip with a ceiling: at most limit + 1 bytes come out."""
    import gzip
    import io
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:
        return f.read(limit + 1)


_LAST_LATE = {}                          # host -> what its last late reports said, so repetitions are written once an hour
_MAX_LATE = 500


def _late_history(hostname, events, ts, env):
    """A report stored by a proxy that is older than what the machine has said since: it only goes to the history.
    False when it could not be written."""
    said = _LAST_LATE.setdefault(hostname, {})
    for e in events:
        plugin, status = e.get("plugin", e.get("check_name", "")).lower(), e.get("status", "active")
        key = utils.agent_issue_key(hostname, plugin, e.get("target"))
        text = e.get("message", "")
        what, words = (key, str(e.get("target"))[:200]), hash((status, text))
        last = said.get(what)
        if last and last[0] == words and ts - last[1] < 3600:
            continue
        if not state.log_security_event(key, 'late', host=hostname, message=text, channel=utils.channel_for_plugin(plugin),
                                        extra={"status": status, "check": plugin, "via_proxy": env.id,
                                               "agent_time": datetime.fromtimestamp(ts, timezone.utc).isoformat()}):
            return False
        if len(said) >= _MAX_LATE:
            said.clear()
        said[what] = (words, ts)
    return True


def _refused_before_unpacking(raw_body, sig_header, packed, now=None):
    """A request with a signature and no token: the signature covers the bytes as sent, so all that is needed before
    unpacking is the machine's name from the beginning of the body. -> None or the reason of the refusal."""
    try:
        head = _unpack(raw_body, 4096) if packed else raw_body[:4096]
    except Exception:
        return "malformed"
    m = _NAME_RX.search(head)
    if not m:
        return None if len(raw_body) <= _MAX_UNKNOWN and not packed else "no name"
    name = m.group(1).decode()
    tokens = state.agent_token_candidates(name)
    shared = getattr(config, 'AUTO_REGISTER_TOKEN', '')
    if shared and _shared_token_may_claim(name):
        tokens.append(str(shared))
    reason = "bad"
    for t in tokens:
        reason = agent_signing.verify(t, "POST", agent_protocol.INGEST_PATH, raw_body, sig_header,
                                      now=now, max_skew=agent_protocol.MAX_SKEW)
        if reason is None:
            return None
    return reason


def _valid_hostname(h: str) -> bool:
    return bool(h and _HOSTNAME_RE.match(h) and '..' not in h)


def _ping_address(stored, hostname: str):
    """Address to ping: the latest usable one of the stored list, else the machine name.

    The column is written from incoming requests, so it is checked again before it reaches a socket or `ping`:
    only a literal unicast address that is not this server, link-local or unspecified. Returns None when stored
    addresses exist and none is usable, or when the name is not a valid host name.
    """
    try:
        items = json.loads(stored or '[]')
    except (TypeError, ValueError):
        items = []
    if not isinstance(items, list) or not items:
        return hostname if _valid_hostname(hostname) else None
    for item in reversed(items):
        if not isinstance(item, str):
            continue
        try:
            addr = ipaddress.ip_address(item)
        except ValueError:
            continue
        addr = getattr(addr, 'ipv4_mapped', None) or addr
        if not (addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified
                or addr.is_reserved and addr.version == 4):
            return str(addr)
    return None


def _valid_web_url(u: str) -> bool:
    """Web UI address of a device: empty, or http(s) without spaces and quotes.
    It ends up in links and as the target of proxied requests."""
    if not u:
        return True
    return bool(re.fullmatch(r"https?://[^\s'\"<>`]{1,500}", u))


# Agent plugins that report AI on the machine. They have their own event to the UI,
# because a human should see them immediately and not among other reports.
AI_PLUGINS = ('agent_ai_session_monitor', 'agent_ai_response')


def _no_root():
    """The end of a WHERE that leaves the ROOT channel out for those who may not read it."""
    return " AND lower(COALESCE(channel_type, '')) != 'root'" if scope_policy.root_hidden() else ""


def _data_lag_ms(data):
    """How old the data of a report is, None when it does not say or says nonsense."""
    try:
        made = datetime.fromisoformat(str(data.get('data_timestamp') or data.get('timestamp')).replace('Z', '+00:00'))
        if made.tzinfo is None:
            made = made.replace(tzinfo=timezone.utc)
        lag = int((datetime.now(timezone.utc) - made).total_seconds() * 1000)
        return lag if 0 <= lag < 86400000 else None
    except (TypeError, ValueError, OverflowError):
        return None


def create_blueprint(service):
    bp = Blueprint('agents', __name__)

    @bp.route('/api/v1/status', methods=['GET'])
    @requires_auth
    def api_v1_status():
        """Numbers only (findings by severity, machines online and offline): for dashboards and Home Assistant with a `read` key."""
        from .. import status_summary
        out = status_summary.summary(ignored=service.ignored_issues,
                                     see_root=not scope_policy.root_hidden(),
                                     allow=scope_policy.allow_fn())
        out.update(version=config.VERSION, time=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'))
        return jsonify(out)

    @bp.route('/api/v1/issues', methods=['GET'])
    @requires_auth
    def api_v1_issues_json():
        """Native JSON endpoint returning raw incidents from the DB.

        Fields without underscores (channelType, lastSeen, …) keep compatibility
        with IssueModel.fromJson in Flutter — do not rename.

        With `?include_ignored=1` ignored issues are returned too, marked
        `ignored: true`. Without that parameter they are dropped as before — otherwise
        items their user had hidden would suddenly appear in existing clients
        (Android).

        Reason for the parameter: a client currently has no way to tell "there is nothing"
        from "it is hidden", and a hidden problem is thereby invisible even to
        a tool that wants to display it its own way.

        The ROOT channel stays hidden for roles below admin; that is not a display
        preference, but an access right.
        """
        all_active = state.get_active_issues()
        ignored = service.ignored_issues
        include_ignored = (request.args.get('include_ignored', '')
                               .lower() in ('1', 'true', 'yes'))

        visible_active = [
            i for i in all_active
            if (include_ignored or i.get('key') not in ignored)
            and (g.user_role in ['admin', 'superadmin'] or g.root_scope
                 or (i.get('channel_type', '') or '').lower() != 'root')
        ]

        from .issues import _text_issue, _detector_name
        from .issues_helpers import _view_issue
        payload = []
        for issue in visible_active:
            text = _text_issue(issue)
            payload.append({
                "key": issue.get("key", ""),
                "status": issue.get("status", "active"),

                # Hidden, but visible — the client decides itself.
                "ignored": issue.get("key") in ignored,

                # Raw fields from the DB. Without them the client cannot compute
                # the age of the problem or sort it by severity.
                "first_seen": issue.get("first_seen", ""),
                "firstSeen": issue.get("first_seen", ""),

                "occurrence_count": issue.get("occurrence_count", 0),
                "occurrenceCount": issue.get("occurrence_count", 0),

                "plugin_name": issue.get("plugin_name", ""),
                "pluginName": issue.get("plugin_name", ""),

                # Severity from the DB. The `severity` field below stays derived
                # from the channel because of Flutter, hence this next to it.
                "db_severity": issue.get("severity") or "",
                "dbSeverity": issue.get("severity") or "",

                "acknowledged_by": issue.get("acknowledged_by") or "",
                "assigned_to": issue.get("assigned_to") or "",
                # The machine reports it no more, a person has to confirm it; empty = it goes on.
                "cleared_at": issue.get("cleared_at") or "",
                "snoozed_until": issue.get("snoozed_until") or "",

                "channel_type": issue.get("channel_type", "infra"),
                "channelType": issue.get("channel_type", "infra"),
                # The list according to the single classifier (channels.issue_list) — the way
                # the bar and windows count it. channel_type alone does not recognise RT tickets.
                "seznam": channels.issue_list(issue),

                "last_seen": issue.get("last_seen", ""),
                "lastSeen": issue.get("last_seen", ""),

                "missing_count": issue.get("missing_count", 0),
                "missingCount": issue.get("missing_count", 0),

                "host": issue.get("host", "Unknown"),
                "cluster": issue.get("cluster", "HOME"),

                "log_file": issue.get("plugin_name", "generic"),
                "logFile": issue.get("plugin_name", "generic"),

                "last_line": issue.get("last_line", ""),
                "lastLine": issue.get("last_line", ""),
                # Readable sentence and detector name in the language of ?lang=cs|en
                # (the same catalog as the issue cards); last_line stays raw.
                "text": text,
                "view": {k: v for k, v in _view_issue(issue, text).items() if k in ("title", "group", "group_title")},
                "detector": _detector_name(issue.get("plugin_name") or ""),

                "severity": "CRITICAL" if user_notify.derive_severity(
                    issue.get("channel_type"), issue.get("severity"), issue.get("status")) == "critical" else "WARNING"
            })

        return jsonify({"status": "ok", "issues": payload})

    @bp.route('/api/agents/list', methods=['GET'])
    @requires_auth
    def api_agents_list():
        """Returns JSON list of registered agents for the UI layout (tokens NEVER exposed)."""
        agents = state.get_all_agents()
        # Summary of active incidents per host in one pass — previously the UI
        # fetched data for every agent separately. ROOT is seen only by admin,
        # same as in the host card.
        from .. import api as _api
        sees_root = getattr(g, 'user_role', '') in ('admin', 'superadmin')
        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        summary = {}
        for i in state.get_active_issues():
            ch = str(i.get('channel_type') or '').lower()
            if ch == 'root' and not sees_root:
                continue
            h = str(i.get('host') or '').lower()
            sev = user_notify.derive_severity(ch, i.get('severity'), i.get('status'))
            z = summary.setdefault(h, {"count": 0, "worst": None})
            z["count"] += 1
            if z["worst"] is None or sev_order.get(sev, 9) < sev_order.get(z["worst"], 9):
                z["worst"] = sev
        load, hidden = _last_load(), scope_policy.without("incidents.read")
        for agent in agents:
            agent['load'] = load.get(agent.get('hostname')) or {}
            # Security: strip tokens before returning to frontend (the previous one is valid for an hour after a rotation)
            for column in ('token', 'token_prev', 'token_prev_until', 'coverage'):   # coverage: the detail has it
                agent.pop(column, None)
            h = str(agent.get('hostname') or '')
            agent['cluster'] = _api.get_cluster_from_host(h, fallback='')
            agent['issues'] = {"count": None, "worst": None} if hidden else summary.get(h.lower(), {"count": 0, "worst": None})
            agent['privilege'] = _privilege_of(agent)
        return jsonify({"status": "ok", "agents": agents})

    @bp.route('/api/agents/register', methods=['POST'])
    @requires_auth
    def api_agents_register():
        """Generates a secure token and registers/updates an agent."""
        if g.user_role != 'superadmin':
            return jsonify({"status": "error", "message": "Unauthorized"}), 403

        data = request.json or {}
        hostname = data.get('hostname', '').strip()
        web_ui_url = data.get('web_ui_url', '').strip()
        category = data.get('category', '').strip() or None
        # The hostname used to be usable as an SSH target (run_ssh_command_real), so
        # an unvalidated value is a path to more than just a broken record.
        # The validator existed and was used elsewhere, just not here.
        if not _valid_hostname(hostname):
            return jsonify({"status": "error", "message": "Invalid hostname"}), 400

        if data.get('only_new') and state.agent_token_row(hostname) is not None:
            return jsonify({"status": "error", "message": "already registered, its token was not changed"}), 409
        # Generate secure 32-byte alphanumeric token
        new_token = secrets.token_hex(32)
        if state.register_new_agent(hostname, new_token, category=category, web_ui_url=web_ui_url):
            audit.record("user", "agent_register", hostname, f"category={category}")
            return jsonify({"status": "ok", "token": new_token, "hostname": hostname})
        return jsonify({"status": "error", "message": "Database write failed"}), 500

    @bp.route('/api/agents/approve', methods=['POST'])
    @requires_auth
    def api_agents_approve():
        """Approves a machine that registered itself: from now on its reports are accepted."""
        if g.user_role != 'superadmin':
            return jsonify({"status": "error", "message": "Unauthorized"}), 403
        hostname = (request.json or {}).get('hostname', '').strip()
        if not _valid_hostname(hostname):
            return jsonify({"status": "error", "message": "Invalid hostname"}), 400
        if not state.set_agent_approved(hostname, True):
            return jsonify({"status": "error", "message": "Unknown host"}), 404
        logger.info("[+] Agent '%s' approved by %s", hostname, actor())
        audit.record("user", "agent_approve", hostname)
        _pending_refresh()
        return jsonify({"status": "ok"})

    @bp.route('/api/agents/delete', methods=['POST'])
    @requires_auth
    def api_agents_delete():
        """Removes an agent entry from the control center."""
        if g.user_role != 'superadmin':
            return jsonify({"status": "error", "message": "Unauthorized"}), 403

        data = request.json or {}
        hostname = data.get('hostname', '').strip()
        if not _valid_hostname(hostname):
            return jsonify({"status": "error", "message": "Invalid hostname"}), 400
        if state.delete_agent(hostname):
            from .. import vulndb
            vulndb.forget(hostname)
            _pending_refresh()
            return jsonify({"status": "ok"})
        return jsonify({"status": "error", "message": "Deletion failed"}), 500

    @bp.route('/api/agents/ignore_offline', methods=['POST'])
    @requires_auth
    def api_agents_ignore_offline():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"status": "error", "message": "Unauthorized"}), 403
        data = request.json or {}
        hostname = data.get('hostname', '').strip()
        ignore   = bool(data.get('ignore', False))
        if not hostname:
            return jsonify({"status": "error", "message": "Missing hostname"}), 400
        if state.set_agent_ignore_offline(hostname, ignore):
            return jsonify({"status": "ok", "hostname": hostname, "ignore_offline": ignore})
        return jsonify({"status": "error", "message": "Update failed"}), 500

    @bp.route('/api/agents/<hostname>/maintenance', methods=['POST'])
    @requires_auth
    def api_agent_set_maintenance(hostname):
        """Set/clear maintenance mode for an agent. Body: {minutes: N} or {clear: true}."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"status": "error", "message": "Unauthorized"}), 403
        body = request.get_json(silent=True) or {}
        if body.get('clear'):
            until_str = None
            minutes = 0
        else:
            minutes = body_int(body, 'minutes', 60)
            until_str = (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat()
        try:
            with state.db_lock:
                conn = state._get_conn()
                try:
                    conn.execute("UPDATE agents SET maintenance_until=? WHERE hostname=?", (until_str, hostname))
                    conn.commit()
                finally:
                    conn.close()
            # Notification when entering maintenance
            if minutes > 0:
                _mnt_msg = f"🔧 Agent '{hostname}' vstupuje do maintenance na {minutes} min."
                threading.Thread(target=service._send_notification,
                                 args=("maintenance", "agent", hostname, _mnt_msg),
                                 daemon=True).start()
            return jsonify({"status": "ok", "hostname": hostname, "maintenance_until": until_str})
        except Exception as e:
            return api_failure(e, "message", status="error")

    @bp.route('/api/agents/group/<group_name>/maintenance', methods=['POST'])
    @requires_auth
    def api_group_set_maintenance(group_name):
        """Set/clear maintenance for all agents in a group."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"status": "error", "message": "Unauthorized"}), 403
        body = request.get_json(silent=True) or {}
        if body.get('clear') or body_int(body, 'minutes', 60) == 0:
            until_str = None
        else:
            minutes = body_int(body, 'minutes', 60)
            until_str = (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat()
        try:
            with state.db_lock:
                conn = state._get_conn()
                try:
                    conn.execute("UPDATE agents SET maintenance_until=? WHERE agent_group=?", (until_str, group_name))
                    affected = conn.execute("SELECT changes()").fetchone()[0]
                    conn.commit()
                finally:
                    conn.close()
            service.log_event("group_maintenance", f"group={group_name} minutes={body.get('minutes',0)}", user=actor())
            return jsonify({"status": "ok", "group": group_name, "affected": affected, "maintenance_until": until_str})
        except Exception as e:
            return api_failure(e, "message", status="error")

    @bp.route('/api/agents/<hostname>/group', methods=['POST'])
    @requires_auth
    def api_agent_set_group(hostname):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"status": "error", "message": "Unauthorized"}), 403
        group = (request.get_json(silent=True) or {}).get('group', '').strip() or None
        try:
            with state.db_lock:
                conn = state._get_conn()
                try:
                    conn.execute("UPDATE agents SET agent_group=? WHERE hostname=?", (group, hostname))
                    conn.commit()
                finally:
                    conn.close()
            return jsonify({"status": "ok", "hostname": hostname, "group": group})
        except Exception as e:
            return api_failure(e, "message", status="error")

    @bp.route('/api/agents/detail', methods=['GET'])
    @requires_auth
    def api_agents_groups():
        """Returns distinct agent groups for filtering."""
        try:
            conn = state._get_conn()
            rows = conn.execute(
                "SELECT DISTINCT agent_group FROM agents WHERE agent_group IS NOT NULL ORDER BY agent_group"
            ).fetchall()
            conn.close()
            if scope_policy.allow_fn():                  # a machine scope: only the groups of their machines
                return jsonify({"groups": sorted({a.get('agent_group') for a in state.get_all_agents() if a.get('agent_group')})})
            return jsonify({"groups": [r[0] for r in rows]})
        except Exception as e:
            return jsonify({"groups": [], "error": str(e)})

    @bp.route('/api/agents/<hostname>/detail', methods=['GET'])
    @requires_auth
    def api_agent_detail(hostname):
        agents = state.get_all_agents()
        agent = next((a for a in agents if a['hostname'] == hostname), None)
        if not agent:
            return jsonify({"error": "Agent not found"}), 404
        for column in ('token', 'token_prev', 'token_prev_until'):
            agent.pop(column, None)

        # Active issue count + recent issues for this agent
        all_active = state.get_active_issues()
        agent['privilege'] = _privilege_of(agent)
        agent['coverage'] = agent_coverage.shown(agent.get('coverage'))
        agent_issues = [i for i in all_active if hostname.lower() in str(i.get('host') or '').lower().split(', ')]
        recent = sorted(agent_issues, key=lambda i: i.get('last_seen', ''), reverse=True)[:10]

        # Resolved issues count (last 7 days)
        try:
            with state.db_lock:
                conn = state._get_conn()
                since = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat()
                row = conn.execute(
                    f"SELECT COUNT(*) FROM problems WHERE host=? AND status='resolved' AND last_seen>=?{_no_root()}",
                    (hostname, since)
                ).fetchone()
                resolved_7d = row[0] if row else 0
                conn.close()
        except Exception:
            resolved_7d = 0

        return jsonify({
            "status": "ok",
            "agent": agent,
            "load": _last_load().get(hostname) or {},
            **({"active_issues": None, "resolved_7d": None, "recent_issues": []} if scope_policy.without("incidents.read") else
               {"active_issues": len(agent_issues), "resolved_7d": resolved_7d, "recent_issues": recent}),
            "labels": state.get_agent_labels(hostname),
            "heartbeat_timeout": agent.get("heartbeat_timeout"),
        })

    @bp.route('/api/agents/<hostname>/notes', methods=['POST'])
    @requires_auth
    def api_agent_notes(hostname):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        data = request.get_json(silent=True) or {}
        notes = str(data.get('notes') or '').strip()[:500]
        if g.user_role != 'superadmin' and state.agent_category(hostname) in ('hw', 'alert'):
            # for these the field holds the address the server signs in to
            return jsonify({"error": "The address of this device is set by a superadmin"}), 403
        try:
            with state.db_lock:
                conn = state._get_conn()
                conn.execute("UPDATE agents SET notes=? WHERE hostname=?", (notes, hostname))
                conn.commit()
                conn.close()
            return jsonify({"status": "ok"})
        except Exception as e:
            return api_failure(e)

    @bp.route('/api/agents/<hostname>/heartbeat-timeout', methods=['GET'])
    @requires_auth
    def api_agent_hb_timeout_get(hostname):
        with state.db_lock:
            conn = state._get_conn()
            row = conn.execute("SELECT heartbeat_timeout FROM agents WHERE hostname=?", (hostname,)).fetchone()
            conn.close()
        val = row[0] if row else None
        return jsonify({"hostname": hostname, "heartbeat_timeout": val,
                        "global_default": getattr(config, 'AGENT_HEARTBEAT_TIMEOUT', 180)})

    @bp.route('/api/agents/<hostname>/heartbeat-timeout', methods=['POST'])
    @requires_auth
    def api_agent_hb_timeout_set(hostname):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        d = request.get_json(silent=True) or {}
        val = d.get('timeout')  # None = reset to global default
        if val is not None:
            try:
                val = int(val)
                if not (30 <= val <= 86400):
                    return jsonify({"error": "timeout must be 30–86400 seconds"}), 400
            except (ValueError, TypeError):
                return jsonify({"error": "Invalid value"}), 400
        with state.db_lock:
            conn = state._get_conn()
            conn.execute("UPDATE agents SET heartbeat_timeout=? WHERE hostname=?", (val, hostname))
            conn.commit()
            conn.close()
        return jsonify({"status": "ok", "hostname": hostname, "heartbeat_timeout": val})

    @bp.route('/api/agents/<hostname>/labels', methods=['GET'])
    @requires_auth
    def api_agent_labels_get(hostname):
        return jsonify({"labels": state.get_agent_labels(hostname)})

    @bp.route('/api/agents/<hostname>/labels', methods=['POST'])
    @requires_auth
    def api_agent_labels_set(hostname):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        data = request.get_json(silent=True) or {}
        labels = data.get('labels', {})
        if not isinstance(labels, dict):
            return jsonify({"error": "labels must be an object"}), 400
        # Sanitize: string keys and values, max 20 pairs, key/value max 64 chars
        clean = {str(k)[:64]: str(v)[:64] for k, v in list(labels.items())[:20]}
        ok = state.set_agent_labels(hostname, clean)
        return jsonify({"status": "ok" if ok else "error", "labels": clean})

    @bp.route('/api/agents/<hostname>/regenerate-token', methods=['POST'])
    @requires_auth
    def api_agent_regenerate_token(hostname):
        if g.user_role != 'superadmin':
            return jsonify({"error": "Superadmin only"}), 403
        new_token = secrets.token_hex(32)
        try:
            state.set_agent_token(hostname, new_token)
            service.log_event("agent_token_regen", f"Token regenerated for {hostname}", user=actor())
            return jsonify({"status": "ok", "token": new_token})
        except Exception as e:
            return api_failure(e)

    @bp.route('/api/agents/<hostname>/health_history', methods=['GET'])
    @requires_auth
    def api_agent_health_history(hostname):
        """144: Daily issue counts per agent for the last N days (used as health sparkline)."""
        days = int_param(request.args.get('days'), 30, 1, 90)
        if scope_policy.without("incidents.read"):
            return jsonify({"hostname": hostname, "history": []})
        try:
            conn = state._get_conn()
            rows = conn.execute(f"""
                SELECT strftime('%Y-%m-%d', last_seen) as day, COUNT(*) as cnt
                FROM problems
                WHERE host=? AND julianday(last_seen) >= julianday('now', ?){_no_root()}
                GROUP BY day
                UNION ALL
                SELECT strftime('%Y-%m-%d', resolved_at) as day, COUNT(*) as cnt
                FROM issue_history
                WHERE host=? AND julianday(resolved_at) >= julianday('now', ?){_no_root()}
                GROUP BY day
            """, (hostname, f'-{days} days', hostname, f'-{days} days')).fetchall()
            conn.close()
            # Aggregate by day
            from collections import defaultdict as _dd
            from datetime import date as _date, timedelta as _td
            agg = _dd(int)
            for day, cnt in rows:
                if day: agg[day] += cnt
            # Fill missing days with 0
            today = _date.today()
            result = []
            for i in range(days - 1, -1, -1):
                d = (today - _td(days=i)).isoformat()
                result.append({'day': d, 'count': agg.get(d, 0)})
            return jsonify({"hostname": hostname, "history": result})
        except Exception as e:
            return jsonify({"hostname": hostname, "history": [], "error": str(e)})

    @bp.route('/api/agents/<hostname>/ping', methods=['POST'])
    @requires_auth
    def api_agent_ping(hostname):
        """143: Ping/port-check an agent IP from the Sentinel server."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        import socket as _sock
        import subprocess as _sp
        import time as _t
        # Get agent IP from DB
        conn = state._get_conn()
        row = conn.execute("SELECT ip_addresses FROM agents WHERE hostname=?", (hostname,)).fetchone()
        conn.close()
        if row is None:
            return jsonify({"error": "Unknown agent"}), 404
        ip = _ping_address(row[0], hostname)
        if ip is None:
            return jsonify({"error": "No usable address for this agent"}), 400
        results = {}
        # TCP port checks (fast, no root needed)
        for port, name in [(22, 'SSH'), (80, 'HTTP'), (443, 'HTTPS')]:
            try:
                t0 = _t.monotonic()
                s = _sock.create_connection((ip, port), timeout=2)
                rtt = round((_t.monotonic() - t0) * 1000, 1)
                s.close()
                results[name] = {'open': True, 'rtt_ms': rtt}
            except Exception:
                results[name] = {'open': False}
        # ICMP ping (may fail without root — best-effort)
        ping_ok = None
        try:
            r = _sp.run(['ping', '-c', '1', '-W', '2', ip],
                        capture_output=True, timeout=5)
            ping_ok = r.returncode == 0
        except Exception:
            pass
        return jsonify({"hostname": hostname, "ip": ip, "icmp": ping_ok, "ports": results})

    @bp.route('/api/agents/<hostname>/packages', methods=['POST'])
    @requires_auth
    def api_agent_packages(hostname):
        """146: Query installed packages via SSH (dpkg/rpm). Read-only, no allowlist check needed."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        filter_q = (request.json or {}).get('filter', '').strip().lower()

        # Try dpkg first, fallback to rpm
        cmd = (
            "dpkg-query -W -f='${Package}\\t${Version}\\n' 2>/dev/null | head -500 || "
            "rpm -qa --queryformat '%{NAME}\\t%{VERSION}-%{RELEASE}\\n' 2>/dev/null | head -500"
        )
        try:
            ok, out = actions.run_ssh_command_real(hostname, cmd, internal=True)      # a fixed read-only query
        except Exception as e:
            return api_failure(e)

        packages = []
        for line in (out or '').splitlines():
            parts = line.split('\t', 1)
            if len(parts) == 2:
                name, version = parts[0].strip(), parts[1].strip()
                if name and (not filter_q or filter_q in name.lower()):
                    packages.append({"name": name, "version": version})
        packages.sort(key=lambda p: p["name"])
        return jsonify({"hostname": hostname, "packages": packages, "total": len(packages), "ok": ok})

    @bp.route('/api/agents/<hostname>/issues', methods=['GET'])
    @requires_auth
    def api_agent_issues(hostname):
        if scope_policy.without("incidents.read"):
            return jsonify({"hostname": hostname, "count": None, "issues": []})
        issues = state.get_agent_issues(hostname)
        return jsonify({"hostname": hostname, "count": len(issues), "issues": issues})

    @bp.route('/api/agents/<hostname>/telemetry', methods=['GET'])
    @requires_auth
    def api_agent_telemetry(hostname):
        days = int_param(request.args.get('days'), 3, 1, 30)
        try:
            state.write_telemetry()
            conn = state._get_conn()
            rows = conn.execute(
                "SELECT timestamp, category, metric, value FROM telemetry "
                f"WHERE {_HOST_SERIES} AND timestamp >= date('now',?) AND julianday(timestamp) >= julianday('now',?) "
                "ORDER BY timestamp DESC LIMIT 500",
                (*_host_series_args(hostname), f'-{days} days', f'-{days} days')
            ).fetchall()
            conn.close()
            return jsonify({"hostname": hostname, "telemetry": [
                {"ts": r[0], "category": r[1], "metric": r[2], "value": r[3]} for r in rows
            ]})
        except Exception as e:
            return api_failure(e)

    @bp.route('/api/agents/<hostname>/ssh_history', methods=['GET'])
    @requires_auth
    def api_agent_ssh_history(hostname):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        limit = int_param(request.args.get('limit'), 30, 1, 100)
        return jsonify({"hostname": hostname, "history": state.get_ssh_history(hostname, limit)})

    @bp.route('/api/agents/<hostname>/ssh_history/<int:record_id>', methods=['GET'])
    @requires_auth
    def api_agent_ssh_record(hostname, record_id):
        """047: Returns the full output of one SSH record."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        with state.db_lock:
            conn = state._get_conn()
            row = conn.execute(
                "SELECT id, command, actor, executed_at, success, output FROM ssh_execute_log "
                "WHERE id=? AND hostname=?", (record_id, hostname)
            ).fetchone()
            conn.close()
        if not row:
            return jsonify({"error": "Record not found"}), 404
        return jsonify({"id": row[0], "command": row[1], "actor": row[2],
                        "executed_at": row[3], "success": bool(row[4]), "output": row[5]})

    @bp.route('/api/agents/<hostname>/thresholds', methods=['GET'])
    @requires_auth
    def api_agent_thresholds_get(hostname):
        return jsonify({"thresholds": state.get_agent_thresholds(hostname)})

    @bp.route('/api/agents/<hostname>/thresholds', methods=['POST'])
    @requires_auth
    def api_agent_thresholds_add(hostname):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        d = request.json or {}
        ok = state.set_agent_threshold(
            hostname, d.get('metric_pattern', ''),
            above=d.get('above'), below=d.get('below'),
            channel=d.get('channel', 'agent'), created_by=actor()
        )
        return jsonify({"status": "ok" if ok else "error"})

    @bp.route('/api/agents/thresholds/<int:tid>', methods=['DELETE'])
    @requires_auth
    def api_agent_thresholds_delete(tid):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        ok = state.delete_agent_threshold(tid)
        return jsonify({"status": "ok" if ok else "error"})

    @bp.route('/api/agents/compare', methods=['GET'])
    @requires_auth
    def api_agents_compare():
        """040: Returns telemetry of two agents for the comparison view."""
        a = request.args.get('a', '').strip()
        b = request.args.get('b', '').strip()
        days = int_param(request.args.get('days'), 3, 1, 30)
        if not a or not b:
            return jsonify({"error": "Parameters a= and b= are required"}), 400
        if not (scope_policy.allow_row(a) and scope_policy.allow_row(b)):
            return jsonify({"error": "Not found"}), 404
        try:
            state.write_telemetry()
            conn = state._get_conn()
            result = {}
            for host in (a, b):
                rows = conn.execute(
                    "SELECT metric, timestamp, value FROM telemetry "
                    f"WHERE {_HOST_SERIES} "
                    "AND timestamp >= date('now', ?) AND julianday(timestamp) >= julianday('now', ?) "
                    "ORDER BY metric, timestamp ASC",
                    (*_host_series_args(host), f'-{days} days', f'-{days} days')
                ).fetchall()
                # Group per metric
                metrics = {}
                for metric, ts, val in rows:
                    metrics.setdefault(metric, []).append({"ts": ts, "v": val})
                result[host] = metrics
            conn.close()
            # Find common metrics
            common = set(result.get(a, {}).keys()) & set(result.get(b, {}).keys())
            return jsonify({"agent_a": a, "agent_b": b, "days": days,
                            "data": result, "common_metrics": sorted(common)})
        except Exception as e:
            return api_failure(e)

    @bp.route('/api/agents/health', methods=['GET'])
    @requires_auth
    def api_agents_health():
        rows = [x for x in state.get_agent_health() if scope_policy.allow_row(x.get('hostname'))]
        for x in rows:
            if scope_policy.without("incidents.read"):
                x.update(alerts_24h=None, alerts_7d=None, alerts_total=None, last_alert=None)
            x['privilege'] = _privilege_of(x)
        return jsonify({"agents": rows})

    @bp.route('/api/agents/<hostname>/health-score-legacy', methods=['GET'])
    @requires_auth
    def api_agent_health_score_legacy(hostname):
        """039: Returns health score + breakdown for one agent (legacy — see /health_score)."""
        agents = state.get_agent_health()
        ag = next((a for a in agents if a['hostname'] == hostname), None)
        if not ag:
            return jsonify({"error": "Agent not found"}), 404
        score = ag.get('health_score', 0)
        breakdown = {
            "status": ag.get('status'),
            "lag_ms": ag.get('last_data_lag_ms'),
            **({} if scope_policy.without("incidents.read") else {"alerts_24h": ag.get('alerts_24h', 0), "alerts_7d": ag.get('alerts_7d', 0)}),
            "maintenance": bool(ag.get('maintenance_until')),
        }
        grade = "A" if score >= 80 else ("B" if score >= 60 else ("C" if score >= 40 else "D"))
        return jsonify({"hostname": hostname, "score": score, "grade": grade, "breakdown": breakdown})

    # --- SENTINEL-ALERT NETWORK ---

    @bp.route('/api/sentinel-alerts/list', methods=['GET'])
    @requires_auth
    def api_sentinel_alerts_list():
        """List all sentinel-alert agents and their status."""
        agents_data = []
        try:
            logger.debug("api_sentinel_alerts_list: starting")
            with state.db_lock:
                conn = state._get_conn()
                try:
                    logger.debug("api_sentinel_alerts_list: db connected")
                    c = conn.execute(
                        "SELECT hostname, status, last_seen, token, ignore_offline, notes FROM agents WHERE category='alert' ORDER BY hostname"
                    )
                    rows = c.fetchall()
                    logger.debug(f"api_sentinel_alerts_list: found {len(rows)} agents")
                    for hostname, db_status, last_seen, token, ignore_offline, notes in rows:
                        if not scope_policy.allow_row(hostname):
                            continue
                        online = False
                        if db_status == 'ONLINE' and last_seen:
                            try:
                                clean = last_seen.replace('Z', '+00:00')
                                dt = datetime.fromisoformat(clean)
                                delta = (datetime.now(timezone.utc) - dt).total_seconds()
                                online = delta <= 180
                            except Exception:
                                pass
                        c2 = conn.execute(
                            "SELECT COUNT(*) FROM problems WHERE key >= ? AND key < ? AND status IN ('active', 'validating')",
                            prefix_range(f"AGENT|{hostname}|")
                        )
                        cnt = c2.fetchone()
                        active_issues = None if scope_policy.without("incidents.read") else cnt[0] if cnt else 0
                        agents_data.append({
                            "hostname":       hostname,
                            "online":         online,
                            "pending":        db_status == 'PENDING',
                            "last_seen":      last_seen,
                            "active_issues":  active_issues,
                            "has_token":      bool(token),
                            "ignore_offline": bool(ignore_offline),
                            "web_ui_url":     notes or '',
                        })
                finally:
                    conn.close()
            logger.debug(f"api_sentinel_alerts_list: returning {len(agents_data)} agents")
        except Exception as e:
            logger.exception(f"sentinel-alerts list error: {e}")
            return api_failure(e, "message", status="error")

        ingest_url = request.host_url.rstrip('/') + "/api/v1/agent/ingest"
        return jsonify({
            "status": "ok",
            "agents": agents_data,
            "ingest_url": ingest_url
        })

    @bp.route('/api/sentinel-alert/<hostname>/revoke-token', methods=['POST'])
    @requires_auth
    def revoke_sentinel_alert_token(hostname):
        """Regenerate token for a sentinel-alert agent (old token immediately invalid)."""
        if g.user_role != 'superadmin':
            return jsonify({"status": "error", "message": "Unauthorized"}), 403
        if not (hostname.startswith('sentinel-alert') or hostname == 'sentinel-alert'):
            return jsonify({"status": "error", "message": "Invalid hostname"}), 400
        try:
            new_token = secrets.token_hex(32)
            state.set_agent_token(hostname, new_token)
            return jsonify({"status": "ok", "token": new_token})
        except Exception as e:
            logger.error(f"revoke token error: {e}")
            return api_failure(e, "message", status="error")

    @bp.route('/api/sentinel-alert/<hostname>/set-url', methods=['POST'])
    @requires_auth
    def set_sentinel_alert_url(hostname):
        """Update web_ui_url (stored in notes) for a sentinel-alert agent."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"status": "error", "message": "Unauthorized"}), 403
        data = request.json or {}
        url = (data.get('url') or '').strip()
        if not _valid_web_url(url):
            return jsonify({"status": "error", "message": "Invalid URL (http/https only)"}), 400
        try:
            with state.db_lock:
                conn = state._get_conn()
                try:
                    conn.execute("UPDATE agents SET notes = ? WHERE hostname = ? AND category = 'alert'", (url, hostname))
                    conn.commit()
                finally:
                    conn.close()
            return jsonify({"status": "ok"})
        except Exception as e:
            return api_failure(e, "message", status="error")

    # --- SENTINEL HW DEVICES ---

    @bp.route('/api/sentinel-hw/list', methods=['GET'])
    @requires_auth
    def api_sentinel_hw_list():
        """List all registered Sentinel HW devices (hostname prefix sentinel-hw-)."""
        try:
            with state.db_lock:
                conn = state._get_conn()
                try:
                    conn.row_factory = sqlite3.Row
                    c = conn.execute(
                        "SELECT hostname, status, last_seen, token, notes, ignore_offline FROM agents "
                        "WHERE category='hw' ORDER BY hostname"
                    )
                    rows = c.fetchall()
                finally:
                    conn.close()

            devices = []
            for row in rows:
                last = row['last_seen'] or ''
                active_issues = 0
                try:
                    with state.db_lock:
                        conn2 = state._get_conn()
                        try:
                            c2 = conn2.execute(
                                "SELECT COUNT(*) FROM problems WHERE status='active' AND key LIKE ? ESCAPE '\\'",
                                (f'%{like_text(row["hostname"])}%',)
                            )
                            active_issues = None if scope_policy.without("incidents.read") else c2.fetchone()[0]
                        finally:
                            conn2.close()
                except Exception:
                    pass
                devices.append({
                    'hostname':       row['hostname'],
                    'status':         row['status'] or 'UNKNOWN',
                    'online':         (row['status'] or '') == 'ONLINE',
                    'pending':        row['status'] == 'PENDING',
                    'last_seen':      last,
                    'active_issues':  active_issues,
                    'has_token':      bool(row['token']),
                    'web_ui_url':     row['notes'] or '',
                    'ignore_offline': bool(row['ignore_offline']),
                })

            return jsonify({'status': 'ok', 'devices': devices})
        except Exception as e:
            logger.exception(f"sentinel-hw list error: {e}")
            return api_failure(e, "message", status="error")

    @bp.route('/api/sentinel-hw/register', methods=['POST'])
    @requires_auth
    def api_sentinel_hw_register():
        """Register a new Sentinel HW device. Stores web_ui_url in notes field."""
        if g.user_role != 'superadmin':
            return jsonify({'status': 'error', 'message': 'Unauthorized'}), 403
        data = request.json or {}
        hostname = (data.get('hostname') or '').strip()
        web_ui_url = (data.get('web_ui_url') or '').strip()
        if not _valid_hostname(hostname):
            return jsonify({'status': 'error', 'message': 'Invalid hostname'}), 400
        if not _valid_web_url(web_ui_url):
            return jsonify({'status': 'error', 'message': 'Invalid URL (http/https only)'}), 400
        try:
            token = secrets.token_hex(32)
            now = utils.utcnow().isoformat()
            with state.db_lock:
                conn = state._get_conn()
                try:
                    # Re-registering an HW device renews its token; an agent or another
                    # device with the same name must not be taken over (its token and
                    # category used to be overwritten).
                    row = conn.execute("SELECT COALESCE(category, 'agent') FROM agents WHERE hostname = ?",
                                       (hostname,)).fetchone()
                    if row and row[0] != 'hw':
                        return jsonify({'status': 'error', 'message': 'Hostname already used by another device'}), 409
                    conn.execute(
                        "INSERT INTO agents (hostname, token, registered_at, last_seen, status, notes, category) "
                        "VALUES (?, ?, ?, ?, 'ONLINE', ?, 'hw') "
                        "ON CONFLICT(hostname) DO UPDATE SET token=excluded.token, token_prev=NULL, token_prev_until=NULL, notes=excluded.notes, category='hw'",
                        (hostname, token, now, now, web_ui_url)
                    )
                    conn.commit()
                finally:
                    conn.close()
            return jsonify({'status': 'ok', 'hostname': hostname, 'token': token})
        except Exception as e:
            logger.exception(f"sentinel-hw register error: {e}")
            return api_failure(e, "message", status="error")

    @bp.route('/api/sentinel-hw/<hostname>/revoke-token', methods=['POST'])
    @requires_auth
    def api_sentinel_hw_revoke_token(hostname):
        if g.user_role != 'superadmin':
            return jsonify({'status': 'error', 'message': 'Unauthorized'}), 403
        try:
            new_token = secrets.token_hex(32)
            with state.db_lock:
                conn = state._get_conn()
                try:
                    # Verify hostname is a registered hw device
                    if not conn.execute("SELECT 1 FROM agents WHERE hostname=? AND category='hw'", (hostname,)).fetchone():
                        return jsonify({'status': 'error', 'message': 'Invalid hostname'}), 400
                finally:
                    conn.close()
            state.set_agent_token(hostname, new_token)
            return jsonify({'status': 'ok', 'token': new_token})
        except Exception as e:
            return api_failure(e, "message", status="error")

    @bp.route('/api/sentinel-hw/<hostname>/live', methods=['GET'])
    @requires_auth
    def api_sentinel_hw_live(hostname):
        """Proxy /api/live from the HW device's web_ui_url to avoid browser CORS issues."""
        import requests as _requests
        try:
            with state.db_lock:
                conn = state._get_conn()
                try:
                    row = conn.execute(
                        "SELECT notes FROM agents WHERE hostname = ? AND category = 'hw'", (hostname,)
                    ).fetchone()
                finally:
                    conn.close()
            if row is None:
                return jsonify({'status': 'error', 'message': 'Invalid hostname'}), 400
            if not row or not row[0]:
                return jsonify({'status': 'error', 'message': 'No web_ui_url configured'}), 404
            web_ui_url = row[0].rstrip('/')

            with _hw_sessions_lock:
                sess = _hw_sessions.get(hostname)

            if sess is None:
                sess = _hw_get_session(web_ui_url, hostname)
                with _hw_sessions_lock:
                    _hw_sessions[hostname] = sess

            r = sess.get(f"{web_ui_url}/api/live", timeout=5)
            data = r.json()
            if data.get('error') == 'not logged in' or r.status_code == 401:
                # Session expired — re-login once
                sess = _hw_get_session(web_ui_url, hostname)
                with _hw_sessions_lock:
                    _hw_sessions[hostname] = sess
                r = sess.get(f"{web_ui_url}/api/live", timeout=5)
                data = r.json()
            return jsonify(data)
        except _requests.exceptions.Timeout:
            return jsonify({'status': 'error', 'message': 'timeout'}), 504
        except _requests.exceptions.ConnectionError as e:
            return jsonify({'status': 'error', 'message': f'unreachable: {e}'}), 502
        except Exception as e:
            logger.error(f"sentinel-hw live proxy error: {e}")
            return api_failure(e, "message", status="error")

    @bp.route('/api/sentinel-hw/<hostname>/delete', methods=['POST'])
    @requires_auth
    def api_sentinel_hw_delete(hostname):
        if g.user_role != 'superadmin':
            return jsonify({'status': 'error', 'message': 'Unauthorized'}), 403
        if not hostname.startswith('sentinel-hw-'):
            return jsonify({'status': 'error', 'message': 'Invalid hostname'}), 400
        try:
            with state.db_lock:
                conn = state._get_conn()
                try:
                    conn.execute("DELETE FROM agents WHERE hostname = ?", (hostname,))
                    conn.commit()
                finally:
                    conn.close()
            return jsonify({'status': 'ok'})
        except Exception as e:
            return api_failure(e, "message", status="error")

    # --- REACTIONS THAT WAIT FOR A DECISION (agent_proposals.py) ---
    @bp.route('/api/agent_proposals', methods=['GET'])
    @requires_auth
    def api_agent_proposals():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        st = request.args.get('status') or None
        if st and st not in ('pending', 'approved', 'rejected', 'executed', 'not_run', 'closed', 'expired'):
            return jsonify({"error": "Invalid status"}), 400
        return jsonify({"proposals": agent_proposals.listing(st, int_param(request.args.get('limit'), 100, 1, 500))})

    @bp.route('/api/agent_proposals/<host>/<pid>/<decision>', methods=['POST'])
    @requires_auth
    def api_agent_proposal_decide(host, pid, decision):
        # Approving makes an agent end processes or ban addresses on a machine: not for a read-only role.
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        if decision not in ('approve', 'reject') or not _valid_hostname(host):
            return jsonify({"error": "Invalid request"}), 400
        if not agent_proposals.decide(host, pid, decision, actor()):
            return jsonify({"error": "Nothing to decide (already decided, expired or unknown)"}), 409
        try:
            service.log_event("reaction_" + decision, f"{decision} reaction {pid} of {host}", user=actor())
        except Exception:
            pass
        return jsonify({"status": "ok"})

    # --- VULNERABILITIES (vulndb.py): inventories of agents matched against offline OSV/KEV/EPSS data ---
    @bp.route('/api/vulns/overview', methods=['GET'])
    @requires_auth
    def api_vulns_overview():
        # The result maps the attack surface of every machine: administrators only.
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        from .. import vulndb
        out = vulndb.overview(allow=scope_policy.allow_fn())
        out["enabled"] = bool(getattr(config, "VULN_ENABLED", True))
        # Every machine with an agent is listed: the ones that have not sent a package list say so, otherwise a machine
        # that simply has the inventory off looks like a machine that is fine.
        have = {h["host"] for h in out["hosts"]}
        try:
            conn = state._get_conn()
            try:
                rows = conn.execute("SELECT hostname, os_name, os_id, category FROM agents ORDER BY hostname").fetchall()
            finally:
                conn.close()
        except Exception:
            rows = []
        _allow = scope_policy.allow_fn()
        for host, os_name, os_id, cat in rows:
            if host in have or str(cat or "").lower() in ("overwatch", "alert", "hw") or (_allow and not _allow(host)):
                continue
            out["hosts"].append({"host": host, "os_id": os_id or "", "os_version": "", "os_name": os_name or "", "kernel": "", "packages": 0,
                                 "inventory_updated": "", "supported": vulndb.ecosystem_for(os_id, (os_name or "").split(" ")[-1]) is not None,
                                 "severity": {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}, "total": 0, "kev": 0,
                                 "fixable": 0, "no_inventory": True})
        return jsonify(out)

    @bp.route('/api/sbom/cyclonedx', methods=['GET'])
    @requires_auth
    def api_sbom_cyclonedx():
        """CycloneDX 1.5 SBOM with the vulnerabilities found: of one machine (?host=) or of every machine the caller may
        see. Administrators only, like the rest of the vulnerability data."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        from .. import sbom
        host = request.args.get('host', '').strip()
        hosts = None
        if host:
            if not _valid_hostname(host):
                return jsonify({"error": "Invalid host"}), 400
            hosts = [host]
        doc = sbom.bom(hosts=hosts, allow=scope_policy.allow_fn())
        if host and not any(c["type"] == "device" for c in doc["components"]):
            return jsonify({"error": "no inventory for this machine"}), 404
        name = "sentinel-sbom-%s.cdx.json" % (host or "fleet")
        resp = current_app.response_class(json.dumps(doc, ensure_ascii=False), mimetype='application/json')
        resp.headers['Content-Disposition'] = 'attachment; filename="%s"' % name
        return resp

    @bp.route('/api/vulns/host/<host>', methods=['GET'])
    @requires_auth
    def api_vulns_host(host):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        if not _valid_hostname(host):
            return jsonify({"error": "Invalid host"}), 400
        from .. import vulndb
        audit.record("read", "vulnerabilities_host", host, "")
        return jsonify({"host": host, "findings": vulndb.host_findings(host)})

    @bp.route('/api/vulns/cve/<ident>', methods=['GET'])
    @requires_auth
    def api_vulns_cve(ident):
        """One CVE (or advisory) page: description, KEV, EPSS, fixed versions per distribution, machines affected here."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        from .. import vulndb
        if not vulndb.valid_id(ident):
            return jsonify({"error": "Invalid id"}), 400
        d = vulndb.cve_detail(ident, allow=scope_policy.allow_fn())
        if not d["known"] and not d["text"]:
            return jsonify({"error": "Unknown", **d}), 404
        return jsonify(d)

    @bp.route('/api/vulns/cves', methods=['GET'])
    @requires_auth
    def api_vulns_cves():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        from .. import vulndb
        return jsonify({"cves": vulndb.cve_list(allow=scope_policy.allow_fn())})

    @bp.route('/api/security_center', methods=['GET'])
    @requires_auth
    def api_security_center():
        # The picture of what is weak on every machine: administrators only.
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        from .. import security_center, agentless
        out = security_center.overview(allow=scope_policy.allow_fn())
        out["agentless"] = agentless.listing(allow=scope_policy.allow_fn())
        out["enabled"] = bool(getattr(config, "VULN_ENABLED", True))
        return jsonify(out)

    @bp.route('/api/security_center/host/<host>', methods=['GET'])
    @requires_auth
    def api_security_center_host(host):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        if not _valid_hostname(host):
            return jsonify({"error": "Invalid host"}), 400
        from .. import security_center
        d = security_center.host_detail(host)
        if d is None:
            return jsonify({"error": "No posture for this machine"}), 404
        from ..finding_advice import weak_spots
        d["why"] = weak_spots(d["flags"], request.args.get("lang") or "cs")
        audit.record("read", "security_center_host", host, "posture, vulnerabilities and package list")
        return jsonify(d)

    @bp.route('/api/security_center/accept', methods=['POST'])
    @requires_auth
    def api_security_center_accept():
        # Accepting a risk silences its finding for a time: a decision of an administrator, with a note.
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        d = request.get_json(silent=True) or {}
        hosts = [h for h in (d.get('hosts') or []) if isinstance(h, str) and _valid_hostname(h)]
        flag = str(d.get('flag') or '')
        try:
            days = max(0, min(int(d.get('days', 30)), 3650))
        except (TypeError, ValueError):
            return jsonify({"error": "Invalid days"}), 400
        if not hosts or not flag:
            return jsonify({"error": "hosts and flag required"}), 400
        from .. import security_center
        n = security_center.accept(hosts, flag, d.get('note'), days, actor())
        if not n:
            return jsonify({"error": "Unknown weak spot"}), 400
        try:
            service.log_event("seccenter_accept", f"{actor()} accepted {flag} on {n} machine(s) for {days} days: {str(d.get('note') or '')[:120]}", user=actor())
        except Exception:
            pass
        try:
            security_center.evaluate()
        except Exception:
            pass
        return jsonify({"accepted": n})

    @bp.route('/api/security_center/revoke', methods=['POST'])
    @requires_auth
    def api_security_center_revoke():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        d = request.get_json(silent=True) or {}
        host, flag = str(d.get('host') or ''), str(d.get('flag') or '')
        if not _valid_hostname(host) or not flag:
            return jsonify({"error": "host and flag required"}), 400
        from .. import security_center
        n = security_center.revoke(host, flag)
        try:
            service.log_event("seccenter_revoke", f"{actor()} revoked the accepted risk {flag} on {host}", user=actor())
            security_center.evaluate()
        except Exception:
            pass
        return jsonify({"revoked": n})

    @bp.route('/api/security_center/host/<host>/analyze', methods=['POST'])
    @requires_auth
    def api_security_center_analyze(host):
        # What the agent reported goes to the model as untrusted data (ai_guard), and only administrators may ask.
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        if not _valid_hostname(host):
            return jsonify({"error": "Invalid host"}), 400
        from .. import security_center
        d = security_center.host_detail(host)
        if d is None:
            return jsonify({"error": "No posture for this machine"}), 404
        try:
            reply = service.execute_ollama(security_center.analysis_prompt(d), num_ctx=4096, max_tokens=700)
        except Exception as e:
            logger.error(f"security center analysis ({host}): {e}")
            return jsonify({"error": "AI unavailable"}), 502
        return jsonify({"host": host, "reply": reply})

    @bp.route('/api/vulns/refresh', methods=['POST'])
    @requires_auth
    def api_vulns_refresh():
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        from .. import vulndb
        started = vulndb.refresh_in_background(0, getattr(config, "VULN_URLS", {}))
        return jsonify({"started": started, "refresh": vulndb.status()})

    # --- LIVE AGENT INGEST API (Called by external daemons) ---

    @bp.after_request
    def _relay_verdict(response):
        if g.get("relay_verdict"):
            response.headers[agent_relay.HEADER] = g.relay_verdict
        return response

    @bp.route('/api/v1/agent/ingest', methods=['POST'])
    def agent_ingest_payload():
        _env = _late = _relayed_nonce = None
        hostname = ""
        try:
            client_ip = get_real_ip()                # behind a local proxy remote_addr is exempt from the limit
            if not utils.security.check_rate_limit(client_ip, 'ingest'):
                # A proxy is still told what its envelope is worth, within a limit of its own.
                if agent_relay.HEADER in request.headers and utils.security.check_rate_limit('relay:' + client_ip, 'ingest'):
                    g.relay_verdict = agent_protocol.open_envelope(request, request.get_data())[1]
                return jsonify({"status": "error", "message": "Rate limit exceeded"}), 429

            token = request.headers.get('Authorization', '')
            if token.startswith('Bearer '):
                token = token[7:]
            sig_header = request.headers.get('X-Sentinel-Signature', '')
            packed = request.headers.get('Content-Encoding', '').lower() == 'gzip'
            _shared_reg = str(getattr(config, 'AUTO_REGISTER_TOKEN', '') or '')
            # Before anything is unpacked or parsed: a token of no machine gets nothing. A small plain body is read,
            # so the log can name the machine.
            _proven = bool(token) and (state.token_known(token, previous=True) or bool(_shared_reg) and secrets.compare_digest(
                token.encode("utf-8", "replace"), _shared_reg.encode("utf-8", "replace")))
            _signed = bool(sig_header) and agent_protocol.mode() != 'off'
            if not _proven and not _signed and (packed or (request.content_length or _MAX_UNKNOWN + 1) > _MAX_UNKNOWN):
                logger.warning("[-] Ingest without a valid identification (IP %s)", client_ip)
                if agent_relay.HEADER in request.headers and (request.content_length or 0) <= _MAX_UNPACKED:
                    g.relay_verdict = agent_protocol.open_envelope(request, request.get_data())[1]
                return jsonify({"status": "unauthorized"}), 401
            raw_body = request.get_data()            # the bytes as sent: what a signature covers
            # Through a proxy (Sentinel Proxy, agent_relay.py). `_late` = it was stored there while this server was away.
            _env, g.relay_verdict = agent_protocol.open_envelope(request, raw_body)
            _named = agent_relay.parse(request.headers.get(agent_relay.HEADER))
            if _named and _named.stored and (not _env or not _signed):
                return jsonify({"status": "unauthorized"}), 401
            _late = _env if _env and _env.stored else None
            client_ip = _env.addr if _env else client_ip
            if not _proven and _signed:
                _why = _refused_before_unpacking(raw_body, sig_header, packed, _late.recv if _late else None)
                if _why:
                    logger.warning("[-] Agent request rejected, signature %s (IP %s)", _why, client_ip)
                    if _why == "skew":
                        return jsonify({"status": "unauthorized", "reason": "skew", "server_time": int(time.time())}), 401
                    return jsonify({"status": "unauthorized"}), 401

            try:
                if packed:
                    # The agent can compress the body (sentinel_api.gzip). Decompression
                    # with a limit, so a small request cannot inflate memory.
                    _raw = _unpack(raw_body, _MAX_UNPACKED)
                    if len(_raw) > _MAX_UNPACKED:
                        return jsonify({"status": "error", "message": "Payload too large"}), 413
                    import json as _json
                    data = _json.loads(utils.whole_json(_raw.decode("utf-8")))
                else:
                    data = utils.request_json(request) or {}
            except Exception:
                data = {}
            if not isinstance(data, dict):
                return jsonify({"status": "error", "message": "Invalid payload"}), 400

            hostname = str(data.get("hostname") or "").strip()
            sig_mode = agent_protocol.mode()
            sig_ok, sig_used_prev = False, False
            if sig_header and sig_mode != 'off':
                # A signed request proves knowledge of the token without sending it, and cannot be altered or
                # played again. With `only` on the agent there is no Bearer token at all.
                _own = state.agent_token_candidates(hostname) if hostname else []
                _cands = list(_own)
                # A machine that is new, or still waits for approval without a token of its own in use,
                # may sign with the shared registration token; the registration below then issues it its own.
                _shared = getattr(config, 'AUTO_REGISTER_TOKEN', '')
                if _shared and hostname and not _late and _shared_token_may_claim(hostname):
                    _cands.append(str(_shared))
                _key, _why = agent_protocol.check(hostname, sig_header, raw_body, _cands, stored=_late)
                if _late and _why == "replay":
                    g.relay_verdict = "duplicate"
                elif _env and _key:
                    _relayed_nonce = agent_signing.parse(sig_header)[1]
                if _key is None:
                    logger.warning("[-] Agent request rejected, signature %s (host %r, IP %s)", _why, hostname, client_ip)
                    if _why == "skew":
                        # The agent's clock is far off: it can correct its signing time from ours (time is no secret).
                        return jsonify({"status": "unauthorized", "reason": "skew", "server_time": int(time.time())}), 401
                    return jsonify({"status": "unauthorized"}), 401
                sig_ok, sig_used_prev = True, (len(_own) > 1 and _key == _own[1])
                token = _key
            elif sig_mode == 'require':
                logger.warning("[-] Agent request rejected, signature required (host %r, IP %s)", hostname, client_ip)
                return jsonify({"status": "unauthorized"}), 401
            if not hostname or not token:
                # We log the same as a wrong token. This branch used to be silent,
                # so a missing token did not show up in the application at all.
                logger.warning(
                    "[-] Ingest without identification: hostname=%r, token=%s (IP %s)",
                    hostname, "chybi" if not token else "ok", client_ip)
                return jsonify({"status": "unauthorized"}), 401

            # Automatic registration with the shared token (AUTO_REGISTER_TOKEN).
            # BEFORE: for ANY already registered hostname its stored token was
            # substituted and verification passed — whoever knew the shared token (it is
            # in every agent's config) could impersonate any machine
            # and e.g. close real security findings with an "OK" report.
            # NOW: the shared token registers a NEW machine and issues it its own
            # token (issued_token in the response, the agent stores it). For an already
            # registered machine it is valid only while that machine waits for approval
            # and has not reported with its own token — otherwise it is rejected.
            issued_token = None
            _auto_reg_token = getattr(config, 'AUTO_REGISTER_TOKEN', '')
            if _auto_reg_token and secrets.compare_digest(str(token).encode("utf-8", "replace"), str(_auto_reg_token).encode("utf-8", "replace")):
                if not _valid_hostname(hostname):
                    logger.warning(f"[-] Auto-registration rejected, invalid hostname: {hostname!r}")
                    return jsonify({"status": "unauthorized"}), 401
                _c = state._get_conn()
                try:
                    _row = _c.execute("SELECT token, COALESCE(token_issued,0) FROM agents WHERE hostname=?",
                                      (hostname,)).fetchone()
                finally:
                    _c.close()
                if _row is None:
                    state.register_new_agent(hostname, secrets.token_hex(32), approved=False)
                    _pending_refresh(hostname)
                    logger.info(f"[auto-register] Agent '{hostname}' auto-registered")
                    _c = state._get_conn()
                    try:
                        _row = _c.execute("SELECT token, COALESCE(token_issued,0) FROM agents WHERE hostname=?",
                                          (hostname,)).fetchone()
                    finally:
                        _c.close()
                    if _row is None:
                        return jsonify({"status": "unauthorized"}), 401
                elif not _shared_token_may_claim(hostname):
                    logger.warning(f"[-] Shared registration token for '{hostname}', which is approved or already "
                                   f"has its own token — rejected (IP {client_ip}). To enrol it again, delete it "
                                   f"in the agents list or give it a new token of its own")
                    return jsonify({"status": "unauthorized"}), 401
                else:
                    # Waiting for approval, own token not used yet: issue a fresh one instead of
                    # handing out the stored token to whoever knows the shared one.
                    _fresh = secrets.token_hex(32)
                    state.register_new_agent(hostname, _fresh)
                    logger.info(f"[auto-register] '{hostname}': new token issued (own token not used yet, IP {client_ip})")
                    _row = (_fresh, 0)
                token = _row[0]
                issued_token = token
            elif state.verify_agent_token(hostname, token):
                # Reported with its own token — the shared one no longer applies to it.
                try:
                    _c = state._get_conn()
                    try:
                        _c.execute("UPDATE agents SET token_issued=1 WHERE hostname=? AND COALESCE(token_issued,0)=0",
                                   (hostname,))
                        _c.commit()
                    finally:
                        _c.close()
                except Exception:
                    pass

            _on_prev = sig_used_prev
            if not sig_ok:
                if not state.verify_agent_token(hostname, token):
                    # the previous token of a host whose token was just rotated is still good for a while
                    _cands2 = state.agent_token_candidates(hostname)
                    if not any(secrets.compare_digest(str(c).encode("utf-8", "replace"), str(token).encode("utf-8", "replace")) for c in _cands2):
                        logger.warning(f"[-] Unauthorized agent access attempt: {hostname}")
                        return jsonify({"status": "unauthorized"}), 401
                    _on_prev = token != _cands2[0]
            # The tight limit is per authenticated machine (a chatty or broken agent), not per address: the address
            # limit above is only a flood guard, so many agents behind one NAT or relay are not refused together.
            if not _late and not utils.security.check_rate_limit('host:' + hostname, 'ingest_host'):
                return jsonify({"status": "error", "message": "Rate limit exceeded"}), 429
            if not _late:
                agent_protocol.note_signed(hostname, sig_ok)
            if not state.is_agent_approved(hostname):
                # A machine that registered itself waits for a person. It gets its own token (so it can report
                # later) but nothing it sends is accepted until it is approved.
                if not _late:
                    state.note_waiting_agent(hostname)
                    state.update_agent_ip(hostname, _env.addr if _env else machine_ip())
                _answer = {"status": "pending_approval", "message": "waiting for approval in Sentinel"}
                if issued_token:
                    _answer["issued_token"] = issued_token
                return jsonify(_answer), 200
            _started = time.time()
            _sig_ts = agent_signing.parse(sig_header)[0] if sig_ok else 0
            if data.get("root_logins") is not None:
                root_logins.save(hostname, data["root_logins"], quiet=_in_maintenance_now(hostname))
            if _late:
                # About the past: only its events count, and only when the machine has not said anything newer.
                data = {"hostname": hostname, "events": data.get("events"), "partial": True}
                _late_done = (hostname, _relayed_nonce, _late.recv + config.AGENT_RELAY_MAX_AGE_HOURS * 3600 + agent_protocol.MAX_SKEW, _sig_ts)
                if _sig_ts <= state.newest_signed(hostname):
                    _events = _limited(_numbers_only(data["events"] or []), hostname)
                    if not _late_history(hostname, _events, _sig_ts, _late):
                        agent_protocol.forget_nonce(hostname, _relayed_nonce)
                        return jsonify({"status": "error", "message": "storage failure, send it again"}), 503
                    state.relay_accepted(*_late_done, () if _in_maintenance_now(hostname) else late_reports.pick(hostname, _events), _late.id)
                    return jsonify({"status": "success", "processed": 0}), 200
            else:
                agent_protocol.note_capabilities(hostname, data.get("capabilities"))

            if not _late:                   # the past says nothing about the machine being alive now
                # --- AGENT HEARTBEAT UPDATE (we log only the FIRST connection) ---
                try:
                    with state.db_lock:
                        conn = state._get_conn()
                        try:
                            c_status = conn.execute("SELECT status FROM agents WHERE hostname = ?", (hostname,)).fetchone()
                            was_online = c_status and c_status[0] == 'ONLINE'

                            now_str = datetime.now(timezone.utc).isoformat()
                            conn.execute("UPDATE agents SET last_seen = ?, status = 'ONLINE', via_proxy = ?, offline_waits = NULL, "
                                         "newest_signed = MAX(COALESCE(newest_signed, 0), ?), last_data_lag_ms = COALESCE(?, last_data_lag_ms) "
                                         "WHERE hostname = ?",
                                         (now_str, _env.id if _env and _env.id != hostname else None, _sig_ts, _data_lag_ms(data), hostname))

                            # Logged ONLY if the agent was offline before (first connection)
                            if not was_online:
                                logger.info(f"[+] Agent '{hostname}' successfully CONNECTED and is ONLINE.")
                        finally:
                            conn.close()
                except Exception as hb_err:
                    logger.error(f"Error updating heartbeat for {hostname}: {hb_err}")
                    note_write_error(hb_err)

                state.update_agent_ip(hostname, _env.addr if _env else machine_ip())

                # On SIGTERM the agent announces the stop. It is recorded and nothing else
                # is processed; a finding arises only after the limit expires (a restart during
                # a package update comes back sooner, so nothing is reported).
                _stop = data.get('stopping')
                if isinstance(_stop, dict):
                    try:
                        with state.db_lock:
                            _sc = state._get_conn()
                            try:
                                _sc.execute("UPDATE agents SET stopped_at=?, stop_reason=? WHERE hostname=?",
                                            (datetime.now(timezone.utc).isoformat(),
                                             str(_stop.get('reason') or 'SIGTERM')[:120], hostname))
                                _sc.commit()
                            finally:
                                _sc.close()
                        logger.info(f"[i] Agent '{hostname}' announced a stop: {_stop.get('reason')}")
                    except Exception as _se:
                        logger.error(f"Recording agent stop {hostname}: {_se}")
                    return jsonify({"status": "ok"})

                # The agent reports: end of the announced stop and resolution of the
                # "not reporting" finding (otherwise it would wait for 3 reports without it).
                try:
                    with state.db_lock:
                        _sc = state._get_conn()
                        try:
                            _sc.execute("UPDATE agents SET stopped_at=NULL, stop_reason=NULL "
                                        "WHERE hostname=? AND stopped_at IS NOT NULL", (hostname,))
                            _sc.commit()
                        finally:
                            _sc.close()
                    state.agent_returned(hostname)
                except Exception as _oe:
                    logger.error(f"Agent return {hostname}: {_oe}")

            # Before this report stores its version: has the machine reported as something already?
            _reported_before = False
            if data.get('kind') == 'overwatch':
                try:
                    _rc = state._get_conn()
                    try:
                        _reported_before = bool((_rc.execute("SELECT agent_version FROM agents WHERE hostname=?",
                                                             (hostname,)).fetchone() or [None])[0])
                    finally:
                        _rc.close()
                except Exception:
                    _reported_before = True

            # Capture the agent version from the payload (top-level or agent_core_updater event)
            try:
                _ver = (data.get('agent_version') or data.get('version') or data.get('agent_sha') or '').strip()
                if not _ver:
                    for _ev in (data.get("events", []) or []):
                        _plug = _ev.get("plugin", "").lower()
                        if _plug == 'agent_core_updater':
                            _m = re.search(r'[a-f0-9]{7,40}', _ev.get("message", ""))
                            if _m:
                                _ver = _m.group(0)
                                break
                if _ver:
                    with state.db_lock:
                        _vc = state._get_conn()
                        # a report that names its version states its rights too; an older release states none
                        _vc.execute("UPDATE agents SET agent_version=?1, privilege=?2 WHERE hostname=?3 AND (agent_version IS NOT ?1 OR privilege IS NOT ?2)",
                                    (_ver[:40], privilege.clean(data.get('privilege')), hostname))
                        _vc.commit()
                        _vc.close()
            except Exception:
                pass

            # What the machine watches; sent when it changes and once a day.
            try:
                _cov = agent_coverage.clean(data.get('coverage'))
                if _cov:
                    with state.db_lock:
                        _cc = state._get_conn()
                        _cc.execute("UPDATE agents SET coverage=?1 WHERE hostname=?2 AND coverage IS NOT ?1", (_cov, hostname))
                        _cc.commit()
                        _cc.close()
            except Exception as _ce:
                logger.error(f"agent coverage error ({hostname}): {_ce}")

            # OS info from agent payload (os_name = PRETTY_NAME, os_id = ID from /etc/os-release)
            try:
                _os_name = (data.get('os_name') or '').strip()[:100]
                _os_id = (data.get('os_id') or '').strip()[:50]
                if _os_name or _os_id:
                    with state.db_lock:
                        _oc = state._get_conn()
                        _oc.execute("UPDATE agents SET os_name=?1, os_id=?2 WHERE hostname=?3 AND (os_name IS NOT ?1 OR os_id IS NOT ?2)",
                                    (_os_name or None, _os_id or None, hostname))
                        _oc.commit()
                        _oc.close()
            except Exception:
                pass

            # Reporter kind: a local reporter built on the agent code sends
            # kind "overwatch" and is listed outside agents. Only this value is
            # accepted, so a payload cannot move a host into alert/hw. Only the first report may set it: a
            # machine already running as an agent cannot turn itself into a reporter.
            if data.get('kind') == 'overwatch' and not _reported_before:
                try:
                    with state.db_lock:
                        _kc = state._get_conn()
                        _kc.execute("UPDATE agents SET category='overwatch' WHERE hostname=? "
                                    "AND COALESCE(category,'') IN ('', 'agent', 'overwatch')", (hostname,))
                        _kc.commit()
                        _kc.close()
                except Exception:
                    pass

            # Maintenance mode check — if active, skip saving alerts
            _in_maintenance = _in_maintenance_now(hostname)

            # 141 — process optional raw metrics from agent payload
            _agent_metrics = data.get("metrics")
            if isinstance(_agent_metrics, dict) and _agent_metrics:
                _agent_metrics = _finite_metrics(_agent_metrics)
                try:
                    state.save_telemetry_snapshot(hostname, _agent_metrics, hardware=True)
                    state.check_agent_thresholds(hostname, _agent_metrics)
                    # 483: hardware wear trend from the daily summary
                    from .. import hw_trend
                    hw_trend.evaluate(hostname)
                except Exception as _me:
                    logger.error(f"agent metrics processing error ({hostname}): {_me}")

            # Captured AI sessions. An empty list is a valid claim "nothing is running"
            # and closes the recorded sessions, so it is tested for None, not truthiness.
            _ai_sessions = data.get("ai_sessions")
            if isinstance(_ai_sessions, list):
                try:
                    state.save_ai_sessions(hostname, _ai_sessions)
                except Exception as _ae:
                    logger.error(f"agent ai_sessions processing error ({hostname}): {_ae}")

            # Security posture (agent checks/posture.py) for the Security Center window.
            _ps = data.get("posture")
            if isinstance(_ps, dict) and getattr(config, "VULN_ENABLED", True):
                try:
                    from .. import security_center
                    security_center.save_posture(hostname, _ps)
                except Exception as _pe:
                    logger.error(f"agent posture error ({hostname}): {_pe}")

            # Cluster host data (agent checks/cluster_host.py) for the Supervisor's cluster summary.
            _ch = data.get("cluster_host")
            if isinstance(_ch, dict):
                try:
                    state.save_cluster_host(hostname, _ch)
                except Exception as _che:
                    logger.error(f"agent cluster_host error ({hostname}): {_che}")

            # Package inventory (agent checks/inventory.py) for vulnerability matching.
            _pk = data.get("packages")
            if isinstance(_pk, dict) and getattr(config, "VULN_ENABLED", True):
                try:
                    from .. import vulndb
                    vulndb.save_inventory(hostname, _pk)
                except Exception as _ve:
                    logger.error(f"agent package inventory error ({hostname}): {_ve}")

            _reported = _numbers_only(data.get("events", []) or data.get("alerts", []))
            events_list = _limited(_reported, hostname)
            # One event at a time (the alert bridge, HW devices), or everything that is open on the machine?
            _partial = bool(data.get('partial')) or state.agent_category(hostname) in ('alert', 'hw')
            for _e in events_list:
                if not _e.get("target") and utils.alert_service(_e):
                    _e["target"] = utils.alert_service(_e)
            if not _late:
                late_reports.repeated(hostname, events_list, int(time.time()))
            from .. import state_issues as _si_files
            _si_files.file_change_events(events_list)

            for alert in events_list:
                p_check = alert.get("plugin", alert.get("check_name", "")).lower()
                status = alert.get("status", "active")
                msg_text = alert.get("message", "")

                # Determining the visual channel — exact whitelist, not substring
                assigned_channel = utils.channel_for_plugin(p_check)

                # --- LOG FILTER: we ignore OK and RESOLVED states, log only REAL ISSUES ---
                # The agent confirms an active finding every cycle (~1 min). INFO only for
                # a change of state or message, confirmation without change at DEBUG — otherwise
                # thousands of identical lines a day drown everything else in the log.
                _lk = f"{hostname}|{p_check}"
                if status.lower() not in ["ok", "resolved"]:
                    _sig = (status, msg_text)
                    _log = logger.info if _LAST_LOGGED_REPORT.get(_lk) != _sig else logger.debug
                    _LAST_LOGGED_REPORT[_lk] = _sig
                    _log(f"[!] Agent '{hostname}' reports ISSUE -> [{assigned_channel.upper()}] | Plugin: {p_check} | Status: {status} | Msg: {msg_text}")
                else:
                    _LAST_LOGGED_REPORT.pop(_lk, None)

                # --- ROOT AUDIT WRITE ---
                _root_now = None
                try:
                    if assigned_channel == 'root':
                        with state.db_lock:
                            conn = state._get_conn()
                            try:
                                now = datetime.now(timezone.utc).isoformat()
                                is_active = (status.lower() != "ok" and status.lower() != "resolved")

                                if is_active:
                                    # An ongoing session is just confirmed, an unreported one is closed.
                                    # Previously on every report all active records were
                                    # closed and inserted again — hundreds of rows per hour
                                    # and connected_at reset to the poll time.
                                    _sessions = state.merge_root_sessions(
                                        state.parse_root_sessions(msg_text), alert.get('sessions'))
                                    if _sessions:
                                        _root_now = _sessions
                                        _new, _kept, _closed = state.reconcile_root_sessions(
                                            conn, hostname, _sessions, now)
                                        if _new or _closed:
                                            logger.info(
                                                f"Root audit '{hostname}': +{_new} new, "
                                                f"{_kept} ongoing, -{_closed} ended")
                                else:
                                    conn.execute("UPDATE root_audit SET disconnected_at = ?, is_active = 0 WHERE server = ? AND is_active = 1", (now, hostname))
                            finally:
                                conn.close()
                except Exception as audit_err:
                    logger.error(f"Root audit error: {audit_err}")

                # --- SAVING OR RESOLVING THE INCIDENT ---
                unique_key = utils.agent_issue_key(hostname, p_check, alert.get("target"))

                if _in_maintenance and status.lower() not in ["ok", "resolved"]:
                    continue  # Maintenance mode — skip saving the alert

                # A past event (ban, restart) that a person has closed is sent again by the agent: not a new finding.
                if status.lower() not in ["ok", "resolved"]:
                    from .. import state_issues as _si
                    if _si.event_closed(unique_key, msg_text, alert.get("event_ids")):
                        continue

                # Known external access (config root_known_external): recorded in the root audit, announced once,
                # but no finding as long as EVERY open session on the machine is such an access.
                if assigned_channel == 'root' and _root_now and status.lower() not in ["ok", "resolved"]:
                    try:
                        from .. import root_audit as _ra
                        if _ra.all_known_external(_root_now):
                            for _nk, _nt in _ra.new_announcements(hostname, _root_now):
                                threading.Thread(target=service._send_notification,
                                                 args=(_nk, assigned_channel, hostname, _nt),
                                                 kwargs={"severity": "low"}, daemon=True).start()
                            state.mark_resolved(unique_key, reason='known_external')
                            continue
                    except Exception as _ke:
                        logger.error(f"known external access: {_ke}")

                if status.lower() in ["ok", "resolved"]:
                    from .. import state_issues as _si
                    if utils.alert_service(alert):       # up to 2026.12.197 all services shared one finding
                        _shared = utils.agent_issue_key(hostname, p_check)
                        if utils.alert_service((state.get_problem(_shared) or {}).get("details")) == utils.alert_service(alert):
                            state.mark_resolved(_shared, reason='agent_report_ok')
                    if _si.target_recovered(unique_key, alert, whole_report=not _partial):
                        pass                             # something else of this check is still wrong
                    elif _si.needs_human(unique_key) and state.get_problem(unique_key) is not None:
                        # Only critical ones are confirmed manually: "the attack stopped" is not
                        # "there was no attack". The time it stopped being visible is recorded,
                        # and the record waits for a human.
                        state.mark_security_cleared(unique_key, message=msg_text)
                        threading.Thread(
                            target=service._send_notification,
                            args=(unique_key + "|cleared", assigned_channel, hostname,
                                  f"⏸️ JIŽ NEPROBÍHÁ [{p_check.upper()}] {hostname}: "
                                  f"{msg_text} — záznam čeká na potvrzení"),
                            daemon=True
                        ).start()
                    elif assigned_channel == 'security':
                        # low/medium/high resolve by themselves (e.g. installed
                        # updates) and go into one summary message, not each
                        # server separately.
                        # An "ok" for a finding that is not open (a component that reports ok every minute)
                        # resolves nothing and must not be announced as resolved.
                        was_open = state.get_problem(unique_key) is not None
                        if state.mark_resolved(unique_key, reason='agent_report_ok') is not False and was_open:
                            from .. import notifier as _nt
                            _nt.add_to_resolved_summary(hostname, p_check)
                    else:
                        state.mark_resolved(unique_key, reason='agent_report_ok')
                else:
                    _more_files = []
                    if p_check == _si_files.FILE_CHANGE_PLUGIN:
                        _more_files = _si_files.merge_file_change(unique_key, alert)
                        status, msg_text = alert.get("status", "active"), alert.get("message", "")
                    incident_payload = {
                        "status": status,
                        "channel_type": assigned_channel,
                        "host": hostname,
                        "last_line": msg_text,
                        "plugin_name": p_check,
                        "last_seen": datetime.now(timezone.utc).isoformat(),
                        "details": alert
                    }
                    # The sender may state the severity itself. Without that it was derived
                    # only from the channel, so expected noise (honeypot hits) had
                    # the same weight as a real incident and drowned it out.
                    if _ingest_severity(assigned_channel, status, alert):
                        incident_payload["severity"] = _ingest_severity(assigned_channel, status, alert)
                    is_new = state.save_problem(unique_key, incident_payload)
                    if is_new and alert.get("observed_at"):
                        from ..state_issues_problems import backdate_first_seen
                        backdate_first_seen(unique_key, alert["observed_at"])
                    _sev = incident_payload.get("severity")      # the worst one of all targets of the finding
                    # The machine cannot talk a critical security finding down and then close it as a small one.
                    if _sev and not (assigned_channel == 'security' and state.issue_severity(unique_key) == 'critical'):
                        state.set_issue_severity(unique_key, _sev)
                    if assigned_channel == 'security':
                        # Both the creation and every further confirmation go into the permanent history.
                        # The file survives pruning of issue_history and deletion of
                        # records from the UI, so the trace of the finding does not disappear.
                        _extra = {"status": status, "check": p_check}
                        # An automatic intervention is recorded SEPARATELY, so that during a phone call
                        # from a locked-out user it is possible to find out what happened and how to
                        # revert it — without it support has only a name and hostname.
                        _ar = alert.get("auto_response") or {}
                        _res = _ar.get("result") or {}
                        if _res.get("executed"):
                            _extra["auto_response"] = {
                                "playbook": (_ar.get("plan") or {}).get("playbook"),
                                "trigger": (_ar.get("plan") or {}).get("trigger"),
                                "user": (_ar.get("plan") or {}).get("user"),
                                "steps": [x.get("step") for x in _res.get("steps", [])],
                                "undo": _res.get("undo"),
                            }
                            state.log_security_event(
                                unique_key, 'auto_response', host=hostname,
                                message=f"zasah playbooku na uctu "
                                        f"{(_ar.get('plan') or {}).get('user')}",
                                channel=assigned_channel,
                                extra=_extra["auto_response"])
                        elif _res.get("refused"):
                            # The plan is recorded even for a NON-executed intervention. In
                            # dry_run mode it is the only record of what would have
                            # happened — without the account and trigger one could only read
                            # "nothing happened" from it, which is useless.
                            _plan = _ar.get("plan") or {}
                            _extra["auto_response_refused"] = _res["refused"]
                            _extra["auto_response_plan"] = {
                                "playbook": _plan.get("playbook"),
                                "trigger": _plan.get("trigger"),
                                "user": _plan.get("user"),
                                "steps": [x.get("step") for x in _plan.get("steps", [])],
                                "skipped": _plan.get("skipped") or [],
                                "would": [x.get("step") for x in (_res.get("would") or [])],
                            }
                        state.log_security_event(
                            unique_key, 'new' if is_new else 'repeat',
                            host=hostname, message=msg_text,
                            channel=assigned_channel, extra=_extra)
                    if _more_files and not is_new:
                        from .. import notifier as _nt
                        threading.Thread(target=_nt.notify_file_change,
                                         args=(unique_key, assigned_channel, hostname, _more_files),
                                         daemon=True).start()
                    if is_new:
                        actions.maybe_suggest_remediation(unique_key, incident_payload)
                        # Notifications are sent by save_problem via the notifier — a second
                        # send here delivered the security incident to HA twice.

                # Live socket broadcast to the UI
                try:
                    from .. import socket_scope
                    socket_scope.emit(service.socketio, 'new_alert', {
                        "key": unique_key,
                        "channel": assigned_channel,
                        "status": status
                    }, host=hostname, root=assigned_channel == 'root')
                except Exception: pass

                # An AI finding on the machine has its own event so the UI can
                # warn prominently and also write it into the chat. Via `new_alert`
                # it would blend in with an ordinary report.
                if p_check in AI_PLUGINS and status.lower() not in ("ok", "resolved"):
                    try:
                        from .. import socket_scope as _ss
                        _ss.emit(service.socketio, 'ai_alert', {
                            "key": unique_key,
                            "host": hostname,
                            "plugin": p_check,
                            "message": (msg_text or "")[:2000],
                            # The intervention already happened, or only dry — the UI
                            # phrases the warning accordingly.
                            # Only a real intervention. A dry run sends "would be
                            # terminated" and the UI must not then claim "processes were
                            # terminated" (it did, because the plugin was enough).
                            "acted": (p_check == 'agent_ai_response'
                                      and (msg_text or "").startswith("AI processes terminated")),
                            "ts": datetime.now(timezone.utc).isoformat(),
                        }, host=hostname)
                    except Exception: pass

            # Auto-resolve issues no longer reported by this agent — only when
            # the report carries the WHOLE state. The alert bridge and HW devices send one
            # event at a time (heartbeat, ban…), so "missing" findings would
            # close even their own earlier reports after ~3 requests.
            current_keys = {}
            for e in _reported:                          # also what was over the limit: it is open on the machine
                if e.get('status', 'active').lower() not in ['ok', 'resolved']:
                    current_keys.setdefault(utils.agent_issue_key(
                        hostname, e.get('plugin', e.get('check_name', '')).lower(), e.get('target')), set()).add(
                            _target_of(e))
            resolved_keys = [] if _partial else state.reconcile_agent_issues(hostname, set(current_keys))
            if not _partial and not _in_maintenance:
                state.drop_unreported_targets(current_keys)
            for rkey in resolved_keys:
                try:
                    from .. import socket_scope
                    socket_scope.emit(service.socketio, 'issue_resolved', {"key": rkey, "auto": True}, host=hostname,
                                      root=scope_policy.is_root({"key": rkey}))
                except Exception: pass
                # Notify on auto-resolved security issues
                # Channel and duration from issue_history: the row in problems was already
                # deleted by reconcile, and the third part of the key AGENT|host|plugin is the plugin, not the channel
                # (that is why the summary was never sent before). Flapping records
                # (shorter than 10 min) do not go into the summary.
                try:
                    if state.resolved_security_long_enough(rkey, min_minutes=10):
                        from .. import notifier as _nt
                        _nt.add_to_resolved_summary(hostname, utils.key_plugin(rkey))
                except Exception: pass

            # The agent config is managed by the package / configuration management. Remote
            # sending of config from the server (config_update) was never accepted by the agent
            # and was just another way to blind the agent — removed.
            resp = {"status": "success", "processed": len(events_list)}
            if write_failed_since(_started):
                # Not stored: the agent keeps the events and sends them again
                logger.error(f"Report of '{hostname}' refused, the database cannot be written")
                if _relayed_nonce:
                    agent_protocol.forget_nonce(hostname, _relayed_nonce)      # the proxy delivers the same request again
                return jsonify({"status": "error", "message": "storage failure, send it again"}), 503
            if _late:
                state.relay_accepted(*_late_done)
                return jsonify(resp), 200
            if issued_token:
                resp["issued_token"] = issued_token
            # Node inventory of an Overwatch reporter: inside the report, so it is signed and goes by any route
            if data.get("overwatch_inventory") is not None:
                try:
                    from .overwatch import store_inventory
                    resp["inventory"] = store_inventory(hostname, data["overwatch_inventory"])
                except Exception as _ie:
                    logger.error(f"Inventory of {hostname}: {_ie}")
            # Token rotation, only for an agent that says it can adopt a new token. An agent that still reports with the
            # previous token (it did not get the answer with the new one) is simply given the current one again.
            try:
                # Not through a proxy: it would read the new token.
                if not issued_token and not _env and agent_protocol.has(hostname, "token_rotation"):
                    _cur = (state.agent_token_candidates(hostname) or [None])[0]
                    if _on_prev and _cur:
                        resp["issued_token"] = _cur
                    else:
                        _ti, _ra = state.agent_rotation_info(hostname)
                        if agent_protocol.rotation_due(_ra, _ti):
                            _nt = agent_protocol.new_token()
                            if state.rotate_agent_token(hostname, _nt, agent_protocol.GRACE_SECONDS):
                                resp["issued_token"] = _nt
                                logger.info(f"[token] Token of '{hostname}' rotated (previous valid {agent_protocol.GRACE_SECONDS // 60} min)")
            except Exception as _re:
                logger.error(f"Token rotation for {hostname} failed: {_re}")
            # Emergency switch: every agent that understands it stops acting (plans are still reported).
            if getattr(config, 'AGENT_REACTIONS_PAUSED', False) and agent_protocol.has(hostname, "pause_reactions"):
                resp["pause_reactions"] = True
            # Reactions that wait for an administrator: take the proposals, answer with the decisions.
            if agent_protocol.has(hostname, "approvals"):
                try:
                    resp.update(agent_proposals.ingest(hostname, data.get("proposals"), data.get("proposal_results")))
                except Exception as _pe:
                    logger.error(f"Proposals of {hostname}: {_pe}")
            return jsonify(resp), 200

        except Exception as global_err:
            logger.error(f"Critical error in the ingest endpoint: {global_err}")
            if _relayed_nonce:
                agent_protocol.forget_nonce(hostname, _relayed_nonce)
            return jsonify({"status": "error", "message": "internal error"}), 500

    # ── Network Topology (120) ────────────────────────────────────────────────

    @bp.route('/api/topology/data', methods=['GET'])
    @requires_auth
    def api_topology_data():
        """Returns topology data (nodes + edges) for visualisation."""
        from .. import topology as _topo
        with state.db_lock:
            conn = state._get_conn()
            try:
                rows = conn.execute(
                    "SELECT hostname, status, ip_addresses, agent_group, ignore_offline FROM agents"
                ).fetchall()
            finally:
                conn.close()
        agents = [{"hostname": r[0], "status": r[1], "ip_addresses": r[2], "agent_group": r[3]} for r in rows if scope_policy.allow_row(r[0])]
        result = _topo.build_topology(agents, config.TOPOLOGY_CFG, request.args.get("lang") or "cs")
        return jsonify(result)

    # ── Geo Map (118) ────────────────────────────────────────────────────────
    # module-level cache — the scheduler prunes it hourly (as a local variable
    # inside create_blueprint it was unreachable from outside and grew without limit)
    _geo_cache = _GEO_CACHE

    @bp.route('/api/agents/geomap', methods=['GET'])
    @requires_auth
    def api_agents_geomap():
        """Returns geo positions of agents by their IP addresses."""
        import json as _json
        import time as _time
        import ipaddress as _ip
        PRIV_RANGES = [_ip.ip_network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','127.0.0.0/8','169.254.0.0/16','::1/128','fc00::/7')]

        def _is_private(addr):
            try:
                a = _ip.ip_address(addr.split(':')[0])
                return any(a in net for net in PRIV_RANGES)
            except Exception:
                return True

        def _geoip(ip):
            # Only the local GeoLite2 database (geoip_db in config). Previously every
            # public agent IP was sent to ip-api.com — i.e. a list of addresses of
            # monitored machines to a third party. Without the database there is no geo.
            now = _time.time()
            if ip in _geo_cache and now - _geo_cache[ip].get('ts', 0) < 3600:
                return _geo_cache[ip]
            try:
                import maxminddb
                path = getattr(config, 'GEOIP_DB', '')
                if not path or not os.path.isfile(path):
                    return None
                with maxminddb.open_database(path) as rdr:
                    d = rdr.get(ip) or {}
                loc = d.get('location') or {}
                if loc.get('latitude') is None:
                    return None
                result = {'lat': loc['latitude'], 'lon': loc['longitude'],
                          'country': ((d.get('country') or {}).get('names') or {}).get('en', ''),
                          'city': ((d.get('city') or {}).get('names') or {}).get('en', ''),
                          'code': (d.get('country') or {}).get('iso_code', ''), 'ts': now}
                _geo_cache[ip] = result
                return result
            except Exception:
                return None

        with state.db_lock:
            conn = state._get_conn()
            try:
                rows = conn.execute(
                    "SELECT hostname, status, ip_addresses, ignore_offline FROM agents ORDER BY status DESC"
                ).fetchall()
            finally:
                conn.close()

        results = []
        for hostname, status, ip_json, ignore_offline in rows:
            if not scope_policy.allow_row(hostname):
                continue
            try:
                ips = _json.loads(ip_json or '[]')
            except Exception:
                ips = []
            public_ips = [ip for ip in ips if not _is_private(ip)]
            geo = None
            used_ip = None
            for ip in public_ips:
                geo = _geoip(ip)
                if geo:
                    used_ip = ip
                    break
            results.append({
                'hostname': hostname,
                'status': status,
                'ip': used_ip or (ips[0] if ips else ''),
                'private': not bool(public_ips),
                'geo': geo,
                'ignore_offline': bool(ignore_offline),
            })

        return jsonify({'agents': results})

    # ── 373: Agent ingest bulk endpoint ─────────────────────────────────────────

    @bp.route('/api/v1/ingest/bulk', methods=['POST'])
    def agent_ingest_bulk():
        """373: Accept an array of alert payloads in one request.

        Body: {"alerts": [{hostname, token, events:[...]}, ...]}
        Returns per-item status.
        """
        client_ip = get_real_ip()
        if not utils.security.check_rate_limit(client_ip, 'ingest'):
            return jsonify({"status": "error", "message": "Rate limit exceeded"}), 429
        _sent = request.headers.get('Authorization', '')
        if not state.token_known(_sent[7:] if _sent.startswith('Bearer ') else _sent) \
                and (request.content_length or _MAX_BULK_UNKNOWN + 1) > _MAX_BULK_UNKNOWN:
            return jsonify({"status": "error", "message": "Payload too large without the Authorization header of a machine"}), 413
        body = utils.request_json(request)
        if not isinstance(body, dict):
            body = {}
        alerts_list = body.get("alerts", [])
        if not isinstance(alerts_list, list) or not alerts_list:
            return jsonify({"status": "error", "message": "alerts array required"}), 400
        if len(alerts_list) > 100:
            return jsonify({"status": "error", "message": "max 100 items per bulk call"}), 400

        results = []
        for item in alerts_list:
            if not isinstance(item, dict):
                results.append({"status": "error", "message": "invalid item"})
                continue
            hostname = str(item.get("hostname") or "").strip()
            token = str(item.get("token") or "").strip()
            if not hostname or not token:
                results.append({"hostname": hostname, "status": "unauthorized"})
                continue
            if not _valid_hostname(hostname):
                results.append({"hostname": hostname, "status": "error", "message": "invalid hostname"})
                continue
            # A bulk item cannot carry a request signature, so `require` closes this path.
            if agent_protocol.mode() == 'require' or not state.verify_agent_token(hostname, token):
                results.append({"hostname": hostname, "status": "unauthorized"})
                continue
            if not utils.security.check_rate_limit('host:' + hostname, 'ingest_host'):
                results.append({"hostname": hostname, "status": "error", "message": "Rate limit exceeded"})
                continue
            if not state.is_agent_approved(hostname):
                state.note_waiting_agent(hostname)
                results.append({"hostname": hostname, "status": "pending_approval"})
                continue
            # Update heartbeat
            try:
                with state.db_lock:
                    _c = state._get_conn()
                    _c.execute("UPDATE agents SET last_seen=?, status='ONLINE', via_proxy=NULL, offline_waits=NULL WHERE hostname=?",
                               (datetime.now(timezone.utc).isoformat(), hostname))
                    _c.commit()
                    _c.close()
                state.agent_returned(hostname)
            except Exception as _be:
                logger.error(f"Batch heartbeat {hostname}: {_be}")
            # Process events
            _started = time.time()
            events_list = _limited(_numbers_only(item.get("events", []) or item.get("alerts", [])), hostname)
            from .. import state_issues as _si_files
            _si_files.file_change_events(events_list)
            processed = 0
            in_maintenance = _in_maintenance_now(hostname)
            for alert in events_list:
                if not isinstance(alert, dict):
                    continue
                p_check = alert.get("plugin", alert.get("check_name", "")).lower()
                status_str = alert.get("status", "active")
                msg_text = alert.get("message", "")
                assigned_channel = utils.channel_for_plugin(p_check)
                issue_key = utils.agent_issue_key(hostname, p_check, alert.get("target"))
                if status_str.lower() in ("ok", "resolved"):
                    from .. import state_issues_lifecycle as _sl
                    # nothing here closes a finding by silence, so an "ok" of an unknown target closes it
                    if _sl.target_recovered(issue_key, alert, whole_report=False):
                        pass
                    elif _sl.needs_human(issue_key) and state.get_problem(issue_key) is not None:
                        _sl.mark_security_cleared(issue_key, message=msg_text)
                    else:
                        state.resolve_problem(issue_key)
                elif not in_maintenance:
                    _more_files = []
                    # a past event a person has closed is sent again by the agent: not a new finding
                    if _si_files.event_closed(issue_key, msg_text, alert.get("event_ids")):
                        continue
                    if p_check == _si_files.FILE_CHANGE_PLUGIN:
                        _more_files = _si_files.merge_file_change(issue_key, alert)
                        status_str, msg_text = alert.get("status", "active"), alert.get("message", "")
                    _payload = {
                        "details": alert,
                        "status": status_str,
                        "channel_type": assigned_channel,
                        "host": hostname,
                        "last_line": msg_text,
                        "plugin_name": p_check,
                        "last_seen": datetime.now(timezone.utc).isoformat(),
                        "missing_count": 0,
                    }
                    if _ingest_severity(assigned_channel, status_str, alert):
                        _payload["severity"] = _ingest_severity(assigned_channel, status_str, alert)
                    state.save_problem(issue_key, _payload)
                    if _more_files:
                        from .. import notifier as _nt
                        threading.Thread(target=_nt.notify_file_change,
                                         args=(issue_key, assigned_channel, hostname, _more_files),
                                         daemon=True).start()
                    _sev = _payload.get("severity")
                    if _sev and not (assigned_channel == 'security' and state.issue_severity(issue_key) == 'critical'):
                        state.set_issue_severity(issue_key, _sev)
                processed += 1
            if write_failed_since(_started):
                results.append({"hostname": hostname, "status": "error", "message": "storage failure, send it again"})
                continue
            results.append({"hostname": hostname, "status": "ok", "processed": processed})
        return jsonify({"status": "ok", "results": results, "count": len(results)})

    # ── 351: Agent token bulk rotation ──────────────────────────────────────────

    @bp.route('/api/agents/rotate_all_tokens', methods=['POST'])
    @requires_auth
    def api_agents_rotate_all_tokens():
        """351: Rotate tokens for all registered agents at once."""
        if g.user_role != 'superadmin':
            return jsonify({"error": "Superadmin only"}), 403
        try:
            conn = state._get_conn()
            agents = conn.execute("SELECT hostname FROM agents").fetchall()
            conn.close()
            rotated = []
            for (hostname,) in agents:
                new_token = secrets.token_hex(32)
                state.set_agent_token(hostname, new_token)
                rotated.append({"hostname": hostname, "token": new_token})
            service.log_event("agent_bulk_token_rotate",
                              f"Rotated tokens for {len(rotated)} agents", user=actor())
            return jsonify({"status": "ok", "rotated": rotated, "count": len(rotated)})
        except Exception as e:
            return api_failure(e)

    # ── 398: Composite health score per host ─────────────────────────────────────

    @bp.route('/api/agents/<hostname>/health_score', methods=['GET'])
    @requires_auth
    def api_agent_health_score(hostname):
        """398: Composite health score for a host (0-100)."""
        if not _valid_hostname(hostname):
            return jsonify({"error": "Invalid hostname"}), 400
        try:
            conn = state._get_conn()
            agent = conn.execute(
                "SELECT status, last_seen, last_data_lag_ms FROM agents WHERE hostname=?",
                (hostname,)
            ).fetchone()
            active_issues = conn.execute(
                "SELECT COUNT(*), SUM(CASE WHEN channel_type='security' THEN 3 WHEN channel_type='root' THEN 3 ELSE 1 END) "
                f"FROM problems WHERE host=? AND status='active'{_no_root()}",
                (hostname,)
            ).fetchone()
            conn.close()
        except Exception as e:
            return api_failure(e)

        if not agent:
            return jsonify({"error": "Agent not found"}), 404

        status, last_seen, lag_ms = agent
        issue_count = active_issues[0] or 0
        issue_weight = active_issues[1] or 0

        score = 100
        # Deduct for offline
        if status not in ('ONLINE', 'PENDING'):
            score -= 50
        # Deduct for data lag
        if lag_ms and lag_ms > 5000:
            score -= min(20, int(lag_ms / 1000))
        # Deduct for active issues (weighted by severity)
        score -= min(40, issue_weight * 5)
        score = max(0, score)

        grade = "A" if score >= 90 else ("B" if score >= 70 else ("C" if score >= 50 else "D"))
        return jsonify({
            "hostname": hostname,
            "score": score,
            "grade": grade,
            "status": status,
            "active_issues": None if scope_policy.without("incidents.read") else issue_count,
            "lag_ms": lag_ms or 0,
        })

    from .actions import _valid_host as _host_ok

    # ── 269: Scheduled agent actions ────────────────────────────────────────

    @bp.route('/api/agents/<hostname>/scheduled_actions', methods=['GET'])
    @requires_auth
    def api_agent_scheduled_actions(hostname):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        if not _host_ok(hostname):
            return jsonify({"error": "Bad hostname"}), 400
        with state.db_lock:
            conn = state._get_conn()
            try:
                rows = conn.execute(
                    "SELECT created_at, command, status, mode, risk_score FROM actions "
                    "WHERE node=? AND status IN ('pending','reviewing','dry_run_completed') "
                    "ORDER BY created_at DESC LIMIT 50",
                    (hostname,)
                ).fetchall()
            finally:
                conn.close()
        return jsonify({"actions": [
            {"created_at": r[0], "command": r[1], "status": r[2], "mode": r[3], "risk_score": r[4]}
            for r in rows
        ]})

    # ── 328: SSH known_hosts management ─────────────────────────────────────

    _KNOWN_HOSTS = os.path.expanduser('~/.ssh/known_hosts')

    def _kh_matches(hostname, line):
        """A known_hosts line belongs to the host — exact match in the comma-separated host field."""
        line = line.strip()
        if not line or line.startswith('#'):
            return False
        return hostname in line.split()[0].split(',')

    @bp.route('/api/agents/<hostname>/ssh_keys', methods=['GET'])
    @requires_auth
    def api_agent_ssh_keys(hostname):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        if not _host_ok(hostname):
            return jsonify({"error": "Bad hostname"}), 400
        keys = []
        try:
            with open(_KNOWN_HOSTS, 'r', encoding='utf-8', errors='replace') as f:
                for line in f:
                    if _kh_matches(hostname, line):
                        keys.append(line.strip())
        except FileNotFoundError:
            pass
        except Exception as e:
            return api_failure(e)
        return jsonify({"keys": keys})

    @bp.route('/api/agents/<hostname>/ssh_keys/rescan', methods=['POST'])
    @requires_auth
    def api_agent_ssh_keys_rescan(hostname):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        if not _host_ok(hostname):
            return jsonify({"error": "Bad hostname"}), 400
        import subprocess as _sp
        try:
            res = _sp.run(['ssh-keyscan', '-T', '5', hostname],
                          capture_output=True, text=True, timeout=15)
            new_keys = [l for l in res.stdout.splitlines() if l.strip() and not l.startswith('#')]
            if not new_keys:
                return jsonify({"status": "error", "message": "ssh-keyscan returned nothing"}), 502
            # Remove the host's old records and add new ones
            existing = []
            try:
                with open(_KNOWN_HOSTS, 'r', encoding='utf-8', errors='replace') as f:
                    existing = [l.rstrip('\n') for l in f]
            except FileNotFoundError:
                pass
            kept = [l for l in existing if not _kh_matches(hostname, l)]
            os.makedirs(os.path.dirname(_KNOWN_HOSTS), exist_ok=True)
            with open(_KNOWN_HOSTS, 'w', encoding='utf-8') as f:
                f.write('\n'.join(kept + new_keys) + '\n')
            service.log_event("ssh_keys_rescan", f"known_hosts rescan: {hostname} ({len(new_keys)} keys)", user=actor())
            return jsonify({"status": "ok", "keys": len(new_keys)})
        except Exception as e:
            return api_failure(e, "message", status="error")

    @bp.route('/api/agents/<hostname>/ssh_keys', methods=['DELETE'])
    @requires_auth
    def api_agent_ssh_keys_delete(hostname):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        if not _host_ok(hostname):
            return jsonify({"error": "Bad hostname"}), 400
        try:
            with open(_KNOWN_HOSTS, 'r', encoding='utf-8', errors='replace') as f:
                lines = [l.rstrip('\n') for l in f]
        except FileNotFoundError:
            return jsonify({"status": "ok", "removed": 0})
        kept = [l for l in lines if not _kh_matches(hostname, l)]
        removed = len(lines) - len(kept)
        with open(_KNOWN_HOSTS, 'w', encoding='utf-8') as f:
            f.write('\n'.join(kept) + ('\n' if kept else ''))
        service.log_event("ssh_keys_delete", f"known_hosts delete: {hostname} ({removed} keys)", user=actor())
        return jsonify({"status": "ok", "removed": removed})

    # ── HW metrics on demand via SSH ────────────────────────────────────────

    _HW_COMMANDS = {
        'net':   "ip -brief addr 2>/dev/null | head -20; echo '---'; ss -s 2>/dev/null | head -5",
        'gpu':   "nvidia-smi --query-gpu=name,temperature.gpu,utilization.gpu,memory.used,memory.total --format=csv,noheader 2>/dev/null || vcgencmd measure_temp 2>/dev/null || echo NOT_FOUND",
        'smart': "for d in /dev/sd? /dev/nvme?n1; do [ -e \"$d\" ] && echo \"== $d ==\" && smartctl -H \"$d\" 2>/dev/null | grep -E 'result|Status'; done 2>/dev/null || echo NOT_FOUND",
        'ups':   "upsc ups 2>/dev/null | grep -E 'battery.charge|ups.load|ups.status|input.voltage' || apcaccess 2>/dev/null | grep -E 'STATUS|BCHARGE|LOADPCT|TIMELEFT' || echo NOT_FOUND",
    }

    @bp.route('/api/agents/<hostname>/hw_metrics', methods=['POST'])
    @requires_auth
    def api_agent_hw_metrics(hostname):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        if not _host_ok(hostname):
            return jsonify({"error": "Bad hostname"}), 400
        mtype = (request.get_json(silent=True) or {}).get('type', '')
        cmd = _HW_COMMANDS.get(mtype)
        if not cmd:
            return jsonify({"error": f"Unknown type '{mtype}'"}), 400
        try:
            ok, out = actions.run_ssh_command_real(hostname, cmd, timeout=20, internal=True)
            if not ok:
                return jsonify({"error": out or "SSH failed"}), 502
            out = (out or '').replace('STDOUT: ', '', 1)
            lines = [l for l in out.splitlines() if l.strip()][:40]
            return jsonify({"lines": lines})
        except Exception as e:
            return api_failure(e)

    # ── 171: CVE / security-updates scan via SSH ────────────────────────────

    @bp.route('/api/agents/<hostname>/cve_scan', methods=['POST'])
    @requires_auth
    def api_agent_cve_scan(hostname):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        if not _host_ok(hostname):
            return jsonify({"error": "Bad hostname"}), 400
        cmd = ("apt list --upgradable 2>/dev/null | grep -i security || "
               "dnf updateinfo list security 2>/dev/null | head -30 || echo NONE")
        try:
            ok, out = actions.run_ssh_command_real(hostname, cmd, timeout=45, internal=True)
            if not ok:
                return jsonify({"error": out or "SSH selhalo"}), 502
            out = (out or '').replace('STDOUT: ', '', 1)
        except Exception as e:
            return api_failure(e)
        findings = []
        for line in (out or '').splitlines():
            line = line.strip()
            if not line or line == 'NONE' or line.startswith('Listing'):
                continue
            if '/' in line:  # apt format: pkg/suite version …
                pkg, _, rest = line.partition('/')
                findings.append({"package": pkg.strip(), "info": rest.strip()[:120]})
            else:            # dnf format: ADV-ID severity pkg
                parts = line.split()
                if len(parts) >= 3:
                    findings.append({"package": parts[-1], "info": ' '.join(parts[:-1])[:120]})
        service.log_event("cve_scan", f"CVE scan {hostname}: {len(findings)} findings", user=actor())
        return jsonify({"findings": findings[:100],
                        "message": "Žádné bezpečnostní aktualizace." if not findings else ""})

    return bp
