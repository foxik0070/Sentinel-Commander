"""Issue lifecycle: stale/aged resolution, security log, archive, resolve, delete, snooze, acknowledge, assign, merge, severity.

Part of the state_issues split; everything is re-exported from sentinel.state_issues."""
import hashlib
import threading
import sqlite3
import json
import math
import re
import os
import time
from datetime import datetime, timezone, timedelta
from . import config, utils
from .state_base import logger, db_lock, _get_conn, prefix_range
from .state_issues_comments import (
    get_issue_comments,
)


# Findings of these kinds are closed only by a person: no clock and no agent report closes them. Brute-force bans made
# by an agent say "something was blocked", never "it is over". (The severity column is empty for most rows, so the
# kind is recognised by the key alone.)
HUMAN_ONLY_SUFFIXES = ("|agent_security_auth_ban", "|agent_security_file_change", "|agent_decoy_read", "|agent_decoy_read|containers",
                       "|sentinel_alert_decoy", "|proxy_late_critical")

# Findings about something that already happened. The agent keeps sending them for a while, so without a memory a
# finding a person has closed was back with the next report. Other findings describe a state that lasts, and those
# are meant to come back.
EVENT_SUFFIXES = ("|agent_security_auth_ban", "|agent_security_file_change", "|agent_self_restart")
# These mix events with states that last: only an event the agent names (event_ids) is remembered, never the text.
NAMED_EVENT_SUFFIXES = ("|agent_security_suspicious_activity", "|agent_security_priv_groups", "|agent_self_config",
                        # a change of the network configuration, repeated for a day (agent 2026.12.129)
                        "|agent_netconfig_firewall", "|agent_netconfig_routes", "|agent_netconfig_dns",
                        # something that happened, repeated for a day: OOM kills, a new address, an mDNS conflict, an unread state file
                        "|agent_kernel_oom_monitor", "|agent_network_ip_monitor", "|agent_network_mdns_monitor",
                        "|agent_state_file", "|agent_network_port_owner")
CLOSED_EVENTS_DAYS = 90
# An agent older than 2026.12.097 names no events and its ban report carries no time: the same text means the same ban
# only for as long as that agent keeps one ban (24 h). A later one is a new ban.
UNDATED_HOURS = {"|agent_security_auth_ban": 24}

def _human_close(reason, resolved_by):
    return reason == 'deleted' or str(reason).startswith('manual') or resolved_by not in ('', 'system')

def _message_ident(message):
    return 'msg:' + hashlib.sha256(str(message or '').encode('utf-8', 'replace')).hexdigest()

def _event_idents(event_ids):
    if not isinstance(event_ids, list):
        return []
    return [str(i)[:200] for i in event_ids[:500] if isinstance(i, str) and i]

def remember_closed_event(conn, key):
    """A person closes `key`: note what it was about (the caller commits)."""
    if not str(key).endswith(EVENT_SUFFIXES + NAMED_EVENT_SUFFIXES):
        return
    row = conn.execute("SELECT last_line, details FROM problems WHERE key=?", (key,)).fetchone()
    if not row:
        return
    try:
        stored = json.loads(row[1] or '{}')
        # every target shown in the finding is closed with it, not only the one whose details it carries
        sent = [stored.get('details'), *(stored.get('targets') or {}).values()]
        ids = list(dict.fromkeys(i for s in sent for i in _event_idents((s or {}).get('event_ids'))))
    except (ValueError, AttributeError):
        ids = []
    now = datetime.now(timezone.utc)
    for ident in ids + ([_message_ident(row[0])] if str(key).endswith(EVENT_SUFFIXES) else []):
        conn.execute("INSERT OR REPLACE INTO closed_events (key, ident, closed_at) VALUES (?,?,?)",
                     (key, ident, now.isoformat()))
    conn.execute("DELETE FROM closed_events WHERE closed_at < ?",
                 ((now - timedelta(days=CLOSED_EVENTS_DAYS)).isoformat(),))

def event_closed(key, message, event_ids=None):
    """True when a person has already closed everything this report is about. An agent that names its events
    (event_ids) is judged by them; an older one by the unchanged text."""
    named = _event_idents(event_ids)
    if not str(key).endswith(EVENT_SUFFIXES + (NAMED_EVENT_SUFFIXES if named else ())):
        return False
    idents = named or [_message_ident(message)]
    hours = None if named else next((h for s, h in UNDATED_HOURS.items() if str(key).endswith(s)), None)
    since = "" if hours is None else (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    try:
        conn = _get_conn()
        try:
            known = {r[0] for r in conn.execute("SELECT ident FROM closed_events WHERE key=? AND closed_at >= ?",
                                                (key, since))}
        finally:
            conn.close()
    except Exception as e:
        logger.warning(f"event_closed({key}): {e}")
        return False                              # better a repeated finding than a lost one
    return all(i in known for i in idents)

# A change of watched files arrives under the plugin every suspicious activity shares: the next "ok" of any of its
# targets would close it, and the next finding would overwrite it. It gets a key of its own that only a person closes,
# and further changes are added to the open one.
FILE_CHANGE_PLUGIN = "agent_security_file_change"
# What the open finding keeps: the first changes, then those of system files, then the newest ones. Anyone can change
# files of their own account over and over; that must not push the earlier evidence out.
_FILE_CHANGE_FIRST = 10
_FILE_CHANGE_SYSTEM = 30
_FILE_CHANGE_NEWEST = 20
_MESSAGE_HALF = 2000
# Only root writes these. Crontabs of other accounts live in /var/spool/cron, so of those only root's counts.
_SYSTEM_PATHS = ("/etc/", "/root/", "/usr/", "/boot/", "/lib/", "/opt/")
_ROOT_CRONTABS = ("/var/spool/cron/root", "/var/spool/cron/crontabs/root")

# An ordinary account rewrites these itself (passwd, chsh, chfn): a mere "changed" there is not a write of root
_ACCOUNT_FILES = re.compile(r"/etc/(passwd|shadow|gshadow)-?")
_FILE_CHANGE_ROOT_KEYS = 10                # the first and the last so many of root's keys are always kept

def is_system_change(z):
    path = str(z.get("path") or "")
    if _ACCOUNT_FILES.fullmatch(path):
        # accounts added or removed, root's own line, or a UID that became 0
        return bool(z.get("added") or z.get("removed")) or any(
            str(c).split(" ")[0] == "root" or "-> 0:" in str(c) for c in z.get("changed") or [])
    return path.startswith(_SYSTEM_PATHS) or path in _ROOT_CRONTABS

def is_root_key_change(z):
    """A key of root added or its options changed (or unknown what changed): always announced, always kept."""
    return (str(z.get("path") or "").startswith("/root/.ssh/authorized_keys") and not z.get("order")
            and bool(z.get("added") or z.get("changed") or z.get("details", 1) is None))

def _kept_files(files):
    """(kept changes in their order, number dropped)"""
    keep = set(range(min(len(files), _FILE_CHANGE_FIRST)))
    system = [i for i in range(len(files)) if i not in keep and is_system_change(files[i]) and not files[i].get("order")]
    keep.update(system[:_FILE_CHANGE_SYSTEM])
    root_keys = [i for i in range(len(files)) if is_root_key_change(files[i])]
    keep.update(root_keys[:_FILE_CHANGE_ROOT_KEYS] + root_keys[-_FILE_CHANGE_ROOT_KEYS:])
    keep.update([i for i in range(len(files)) if i not in keep][-_FILE_CHANGE_NEWEST:])
    return [files[i] for i in sorted(keep)], len(files) - len(keep)

def file_change_events(events):
    """Renames the file change reports of an agent's list in place (any agent version)."""
    for event in events if isinstance(events, list) else []:
        if not isinstance(event, dict) or event.get("code") != "file_changed":
            continue
        if str(event.get("plugin", "")).lower() != "agent_security_suspicious_activity":
            continue
        event["plugin"] = FILE_CHANGE_PLUGIN
        if not _event_idents(event.get("event_ids")):          # an older agent: the report's text names it
            event["event_ids"] = [_message_ident(event.get("message", ""))]

def merge_file_change(key, event):
    """Adds what the open finding `key` already holds to the new report (changes `event`). Returns the changes the
    open finding did not have yet - worth telling again; [] also when there is no open finding."""
    conn = _get_conn()
    try:
        row = conn.execute("SELECT details FROM problems WHERE key=?", (key,)).fetchone()
    finally:
        conn.close()
    if not row:
        return []
    try:
        old = json.loads(row[0] or '{}').get('details') or {}
        old_files = [z for z in (old.get('params') or {}).get('files') or [] if isinstance(z, dict)]
        dropped = int((old.get('params') or {}).get('dropped') or 0)
        sent = event.get('params')
        new_files = [z for z in (sent.get('files') if isinstance(sent, dict) else None) or [] if isinstance(z, dict)]
    except (ValueError, AttributeError, TypeError):
        return []
    added = [z for z in new_files if z not in old_files]
    files, dropped_now = _kept_files(old_files + added)
    dropped += dropped_now
    before = str(old.get('message') or '')
    message = str(event.get('message') or '')
    if before:
        joined = before + (" | " + message if added else "")
        if len(joined) > 2 * _MESSAGE_HALF:       # the beginning stays: it is the first evidence
            joined = joined[:_MESSAGE_HALF] + " … " + joined[3 - _MESSAGE_HALF:]
        message = joined
    event['message'] = message
    event['params'] = {'files': files, 'dropped': dropped} if dropped else {'files': files}
    event['event_ids'] = (_event_idents(old.get('event_ids')) +
                          [i for i in _event_idents(event.get('event_ids'))
                           if i not in _event_idents(old.get('event_ids'))])[-500:]
    # A later reorder does not talk an open warning down
    if str(old.get('status', '')).upper() in ('WARNING', 'CRITICAL') and str(event.get('status', '')).upper() == 'INFO':
        event['status'] = old['status']
        event.pop('severity', None)
    elif str(old.get('status', '')).upper() == 'INFO' and str(event.get('status', '')).upper() == 'WARNING':
        event.setdefault('severity', 'medium')      # the reorder's "low" must not stay on a warning
    return added

# ── Targets of one agent finding ─────────────────────────────────────────────
# A check has one finding per machine, but it may watch several things (disks, services, signs of an attack). What is
# open for each of them is kept in the finding, so that the "ok" of one does not close the others and a new critical
# one is not lost in a finding that is already open, acknowledged or snoozed.
MAX_TARGETS = 50
_TARGET_TEXT = 4000
_SEVERITY_RANK = {'': 0, 'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
_MAX_WORDS = 300
# numbers, times, sizes, addresses: they change with every report and say nothing new
_NUMBER_WORD = re.compile(r"[\W\d]*\d[\d.:,/TZ+-]*[A-Za-z%]{0,3}\W*")

def _words(text):
    out = []
    for w in re.findall(r"[^\s,|;()\[\]'\"]+", str(text or '')[:20000]):
        if not _NUMBER_WORD.fullmatch(w):
            out.append(re.sub(r"\b\d+\b", "#", w)[:80])
    return list(dict.fromkeys(out))[-_MAX_WORDS:]

def _target_of(event):
    target = event.get('target') if isinstance(event, dict) else None
    return '' if target is None else str(target)[:200]

def _announced_severity(channel, data):
    from . import user_notify
    return user_notify.notify_severity(channel, data.get('severity'), data.get('status'), data.get('plugin_name'),
                                       data.get('last_line'))

def _targets_of(stored, channel):
    """{target: entry} of a stored finding; one stored by an older version holds only its last event."""
    targets = stored.get('targets')
    if isinstance(targets, dict):
        return {str(k): dict(v) for k, v in targets.items() if isinstance(v, dict)}
    event = stored.get('details') if isinstance(stored.get('details'), dict) else {}
    level = _announced_severity(channel, stored)
    return {_target_of(event): {'message': stored.get('last_line') or '', 'code': event.get('code'),
                                'event_ids': _event_idents(event.get('event_ids')),
                                'params': event.get('params'), 'status': stored.get('status') or '',
                                'severity': stored.get('severity') or '', 'level': level, 'peak': level}}

def _older_than(stamp, seconds):
    try:
        at = datetime.fromisoformat(str(stamp))
    except ValueError:
        return True
    at = at if at.tzinfo else at.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - at).total_seconds() > seconds

def _show_targets(data, targets):
    """Makes `data` (what is stored) show every target: the text of all, the details of the worst one."""
    data['targets'] = targets
    order = sorted(targets, key=lambda t: (bool(targets[t].get('cleared')), -_SEVERITY_RANK.get(targets[t].get('level'), 0)))
    top = targets[order[0]]
    event = data.get('details') if isinstance(data.get('details'), dict) else {}
    if _target_of(event) != order[0]:
        event = {'plugin': data.get('plugin_name'), 'target': order[0], 'status': top.get('status')}
    event = {k: v for k, v in event.items() if k not in ('code', 'params')}
    if len(order) == 1:
        event.update({k: top[k] for k in ('code', 'params') if top.get(k) is not None})
        if _target_of(data.get('details')) != order[0] or not data.get('last_line'):
            data['last_line'] = top.get('message') or ''
    else:
        event.update(code='targets', message=utils.cut_message(' | '.join(str(targets[t].get('message') or '') for t in order)),
                     params={'parts': [{k: targets[t].get(k) for k in ('message', 'code', 'params')} for t in order]})
        data['last_line'] = event['message']
    data['details'], data['status'] = event, top.get('status') or 'active'
    stated = max((str(z.get('severity') or '').lower() for z in targets.values()), key=lambda s: _SEVERITY_RANK.get(s, 0))
    if stated or 'severity' in data:
        data['severity'] = stated

def merge_target(key, stored, data, channel, cleared_at=None):
    """Adds what an open finding (`stored`, None = there is none) holds about other targets to the new report `data`
    (changed in place). True when the report is worth telling although the finding is open: a new critical target,
    a rise to critical, or a critical security finding that names something new or came back."""
    event = data.get('details') if isinstance(data.get('details'), dict) else {}
    name, level = _target_of(event), _announced_severity(channel, data)
    targets = _targets_of(stored, channel) if stored else {}
    before = targets.get(name)
    entry = {'message': utils.cut_message(str(data.get('last_line') or ''), _TARGET_TEXT), 'code': event.get('code'), 'params': event.get('params'),
             'status': data.get('status') or '', 'severity': data.get('severity') or '', 'level': level, 'peak': level}
    if _event_idents(event.get('event_ids')):
        entry['event_ids'] = _event_idents(event['event_ids'])
    news = False
    if level == 'critical' and str(channel).lower() in ('security', 'root'):
        known = (before.get('words') or _words(before.get('message'))) if before else []
        new = [w for w in _words(data.get('last_line')) if w not in known]
        entry['words'] = (known + new)[-_MAX_WORDS:]
        cleared = before and (before.get('cleared') or cleared_at)
        news = bool(before) and bool(new or (cleared and _older_than(cleared, 3600)))
    if before:
        news = news or (level == 'critical' and before.get('peak') != 'critical')
        if before.get('peak') == 'critical':
            entry['peak'] = 'critical'
    elif stored:
        if len(targets) >= MAX_TARGETS:
            lesser = [t for t, z in targets.items() if z.get('level') != 'critical'] if level == 'critical' else []
            if not lesser:                               # full: what is already open says enough
                data['details'] = stored.get('details') or {}
                _show_targets(data, targets)
                return False
            targets.pop(lesser[0])
        news = level == 'critical'
    targets[name] = entry
    _show_targets(data, targets)
    return bool(stored) and news and not str(key).endswith(EVENT_SUFFIXES)

def _store_targets(conn, key, stored, targets):
    _show_targets(stored, targets)
    conn.execute("UPDATE problems SET details=?, last_line=? WHERE key=?", (dump_details(stored), stored['last_line'], key))
    if stored.get('severity') and not (needs_human(key)):
        conn.execute("UPDATE problems SET severity=? WHERE key=?", (stored['severity'], key))

def _end_target(entry, channel):
    """A critical security target is evidence: it stays in the finding, marked, until a person closes it."""
    if str(channel).lower() == 'security' and entry.get('peak') == 'critical':
        return dict(entry, cleared=entry.get('cleared') or datetime.now(timezone.utc).isoformat())
    return None

def target_recovered(key, event, whole_report=True):
    """The machine says "ok" about one target of the finding `key`. True = others are still open, the finding stays.
    whole_report: the sender reports everything that is open, so an "ok" of a target the finding does not hold may be
    ignored (the finding ends with the report that no longer names it); otherwise it closes the finding as before."""
    if event.get('target') is None:
        return False
    with db_lock:
        conn = _get_conn()
        try:
            row = conn.execute("SELECT details, channel_type FROM problems WHERE key=?", (key,)).fetchone()
            if not row:
                return False
            stored = json.loads(row[0] or '{}')
            targets, name = _targets_of(stored, row[1]), _target_of(event)
            if name not in targets:
                return whole_report and '' not in targets
            others = any(t != name and not z.get('cleared') for t, z in targets.items())
            ended = _end_target(targets[name], row[1])
            if ended:
                targets[name] = ended
            else:
                targets.pop(name)
            if targets:
                _store_targets(conn, key, stored, targets)
                conn.commit()
            return others
        except (ValueError, AttributeError, TypeError) as e:
            logger.error(f"target_recovered({key}): {e}")
            return False
        finally:
            conn.close()

def drop_unreported_targets(reported):
    """`reported` = {key: set of targets} of a report that names everything open on the machine. A target missing from
    AUTO_RESOLVE_MISSING_COUNT reports in a row has ended, also when the finding goes on because of another one."""
    limit = int(getattr(config, 'AUTO_RESOLVE_MISSING_COUNT', 3))
    with db_lock:
        conn = _get_conn()
        try:
            for key, names in reported.items():
                row = conn.execute("SELECT details, channel_type FROM problems WHERE key=?", (key,)).fetchone()
                stored = json.loads(row[0] or '{}') if row else {}
                if not isinstance(stored.get('targets'), dict) or not set(stored['targets']) - names:
                    continue
                targets, changed = _targets_of(stored, row[1]), False
                for name in [t for t in targets if t not in names and not targets[t].get('cleared')]:
                    changed = True
                    targets[name]['missing'] = int(targets[name].get('missing') or 0) + 1
                    if targets[name]['missing'] >= limit:
                        ended = _end_target(targets[name], row[1])
                        if ended:
                            targets[name] = ended
                        elif len(targets) > 1:
                            targets.pop(name)
                if changed:
                    _store_targets(conn, key, stored, targets)
            conn.commit()
        except Exception as e:
            logger.error(f"drop_unreported_targets: {e}")
        finally:
            conn.close()

def _finite(value):
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, dict):
        return {k: _finite(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_finite(v) for v in value]
    return value

def dump_details(data):
    """JSON for the details column. NaN and Infinity are not JSON: an older SQLite refuses the whole query over them."""
    try:
        return utils.whole_json(json.dumps(data, allow_nan=False))
    except ValueError:
        return utils.whole_json(json.dumps(_finite(data)))

def is_human_only(key, severity=None):
    return str(key or '').endswith(HUMAN_ONLY_SUFFIXES)

def needs_human(key):
    """A finding the monitored machine must not be able to close itself, by saying "ok" or by going silent."""
    from .utils import channel_for_plugin
    if is_human_only(key):
        return True
    plugin = str(key or '').split('|')[-1]
    return channel_for_plugin(plugin) == 'security' and issue_severity(key) == 'critical'

# Sources that send a finding once, when it happens, and a message (if any) when it is over. Their silence says nothing.
ONCE_PREFIXES = ("GRAFANA|", "AM|", "INBOUND|", "ZABBIX|", "AEGIS|", "FIM_CHANGE|", "DNS_CHANGE|", "ROOT_LOGIN|",
                 "MANUAL|")

def clock_may_close(key):
    """May the finding be closed only because nobody has reported it for some time?"""
    return not (str(key or '').startswith(ONCE_PREFIXES) or needs_human(key))

def silent_hosts(conn):
    """Agents that are not reporting right now. The clock must not close their offline finding - the
    recovery notice is sent from it."""
    return {r[0] for r in conn.execute(
        "SELECT hostname FROM agents WHERE status != 'ONLINE' AND COALESCE(ignore_offline, 0) = 0 "
        "AND COALESCE(approved, 1) != 0")}


def of_silent_agent(key, hosts):
    parts = str(key or '').split('|')
    return len(parts) == 3 and parts[0] == 'AGENT' and parts[1] in hosts and parts[2] == 'agent_offline'


def silent_plugins(conn):
    """Detectors with an open finding that their input stopped: their silence says nothing about their findings."""
    from .plugin_manager import STALE_INPUT_KEY
    return {r[0].split('|')[2] for r in conn.execute(
        "SELECT key FROM problems WHERE key >= ? AND key < ?", prefix_range(STALE_INPUT_KEY + '|'))}


def resolve_stale_problems(ttl_hours: int = 0) -> int:
    """Auto-resolve stale issues per the per-severity TTL from config.STALE_TTL_BY_SEVERITY.

    ttl_hours > 0 overrides the config and uses a uniform TTL (backward compatibility).
    Includes status active/validating; acknowledged has TTL × STALE_ACK_MULTIPLIER.
    TTL 0 for a severity = never resolve. Archives with resolve_reason='stale_auto'.
    """
    ttl_map = getattr(config, 'STALE_TTL_BY_SEVERITY', {}) or {}
    default_ttl = float(ttl_map.get('default', 24))
    if ttl_hours > 0:
        ttl_map = {}
        default_ttl = float(ttl_hours)
    ack_mult = max(1.0, float(getattr(config, 'STALE_ACK_MULTIPLIER', 2.0)))
    now = datetime.now(timezone.utc)
    total = 0
    with db_lock:
        try:
            conn = _get_conn()
            rows = conn.execute(
                "SELECT key, severity, status, last_seen, plugin_name FROM problems "
                "WHERE status IN ('active', 'validating', 'acknowledged')"
            ).fetchall()
            silent = silent_hosts(conn)
            no_input = silent_plugins(conn)
            for key, severity, status, last_seen, plugin in rows:
                if plugin in no_input:
                    continue
                if not clock_may_close(key):
                    continue  # a person or its source closes it, the clock never does
                if of_silent_agent(key, silent):
                    continue
                ttl = float(ttl_map.get((severity or '').lower(), default_ttl))
                if ttl <= 0:
                    continue  # this severity never expires
                if status == 'acknowledged':
                    ttl *= ack_mult
                try:
                    seen_dt = datetime.fromisoformat(last_seen)
                    if seen_dt.tzinfo is None:
                        seen_dt = seen_dt.replace(tzinfo=timezone.utc)
                except (TypeError, ValueError):
                    continue
                if (now - seen_dt) > timedelta(hours=ttl):
                    _archive_problem(conn, key, reason='stale_auto')
                    conn.execute(
                        "UPDATE actions SET status='resolved_auto' WHERE problem_key=? AND status='pending'",
                        (key,)
                    )
                    conn.execute("DELETE FROM problems WHERE key=?", (key,))
                    total += 1
            conn.commit()
            conn.close()
            if total:
                logger.info(f"resolve_stale_problems: resolved {total} stale issues (per-severity TTL)")
            return total
        except Exception as e:
            logger.error(f"resolve_stale_problems failed: {e}")
            return 0

def reconcile_detector_issues(prefixes, reported_keys, host: str | None = None,
                              threshold: int | None = None) -> list:
    """Reconciliation for internal detectors — counterpart of reconcile_agent_issues.

    Intended EXCLUSIVELY for detectors that see the whole current state in one run
    (ha_detector gets the complete list of entities, capacity_detector a full sweep
    per server). For log-event detectors it is unusable: there "the key was not
    reported" only means "no new line arrived", not "the problem passed", and
    reconciliation would close live issues.

    A key missing from `reported_keys` gets missing_count+1; on reaching
    AUTO_RESOLVE_MISSING_COUNT it is archived (resolve_reason='detector_state_ok').
    The threshold dampens occasional incomplete batches (log rotation in the middle of a sweep).

    Returns the list of closed keys.
    """
    if isinstance(prefixes, str):
        prefixes = [prefixes]
    prefixes = [str(p).strip() for p in (prefixes or []) if str(p).strip()]
    if not prefixes:
        return []
    reported = set(reported_keys or ())
    limit = int(threshold if threshold is not None
                else getattr(config, 'AUTO_RESOLVE_MISSING_COUNT', 3))
    resolved = []
    try:
        with db_lock:
            conn = _get_conn()
            try:
                clauses, params = [], []
                for p in prefixes:
                    clauses.append("(key >= ? AND key < ?)")
                    params.extend(prefix_range(f"{p}|"))
                sql = ("SELECT key, missing_count FROM problems "
                       f"WHERE status = 'active' AND ({' OR '.join(clauses)})")
                if host:
                    sql += " AND host = ?"
                    params.append(host)
                rows = conn.execute(sql, params).fetchall()
                for row_key, m_count in rows:
                    if row_key in reported:
                        if (m_count or 0) > 0:
                            conn.execute("UPDATE problems SET missing_count=0 WHERE key=?", (row_key,))
                        continue
                    new_count = (m_count or 0) + 1
                    if new_count >= limit:
                        _archive_problem(conn, row_key, reason='detector_state_ok')
                        conn.execute(
                            "UPDATE actions SET status='resolved_auto' WHERE problem_key=? AND status='pending'",
                            (row_key,)
                        )
                        conn.execute("DELETE FROM problems WHERE key=?", (row_key,))
                        resolved.append(row_key)
                        logger.info(f"Auto-resolved (detector state, missing {new_count}x): {row_key}")
                    else:
                        conn.execute("UPDATE problems SET missing_count=? WHERE key=?",
                                     (new_count, row_key))
                conn.commit()
            finally:
                conn.close()
    except Exception as e:
        logger.error(f"reconcile_detector_issues error: {e}")
    return resolved

def resolve_aged_event_issues(max_age_hours: int | None = None,
                              prefixes: list | None = None) -> int:
    """Archives event-type issues that exceeded the age cap (by first_seen).

    An event type (SYS_ERR, OOM_KILL, KERNEL_PANIC) is an aggregate of log events per
    type+host pair — one row that keeps the original first_seen and whose last_seen
    is refreshed by every further event on that host. resolve_stale_problems() therefore
    never touches it and the issue looks like an incident open for months, even though
    the original cause passed long ago.

    This is solved by a cap based on first_seen: once exceeded, the issue is archived
    (resolve_reason='event_max_age'). If anomalies continue, the detector creates
    a fresh issue with the correct first_seen on its next run.

    Returns the number archived.
    """
    # None = take from config; an explicit 0 means "off" and must not fall back to the default
    max_age = int(max_age_hours if max_age_hours is not None
                  else getattr(config, 'EVENT_ISSUE_MAX_AGE_HOURS', 48))
    if max_age <= 0:
        return 0
    pfx = prefixes if prefixes is not None else getattr(config, 'EVENT_ISSUE_PREFIXES', [])
    pfx = [str(p).strip().upper() for p in (pfx or []) if str(p).strip()]
    if not pfx:
        return 0

    cutoff = datetime.now(timezone.utc) - timedelta(hours=max_age)
    total = 0
    with db_lock:
        try:
            conn = _get_conn()
            rows = conn.execute(
                "SELECT key, first_seen FROM problems WHERE status IN ('active', 'validating')"
            ).fetchall()
            for key, first_seen in rows:
                if not any(key.startswith(p + '|') for p in pfx):
                    continue
                try:
                    fs = datetime.fromisoformat(first_seen)
                    if fs.tzinfo is None:
                        fs = fs.replace(tzinfo=timezone.utc)
                except (TypeError, ValueError):
                    continue
                if fs >= cutoff:
                    continue
                _archive_problem(conn, key, reason='event_max_age')
                conn.execute(
                    "UPDATE actions SET status='resolved_auto' WHERE problem_key=? AND status='pending'",
                    (key,)
                )
                conn.execute("DELETE FROM problems WHERE key=?", (key,))
                total += 1
            conn.commit()
            conn.close()
            if total:
                logger.info(f"resolve_aged_event_issues: archived {total} event issues older than {max_age}h")
            return total
        except Exception as e:
            logger.error(f"resolve_aged_event_issues failed: {e}")
            return 0

# ── Permanent history of the security channel ───────────────────────────────
# issue_history is in the same database, is pruned after 90 days (prune_issue_history)
# and _archive_problem only logs errors at debug — the record is deleted either
# way. Security events therefore ALSO go to a file that is append-only,
# survives VACUUM, pruning and deletion of the issue from the UI, and is rotated by logrotate.

_SECURITY_LOG_LOCK = threading.Lock()

# The last written repeat per key: {key: (text, time)}. Kept in memory,
# so a restart means at most one extra write per key.
_SECURITY_REPEAT_LAST = {}

_SECURITY_REPEAT_INTERVAL = 3600

def _repeat_throttled(key, message):
    """True when the repeat should NOT be written.

    Every source cycle confirms an ongoing finding again. Without throttling, the
    permanent history was 99.7 % the same line — the useful records (creation,
    going quiet, closing) drowned in it and the file grew by thousands of lines a day.
    Therefore only a text change, or one confirmation per hour, is written: proof
    that the finding persisted remains.
    """
    now = time.time()
    last = _SECURITY_REPEAT_LAST.get(key)
    if last and last[0] == message and 0 <= now - last[1] < _SECURITY_REPEAT_INTERVAL:
        return True
    _SECURITY_REPEAT_LAST[key] = (message, now)
    return False

def _security_log_path() -> str:
    return getattr(config, 'SECURITY_LOG_FILE', '/var/log/sentinel-commander/security.log')

def log_security_event(key: str, event: str, host: str = '', message: str = '',
                       channel: str = '', actor: str = '', extra: dict = None) -> bool:
    """Writes one security event to the permanent history.

    `event` is what happened: new, repeat, cleared, acknowledged, resolved,
    ignored, deleted. Returns False when the write failed — the caller must not
    depend on it, but the failure is logged as a warning (not debug), so that a silent
    outage of the history is noticed.
    """
    if event == 'repeat' and _repeat_throttled(key, message or ''):
        return True
    record = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "event": event,
        "key": key,
        "host": host,
        "channel": channel,
        "message": (message or '')[:2000],
    }
    if actor:
        record["actor"] = actor
    if extra:
        record.update(extra)
    path = _security_log_path()
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        line = json.dumps(record, ensure_ascii=False)
        with _SECURITY_LOG_LOCK:
            with open(path, 'a', encoding='utf-8') as f:
                f.write(line + "\n")
        return True
    except Exception as e:
        logger.warning(f"Cannot write security history to {path}: {e}")
        return False

def issue_severity(key: str) -> str:
    """The severity column of the active issue, lower case; '' when there is none. It decides who may close the finding;
    the severity people see is get_problem(key)['severity']."""
    try:
        conn = _get_conn()
        try:
            r = conn.execute("SELECT severity FROM problems WHERE key=?", (key,)).fetchone()
        finally:
            conn.close()
        return (r[0] or '').lower() if r else ''
    except Exception:
        return ''

def resolved_security_long_enough(key: str, min_minutes: int = 10) -> bool:
    """The last resolution of the key in issue_history: was it the security channel
    and did it last at least min_minutes? (for the summary of automatically resolved ones)."""
    try:
        conn = _get_conn()
        try:
            r = conn.execute("SELECT channel_type, first_seen, resolved_at FROM issue_history "
                             "WHERE key=? ORDER BY id DESC LIMIT 1", (key,)).fetchone()
        finally:
            conn.close()
    except Exception:
        return False
    if not r or (r[0] or '').lower() != 'security':
        return False
    try:
        start = datetime.fromisoformat(str(r[1]).replace('Z', '+00:00'))
        end = datetime.fromisoformat(str(r[2]).replace('Z', '+00:00'))
        if start.tzinfo is None: start = start.replace(tzinfo=timezone.utc)
        if end.tzinfo is None: end = end.replace(tzinfo=timezone.utc)
        return (end - start).total_seconds() >= min_minutes * 60
    except Exception:
        return True   # without a time, better to report

def resolve_cleared_noncritical() -> list:
    """Security findings that have already passed (cleared_at) and are not critical
    are resolved. Critical ones and the kinds only a person may close (HUMAN_ONLY_SUFFIXES) stay.
    Returns [(key, host)] of the resolved ones."""
    try:
        conn = _get_conn()
        try:
            rows = conn.execute(
                "SELECT key, host FROM problems WHERE cleared_at IS NOT NULL AND cleared_at != '' "
                "AND lower(channel_type)='security' AND lower(coalesce(severity,'')) != 'critical'"
            ).fetchall()
        finally:
            conn.close()
    except Exception as e:
        logger.error(f"resolve_cleared_noncritical: {e}")
        return []
    out = []
    for key, host in rows:
        if is_human_only(key):
            continue
        if mark_resolved(key, reason='auto_noncritical_cleared') is not False:
            out.append((key, host))
    return out

def mark_security_cleared(key: str, message: str = '') -> bool:
    """The source stopped reporting the finding, but the issue stays active.

    Security channels are not closed automatically: "the attack stopped" is not
    "there was no attack". Only the time it stopped being visible is recorded; the record
    disappears only when a human confirms or resolves it.
    """
    now = datetime.now(timezone.utc).isoformat()
    with db_lock:
        conn = None
        try:
            conn = _get_conn()
            row = conn.execute(
                "SELECT host, channel_type, cleared_at FROM problems WHERE key=?",
                (key,)).fetchone()
            if not row:
                return False
            if row[2]:
                return True  # already marked, do not report again
            conn.execute("UPDATE problems SET cleared_at=? WHERE key=?", (now, key))
            conn.commit()
            host, channel = row[0], row[1]
        except Exception as e:
            logger.error(f"mark_security_cleared({key}): {e}")
            return False
        finally:
            if conn:
                conn.close()
    log_security_event(key, 'cleared', host=host or '', message=message,
                       channel=channel or '')
    return True

def _archive_problem(conn, key, reason: str = '', resolved_by: str = ''):
    """Copy problem to issue_history before deletion."""
    try:
        row = conn.execute(
            "SELECT channel_type, host, details, last_seen, first_seen, severity FROM problems WHERE key=?", (key,)
        ).fetchone()
        if not row: return
        ch, host, details_json, last_seen, first_seen, severity = row
        if _human_close(reason, resolved_by):
            remember_closed_event(conn, key)
        now = datetime.now(timezone.utc).isoformat()
        # A critical weak spot comes back: an account with an empty password must not be silenced by one tap.
        if _human_close(reason, resolved_by) and str(key).startswith('SECCENTER|') and severity != 'critical':
            conn.execute('INSERT OR REPLACE INTO hushed_findings (key, since) VALUES (?,?)', (key, now))
        det = json.loads(details_json) if details_json else {}
        conn.execute(
            "INSERT INTO issue_history (key, channel_type, host, plugin_name, last_line, first_seen, last_seen, resolved_at, resolve_reason, resolved_by) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (key, ch, host or det.get('host'), det.get('plugin_name'), det.get('last_line'), first_seen, last_seen, now, reason, resolved_by)
        )
        if (ch or '').lower() == 'security':
            # Every issue deletion goes through here, so one place is enough:
            # closing by a human, deletion and ignoring are written to the permanent history
            # regardless of which path they came by.
            log_security_event(key, 'resolved', host=host or det.get('host') or '',
                               message=det.get('last_line') or '', channel=ch or '',
                               actor=resolved_by, extra={"reason": reason})
    except Exception as e:
        logger.debug(f"_archive_problem: {e}")

def mark_resolved(key, reason: str = 'manual', resolved_by: str = ''):
    """Resolve and immediately delete the problem record (only active issues matter)."""
    _rag_learn_resolved(key)
    with db_lock:
        try:
            conn = _get_conn()
            c = conn.cursor()
            _archive_problem(conn, key, reason=reason, resolved_by=resolved_by)
            c.execute("UPDATE actions SET status='resolved_auto' WHERE problem_key=? AND status='pending'", (key,))
            c.execute("DELETE FROM problems WHERE key=?", (key,))
            conn.commit()
            conn.close()
            return True
        except: return False

def hushed_findings() -> set:
    with db_lock:
        conn = _get_conn()
        try:
            return {r[0] for r in conn.execute('SELECT key FROM hushed_findings')}
        finally:
            conn.close()

def unhush_findings(keys):
    with db_lock:
        conn = _get_conn()
        try:
            conn.executemany('DELETE FROM hushed_findings WHERE key=?', [(k,) for k in keys])
            conn.commit()
        finally:
            conn.close()

def resolve_problem(key, reason: str = 'auto_recovered', resolved_by: str = ''):
    """Alias for mark_resolved — used by heartbeat/SSL monitors via the state facade."""
    return mark_resolved(key, reason=reason, resolved_by=resolved_by)

def _rag_learn_resolved(key: str):
    """428: Resolved issue + its comments → RAG KB for future AI answers."""
    try:
        from . import config as _cfg
        if not getattr(_cfg, 'RAG_LEARN_RESOLVED', False):
            return
        # Comments first — without them there is nothing to learn; saves get_problem
        # on the frequent webhook resolve path (flapping alerts)
        comments = get_issue_comments(key)
        if not comments:
            return
        prob = get_problem(key)
        if not prob:
            return
        # what is learned goes into the answers for everybody
        if str(prob.get('channel_type') or '').lower() == 'root' or str(key).upper().startswith('ROOT'):
            return
        det = prob.get('details') or {}
        if isinstance(det, str):
            try: det = json.loads(det)
            except Exception: det = {}
        parts = [
            f"Vyřešený incident: {prob.get('plugin_name') or det.get('plugin_name', '?')} "
            f"na {prob.get('host') or det.get('host', '?')}",
            f"Zpráva: {(prob.get('last_line') or det.get('last_line') or '')[:300]}",
            "Řešení / poznámky: " + " | ".join(c.get('text', '')[:200] for c in comments[:5]),
        ]
        text = "\n".join(parts)

        def _learn():
            try:
                from . import rag
                rag.rag_system.add_learned_chunk(text, source="resolved_issue")
            except Exception as e2:
                logger.debug(f"_rag_learn_resolved thread: {e2}")
        # Embedding = HTTP call — must not block resolve
        threading.Thread(target=_learn, daemon=True, name="RAG-Learn").start()
    except Exception as e:
        logger.debug(f"_rag_learn_resolved: {e}")

def delete_problem(key, resolved_by: str = ''):
    with db_lock:
        try:
            conn = _get_conn()
            _archive_problem(conn, key, reason='deleted', resolved_by=resolved_by)
            conn.execute("DELETE FROM problems WHERE key=?", (key,))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"DB Error delete_problem: {e}")
            return False

# The columns of the problems table are authoritative. The details JSON is only a copy of the
# detector payload — its 'last_seen'/'status' overwrote the real state, so the issue
# hung in the UI with a foreign time and stale TTL and recheck were computed from it.
# The severity column holds only what a source stated or somebody set; the severity of the finding is worked out from it.
_AUTHORITATIVE_FIELDS = (
    'key', 'status', 'last_seen', 'first_seen', 'occurrence_count',
    'missing_count', 'channel_type', 'plugin_name', 'host', 'last_line',
    'severity', 'snoozed_until', 'acknowledged_by', 'acknowledged_at',
    'label_color', 'merged_into', 'assigned_to', 'depends_on',
)

def _merge_problem_row(row) -> dict:
    """Row from problems + details JSON → dict where the columns override details."""
    d = dict(row)
    raw = d.pop('details', None)
    details = {}
    if raw:
        try:
            loaded = json.loads(raw)
            if isinstance(loaded, dict):
                details = loaded
        except Exception:
            details = {}
    for k, v in details.items():
        if k in _AUTHORITATIVE_FIELDS and d.get(k) not in (None, ''):
            continue
        d[k] = v
    from . import user_notify
    d['cleared_at'] = dict(row).get('cleared_at') or ''  # the column alone: a machine must not say this in its details
    d['assigned_to'] = dict(row).get('assigned_to') or ''   # who a person gave it to; the column alone, as cleared_at
    d['escalated'] = dict(row).get('escalated') or ''      # the column alone, as cleared_at
    d['severity_person'] = dict(row).get('severity_person')    # None = no person has chosen one
    d['severity_set'] = row['severity'] or ''            # the column alone: how long a silent finding is kept
    d['severity'] = user_notify.finding_severity(d.get('channel_type'), row['severity'], details, d.get('plugin_name'), d.get('last_line'))
    return d

def get_problem(key):
    try:
        conn = _get_conn()
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute("SELECT * FROM problems WHERE key=?", (key,))
        row = c.fetchone()
        conn.close()
        if row:
            return _merge_problem_row(row)
        return None
    except: return None

def get_snoozed_count() -> int:
    from . import scope_policy
    try:
        with _get_conn() as conn:
            rows = conn.execute(
                "SELECT key, host, channel_type FROM problems WHERE status IN ('active', 'validating') "
                "AND julianday(snoozed_until) > julianday('now')"
            ).fetchall()
        return sum(1 for k, h, ch in rows if scope_policy.item_ok({"key": k, "host": h, "channel_type": ch}))
    except:
        return 0

def snooze_problem(key: str, hours: int, until: str = None):
    """Puts a finding off for `hours`, or back to an `until` it had before."""
    until = until or (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat()
    with db_lock:
        try:
            conn = _get_conn()
            found = conn.execute("UPDATE problems SET snoozed_until=? WHERE key=?", (until, key)).rowcount > 0
            conn.commit()
            conn.close()
            return found
        except Exception as e:
            logger.error(f"DB Error snooze_problem: {e}")
            return False

def unsnooze_problem(key: str):
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("UPDATE problems SET snoozed_until=NULL WHERE key=?", (key,))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"DB Error unsnooze_problem: {e}")
            return False

# ── Issue Assignee ─────────────────────────────────────────────────────────────

def assign_issue(key: str, username: str) -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            # ensure column exists (migration guard)
            cols = {r[1] for r in conn.execute("PRAGMA table_info(problems)").fetchall()}
            if 'assigned_to' not in cols:
                conn.execute("ALTER TABLE problems ADD COLUMN assigned_to TEXT DEFAULT NULL")
            conn.execute("UPDATE problems SET assigned_to=? WHERE key=?", (username or None, key))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"assign_issue: {e}")
            return False

# ── Issue Merge ────────────────────────────────────────────────────────────────

def merge_issues(primary_key: str, linked_key: str, actor: str) -> bool:
    """linked_key gets merged_into=primary_key and status='resolved'."""
    if primary_key == linked_key:
        return False
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute(
                "UPDATE problems SET merged_into=?, status='resolved', acknowledged_by=? WHERE key=?",
                (primary_key, actor, linked_key)
            )
            conn.commit()
            conn.close()
            logger.info(f"[merge] {linked_key} → {primary_key} by {actor}")
            return True
        except Exception as e:
            logger.error(f"merge_issues: {e}")
            return False

# ── Issue Acknowledge ──────────────────────────────────────────────────────────

def acknowledge_issue(key: str, actor: str) -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            now = datetime.now(timezone.utc).isoformat()
            conn.execute(
                "UPDATE problems SET status='acknowledged', acknowledged_by=?, acknowledged_at=? WHERE key=? AND status IN ('active','validating')",
                (actor, now, key)
            )
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"DB Error acknowledge_issue: {e}")
            return False

def unacknowledge_issue(key: str) -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute(
                "UPDATE problems SET status='active', acknowledged_by=NULL, acknowledged_at=NULL WHERE key=? AND status='acknowledged'",
                (key,)
            )
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"DB Error unacknowledge_issue: {e}")
            return False

# ── Issue Severity ─────────────────────────────────────────────────────────────

_VALID_SEVERITIES = {'low', 'medium', 'high', 'critical'}

def set_issue_escalated(key: str, severity: str) -> None:
    """Remembers what an escalation has announced about the finding."""
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("UPDATE problems SET escalated=? WHERE key=?", (severity, key))
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"DB Error set_issue_escalated: {e}")

def set_issue_severity(key: str, severity: str, person: bool = False) -> bool:
    if severity not in _VALID_SEVERITIES and severity != '':
        return False
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("UPDATE problems SET severity=? WHERE key=?", (severity or None, key))
            if person:              # an escalation must not bring back a step it has announced
                conn.execute("UPDATE problems SET severity_person=? WHERE key=?", (severity, key))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"DB Error set_issue_severity: {e}")
            return False
