"""Saving findings (save_problem) and auto-remediation of them.

Part of the state_issues split; everything is re-exported from sentinel.state_issues."""
import json
import sys
import time
from datetime import datetime, timezone
from . import config
from . import background
from . import utils
from .state_base import logger, db_lock, _get_conn, note_write_error
from .state_issues_ignore import (
    _agent_duplicate,
    _record_ignored_hit,
    ignored_got_worse,
    is_ignored,
)
from .state_issues_lifecycle import (
    _announced_severity,
    dump_details,
    get_problem,
    merge_target,
    resolve_problem,
    FILE_CHANGE_PLUGIN,
)
from .state_issues_comments import (
    add_issue_tag,
)
from .state_issues_actions import (
    has_auto_remediation_attempted,
    log_auto_remediation,
)


# New findings of one machine announced one by one within ten minutes. One that reports hundreds at once must not push
# the message about another machine out of the queue: the rest is said in one message.
NOTIFY_PER_HOST = 30
_NOTIFY_WINDOW = 600
_notify_turns = {}


def _notify_turn(host):
    """True = announce it, 'last' = say that there are too many, False = say nothing."""
    now = time.monotonic()
    since, n = _notify_turns.get(host, (now, 0))
    if now - since >= _NOTIFY_WINDOW:
        since, n = now, 0
    if len(_notify_turns) > 2000:
        _notify_turns.clear()
    _notify_turns[host] = (since, n + 1)
    return True if n < NOTIFY_PER_HOST else ('last' if n == NOTIFY_PER_HOST else False)


def _worth_telling(key, stored, data, channel, cleared_at):
    """True when a report about a finding that is already open brings something critical that was not announced.
    `data` gets the other targets of the finding (see merge_target)."""
    if (key.startswith('AGENT|') and isinstance(data.get('details'), dict)
            and data['plugin_name'] != FILE_CHANGE_PLUGIN):
        return merge_target(key, stored, data, channel, cleared_at)
    if not stored or _announced_severity(channel, data) != 'critical':
        return False
    # Only what the source itself states can rise: a detector that never states a severity says nothing about it.
    return bool(stored.get('severity')) and _announced_severity(channel, stored) != 'critical'


def _reopen(conn, key):
    """Something new and critical in a finding that was acknowledged, snoozed or merged: it is seen again."""
    conn.execute("UPDATE problems SET status='active', acknowledged_by=NULL, acknowledged_at=NULL, snoozed_until=NULL, "
                 "merged_into=NULL WHERE key=?", (key,))


def backdate_first_seen(key, observed_at):
    """A report the agent could not deliver at once names when it saw the event (`observed_at`, agent 2027.01.004):
    a new finding starts then. Notifications are not affected. Times of the last 15 minutes, older than a week or
    unreadable change nothing."""
    try:
        seen = datetime.fromisoformat(str(observed_at))
        age = (datetime.now(timezone.utc) - seen).total_seconds()
    except (TypeError, ValueError):                 # also a time without a zone
        return
    if not 900 <= age <= 7 * 86400:
        return
    at = seen.astimezone(timezone.utc).isoformat()
    with db_lock:
        conn = _get_conn()
        try:
            conn.execute("UPDATE problems SET first_seen=? WHERE key=? AND (first_seen IS NULL OR first_seen>?)", (at, key, at))
            conn.commit()
        finally:
            conn.close()


def save_problem(key, data, autonomous=False, seen_at=None):
    """`seen_at`: something that happened then and arrives only now: stored with that time, nobody is messaged."""
    key = utils.whole_text(key)
    # An ignored key is not saved at all — so it sends no notification and
    # does not appear in any list or count.
    if is_ignored(key) and not ignored_got_worse(key, str((data or {}).get('channel_type') or 'general').lower(), data or {}):
        _record_ignored_hit(key, (data or {}).get('last_line') or (data or {}).get('message') or '')
        return False

    # The detector name is derived BEFORE the duplicate check — built-in detectors
    # do not send it and _agent_duplicate never took effect without it.
    if 'plugin_name' not in data:
        # the module two frames up, without reading the sources of the whole stack as inspect.stack() does
        try:
            data['plugin_name'] = sys._getframe(2).f_globals['__name__'].split('.')[-1]
        except (ValueError, KeyError):
            data['plugin_name'] = "system"

    # The agent is the primary source — a duplicate collector finding is not created
    # and an already created one is resolved (two cards about the same restart/disk).
    if _agent_duplicate(key, data):
        if get_problem(key):
            resolve_problem(key, reason='agent_primary')
        return False

    if not data.get('last_line') or data.get('last_line').strip() == "":
        return False

    data['plugin_name'] = utils.whole_text(str(data['plugin_name'] or 'unknown'))
    if isinstance(data.get('host'), str):
        data['host'] = utils.whole_text(data['host'])
    # a NUL in the text would make the exports fail
    data['last_line'] = utils.cut_message(utils.whole_text(data['last_line'].replace('\x00', '')))
    plugin = data['plugin_name'].upper()
    channel = data.get('channel_type', 'general').upper()
    host = data.get('host', 'unknown')
    reported = data['last_line']                 # what this report says; the finding may hold more (merge_target)
    event = data.get('details') if isinstance(data.get('details'), dict) else {}

    from . import quiet_events
    if quiet_events.outage(plugin, event):       # each outage is a thing of its own: a quiet one does not hide the next
        event = {**event, "host": host, "event_ids": [reported]}
    quiet = quiet_events.is_quiet(plugin, event)

    is_new_issue = False 
    conn = None

    with db_lock:
        try:
            conn = _get_conn()
            now = seen_at or datetime.now(timezone.utc).isoformat()
            
            c = conn.cursor()
            c.execute("SELECT status, details, cleared_at, (SELECT 1 FROM problems m WHERE m.key=problems.merged_into "
                      "AND m.status IN ('active','validating','acknowledged')) FROM problems WHERE key=?", (key,))
            row = c.fetchone()
            is_new = True
            if row and row[0] in ['active', 'validating', 'acknowledged']:
                is_new = False
            # Merged into a finding that is still open: it stays there, however often its source repeats it.
            merged = bool(row and is_new and row[0] == 'resolved' and row[3])
            if merged:
                is_new = False
            stored = None
            if not is_new:
                try:
                    stored = json.loads(row[1] or '{}')
                except ValueError:
                    pass
                stored = stored if isinstance(stored, dict) else {}
            news = _worth_telling(key, stored, data, channel, row[2] if row else None)
            # The agent repeats an open event in every report: what was quiet once stays so.
            held = (stored or {}).get('quiet')
            held = held if isinstance(held, list) else []
            ids = [str(x) for x in event.get('event_ids') or []] if isinstance(event.get('event_ids'), list) else []
            ids = [str(event.get('target') or '') + '|' + x for x in ids] or [str(event.get('target') or '')]
            quiet = quiet or bool(held) and set(ids) <= set(held)
            # A finding that was opened without a message: the first report that is not quiet is announced as a new one.
            first_loud = bool(held and not quiet and data['plugin_name'] != FILE_CHANGE_PLUGIN)
            if quiet and (is_new or held):
                data['quiet'] = (held + [x for x in ids if x not in held])[-50:]
            msg = data['last_line']
            details_json = dump_details(data)
            if news or merged or (is_new and row):
                conn.execute("BEGIN IMMEDIATE")        # the row and its state change together

            is_new_issue = is_new  
           
            # missing_count used not to be written to the column at all — detectors
            # that count "how many times in a row it is missing" with it only hit the
            # details JSON and worked as long as details shadowed the columns. When the
            # payload does not state it, the existing value must stay: otherwise an ordinary
            # report would reset the counter maintained by reconcile_agent_issues().
            mc = data.get('missing_count')
            mc = int(mc) if mc is not None else None

            # The same finding again: naming a column of an index in SET rewrites that index even when the value is the same.
            again = not is_new and not merged and conn.execute("""
                UPDATE problems SET status=CASE WHEN status='acknowledged' THEN 'acknowledged' ELSE 'active' END, cleared_at=NULL,
                    last_seen=?, details=?, missing_count=COALESCE(?, missing_count), last_line=?, occurrence_count=occurrence_count+1,
                    first_seen=COALESCE(first_seen, ?)
                WHERE key=? AND channel_type IS ? AND plugin_name IS ? AND host IS ?""",
                (now, details_json, mc, msg, now, key, channel, data['plugin_name'], host)).rowcount
            if not again:
                conn.execute("""
                INSERT INTO problems (key, status, channel_type, last_seen, missing_count, details, snoozed_until, plugin_name, host, last_line, occurrence_count, first_seen)
                VALUES (?, 'active', ?, ?, COALESCE(?, 0), ?, NULL, ?, ?, ?, 1, ?)
                ON CONFLICT(key) DO UPDATE SET
                    -- Neither acknowledgement nor snooze is cancelled by re-detection: otherwise the issue
                    -- was unsnoozed on the very next report (for a detector that
                    -- runs every minute, i.e. immediately) and ack lost its longer TTL.
                    status=CASE WHEN problems.status='acknowledged'
                                THEN 'acknowledged' ELSE 'active' END,
                    cleared_at=NULL,        -- reported again, so it is not over
                    channel_type=excluded.channel_type,
                    escalated=CASE WHEN problems.status IN ('active','validating','acknowledged') THEN problems.escalated END,
                    severity_person=CASE WHEN problems.status IN ('active','validating','acknowledged') THEN problems.severity_person END,
                    last_seen=excluded.last_seen,
                    details=excluded.details,
                    missing_count=COALESCE(?, problems.missing_count),
                    plugin_name=excluded.plugin_name,
                    host=excluded.host,
                    last_line=excluded.last_line,
                    occurrence_count=CASE WHEN problems.status IN ('active','validating','acknowledged') THEN problems.occurrence_count+1 ELSE 1 END,
                    first_seen=CASE WHEN problems.first_seen IS NULL THEN excluded.first_seen ELSE problems.first_seen END
            """, (key, channel, now, mc, details_json, data['plugin_name'], host, msg, now, mc))
 
            if news or (is_new and row):
                _reopen(conn, key)
            elif merged:
                conn.execute("UPDATE problems SET status='resolved' WHERE key=?", (key,))
            conn.commit()
            conn.close()
            
            if (is_new or news or first_loud) and not seen_at:
                logger.info(f"!!! ISSUE {'CAPTURED' if is_new else 'GREW'} !!! [{plugin}] {host}: {reported}")
                from . import user_notify
                level = user_notify.notify_severity(channel.lower(), data.get("severity"), data.get("status"),
                                                    data.get("plugin_name", ""), msg)
                # To logged-in clients (app, web) — distributed by broadcast_alerts_loop.
                try:
                    from .state_base import frontend_queue as _fq
                    _fq.put_nowait({"type": "new_issue", "key": key, "host": host,
                                    "last_line": msg, "channel_type": channel,
                                    "severity": level,
                                    "plugin": data.get("plugin_name", "")})
                except Exception:
                    pass

                # Check per-detector notify flag (default True)
                _det_notify = True
                for _det in getattr(config, 'DETECTORS', []):
                    # `plugin` is UPPER CASE (for the log), in the config the name is lower case —
                    # compared case-insensitively, otherwise the flag never matched.
                    if str(_det.get('plugin', '')).lower() == plugin.lower():
                        _det_notify = _det.get('notify', True)
                        break
                if _det_notify:
                    # The only notification path: notifier (instance channel +
                    # users' personal targets according to their filters). Previously there was
                    # a separate send to HA here and the agent sent it a second time.
                    try:
                        from . import notifier as _notifier
                        turn = _notify_turn(host)
                        if turn == 'last':
                            background.submit_urgent("notify", _notifier.notify_flood, host, channel.lower(), NOTIFY_PER_HOST)
                        elif not turn or quiet_events.is_silent(plugin, event):
                            pass
                        elif news:
                            background.submit_urgent(
                                "notify", _notifier.notify_grown, key, channel.lower(), host, reported,
                                cluster=data.get("cluster", ""), plugin=data.get("plugin_name", ""),
                                code=event.get("code"), params=event.get("params"))
                        else:
                            if not quiet:
                                quiet_events.announced(plugin, event)
                            put = background.submit_urgent if level == "critical" else background.submit
                            put(
                                "notify", _notifier.notify, key, channel.lower(), host, msg,
                                severity=data.get("severity"),
                                status=data.get("status"),
                                cluster=data.get("cluster", ""),
                                plugin=data.get("plugin_name", ""),
                                quiet=quiet)
                    except Exception as e:
                        logger.error(f"The message about {key} was not handed over: {type(e).__name__}: {e}")
                    utils.mqtt_manager.publish("alerts/new", {
                        "host": host,
                        "plugin": plugin,
                        "channel": channel,
                        "message": msg,
                        "severity": "CRITICAL" if channel in ['SECURITY', 'ROOT'] else "WARNING"
                    })

        except Exception as e:
            if conn is not None:
                conn.close()
            logger.error(f"DB Error in save_problem, the finding {key} is NOT stored: {type(e).__name__}: {e}")
            is_new_issue = False                       # nothing was stored
            note_write_error(e)

    # Recurring finding: it arose again and within the last 24 h it was already resolved at least
    # twice. Previously occurrence_count was used — that grows with every confirmation
    # (the agent every minute), so every ongoing finding was "recurring" after 3 minutes
    # and got high severity. Severity is not changed here: the source determines it.
    if is_new_issue:
        # writes MUST be under db_lock — without it they ran in parallel with lock
        # holders (ingest from several agents) and on SQLite/WAL ended with SQLITE_BUSY,
        # swallowed into the debug log → the recurring tag and severity bump silently vanished
        try:
            with db_lock:
                conn = _get_conn()
                try:
                    earlier = conn.execute(
                        "SELECT COUNT(*) FROM issue_history WHERE key=? "
                        "AND julianday(resolved_at) > julianday('now', '-1 day')", (key,)
                    ).fetchone()[0]
                    if earlier >= 2:
                        # add the tag only once — INSERT OR IGNORE would require
                        # a unique index, hence check-then-act under the lock
                        exists = conn.execute(
                            "SELECT 1 FROM issue_tags WHERE problem_key=? AND lower(tag)='recurring'", (key,)
                        ).fetchone()
                        if not exists:
                            conn.execute(
                                "INSERT INTO issue_tags (problem_key, tag, created_by) VALUES (?,?,?)",
                                (key, 'recurring', 'system')
                            )
                            conn.commit()
                finally:
                    conn.close()
        except Exception as _re:
            logger.debug(f"recurring detection: {_re}")

    # 425: Issue lifecycle webhooks + 415: Gitea sync
    if is_new_issue:
        try:
            from .state_base import _issue_lifecycle_callbacks
            for cb in _issue_lifecycle_callbacks:
                try:
                    cb('ISSUE_CREATED', {**data, 'key': key})
                except Exception:
                    pass
        except Exception:
            pass

    # Auto-tag: apply matching rules from config (outside db_lock, non-critical)
    if is_new_issue:
        try:
            import fnmatch as _fnmatch
            for rule in getattr(config, 'AUTO_TAGS', []):
                if not isinstance(rule, dict):
                    continue
                rule_plugin = rule.get('plugin', '*')
                rule_host = rule.get('host', '*')
                rule_channel = rule.get('channel', '*')
                tag = rule.get('tag', '').strip()
                if not tag:
                    continue
                if (_fnmatch.fnmatch(data.get('plugin_name', ''), rule_plugin) and
                        _fnmatch.fnmatch(host, rule_host) and
                        _fnmatch.fnmatch(channel.lower(), rule_channel.lower())):
                    add_issue_tag(key, tag, 'auto')
        except Exception as _e:
            logger.debug(f"auto_tag error: {_e}")

        # Autonomy: reports about updates -> update batch (autonomy.py)
        _plugin_name = data.get('plugin_name', '')
        try:
            from . import autonomy as _autonomy
            if _autonomy.is_update_finding(key, _plugin_name) and (
                    autonomous or key.startswith(('AGENT|', 'SEC_UPDATE|'))):
                _autonomy.schedule_update(host, trigger=key)
        except Exception as _ae:
            logger.debug(f"autonomy trigger: {_ae}")

        # Auto-remediation: one-shot for services_detector and storage_detector
        # — an autonomous intervention, so only with autonomy enabled.
        if not getattr(config, 'AUTONOMY_ENABLED', False):
            _plugin_name = ''
        # Only Sentinel's own detectors start a command: anything received from outside carries a plugin
        # name and a host that the sender chose.
        if not autonomous:
            _plugin_name = ''
        if _plugin_name in ('services_detector', 'storage_detector', 'availability_detector'):
            background.submit("remediate", _try_auto_remediate, key, host, _plugin_name, msg, data)

    return is_new_issue

def _try_auto_remediate(key: str, host: str, plugin: str, msg: str, data: dict):
    """Tries once to automatically fix known problems (service fail, mount fail).
    Calls run_ssh_command_real from actions.py. Writes the result to auto_remediation_log.
    On failure creates a new issue with the AUTOFAIL prefix."""
    if has_auto_remediation_attempted(key):
        return
    try:
        from sentinel import actions as _actions
        from sentinel import safety as _safety
        from sentinel import ai_guard as _guard

        # 544: cap on interventions per hour. Without it an error in detection (or
        # a cascade of alerts) would start remediation across the whole infrastructure.
        allowed, why = _guard.ai_action_allowed()
        if not allowed:
            logger.warning(f"[544] auto-remediation stopped for {key}: {why}")
            return

        # 541: a repeated failed intervention is not persistence but a loop —
        # and costs an outage every time it runs.
        try:
            from .state_agents import get_fix_attempts
            loop = _guard.detect_loop(get_fix_attempts(key, limit=20))
            if loop:
                logger.warning(f"[541] auto-remediation stopped for {key}: {loop['reason']}")
                return
        except Exception as _le:
            logger.debug(f"541: loop check failed: {_le}")

        # Determine the command to run
        command = None
        if plugin == 'services_detector':
            # Extract the service name from last_line or the key
            import re as _re
            m = _re.search(r'(\S+\.service)', msg)
            if not m:
                # Try the key: SERVICE_FAILED|host|service.service
                parts = key.split('|')
                if len(parts) >= 3 and parts[2].endswith('.service'):
                    service = parts[2]
                else:
                    return
            else:
                service = m.group(1)
            # the text comes from a log: a full unit name only, never something systemctl reads as an option
            if not _actions._UNIT_NAME.fullmatch(service):
                logger.warning(f"auto-remediation: not a unit name, nothing done for {key}")
                return
            command = f"systemctl restart {service}"

        elif plugin == 'storage_detector':
            command = "mount -a"

        elif plugin == 'availability_detector':
            return  # Cannot be fixed automatically

        if not command:
            return

        # Check the allowlist — an allowed pattern must exist.
        # check_command_allowed lives in state_agents (lazy import like _actions/_safety above);
        # an unqualified call brought down the whole auto-remediation with a NameError.
        from .state_agents import check_command_allowed as _check_command_allowed
        allowed = _check_command_allowed(command)
        if not allowed or not allowed.get('auto_execute'):
            logger.debug(f"AutoRem: command '{command}' is not in the allowlist with auto_execute=1, skipping")
            return

        # Zkontrolovat safety classifier
        if _safety.is_blocked(command):
            logger.debug(f"AutoRem: command '{command}' blocked by the safety classifier")
            return

        logger.info(f"[AutoRem] Running: {command} on {host}")
        _guard.record_ai_action()          # 544: count towards the hourly cap
        success, output = _actions.run_ssh_command_real(host, command)
        log_auto_remediation(key, command, host, success, output)
        try:
            from . import autonomy as _autonomy
            _autonomy.announce_action(host, ("[simulated] " if _actions.is_simulated(output) else "") + command,
                                      success, output or "", trigger=key)
        except Exception as _ne:
            logger.debug(f"autonomy notify: {_ne}")

        if success and not _actions.is_simulated(output):      # nothing ran: there is nothing to confirm
            logger.info(f"[AutoRem] ✓ Success: {command} on {host}")
            # Move to the 'validating' state — the watchdog confirms
            with db_lock:
                try:
                    conn = _get_conn()
                    conn.execute("UPDATE problems SET status='validating' WHERE key=?", (key,))
                    conn.commit()
                    conn.close()
                except Exception: pass
        else:
            logger.warning(f"[AutoRem] ✗ Failure: {command} on {host}: {output[:200]}")
            # Create an issue for the auto-remediation failure
            fail_key = f"AUTOFAIL|{key}"
            fail_msg = f"Auto-remediation SELHALO [{plugin}] {host}: příkaz '{command}' → {output[:120]}"
            save_problem(fail_key, {
                "status": "active",
                "last_line": fail_msg,
                "channel_type": data.get('channel_type', 'infra'),
                "plugin_name": "auto_remediation",
                "host": host,
                "severity": "critical",
                "missing_count": 0,
                "last_seen": datetime.now(timezone.utc).isoformat(),
                "autofail": True,
                "original_key": key,
                "tried_command": command,
            })
    except Exception as e:
        logger.error(f"_try_auto_remediate error: {e}")

def _get_suppress_rules() -> list:
    """Returns active (non-expired) suppression rules as a list of dicts."""
    try:
        conn = _get_conn()
        rows = conn.execute(
            "SELECT host_pattern, plugin_pattern FROM suppress_rules "
            "WHERE julianday(expires_at) IS NULL OR julianday(expires_at) > julianday('now')"
        ).fetchall()
        conn.close()
        return [{'host': r[0], 'plugin': r[1]} for r in rows]
    except Exception as e:
        # fail-open: without rules suppressed issues are shown. That is intentional
        # (better noise than a hidden problem), but it must be visible in the log.
        logger.warning(f"_get_suppress_rules failed — suppression temporarily inactive: {e}")
        return []

def _is_suppressed(host: str, plugin: str, rules: list) -> bool:
    import fnmatch
    for r in rules:
        if fnmatch.fnmatch(host or '', r['host']) and fnmatch.fnmatch(plugin or '', r['plugin']):
            return True
    return False
