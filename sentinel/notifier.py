"""
Notifier — the ONLY path for outgoing notifications (incidents, agents, reports,
escalations).

Usage:
    from sentinel import notifier
    notifier.notify("alert_key", "security", "server01", "Disk full")
    notifier.notify("daily_report", "report", "sentinel", text, kind="report:daily")

Targets:
  - the instance Teams channel (set by the admin; categories from config notify_channels),
  - users' personal targets (Home Assistant, e-mail) according to their filters,
    see user_notify.py.
MQTT is published separately when an issue is saved (state_issues); it is not a notification
for a human.

There used to be two paths (state_issues → HA, chat_service._send_notification →
Teams/HA/…) and one dead one (this module was never called), so a security
incident from an agent arrived in HA twice and half of the channels in the settings
never sent anything.

Throttling (363): per severity — CRITICAL 15 min, HIGH 1h, others 4h.
Retry (362): temporary failure → exponential backoff, max 3 attempts, background thread.
"""
import hashlib
import json
import logging
import time
import threading
from collections import deque
from datetime import datetime, timezone

import requests

from . import config, notify_log

logger = logging.getLogger("sentinel.notifier")

# ── 363: Per-severity throttle ────────────────────────────────────────────────
_THROTTLE_BY_SEV: dict[str, int] = {
    'critical': 900,    # 15 minutes
    'security': 900,
    'root':     900,
    'high':     3600,   # 1 hour
    'medium':   14400,  # 4 hours
    'low':      14400,
    'agent':    3600,
    'infra':    3600,
}
_THROTTLE_DEFAULT = 3600
_throttle: dict[str, float] = {}

def _throttle_seconds(channel: str) -> int:
    return _THROTTLE_BY_SEV.get(channel.lower(), _THROTTLE_DEFAULT)


# ── Agent going away and coming back ─────────────────────────────────────────
# Outage and recovery must alternate, so each one lifts the throttle of the other. A machine that keeps
# flapping gets three outages an hour; the third says so and nothing follows it, so the last message
# never claims that the machine is fine when it may not be.
_FLAP_LIMIT = 3
_FLAP_WINDOW = 3600
_outages: dict[str, list] = {}


def _agent_transition(key: str, host: str, now: float):
    """(send it?, is this the "it keeps flapping" message?) for the outage and recovery of an agent."""
    what = key.rsplit('|', 1)[-1]
    if not key.startswith("AGENT|") or what not in ("agent_offline", "agent_back"):
        return True, False
    times = [t for t in _outages.get(host, []) if now - t < _FLAP_WINDOW]
    _outages[host] = times
    if what == "agent_back":
        if len(times) >= _FLAP_LIMIT:
            return False, False
        _throttle.pop(f"notify_AGENT|{host}|agent_offline", None)
        return True, False
    if len(times) >= _FLAP_LIMIT:
        return False, False
    _throttle.pop(f"notify_AGENT|{host}|agent_back", None)
    return True, len(times) + 1 == _FLAP_LIMIT


def _with_flap_note(localize):
    def wrapped(lang):
        title, body = localize(lang)
        note = ("The agent keeps dropping and returning: further changes are not announced for an hour, "
                "see Sentinel for the current state." if lang == "en" else
                "Agent opakovaně vypadává a vrací se: další změny hodinu neoznamuji, aktuální stav je "
                "v Sentinelu.")
        return title, f"{body}\n{note}"
    return wrapped


# ── 362: Retry queue ──────────────────────────────────────────────────────────
_retry_queue: deque = deque(maxlen=200)  # [(fn, args, kwargs, attempt, next_run)]
_retry_lock = threading.Lock()
_RETRY_MAX = 3
_RETRY_BACKOFF = [30, 120, 300]  # seconds between attempts


def _retry_worker():
    """Background thread — processes failed notifications with backoff."""
    while True:
        time.sleep(10)
        now = time.time()
        ready = []
        with _retry_lock:
            remaining = deque()
            while _retry_queue:
                item = _retry_queue.popleft()
                fn, args, kwargs, attempt, next_run = item
                if now >= next_run:
                    ready.append(item)
                else:
                    remaining.append(item)
            _retry_queue.extend(remaining)

        for fn, args, kwargs, attempt, _ in ready:
            try:
                fn(*args, **kwargs)
            except Exception as e:
                if attempt < _RETRY_MAX:
                    delay = _RETRY_BACKOFF[min(attempt, len(_RETRY_BACKOFF) - 1)]
                    with _retry_lock:
                        _retry_queue.append((fn, args, kwargs, attempt + 1, time.time() + delay))
                else:
                    logger.warning(f"Notifier: {fn.__name__} failed after {_RETRY_MAX} attempts: {e}")


_retry_thread = threading.Thread(target=_retry_worker, daemon=True, name="NotifierRetry")
_retry_thread.start()


def _with_retry(fn, *args, **kwargs) -> bool:
    """Runs fn immediately; on exception puts it into the retry queue.

    Returns True on success (or when the channel is disabled and nothing happened),
    False when sending failed and a retry is scheduled.
    """
    try:
        fn(*args, **kwargs)
        return True
    except Exception as e:
        logger.debug(f"Notifier {fn.__name__} first attempt failed ({e}), scheduling retry")
        with _retry_lock:
            _retry_queue.append((fn, args, kwargs, 1, time.time() + _RETRY_BACKOFF[0]))
        return False


# ── Grouping of personal notifications ────────────────────────────────────────
# A series of reports (restart, faulty detector, network outage) meant dozens
# of messages to the phone. Per personal target: the first message goes immediately,
# further ones within the window are collected and sent as one. Critical ones go
# immediately, but at most SKUPINA_CRITICAL_HNED per window — so even a mislabelled flood gets grouped.
GROUP_WINDOW_S = 120
GROUP_CRITICAL_IMMEDIATE = 3
_groups: dict = {}
_groups_lock = threading.Lock()


def _send_to_target(target: tuple, fn, title: str, body: str, sev: str) -> bool:
    """Sends immediately, or queues into the target's summary. Returns the result like _with_retry."""
    now = time.time()
    with _groups_lock:
        g = _groups.get(target)
        if g is None or (now - g["od"] >= GROUP_WINDOW_S and not g["fronta"]):
            _groups[target] = {"od": now, "fronta": [], "timer": None, "fn": fn, "hned": 1}
            immediate = True
        elif sev == "critical" and g["hned"] < GROUP_CRITICAL_IMMEDIATE:
            g["hned"] += 1
            immediate = True
        else:
            g["fronta"].append((title, body))
            g["fn"] = fn
            if g["timer"] is None:
                remaining = max(1.0, g["od"] + GROUP_WINDOW_S - now)
                g["timer"] = threading.Timer(remaining, _flush_group, args=(target,))
                g["timer"].daemon = True
                g["timer"].start()
            immediate = False
    return _with_retry(fn, title, body) if immediate else True


def _flush_group(target: tuple) -> None:
    with _groups_lock:
        g = _groups.get(target)
        if not g:
            return
        items, g["fronta"] = g["fronta"], []
        g["timer"] = None
        # A new window starts with sending the summary: during an ongoing series
        # at most one message per SKUPINA_OKNO_S goes out.
        g["od"], g["hned"] = time.time(), 0
        fn = g["fn"]
    if not items:
        return
    if len(items) == 1:
        _with_retry(fn, *items[0])
        return
    instance = getattr(config, 'INSTANCE_NAME', 'Sentinel')
    lines = []
    for ti, bo in items[:15]:
        first = (bo or "").strip().splitlines()[0][:160] if (bo or "").strip() else ""
        lines.append(f"• {ti}" + (f"\n  {first}" if first else ""))
    if len(items) > 15:
        lines.append(f"… a dalších {len(items) - 15}")
    _with_retry(fn, f"📦 [{instance}] {len(items)} hlášení za {GROUP_WINDOW_S // 60} min",
                "\n".join(lines)[:3500])


_CATEGORY_LABELS = {"cs": {"security": "Bezpečnost", "root": "Root přístupy", "agent": "Agenti", "infra": "Infrastruktura",
               "autonomy": "Autonomie", "maintenance": "Údržba", "prediction": "Predikce", "seccenter": "Security Center"},
        "en": {"security": "Security", "root": "Root access", "agent": "Agents", "infra": "Infrastructure",
               "autonomy": "Autonomy", "maintenance": "Maintenance", "prediction": "Predictions", "seccenter": "Security Center"}}
_SEVERITY_LABELS = {"cs": {"critical": "kritická", "high": "vysoká", "medium": "střední", "low": "nízká"},
        "en": {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}}
# "Security · high" reads like security itself being rated highly (good), not a high-severity problem; naming
# what the word is - severity - before its value removes that ambiguity.
_SEVERITY_PREFIX = {"cs": "závažnost", "en": "severity"}


def _localize(key, channel, host, msg, sev, instance, title=None):
    """Function lang -> (title, text) for an incident."""
    from . import finding_text, state, user_notify
    import json as _json
    code = params = plugin = None
    try:
        p = state.get_problem(key) or {}
        plugin = p.get("plugin_name")
        det = p.get("details")
        if isinstance(det, str):
            det = _json.loads(det or "{}")
        if isinstance(det, dict) and not det.get("code") and isinstance(det.get("details"), dict):
            det = det["details"]
        if isinstance(det, dict):
            code, params = det.get("code"), det.get("params")
    except Exception:
        pass
    category = user_notify.channel_category(channel)
    icon = "🚨" if sev == "critical" else ("⚠️" if sev in ("high", "medium") else "ℹ️")

    def _f(lang):
        lang = "en" if lang == "en" else "cs"
        # The title says WHAT and WHERE (detector, machine) — category and severity
        # on their own did not say what it is about ("Infrastructure · high").
        what = finding_text.detector_name(plugin, lang) if plugin else _CATEGORY_LABELS[lang].get(category, channel)
        t = title or f"{icon} [{instance}] {what}" + (f" — {host}" if host else "")
        body = finding_text.text(msg, lang, code, params, plugin=plugin, key=key)
        try:
            from . import address_info
            body = address_info.enrich(body, lang, wait=True)  # a notification may wait a moment for DNS
        except Exception:
            pass
        body = body[:600]
        return t, (f"{body}\n{_CATEGORY_LABELS[lang].get(category, channel)} — {_SEVERITY_PREFIX[lang]}: "
                   f"{_SEVERITY_LABELS[lang].get(sev, sev)}")
    return _f


def notify(key: str, channel: str, host: str, msg: str, severity: str = None,
           kind: str = "incident", cluster: str = "", status: str = None,
           title: str = None, plugin: str = "", localize=None) -> int:
    """Sends a notification to the instance channel and to users' personal targets.

    kind: "incident" (user filters) or "report:<daily|weekly|ai_digest>"
    (user subscription). Returns the number of targets that were sent to.
    """
    from . import user_notify
    throttle_key = f"notify_{key}"
    now_ts = time.time()
    send, flapping = _agent_transition(key, host, now_ts)
    if not send:
        return 0
    if now_ts - _throttle.get(throttle_key, 0) < _throttle_seconds(channel):
        return 0
    _throttle[throttle_key] = now_ts
    if key.startswith("AGENT|") and key.endswith("|agent_offline"):
        _outages.setdefault(host, []).append(now_ts)      # only outages that were really announced count
    # the dict grew without limit (key per problem_key) — drop locks older than
    # the longest throttle window, they would never silence anything anyway
    if len(_throttle) > 500:
        _cutoff = now_ts - max(_THROTTLE_BY_SEV.values() or [14400])
        for _k in [k for k, v in _throttle.items() if v < _cutoff]:
            _throttle.pop(_k, None)

    instance = getattr(config, 'INSTANCE_NAME', 'Sentinel')
    sev = user_notify.derive_severity(channel, severity, status)
    if kind.startswith("report:"):
        title = title or f"📊 [{instance}] {kind[7:].replace('_', ' ')}"
        body = msg[:3500]
    elif key.startswith(("souhrn_", "autonomy_")):
        body = msg[:3500]
    else:
        title = title or None
        body = None
    # Incident: title and text in the recipient's language (category, severity, sentence
    # from the finding_text catalogue). The finding's code and parameters are in the issue details.
    # localize: optional function lang -> (title, text) from the caller (summaries)
    _loc = localize or (_localize(key, channel, host, msg, sev, instance, title) if body is None else None)
    if _loc and flapping:
        _loc = _with_flap_note(_loc)
    if _loc:
        title, body = _loc("cs")

    results = []
    # Instance channel: categories are chosen by the admin in config notify_channels.
    if kind.startswith("report:") or channel.lower() in getattr(config, 'NOTIFY_CHANNELS', ()):
        results.append(_with_retry(notify_log.wrap_logged(_send_teams, "*", "teams", kind, channel, sev),
                                   title, body, channel, instance))
    try:
        targets = user_notify.recipients(kind, channel, sev, host, cluster, plugin=plugin)
    except Exception as e:
        logger.warning(f"Notifier: recipient selection failed: {e}")
        targets = []
    # the recovery of an agent belongs to an outage that is over: the digest holds open findings only
    if not kind.startswith("report:") and not key.endswith("|agent_back"):
        try:
            user_notify.add_to_digest(channel, sev, host, cluster, plugin, title, body, lok=_loc, finding=key)
        except Exception as e:
            logger.warning(f"Notifier: adding to the daily digest failed: {e}")
    for _u, _target_type, fn in targets:
        fn = notify_log.wrap_logged(fn, _u, _target_type, kind, channel, sev)
        if kind.startswith("report:"):
            results.append(_with_retry(fn, title, body))
        else:
            t_u, b_u = title, body
            if _loc:
                try:
                    t_u, b_u = _loc(user_notify.load_settings(_u).get("lang", "cs"))
                except Exception:
                    pass
            results.append(_send_to_target((_u, _target_type), fn, t_u, b_u, sev))
    # The throttle is set in advance (so concurrent alerts do not get through), but when
    # absolutely all targets failed, we must not silence the alert for 15-60 min.
    if results and not any(results):
        _throttle.pop(throttle_key, None)
        logger.warning(f"Notifier: no target succeeded for '{key}' — throttle released, retry running")
    return len(results)


# ── Summary of automatically resolved findings ───────────────────────────────
# Every "no longer happening / resolved" used to arrive as a separate notification, so
# nightly updates on ten servers meant ten messages. Now they are collected
# for the duration of the window and one message goes out for all servers.
RESOLVED_SUMMARY_WINDOW_S = 600
_resolved_summary: list = []
_resolved_summary_lock = threading.Lock()
_resolved_summary_timer = None


def add_to_resolved_summary(host: str, what: str, channel: str = "security") -> None:
    """Queues an automatically resolved finding into the summary message."""
    global _resolved_summary_timer
    with _resolved_summary_lock:
        _resolved_summary.append((channel, host, what))
        if _resolved_summary_timer is None:
            _resolved_summary_timer = threading.Timer(RESOLVED_SUMMARY_WINDOW_S, send_resolved_summary)
            _resolved_summary_timer.daemon = True
            _resolved_summary_timer.start()


def send_resolved_summary() -> int:
    """Sends the collected items as one message. Returns the number of items."""
    global _resolved_summary_timer
    with _resolved_summary_lock:
        items, _resolved_summary[:] = list(_resolved_summary), []
        _resolved_summary_timer = None
    if not items:
        return 0
    from . import finding_text
    hosts = sorted({h for _, h, _ in items})
    instance = getattr(config, 'INSTANCE_NAME', 'Sentinel')

    def _loc(lang):
        en = lang == "en"
        lines = [f"• {h}: {finding_text.detector_name(what, lang)}" for _, h, what in items[:40]]
        if len(items) > 40:
            lines.append(f"… and {len(items) - 40} more" if en else f"… a dalších {len(items) - 40}")
        t = (f"✅ [{instance}] Resolved automatically: {len(items)} on {len(hosts)} servers" if en
             else f"✅ [{instance}] Automaticky vyřešeno: {len(items)} na {len(hosts)} serverech")
        return t, "\n".join(lines)
    channel_name = "security" if any(ch == "security" for ch, _, _ in items) else items[0][0]
    t_cs, b_cs = _loc("cs")
    notify(f"souhrn_vyreseno_{int(time.time())}", channel_name, ", ".join(hosts[:5]),
           b_cs, severity="low", title=t_cs, localize=_loc)
    return len(items)


# Further changes of one finding announced per hour, system files and the rest counted apart: a flood of changes of one
# account's own files must neither flood the recipients nor use up the messages about system files.
_FILE_CHANGE_PER_HOUR = 3
_file_change_sent = {}                 # bucket -> [times of the messages in the last hour, changes not announced]
_file_change_lock = threading.Lock()


def _file_change_slot(bucket: str, count: int):
    """None = say nothing now; else (changes not announced before this message, this is the last one for a while)."""
    now = time.time()
    with _file_change_lock:
        entry = _file_change_sent.setdefault(bucket, [[], 0])
        entry[0] = [t for t in entry[0] if now - t < 3600]
        if len(entry[0]) >= _FILE_CHANGE_PER_HOUR:
            entry[1] += count
            return None
        entry[0].append(now)
        unsaid, entry[1] = entry[1], 0
        return unsaid, len(entry[0]) >= _FILE_CHANGE_PER_HOUR


def notify_file_change(key: str, channel: str, host: str, added: list) -> int:
    """Further changes of watched files added to an open finding: the message says what was added, not what the
    finding already held. Each set of changes has its own throttle key, so none is dropped as a repeat."""
    from . import finding_text, state, state_issues_lifecycle, user_notify
    problem = state.get_problem(key) or {}
    if not added or state.is_ignored(key) or _snoozed(problem.get("snoozed_until")):
        return 0
    reorder = all(z.get("order") for z in added)
    system = any(state_issues_lifecycle.is_system_change(z) and not z.get("order") for z in added)
    if any(state_issues_lifecycle.is_root_key_change(z) for z in added):
        slot = (0, False)                  # a new key of root is announced however many changes came before
    else:
        slot = _file_change_slot(f"{key}|{'system' if system else 'other'}", len(added))
    if slot is None:
        return 0
    unsaid, last = slot
    severity = "low" if reorder else (state.issue_severity(key) or None)
    sev = user_notify.derive_severity(channel, severity, None)
    instance = getattr(config, 'INSTANCE_NAME', 'Sentinel')
    paths = ", ".join(str(z.get("path")) for z in added)

    def _loc(lang):
        lang = "en" if lang == "en" else "cs"
        what = finding_text.detector_name("agent_security_file_change", lang)
        first = ("Further change: %s" if lang == "en" else "Další změna: %s") % paths
        body = (first[:500] + "\n" + finding_text.text("", lang, "file_changed", {"files": added}))[:1500]
        if unsaid:
            body += ("\nNot announced before: %d changes (see the finding)." if lang == "en" else
                     "\nDříve neohlášené změny: %d (viz nález).") % unsaid
        if last:
            body += ("\nFurther changes of this kind are only added to the finding for up to an hour." if lang == "en"
                     else "\nDalší změny tohoto druhu se až hodinu jen přidávají do nálezu.")
        category = user_notify.channel_category(channel)
        return (f"⚠️ [{instance}] {what} — {host}",
                f"{body}\n{_CATEGORY_LABELS[lang].get(category, channel)} — {_SEVERITY_PREFIX[lang]}: "
                f"{_SEVERITY_LABELS[lang].get(sev, sev)}")
    digest = hashlib.sha256(json.dumps(added, sort_keys=True, default=str).encode()).hexdigest()[:16]
    title, body = _loc("cs")
    return notify(f"{key}|more|{digest}", channel, host, body, severity=severity, title=title, localize=_loc,
                  plugin="agent_security_file_change")


def _snoozed(until) -> bool:
    try:
        at = datetime.fromisoformat(str(until))
    except ValueError:
        return False
    return (at if at.tzinfo else at.replace(tzinfo=timezone.utc)) > datetime.now(timezone.utc)


def notify_agent_back(host: str) -> int:
    """Recovery of an agent that was reported offline: the same channel and severity as the outage,
    so it reaches the same people. One message per machine keeps each person's machine filter working."""
    instance = getattr(config, 'INSTANCE_NAME', 'Sentinel')

    def _loc(lang):
        if lang == "en":
            return f"✅ [{instance}] Agent reporting again — {host}", f"The agent on {host} is reporting again."
        return f"✅ [{instance}] Agent se znovu hlásí — {host}", f"Agent na {host} se znovu hlásí."
    title, body = _loc("cs")
    return notify(f"AGENT|{host}|agent_back", "agent", host, body, severity="high", title=title, localize=_loc,
                  plugin="agent_offline")


# ── Daily digest of personal notifications ────────────────────────────────────
def _digest_worker():
    """Once a day at NOTIFY_DIGEST_HOUR sends the collected digests (user_notify)."""
    from datetime import datetime
    while True:
        time.sleep(300)
        try:
            now = datetime.now()
            if now.hour < int(getattr(config, 'NOTIFY_DIGEST_HOUR', 8)):
                continue
            from . import user_notify
            from .state_agents import get_setting, set_setting
            today = now.strftime('%Y-%m-%d')
            if get_setting('notify_digest.sent') == today:
                continue
            set_setting('notify_digest.sent', today)
            n = user_notify.send_digests()
            if n:
                logger.info(f"Notifier: daily digest sent to {n} users")
            if now.day == 1:
                m = user_notify.remind_ignored()
                if m:
                    logger.info(f"Notifier: reminder of ignored findings sent to {m} users")
        except Exception as e:
            logger.warning(f"Notifier: daily digest failed: {e}")


threading.Thread(target=_digest_worker, daemon=True, name="NotifyDigest").start()


# Backward compatibility for old calls.
def send_notification(key: str, channel: str, host: str, msg: str) -> None:
    notify(key, channel, host, msg)


# ── Instance channels ─────────────────────────────────────────────────────────

def _send_teams(title: str, body: str, channel: str, instance: str) -> None:
    if not getattr(config, 'TEAMS_ENABLED', False):
        return
    channels = getattr(config, 'TEAMS_CHANNELS', {})
    # No fallback to the FIRST webhook found: reports then ended up in a random
    # channel. The channel's own webhook, then explicitly 'all'/'default', otherwise nothing.
    ch_url = (channels.get(channel) or channels.get('all') or channels.get('default'))
    if not ch_url:
        logger.debug(f"Teams: channel '{channel}' has no webhook and there is no 'all'/'default'")
        return
    try:
        requests.post(ch_url,
                      json={"poster": instance, "location": "Alert",
                            "body": {"messageBody": f"**{title}**\n{body}"}},
                      headers={"Content-Type": "application/json"}, timeout=8)
    except Exception as e:
        logger.warning(f"Teams notify failed: {e}")
        raise   # 362: propagate to _with_retry, otherwise the retry queue is dead
