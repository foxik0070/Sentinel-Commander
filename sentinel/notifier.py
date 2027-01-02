"""
Notifier — the ONLY path for outgoing notifications (incidents, agents, reports,
escalations).

Usage:
    from sentinel import notifier
    notifier.notify("alert_key", "security", "server01", "Disk full")
    notifier.notify("daily_report", "report", "sentinel", text, kind="report:daily")

Targets:
  - the instance Teams channel (set by the admin; categories from config notify_channels),
  - users' personal targets (Home Assistant, e-mail, phones) according to their filters,
    see user_notify.py.
MQTT is published separately when an issue is saved (state_issues); it is not a notification
for a human.

There used to be two paths (state_issues → HA, chat_service._send_notification →
Teams/HA/…) and one dead one (this module was never called), so a security
incident from an agent arrived in HA twice and half of the channels in the settings
never sent anything.

Throttling (363): per severity — CRITICAL 15 min, HIGH 1h, others 4h.
Retry (362): an undelivered message waits in the outbox (notify_log) for up to a day and survives a restart.
"""
import functools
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
_throttle_lock = threading.Lock()      # asking and noting is one step: two threads with the same finding, one message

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
    times = [t for t in _outages.get(host, []) if 0 <= now - t < _FLAP_WINDOW]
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
_OUTBOX_BACKOFF = [30, 120, 300, 900]
_LATE_S = 600                             # a message this old says when it was created


def _retry_worker():
    """Background thread — processes failed notifications with backoff."""
    from . import pulse
    while True:
        pulse.beat("notifier")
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
                    notify_log.give_up(1)
        try:
            from . import notify_app
            notify_app.tick(now)
        except Exception as e:
            logger.warning(f"Notifier: phones: {e}")
        try:
            from . import selfcheck
            selfcheck.tell_waiting(now)
        except Exception as e:
            logger.warning(f"Notifier: machines waiting for approval: {e}")
        try:
            from . import sso
            sso.tick(now)
        except Exception as e:
            logger.warning(f"Notifier: sessions in Alert: {type(e).__name__}: {e}")
        try:
            _send_outbox(now)
        except Exception as e:
            logger.warning(f"Notifier: outbox: {e}")
        try:
            from . import duty
            duty.tick(now)
        except Exception as e:
            logger.warning(f"Notifier: the start of a duty: {type(e).__name__}")


def _detector_sender(channel: str):
    """A detector report (utils.send_to_teams) goes to the channel of that name; None when it is no longer set."""
    from . import utils
    url = getattr(config, "TEAMS_ENABLED", False) and (getattr(config, "TEAMS_CHANNELS", None) or {}).get(channel)
    return (lambda title, body: utils.post_detector_message(url, body)) if url else None


def _outbox_sender(row):
    if row["kind"] == "detector" and row["target"] == "teams":
        return _detector_sender(row["channel"])
    if row["target"] == "teams":
        return lambda ti, bo: _send_teams(ti, bo, row["channel"], getattr(config, 'INSTANCE_NAME', 'Sentinel'))
    from . import people_notify, user_notify
    return (people_notify if row["kind"] == people_notify.KIND else user_notify).sender(row["username"], row["target"])


def _send_outbox(now: float) -> int:
    """Delivers what waits: one message per target (a report on its own). Returns the number of messages sent."""
    from . import background, user_notify
    busy = background.in_turn("notify_out")       # asked first: what is being sent now may still be among the rows
    waiting, all_rows = {}, notify_log.outbox_rows(now)
    for r in all_rows:
        if (r["username"], r["target"]) in busy or (r["username"], "backup") in busy:
            continue
        due = r["next_run"] <= now or r["next_run"] > now + 7200      # far ahead: the clock was corrected
        if not (due or r["attempts"]):
            continue                              # held by a running group window
        name = (r["username"], r["target"], r["channel"] if r["target"] == "teams" else "")
        alone = r["sent_as"] or (r["id"] if r["kind"].startswith("report:") or r["kind"] in ("digest", "duty_start") else
                                 r["id"] if r["kind"] == "detector" else          # formatted for its own webhook
                                 "messages" if r["kind"] == "message" else None)     # never in one message with findings
        group = waiting.setdefault(name + (alone,), {"due": False, "rows": []})
        group["rows"].append(r)
        group["due"] = group["due"] or due
    sent = 0
    for group in waiting.values():
        if not group["due"]:
            continue
        if group["rows"][0]["target"] in user_notify.OUTSIDE:
            name = (group["rows"][0]["username"], group["rows"][0]["target"])
            sent += background.submit_in_turn("notify_out", name, _send_waiting, group["rows"], now)
        else:
            sent += _send_waiting(group["rows"], now)
    return sent


def _send_waiting(rows, now: float) -> int:
    """Delivers stored messages of one target as one. Returns 1 when they were sent."""
    from . import user_notify
    if rows[0]["target"] != "teams":              # the scope or the permissions may have been narrowed since
        gone = [r["id"] for r in rows if (r["kind"] in ("incident", "duty_start", "digest") or r["kind"].startswith("report:")) and not user_notify.still_allowed(r["username"], r["channel"], r["host"], r["kind"])]
        notify_log.outbox_done(gone)
        rows = [r for r in rows if r["id"] not in gone]
        if not rows:
            return 0
    ids = [r["id"] for r in rows]
    fn = _outbox_sender(rows[0])
    if fn is None:                                # the person switched the target off
        notify_log.outbox_done(ids)
        return 0
    title, body = _late_text(rows, now)
    first = rows[0]
    name = first["sent_as"] or notify_log.outbox_name(ids, first["created"])
    try:
        notify_log.wrap_logged(fn, first["username"], first["target"], first["kind"], first["channel"],
                               "critical" if any(r["severity"] == "critical" for r in rows) else first["severity"],
                               **_about_one(rows))(title, body, name=name)
    except Exception as e:
        logger.debug(f"Notifier: {first['target']} still does not answer ({e})")
        tries = max(r["attempts"] for r in rows)
        notify_log.outbox_postpone(ids, now + _OUTBOX_BACKOFF[min(tries, len(_OUTBOX_BACKOFF) - 1)], e, name)
        return int(_use_backup(rows, ids, now))
    notify_log.outbox_done(ids)
    return 1


def _use_backup(rows, ids, now: float) -> bool:
    """The backup way for stored messages whose main way has just failed; the delivered ones leave the outbox. A backup way
    to an address entered by the person has its own queue, whoever sends the main way does not wait for it."""
    from . import background, user_notify
    if not threading.current_thread().name.startswith("bg-notify_out") and any(
            _backup_of(r) in user_notify.OUTSIDE for r in rows):
        return background.submit_in_turn("notify_out", (rows[0]["username"], "backup"), _backup_done, rows, ids, now)
    return _backup_done(rows, ids, now)


def _backup_done(rows, ids, now: float) -> bool:
    delivered = _by_backup(rows, now)
    notify_log.outbox_done([ids[i] for i in delivered])
    return bool(delivered)


def _backup_of(r) -> str:
    """The backup way of a critical finding, "" when there is none."""
    from . import user_notify
    if r["severity"] != "critical" or r["kind"] not in ("incident", "duty_start") or r["target"] == "teams":
        return ""
    try:
        return user_notify.backup_way(r["username"], r["target"], r["channel"])
    except Exception as e:                        # the message itself still waits for the main way
        logger.warning(f"Notifier: the backup way cannot be read: {e}")
        return ""


def _about_one(rows) -> dict:
    """The machine and the finding of a message, when it is about a single one."""
    return {"host": rows[0]["host"], "ref": rows[0]["ref"]} if len(rows) == 1 and rows[0]["kind"] not in ("digest", "duty_start") else {}


def _by_backup(rows, now: float) -> set:
    """The main way of these messages has just failed: the critical ones go the backup way of their category, if the person
    chose one. Returns the positions of the delivered ones; those must not be sent the main way any more."""
    from . import user_notify
    groups, done = {}, set()
    for i, r in enumerate(rows):
        way = _backup_of(r)
        if way:
            groups.setdefault((r["username"], way), []).append(i)
    for (username, way), items in groups.items():
        first = rows[items[0]]
        try:
            fn = user_notify.sender(username, way)
            if fn is None:                        # switched off
                continue
            title, body = _late_text([rows[i] for i in items], now)
            body += ("\n(sent the backup way, the main one failed)" if _in_english(first) else
                     "\n(posláno záložní cestou, hlavní selhala)")
            notify_log.wrap_logged(fn, username, way, first["kind"], first["channel"], "critical", first["host"],
                                   _about_one([rows[i] for i in items]).get("ref", ""))(
                title, body, name=notify_log.outbox_name([rows[i]["id"] for i in items], first["created"]))
        except Exception as e:
            logger.warning(f"Notifier: the backup way {way} failed too: {e}")
        else:
            done.update(items)
    return done


def _in_english(row) -> bool:
    if row["target"] != "teams":
        try:
            from . import user_notify
            return user_notify.load_settings(row["username"]).get("lang") == "en"
        except Exception:
            pass
    return False


def _late_text(rows, now: float):
    if rows[0]["kind"] == "message":              # only numbers, the words are made when it is sent
        return rows[0]["title"], " ".join(r["body"] for r in rows)
    en = _in_english(rows[0])
    since = datetime.fromtimestamp(rows[0]["created"]).strftime("%d.%m. %H:%M" if not en else "%Y-%m-%d %H:%M")
    late = now - rows[0]["created"] >= _LATE_S
    if len(rows) == 1:
        note = ("\n(delivered late, created %s)" if en else "\n(doručeno se zpožděním, vzniklo %s)") % since if late else ""
        return rows[0]["title"], rows[0]["body"] + note
    instance = getattr(config, 'INSTANCE_NAME', 'Sentinel')
    title = (f"📦 [{instance}] {len(rows)} reports not delivered since {since}" if en else
             f"📦 [{instance}] {len(rows)} hlášení nedoručených od {since}")
    return title, _summary_text([(r["title"], r["body"], r["severity"], r["host"]) for r in rows], en)


_retry_thread = None


def start() -> None:
    """The thread that sends what waits and tells the service of the phones that this server lives. The server calls this
    when it starts: after a restart nothing may wait for the first new message."""
    global _retry_thread
    if _retry_thread is None or not _retry_thread.is_alive():
        _retry_thread = threading.Thread(target=_retry_worker, daemon=True, name="NotifierRetry")
        _retry_thread.start()


def _with_retry(fn, *args, **kwargs) -> bool:
    """Runs fn immediately; on exception it is tried again later.

    A message with a known target is stored first and leaves the outbox when it was sent, by the main or the backup way:
    stopping Sentinel in between loses nothing. One to an address entered by a person is only handed over here and goes in
    the queue of its receiver, so that a slow receiver holds only its own messages.

    Returns True on success (or when the message was handed over), False when sending failed and a retry is scheduled.
    """
    from . import background, user_notify
    meta, now = getattr(fn, "outbox", None), time.time()
    rid = notify_log.outbox_add(meta, args[0], args[1], now, now + 120) if meta else None
    if meta and meta[1] in user_notify.OUTSIDE:
        return background.submit_in_turn("notify_out", tuple(meta[:2]), _deliver, fn, args, kwargs, rid, now) or rid is not None
    return _deliver(fn, args, kwargs, rid, now)


def _deliver(fn, args, kwargs, rid, now: float) -> bool:
    name = "" if rid is None else notify_log.outbox_name([rid], now)
    try:
        fn(*args, **kwargs, **({"name": name} if name else {}))
    except Exception as e:
        logger.debug(f"Notifier {fn.__name__} first attempt failed ({e}), scheduling retry")
        meta = getattr(fn, "outbox", None)
        row = dict(zip(notify_log.OUTBOX_META, meta), title=args[0], body=args[1], created=now, id=rid) if meta else None
        if rid is None:                       # not stored (a full disk): kept in memory
            if row and _by_backup([row], now):
                return True
            with _retry_lock:
                _retry_queue.append((fn, args, kwargs, 1, time.time() + _RETRY_BACKOFF[0]))
            return False
        notify_log.outbox_postpone([rid], time.time() + _OUTBOX_BACKOFF[0], e, name)
        return _use_backup([row], [rid], now)
    if rid is not None:
        notify_log.outbox_done([rid])
    return True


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
        if g is None or (not 0 <= now - g["od"] < GROUP_WINDOW_S and not g["fronta"]):
            _groups[target] = {"od": now, "fronta": [], "timer": None, "fn": fn, "hned": 1}
            immediate = True
        elif sev == "critical" and g["hned"] < GROUP_CRITICAL_IMMEDIATE:
            g["hned"] += 1
            immediate = True
        else:
            remaining = min(GROUP_WINDOW_S, max(1.0, g["od"] + GROUP_WINDOW_S - now))
            # stored too: a restart before the window ends must not lose it
            meta = getattr(fn, "outbox", None)
            row = notify_log.outbox_add(meta, title, body, now, now + remaining + 60) if meta else None
            g["fronta"].append((title, body, sev, meta[5] if meta else "", row))
            g["fn"] = fn
            if g["timer"] is None:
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
    from . import user_notify
    if target[1] != "teams" and target[2:] != ("messages",) and user_notify.sender(*target[:2]) is None:
        return                             # the role or the way was taken away meanwhile; the outbox asks again and drops it
    if len(items) == 1:
        title, body = items[0][:2]
    elif target[2:] == ("messages",):      # people_notify: numbers of messages, the words are made when it is sent
        title, body = items[0][0], " ".join(i[1] for i in items)
    else:
        instance = getattr(config, 'INSTANCE_NAME', 'Sentinel')
        en = _in_english({"username": target[0], "target": target[1]})
        title = (f"📦 [{instance}] {len(items)} reports in {GROUP_WINDOW_S // 60} min" if en else
                 f"📦 [{instance}] {len(items)} hlášení za {GROUP_WINDOW_S // 60} min")
        body = _summary_text([i[:4] for i in items], en)
        if hasattr(fn, "of_several"):
            fn = fn.of_several("critical" if any(i[2] == "critical" for i in items) else items[0][2])
    rows = [i[4] for i in items]
    if None in rows:                       # not everything is stored: the message itself waits for a retry
        notify_log.outbox_done([r for r in rows if r is not None])
        _with_retry(fn, title, body)
        return
    name = notify_log.outbox_name(rows, time.time())
    try:
        fn(title, body, name=name)
    except Exception as e:
        logger.debug(f"Notifier: summary not delivered ({e}), it stays in the outbox")
        notify_log.outbox_postpone(rows, time.time() + _OUTBOX_BACKOFF[0], e, name)
    else:
        notify_log.outbox_done(rows)


def _summary_text(items, en: bool = False) -> str:
    """Lines for [(title, body, severity, machine)]: critical ones first and the machines in turn, so that one machine
    that reports hundreds of findings cannot push the others off the list."""
    seen, order = {}, []
    for i, (_t, _b, sev, host) in enumerate(items):
        turn = seen[(sev == "critical", host)] = seen.get((sev == "critical", host), 0) + 1
        order.append((sev != "critical", turn, i))
    lines = []
    for _c, _n, i in sorted(order)[:15]:
        ti, bo = items[i][:2]
        first = (bo or "").strip().splitlines()[0][:160] if (bo or "").strip() else ""
        lines.append(f"• {ti}" + (f"\n  {first}" if first else ""))
    if len(items) > 15:
        lines.append(f"… and {len(items) - 15} more" if en else f"… a dalších {len(items) - 15}")
    return "\n".join(lines)[:3500]


_CATEGORY_LABELS = {"cs": {"security": "Bezpečnost", "root": "Root přístupy", "agent": "Agenti", "infra": "Infrastruktura",
               "sentinel": "Sentinel", "autonomy": "Autonomie", "maintenance": "Údržba", "prediction": "Predikce", "seccenter": "Security Center"},
        "en": {"security": "Security", "root": "Root access", "agent": "Agents", "infra": "Infrastructure",
               "sentinel": "Sentinel", "autonomy": "Autonomy", "maintenance": "Maintenance", "prediction": "Predictions", "seccenter": "Security Center"}}
_SEVERITY_LABELS = {"cs": {"critical": "kritická", "high": "vysoká", "medium": "střední", "low": "nízká"},
        "en": {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}}
# "Security · high" reads like security itself being rated highly (good), not a high-severity problem; naming
# what the word is - severity - before its value removes that ambiguity.
_SEVERITY_PREFIX = {"cs": "závažnost", "en": "severity"}


def _localize(key, channel, host, msg, sev, instance, title=None):
    """Function lang -> (title, text) for an incident."""
    from . import finding_text, finding_view, state, user_notify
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
        if code == "file_changed" and isinstance(params, dict):
            what = finding_text.file_change_name(params.get("files"), lang)
        t = title or f"{icon} [{instance}] {what}" + (f" — {host}" if host else "")
        body = finding_view.notice(finding_view.view(msg, lang, code, params, plugin, key, wait=True))
        return t, (f"{body}\n{_CATEGORY_LABELS[lang].get(category, channel)} — {_SEVERITY_PREFIX[lang]}: "
                   f"{_SEVERITY_LABELS[lang].get(sev, sev)}")
    return _f


def notify(key: str, channel: str, host: str, msg: str, severity: str = None,
           kind: str = "incident", cluster: str = "", status: str = None,
           title: str = None, plugin: str = "", localize=None, quiet: bool = False) -> int:
    """Sends a notification to the instance channel and to users' personal targets.

    kind: "incident" (user filters) or "report:<daily|weekly|ai_digest>"
    (user subscription). Returns the number of targets that were sent to.
    quiet: whoever would get the message finds it in the daily digest instead (quiet_events). Never a critical one.
    """
    from . import user_notify, utils
    key, host, msg = utils.whole_text(str(key)), utils.whole_text(str(host)), utils.whole_text(str(msg))
    title = utils.whole_text(title) if title else title
    throttle_key = f"notify_{key}"
    now_ts = time.time()
    with _throttle_lock:
        send, flapping = _agent_transition(key, host, now_ts)
        if not send:
            return 0
        # a time in the future (the clock ran ahead and was corrected) silences nothing
        if 0 <= now_ts - _throttle.get(throttle_key, 0) < _throttle_seconds(channel):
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
    own = user_notify.derive_severity(channel, severity, status)
    sev = own if kind != "incident" else user_notify.notify_severity(channel, severity, status, plugin, msg)
    raised = {"own_severity": own} if own != sev else {}
    quiet = quiet and kind == "incident" and sev != "critical"
    if quiet:
        _throttle.pop(throttle_key, None)      # nothing was said, so it must not silence the next one that has to be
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
    mine = user_notify.personal_channel(channel, plugin)          # Teams of the instance knows only the channel itself
    _loc = localize or (_localize(key, mine, host, msg, sev, instance, title) if body is None else None)
    if _loc and flapping:
        _loc = _with_flap_note(_loc)
    if _loc:
        _loc = functools.lru_cache(maxsize=None)(_loc)       # one text per language, not per person
        title, body = _loc("cs")

    results = []
    # Instance channel: categories are chosen by the admin in config notify_channels.
    if _teams_url(channel) and (kind.startswith("report:") or (not quiet and channel.lower() in getattr(config, 'NOTIFY_CHANNELS', ()))):
        results.append(_with_retry(notify_log.wrap_logged(_send_teams, "*", "teams", kind, channel, sev),
                                   title, body, channel, instance))
    with user_notify.one_reading():
        try:
            targets = user_notify.recipients(kind, mine, sev, host, cluster, plugin=plugin, **raised)
        except Exception as e:
            logger.warning(f"Notifier: recipient selection failed: {e}")
            targets = []
        # the recovery of an agent belongs to an outage that is over: the digest holds open findings only
        if not kind.startswith("report:") and not key.endswith("|agent_back"):
            try:
                user_notify.add_to_digest(mine, sev, host, cluster, plugin, title, body, lok=_loc, finding=key,
                                          instead=[t[0] for t in targets] if quiet else (),
                                          told=() if quiet else [t[0] for t in targets], **raised)
            except Exception as e:
                logger.warning(f"Notifier: adding to the daily digest failed: {e}")
        langs = {t[0]: user_notify.language(t[0]) for t in targets} if _loc and not quiet else {}
    for _u, _target_type, fn in [] if quiet else targets:
        fn = notify_log.wrap_logged(fn, _u, _target_type, kind, mine, sev, host, key)
        if kind.startswith("report:"):
            results.append(_with_retry(fn, *(_loc(langs[_u]) if _loc else (title, body))))
        else:
            t_u, b_u = title, body
            if _loc:
                try:
                    t_u, b_u = _loc(langs[_u])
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


def several_hosts(hosts) -> str:
    """The machine of a message about several ones: the first five. "…" stands for the rest and matches no machine, so
    somebody limited to some machines gets the message only when all of them are named and theirs."""
    names = list(dict.fromkeys(hosts))
    return ", ".join(names[:5] + ["…"] * (len(names) > 5))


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
    notify(f"souhrn_vyreseno_{int(time.time())}", channel_name, several_hosts(hosts),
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
        entry[0] = [t for t in entry[0] if 0 <= now - t < 3600]
        if len(entry[0]) >= _FILE_CHANGE_PER_HOUR:
            entry[1] += count
            return None
        entry[0].append(now)
        unsaid, entry[1] = entry[1], 0
        return unsaid, len(entry[0]) >= _FILE_CHANGE_PER_HOUR


def notify_file_change(key: str, channel: str, host: str, added: list) -> int:
    """Further changes of watched files added to an open finding: the message says what was added, not what the
    finding already held. Each set of changes has its own throttle key, so none is dropped as a repeat."""
    from . import finding_text, finding_view, quiet_events, state, state_issues_lifecycle, user_notify
    problem = state.get_problem(key) or {}
    if not added or state.is_ignored(key) or _snoozed(problem.get("snoozed_until")):
        return 0
    reorder = all(z.get("order") for z in added)
    system = any(state_issues_lifecycle.is_system_change(z) and not z.get("order") for z in added)
    quiet = quiet_events.from_deployment(added)
    if quiet or any(state_issues_lifecycle.is_root_key_change(z) for z in added):
        slot = (0, False)                  # a new key of root is announced however many changes came before
    else:
        slot = _file_change_slot(f"{key}|{'system' if system else 'other'}", len(added))
    if slot is None:
        return 0
    unsaid, last = slot
    severity = "low" if reorder else problem.get("severity")
    sev = user_notify.derive_severity(channel, severity, None)
    instance = getattr(config, 'INSTANCE_NAME', 'Sentinel')
    paths = ", ".join(str(z.get("path")) for z in added)

    def _loc(lang):
        lang = "en" if lang == "en" else "cs"
        what = finding_text.file_change_name(added, lang)
        first = ("Further change: %s" if lang == "en" else "Další změna: %s") % paths
        body = (first[:500] + "\n" + finding_view.notice(finding_view.view("", lang, "file_changed", {"files": added}), 900))[:1500]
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
                  plugin="agent_security_file_change", quiet=quiet)


def notify_grown(key: str, channel: str, host: str, msg: str, cluster: str = "", plugin: str = "", code=None,
                 params=None) -> int:
    """Something new and critical in a finding that is already open (also acknowledged or snoozed): the message says
    only what is new. At most a few per hour and finding, so changing texts cannot flood anybody."""
    from . import finding_text, finding_view, user_notify
    slot = _file_change_slot(f"{key}|grown", 1)
    if slot is None:
        return 0
    unsaid, last = slot
    instance = getattr(config, 'INSTANCE_NAME', 'Sentinel')

    def _loc(lang):
        en = lang == "en"
        lang = "en" if en else "cs"
        what = finding_text.detector_name(plugin, lang)
        body = ("New in an open finding: " if en else "Nově v otevřeném nálezu: ") + finding_view.notice(
            finding_view.view(msg, lang, code, params, plugin, key))
        if unsaid:
            body += ("\nNot announced before: %d (see the finding)." if en else "\nDříve neohlášeno: %d (viz nález).") % unsaid
        if last:
            body += ("\nFurther changes are only added to the finding for up to an hour." if en else
                     "\nDalší změny se až hodinu jen přidávají do nálezu.")
        category = user_notify.channel_category(channel)
        return (f"🚨 [{instance}] {what} — {host}", f"{body}\n{_CATEGORY_LABELS[lang].get(category, channel)} — "
                f"{_SEVERITY_PREFIX[lang]}: {_SEVERITY_LABELS[lang]['critical']}")
    digest = hashlib.sha256(str(msg).encode("utf-8", "replace")).hexdigest()[:16]
    title, body = _loc("cs")
    return notify(f"{key}|more|{digest}", channel, host, body, severity="critical", title=title, localize=_loc,
                  cluster=cluster, plugin=plugin)


def _notify_text(key, channel, host, cs, en, severity) -> int:
    instance = getattr(config, 'INSTANCE_NAME', 'Sentinel')

    def _loc(lang):
        title, body = en if lang == "en" else cs
        return f"⚠️ [{instance}] {title}", body
    title, body = _loc("cs")
    return notify(key, channel, host, body, severity=severity, title=title, localize=_loc)


def notify_flood(host: str, channel: str, limit: int) -> int:
    """One message instead of the hundredth finding of one machine."""
    return _notify_text(
        f"FLOOD|{host}", channel, host,
        (f"Příliš mnoho nálezů — {host}", f"Stroj {host} nahlásil během 10 minut víc než {limit} nových nálezů. Další "
         "jednotlivě neoznamuji, všechny jsou v Sentinelu."),
        (f"Too many findings — {host}", f"The machine {host} reported more than {limit} new findings within 10 minutes. "
         "Further ones are not announced one by one, all of them are in Sentinel."), "critical")


def notify_storage_failed(error: str) -> int:
    """The database cannot be written: a finding about it could not be stored either, so people are told directly."""
    return _notify_text(
        "SENTINEL|storage_failed", "infra", "sentinel",
        ("Sentinel nemůže zapisovat do databáze", f"Nové nálezy se neukládají ({error}). Uvolněte místo na disku databáze. "
         "Agenti si hlášení nechávají a pošlou je znovu."),
        ("Sentinel cannot write to its database", f"New findings are not stored ({error}). Free some space on the disk of the "
         "database. The agents keep their reports and send them again."), "critical")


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

def _teams_url(channel: str) -> str:
    """The webhook of this channel, '' when Teams is off or nobody gave the channel one."""
    if not getattr(config, 'TEAMS_ENABLED', False):
        return ''
    channels = getattr(config, 'TEAMS_CHANNELS', None) or {}
    # No fallback to the FIRST webhook found: reports then ended up in a random
    # channel. The channel's own webhook, then explicitly 'all'/'default', otherwise nothing.
    url = channels.get(channel) or channels.get('all') or channels.get('default') or ''
    if not url:
        logger.debug(f"Teams: channel '{channel}' has no webhook and there is no 'all'/'default'")
    return url


def _send_teams(title: str, body: str, channel: str, instance: str):
    ch_url = _teams_url(channel)
    if not ch_url:
        return False                              # nothing was sent, so nothing is recorded (notify_log.wrap_logged)
    try:
        requests.post(ch_url,
                      json={"poster": instance, "location": "Alert",
                            "body": {"messageBody": f"**{title}**\n{body}"}},
                      headers={"Content-Type": "application/json"}, timeout=8).raise_for_status()
    except Exception as e:
        logger.warning(f"Teams notify failed: {e}")
        raise   # 362: propagate to _with_retry, otherwise the retry queue is dead
