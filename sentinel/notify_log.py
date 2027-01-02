"""History of sent notifications — what reached whom, when, and whether it went through.

Without it there was no way to check afterwards whether notifications made sense
or why one did not arrive. The actual sending is recorded (including grouped
messages and every attempt of the retry queue), not just the intent. Kept for 30 days.
"""
import logging
import os
import sqlite3
import threading
import time

logger = logging.getLogger(__name__)
_write_count = {"n": 0}
_lock = threading.Lock()
RETENTION_DAYS = 30


def _conn():
    """Own file next to the main DB: writing history must not compete for the lock
    with saving findings (and vice versa)."""
    from . import state
    path = os.path.splitext(state.DB_FILE)[0] + "_notify_log.db"
    c = sqlite3.connect(path, timeout=10)
    c.execute("CREATE TABLE IF NOT EXISTS notify_log (id INTEGER PRIMARY KEY AUTOINCREMENT, "
              "ts TEXT DEFAULT (datetime('now')), username TEXT, target TEXT, kind TEXT, channel TEXT, "
              "severity TEXT, title TEXT, body TEXT, ok INTEGER, error TEXT)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_notify_log_user ON notify_log(username, id)")
    return c


def record_notification(username, target, kind, channel, severity, title, body, ok, error=""):
    from . import state
    if not os.path.exists(state.DB_FILE):
        return   # main DB does not exist (DB deleted by a finished test) — do not create an orphaned file
    try:
        with _lock:
            c = _conn()
            try:
                c.execute("INSERT INTO notify_log (username, target, kind, channel, severity, title, body, ok, error) "
                          "VALUES (?,?,?,?,?,?,?,?,?)",
                          (username or "*", target or "", kind or "", channel or "", severity or "",
                           str(title or "")[:300], str(body or "")[:2000], 1 if ok else 0, str(error or "")[:300]))
                _write_count["n"] += 1
                cleanup = _write_count["n"] % 200 == 1
                if cleanup:
                    c.execute("DELETE FROM notify_log WHERE ts < datetime('now', ?)", ("-%d days" % RETENTION_DAYS,))
                c.commit()
            finally:
                c.close()
    except Exception as e:
        logger.debug(f"notify_log: write failed: {e}")


# ── Outbox: messages that have not been delivered yet ───────────────────────
# Kept in the file, not in memory: a target that is down for hours or a restart of Sentinel must not lose them.
OUTBOX_MAX = 500
OUTBOX_MAX_AGE_S = 24 * 3600
# ref: the key given to notifier.notify; the phone application links its message to the finding by it
OUTBOX_META = ("username", "target", "kind", "channel", "severity", "host", "ref")
_OUTBOX_COLS = ("id", "username", "target", "kind", "channel", "severity", "host", "ref", "title", "body", "created", "attempts", "next_run", "sent_as")
# False = known to be empty, so that nothing is read every few seconds for no reason
_outbox_used = {"maybe": True}


def _outbox_conn():
    from . import state
    if not os.path.exists(state.DB_FILE):
        return None
    c = _conn()
    c.execute("CREATE TABLE IF NOT EXISTS notify_outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, target TEXT, "
              "kind TEXT, channel TEXT, severity TEXT, host TEXT, title TEXT, body TEXT, created REAL, attempts INTEGER, "
              "next_run REAL, ref TEXT DEFAULT '', sent_as TEXT DEFAULT '')")
    there = {r[1] for r in c.execute("PRAGMA table_info(notify_outbox)")}
    for col in {"ref", "sent_as"} - there:
        c.execute(f"ALTER TABLE notify_outbox ADD COLUMN {col} TEXT DEFAULT ''")
    return c


def _outbox(fn, default=None):
    try:
        with _lock:
            c = _outbox_conn()
            if c is None:
                return default
            try:
                with c:
                    return fn(c)
            finally:
                c.close()
    except Exception as e:                        # e.g. a full disk: the message stays in memory only
        logger.warning(f"notify_log: outbox: {e}")
        return default


_given_up: list = []          # (when, how many) in the last day; the self-check says so


def give_up(count, now=None):
    """Notes messages that will not be tried again."""
    _given_up.append((now or time.time(), count))


def given_up(now=None):
    since = (now or time.time()) - 86400
    _given_up[:] = [x for x in _given_up if x[0] >= since]
    return sum(n for _, n in _given_up)


def waiting() -> int:
    """How many messages wait in the outbox."""
    return _outbox(lambda c: c.execute("SELECT COUNT(*) FROM notify_outbox").fetchone()[0], 0)


def outbox_add(meta, title, body, now, next_run, attempts=0):
    """Stores an undelivered message; the same one is stored once. Returns its id, None when it could not be stored."""
    meta = tuple(meta) + ("",) * (len(OUTBOX_META) - len(meta))

    def add(c):
        known = c.execute("SELECT id FROM notify_outbox WHERE username=? AND target=? AND title=? AND body=?",
                          (meta[0], meta[1], str(title), str(body))).fetchone()
        if known:
            return known[0]
        rid = c.execute("INSERT INTO notify_outbox (username, target, kind, channel, severity, host, ref, title, body, created, "
                        "attempts, next_run) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                        meta + (str(title), str(body), now, attempts, next_run)).lastrowid
        c.execute("DELETE FROM notify_outbox WHERE id IN (SELECT id FROM notify_outbox ORDER BY severity='critical', id "
                  "LIMIT max(0, (SELECT COUNT(*) FROM notify_outbox) - ?))", (OUTBOX_MAX,))
        return rid
    rid = _outbox(add)
    _outbox_used["maybe"] = True                  # after the write: a read that came just before it found nothing
    return rid


def outbox_done(ids):
    if ids:
        _outbox(lambda c: c.executemany("DELETE FROM notify_outbox WHERE id=?", [(i,) for i in ids]))


def outbox_name(ids, created) -> str:
    """The name of a message made of these rows; sent again under the same one, a phone shows it once."""
    return "%s@%s" % (",".join(map(str, ids)), created)


def outbox_postpone(ids, next_run, error=None, name=""):
    """name: what the message was called. Kept when it may have arrived in spite of the error, then these rows go again
    under that name and are not joined with others."""
    name = name if getattr(error, "maybe_sent", False) else ""
    _outbox(lambda c: c.executemany("UPDATE notify_outbox SET attempts=attempts+1, next_run=?, "
                                    "sent_as=COALESCE(NULLIF(?, ''), sent_as) WHERE id=?", [(next_run, name, i) for i in ids]))


def outbox_rows(now):
    """Everything stored, oldest first; what is older than a day is dropped."""
    if not _outbox_used["maybe"]:
        return []

    def read(c):
        n = c.execute("DELETE FROM notify_outbox WHERE created < ?", (now - OUTBOX_MAX_AGE_S,)).rowcount
        if n:
            logger.warning("notifier: %d message(s) given up, their target did not answer for a day", n)
            give_up(n)
        return [dict(zip(_OUTBOX_COLS, r)) for r in
                c.execute("SELECT %s FROM notify_outbox ORDER BY id" % ", ".join(_OUTBOX_COLS))]
    _outbox_used["maybe"] = False                 # an add that comes meanwhile sets it again
    rows = _outbox(read, [])
    if rows:
        _outbox_used["maybe"] = True
    return rows


def wrap_logged(fn, username, target, kind, channel, severity, host="", ref="", hosts=""):
    """fn(title, body, ...) — records every call; lets the exception propagate (retry queue).
    hosts: every machine a message about several findings names; checked again when it waited in the outbox.
    A function with the attribute wants_about also gets what the message is about and its name (outbox_name)."""
    more = {"about": {"kind": kind, "channel": channel, "severity": severity, "host": host, "ref": ref}} \
        if getattr(fn, "wants_about", False) is True else {}

    def _logged(*a, name="", **k):
        if more:
            k["about"] = dict(more["about"], name=name)
        title = a[0] if a else k.get("title", "")
        body = a[1] if len(a) > 1 else k.get("body", "")
        try:
            if fn(*a, **k) is False:          # there was nothing left to tell (people_notify)
                return
        except Exception as e:
            record_notification(username, target, kind, channel, severity, title, body, False, e)
            raise
        record_notification(username, target, kind, channel, severity, title, body, True)
    _logged.outbox = (username, target, kind or "", channel or "", severity or "", hosts or host or "", ref or "")
    if more:                                      # a summary of several findings is about none of them
        _logged.of_several = lambda sev: wrap_logged(fn, username, target, kind, channel, sev)
    _logged.__name__ = getattr(fn, "__name__", "send")
    return _logged


def anything_delivered() -> bool:
    """Has a notification ever got through (in what is kept)?"""
    c = _conn()
    try:
        return bool(c.execute("SELECT 1 FROM notify_log WHERE ok=1 LIMIT 1").fetchone())
    finally:
        c.close()


def list_entries(username=None, errors_only=False, limit=200, messages_only=False):
    """Latest records; username=None = all (superadmin). messages_only: nothing about findings, for whoever may not see them."""
    q = "SELECT id, ts, username, target, kind, channel, severity, title, body, ok, error FROM notify_log"
    cond, arg = [], []
    if username is not None:
        cond.append("username=?" if messages_only else "(username=? OR username='*')"); arg.append(username)
    if messages_only:
        cond.append("kind IN ('message', 'test')")
    if errors_only:
        cond.append("ok=0")
    if cond:
        q += " WHERE " + " AND ".join(cond)
    q += " ORDER BY id DESC LIMIT ?"; arg.append(max(1, min(int(limit), 500)))
    c = _conn()
    try:
        cols = ("id", "ts", "username", "target", "kind", "channel", "severity", "title", "body", "ok", "error")
        return [dict(zip(cols, r)) for r in c.execute(q, arg).fetchall()]
    finally:
        c.close()
