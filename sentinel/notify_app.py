"""The phone application as a way of personal notifications, through the service sentinel-notify.

The service only carries sealed messages: the content is encrypted for each phone and signed here, so the service can
neither read nor forge it (its PROTOCOL.md is the contract). Off until a superadmin sets the address and the source key.

Where things are kept: the settings in kv_settings (both keys encrypted like the webhook ID of Home Assistant), the phones
in `user_phones` of the main database, and what belongs to messages under way (open events) next to the
outbox in the notify_log file. A phone being removed keeps its row without a name until the service confirms the deletion.

tick() is called by the retry thread of the notifier and does its work in a pool of one worker, so a service that hangs or
answers slowly never holds what other ways need. A request has a deadline, and while the service is known not to work,
only the sign of life asks it again.
"""
import base64
import hashlib
import ipaddress
import json
import logging
import math
import re
import secrets
import sqlite3
import threading
import time
import urllib.parse

from . import background, config, notify_log, outbound

try:
    import nacl.bindings
    import nacl.public
    import nacl.signing
except (ImportError, OSError):                # the way is then offered to nobody, everything else works
    nacl = None

logger = logging.getLogger("sentinel.notify_app")

SETTING = "notify_app"
ALIVE_S = 300                                 # sign of life
PROBE_S = 60                                  # the same while the service does not work
DEADLINE_S = 15                               # the longest one request may take, however slowly the answer drips
SLOW_DOWN_S = 120                             # refusing requests for their number this long is a failure too
DOWN_AFTER_S = 900                            # silent this long = a finding for administrators
EXPIRY_S = 7 * 86400                          # the most the protocol allows
PAIRING_S = 600
POLL_S = 2.5                                  # an open pairing asks the service at most this often
MAX_PHONES = 10                               # of one person
CLOCK_AHEAD_S = 240                           # the service accepts a clock up to 5 minutes ahead
MAX_TEXT = 15 * 1024 - 1                      # with the padding, the signature and the seal it stays under 16 KiB
_BATCH = 50                                   # messages in one request, the most the protocol allows
_MAX_ANSWER = 256 * 1024
_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_CODE = re.compile(r"^[A-Za-z0-9_-]{1,200}$")
_SOURCE_KEY = re.compile(r"^src_[A-Za-z0-9-]{1,64}_[A-Za-z0-9_-]{20,128}$")


class ServiceError(RuntimeError):
    """`code` is a word the page has a text for. maybe_sent: the request may have been done although it failed."""

    def __init__(self, code, text="", status=0, maybe_sent=False):
        super().__init__(text or code)
        self.code, self.status, self.maybe_sent = code, status, maybe_sent


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _unb64(text) -> bytes:
    text = str(text)
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# ── settings ────────────────────────────────────────────────────────────────

_cache = {"db": None, "conf": {}}


def _conn():
    from .state_base import _get_conn
    return _get_conn()


def _conf() -> dict:
    """{"on", "url", "source_key", "signing_key"} with the keys readable; {} when nothing is set."""
    from . import state, user_notify
    if _cache["db"] == state.DB_FILE:
        return _cache["conf"]
    try:
        c = _conn()
        try:
            row = c.execute("SELECT value FROM kv_settings WHERE key=?", (SETTING,)).fetchone()
        finally:
            c.close()
    except sqlite3.Error as e:                # not remembered: the next question reads it again
        logger.debug(f"notify_app: settings cannot be read: {e}")
        return {}
    conf = json.loads(row[0]) if row else {}
    for k in ("source_key", "signing_key"):
        if conf:
            conf[k] = user_notify._decrypt(conf.get(k) or "")
    _cache.update(db=state.DB_FILE, conf=conf)
    return conf


def why_not() -> str:
    """Why the way cannot be used: "library", "off", "keys" (SECRET_KEY has changed); "" = it can."""
    conf = _conf()
    if not conf.get("on"):
        return "off"
    if nacl is None:
        return "library"
    return "" if conf["source_key"] and conf["signing_key"] else "keys"


def ready() -> bool:
    return not why_not()


def _here(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def url_problem(url: str) -> str:
    """"" when the server may talk to this address: https to a public one or to a host config.yaml names, or a
    service on this very machine."""
    from .routes.system_tools import is_private_url
    try:
        p = urllib.parse.urlparse(url)
        host = p.hostname or ""
        p.port                                # noqa: B018 - raises on a bad one
    except ValueError:
        return "address"
    if not host or p.username or p.password or p.query or p.fragment or p.path not in ("", "/"):
        return "address"
    if _here(host):
        return "" if p.scheme in ("http", "https") else "https"
    if p.scheme != "https":
        return "https"
    return "private" if is_private_url(url) else ""


def settings_view() -> dict:
    """For the page of a superadmin; the keys never leave the server."""
    conf = _conf()
    return {"library": nacl is not None, "on": bool(conf.get("on")), "url": conf.get("url", ""),
            "source_key_set": bool(conf.get("source_key")), "problem": why_not() if conf.get("on") else "",
            "phones": len(_phones()), "down_since": _health["since"] or _health["refused"], "down": "no_answer" if _health["since"] else "clock", "error": _health["error"]}


def save(data: dict) -> dict:
    """Stores the settings. source_key: empty or missing = keep, for the same address only. The signing key is made here, once. Phones belong to
    one source of one service, so another address or another source disconnects them. ValueError(code)."""
    global _pair
    from . import user_notify
    old = _conf()
    conf = {"on": data.get("on") is True, "url": str(data.get("url") or "").strip().rstrip("/"),
            "source_key": str(data.get("source_key") or "").strip(),
            "signing_key": old.get("signing_key", "")}
    if not conf["source_key"] and conf["url"] == old.get("url"):
        conf["source_key"] = old.get("source_key", "")
    if conf["url"] or conf["on"]:
        problem = url_problem(conf["url"])
        if problem:
            raise ValueError(problem)
    if conf["url"] and not conf["source_key"] and old.get("source_key"):          # the stored one belongs to the address before
        raise ValueError("source_key")
    if conf["source_key"] and not _SOURCE_KEY.match(conf["source_key"]):
        raise ValueError("source_key")
    if conf["on"] and nacl is None:
        raise ValueError("library")
    if conf["on"] and not conf["source_key"]:
        raise ValueError("source_key")

    def source(c):
        return c.get("url"), str(c.get("source_key") or "").split("_")[1:2]
    lost = bool(_phones()) and (source(conf) != source(old) or not conf["signing_key"])
    if lost and not data.get("disconnect"):
        raise ValueError("phones")            # the page asks first
    if not conf["signing_key"] and nacl is not None:
        conf["signing_key"] = _b64(bytes(nacl.signing.SigningKey.generate()))
    if lost:
        for p in _phones():
            _forget(p["id"])
        if not old.get("on"):                 # the old service may not be asked: its administrator revokes the source
            _delete_rows("state='removing'")
        _remove_forgotten()
        _delete_rows("state='removing'")
    stored = dict(conf, source_key=user_notify._encrypt(conf["source_key"]) if conf["source_key"] else "",
                  signing_key=user_notify._encrypt(conf["signing_key"]) if conf["signing_key"] else "")
    c = _conn()
    try:
        with c:
            c.execute("INSERT INTO kv_settings(key, value, updated_at) VALUES(?,?,datetime('now')) ON CONFLICT(key) DO "
                      "UPDATE SET value=excluded.value, updated_at=excluded.updated_at", (SETTING, json.dumps(stored)))
    finally:
        c.close()
    if source(conf) != source(old) or conf["signing_key"] != old.get("signing_key"):
        with _pair_lock:                      # these codes belong to the service or the key that is gone
            _pair = None
            _spare.clear()
    _cache["db"] = None
    _last.clear()
    _strange.clear()
    _health.update(since=None, error="", told=False, slow=None, refused=None)
    return settings_view()


# ── statistics ──────────────────────────────────────────────────────────────

STATS_NEEDS = "2026.12.004"                   # the first version of the service that counts


def _number(value) -> int:
    ok = isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 2 ** 53
    return value if ok else 0


def _window(value) -> dict:
    value = value if isinstance(value, dict) else {}
    out = {k: _number(value.get(k)) for k in ("delivered", "expired", "dropped", "refused")}
    return dict(out, **{k: None if value.get(k) is None else _number(value.get(k)) for k in ("median", "worst")})


def _last_sent():
    """When the service last took a message: since the start, else from the history of notifications."""
    if _health["sent"]:
        return _health["sent"]

    def last(c):
        row = c.execute("SELECT CAST(strftime('%s', max(ts)) AS INTEGER) FROM notify_log WHERE target='app' AND ok=1").fetchone()
        return row[0]
    return _db(last)


def statistics() -> dict:
    """For the window of a superadmin, asked for only while it is open. Counts and times only; the names of the phones
    and of their owners come from this database. `problem` is a word the page has a text for."""
    out = {"problem": why_not(), "reachable": False, "last_sent": _last_sent(), "needs": STATS_NEEDS, "stats": None}
    if out["problem"]:
        return out
    try:
        a = _call("GET", "/v1/stats", probe=True)
    except ServiceError as e:
        out["reachable"] = e.status == 404
        out["problem"] = "old" if e.status == 404 else e.code
        return out
    total = a.get("total") if isinstance(a.get("total"), dict) else {}
    there = {p["id"]: p for p in _list(a, "phones") if _is_id(p.get("id"))}
    phones = []
    for p in _phones():
        s = there.get(p["id"], {})
        phones.append({"name": p["name"], "user": p["username"], "connected": s.get("connected") is True,
                       "seen": _time(s.get("seen")), "waiting": _number(s.get("waiting")),
                       "day": _window(s.get("day")), "week": _window(s.get("week"))})
    hours = [[h[0], _number(h[1]), _number(h[2])] for h in (a.get("hours") if isinstance(a.get("hours"), list) else [])[:200]
             if isinstance(h, list) and len(h) == 3 and _time(h[0])]
    out.update(reachable=True, stats={
        "now": _time(a.get("now")) or time.time(), "phones": sorted(phones, key=lambda p: (p["user"], p["name"])),
        "hours": hours, "total": {"connected": _number(total.get("connected")), "waiting": _number(total.get("waiting")),
                                  "day": _window(total.get("day")), "week": _window(total.get("week"))}})
    return out


_seen = {"at": 0.0, "phones": {}}


def seen_phones() -> dict:
    """{phone id: (connected now, last seen or None)} for the list of clients; asked at most once a minute, and not while
    the service is known not to work."""
    if not ready() or _health["since"]:
        return {}
    if _seen["at"] and time.monotonic() - _seen["at"] < 60:
        return _seen["phones"]
    _seen["at"] = time.monotonic()
    try:
        answer = _call("GET", "/v1/stats", probe=True)
        _seen["phones"] = {p["id"]: (p.get("connected") is True, _time(p.get("seen")))
                           for p in _list(answer, "phones") if _is_id(p.get("id"))}
    except ServiceError:
        _seen["phones"] = {}
    return _seen["phones"]


# ── requests to the service ─────────────────────────────────────────────────

# slow: refusing for too many requests since; refused: it answers, but takes no message since
_health = {"since": None, "error": "", "told": False, "slow": None, "refused": None, "sent": None}


def _request(url: str, key: str, method: str, path: str, body=None):
    """(status, answer, error, whether it was sent, word for the error). Changes nothing about the known state of the service."""
    status, raw = 0, b""
    here = _here(urllib.parse.urlsplit(url).hostname or "")
    with outbound.Deadline(DEADLINE_S, here) as deadline:
        try:
            with outbound.session() as session:
                with session.request(method, url + path, json=body, timeout=(5, 10), allow_redirects=False, stream=True,
                                     headers={"Authorization": "Bearer " + key}) as r:
                    raw = r.raw.read(_MAX_ANSWER + 1, decode_content=True)
                    status = r.status_code
            error, asked, code = "", True, ""
        except outbound.Refused as e:         # the name may lead elsewhere since the address was saved
            asked, code = False, e.code
            error = "has an address that leads to an internal network" if e.code == "private" else "has an unknown name"
        except Exception as e:                # noqa: BLE001 - requests lets some errors of urllib3 through
            asked, code = True, "no_answer"
            error = "does not answer (%s)" % type(e).__name__
        if deadline.over:
            error, code = "does not finish its answer in %d s" % DEADLINE_S, "no_answer"
    return status, raw, error, asked, code


def check(data: dict) -> None:
    """Asks the service at the address and with the key from the form, stores nothing. An empty key = the stored one, which
    goes only to the stored address. ValueError(code) for a wrong form, ServiceError when the service does not work."""
    conf = _conf()
    url = str(data.get("url") or "").strip().rstrip("/") if "url" in data else conf.get("url", "")
    problem = url_problem(url)
    if problem:
        raise ValueError(problem)
    stored = conf.get("source_key", "") if url == conf.get("url") else ""
    key = str(data.get("source_key") or "").strip() or stored
    if not _SOURCE_KEY.match(key):
        raise ValueError("source_key")
    if ready() and key == stored:
        _call("GET", "/v1/devices", probe=True)          # what is in use: its known state follows the answer
        return
    status, raw, error, _asked, code = _request(url, key, "GET", "/v1/devices")
    if error:
        raise ServiceError("private" if code == "private" else "no_answer", "the notification service " + error)
    if status in (401, 429):
        raise ServiceError("refused" if status == 401 else "slow_down", f"notification service: HTTP {status}", status)
    try:
        answer = json.loads(raw)
    except (ValueError, RecursionError):
        answer = None
    if status != 200 or not isinstance(answer, dict) or not isinstance(answer.get("devices"), list):
        raise ServiceError("no_answer", f"notification service: HTTP {status}", status)


def _call(method: str, path: str, body=None, probe: bool = False):
    """One request. While the service is known not to work, it fails at once; only a probe really asks."""
    conf = _conf()
    if not ready():
        raise ServiceError(why_not() or "off")
    if _health["since"] and not probe:
        raise ServiceError("no_answer", "the notification service does not work now")
    status, raw, error, asked, _code = _request(conf["url"], conf["source_key"], method, path, body)
    if error:
        _failed(error)
        raise ServiceError("no_answer", "the notification service does not answer", maybe_sent=asked)
    if status in (401, 403) or status >= 500 or 300 <= status < 400 or len(raw) > _MAX_ANSWER:
        _failed("refuses the source key" if status == 401 else "answers HTTP %d" % status)
        raise ServiceError("refused" if status == 401 else "no_answer", f"notification service: HTTP {status}", status,
                           maybe_sent=status in (200, 502, 504))      # 502, 504: a proxy that lost the answer
    if status == 429:
        now = time.time()
        _health["slow"] = _health["slow"] or now
        if now - _health["slow"] >= SLOW_DOWN_S:
            _failed("refuses requests, there are too many of them (HTTP 429)")
        raise ServiceError("slow_down", "notification service: HTTP 429", status)
    try:
        answer = json.loads(raw) if raw.strip() else {}
    except (ValueError, RecursionError):
        answer = None
    if not isinstance(answer, dict):
        _failed("sends something else than the service would")
        raise ServiceError("no_answer", "the notification service sent an unreadable answer", maybe_sent=True)
    _health.update(since=None, error="", slow=None)
    if status >= 400:
        word = str(answer.get("error") or "")[:40]
        raise ServiceError(word or "bad_request", f"notification service: HTTP {status} {word}", status)
    return answer


def _failed(error: str) -> None:
    _health.update(since=_health["since"] or time.time(), error=error)


def _list(answer: dict, name: str) -> list:
    value = answer.get(name)
    return [x for x in value if isinstance(x, dict)] if isinstance(value, list) else []


def _devices() -> list:
    """The devices the service knows. An answer without the list must not look like a service without devices."""
    answer = _call("GET", "/v1/devices")
    if not isinstance(answer.get("devices"), list):
        raise ServiceError("no_answer", "the notification service sent no list of devices")
    return [d for d in _list(answer, "devices") if _is_id(d.get("id"))]


def _is_id(value) -> bool:
    return isinstance(value, str) and bool(_ID.match(value))


def _time(value):
    """A time the service sent, None when it cannot be one."""
    ok = isinstance(value, (int, float)) and not isinstance(value, bool) and 0 < value < 4e9 and math.isfinite(value)
    return float(value) if ok else None


def _text(value, longest: int) -> str:
    return value[:longest].encode("utf-8", "replace").decode() if isinstance(value, str) else ""


def down(now: float = None):
    """What the service does when it has not worked for a while (selfcheck); None = it works or is not used."""
    since, reason = _health["since"] or _health["refused"], why_not()
    if reason == "keys":
        return "cannot be used, the stored keys cannot be read (SECRET_KEY has changed)"
    if reason == "library":
        return "cannot be used, the library PyNaCl is missing"
    if reason or not since or (now or time.time()) - since < DOWN_AFTER_S:
        return None
    return _health["error"] if _health["since"] else "refuses messages, the clock of this server may be wrong"


# ── phones ──────────────────────────────────────────────────────────────────

_COLS = ("id", "username", "name", "public_key", "state", "created")


def _phones(username: str = None, state: str = "active") -> list:
    q, arg = "SELECT %s FROM user_phones WHERE state=?" % ", ".join(_COLS), [state]
    if username is not None:
        q += " AND username=?"
        arg.append(username)
    try:
        c = _conn()
        try:
            return [dict(zip(_COLS, r)) for r in c.execute(q + " ORDER BY created", arg)]
        finally:
            c.close()
    except sqlite3.OperationalError as e:     # an old database before init_db
        logger.debug(f"notify_app: phones cannot be read: {e}")
        return []


def _write(sql: str, arg=()) -> int:
    from .state_base import db_lock
    with db_lock:
        c = _conn()
        try:
            with c:
                return c.execute(sql, arg).rowcount
        finally:
            c.close()


def _delete_rows(where: str, arg=()) -> int:
    return _write("DELETE FROM user_phones WHERE " + where, arg)


def may_have(username: str) -> bool:
    """Phones are for everybody who may read messages: an account that exists, is enabled and has a role."""
    from . import auth, user_notify
    return auth.account_role(username) in user_notify.MESSAGE_ROLES


def _may_get(username: str, about: dict) -> bool:
    """Findings, digests, duties and reports are only for administrators; the others get messages of people and a test."""
    from . import auth, user_notify
    return "message" in about or about.get("kind") == "test" or auth.account_role(username) in user_notify.NOTIFY_ROLES


def has_phone(username: str) -> bool:
    from . import user_notify
    owners = user_notify.phone_owners()          # read once for one message; the account itself is always asked
    return ready() and (bool(_phones(username)) if owners is None else username in owners) and may_have(username)


def phones_of(username: str) -> list:
    """The phones of one person for the page."""
    if ready() and _due("page", time.time(), 30):
        try:
            refresh_devices(time.time())
        except ServiceError:
            pass                              # shown as they were known last
    return [{"id": p["id"], "name": p["name"], "created": p["created"]} for p in _phones(username)]


def _forget(phone_id: str) -> None:
    """From now on nothing goes to this phone and nobody owns it; the service is told by _remove_forgotten()."""
    _write("UPDATE user_phones SET state='removing', username='', name='' WHERE id=?", (phone_id,))


def _remove_forgotten() -> bool:
    """Deletes the forgotten phones at the service as well. False = it did not answer, tried again later."""
    for p in _phones(state="removing"):
        try:
            _call("DELETE", "/v1/devices/" + urllib.parse.quote(p["id"], safe=""))
        except ServiceError as e:
            if e.status != 404:
                return False
        _delete_rows("id=? AND state='removing'", (p["id"],))
    return True


def disconnect(username: str, phone_id: str) -> bool:
    """The person disconnects their own phone. LookupError when it is not theirs. Returns whether the service knows already."""
    if phone_id not in [p["id"] for p in _phones(username)]:
        raise LookupError(phone_id)
    _forget(phone_id)
    return _remove_forgotten()


def disconnect_user(username: str) -> int:
    """Every phone of this person, and what is remembered about messages to them. Does not wait for the service."""
    phones = _phones(username)
    for p in phones:
        _forget(p["id"])
    background.submit("notify_app", _end_pairing, username)      # an open pairing may be waiting for the service just now
    if phones:
        _db(lambda c: c.execute("DELETE FROM app_events WHERE username=?", (username,)))
        background.submit("notify_app", _remove_forgotten)
        logger.warning("notify_app: %d phone(s) of an account without access disconnected", len(phones))
    return len(phones)


_no_access = set()


def check_access(sure: bool = False) -> None:
    """Disconnects the phones of people who may not have them any more. The regular check wants to see it twice: an account
    that could not be read for a moment looks the same as a deleted one, and pairing again needs the person."""
    global _no_access
    lost = {u for u in {p["username"] for p in _phones()} if not may_have(u)}
    for u in lost if sure else lost & _no_access:
        disconnect_user(u)
    _no_access = lost


def access_changed(username: str) -> None:
    """Called when an account was disabled, deleted or given another role. The change itself must never fail on this."""
    try:
        from . import auth, user_notify
        user_notify.role_changed(username, auth.account_role(username))
        if not may_have(username):
            disconnect_user(username)
    except Exception as e:                    # noqa: BLE001 - the regular check does it
        logger.warning(f"notify_app: phones of a changed account: {e}")


_strange = {}                                 # active phones of the service that belong to nobody here: {id: (seen first, seen last)}
STRANGE_AFTER_S, STRANGE_LONGEST_S = 600, 7 * 86400


def strange() -> int:
    """How many phones look connected and get nothing, because this database does not know them (it was restored)."""
    return sum(last - first >= STRANGE_AFTER_S for first, last in _strange.values()) if ready() else 0


def refresh_devices(now: float) -> None:
    """A phone the service does not know any more is not connected: its messages would be refused. One that only the service
    knows is told by the self-check, and disconnected after a week: not sooner, this may be a copy started for a test."""
    devices = _devices()
    known = {d["id"] for d in devices}
    ours = {p["id"] for s in ("active", "removing") for p in _phones(state=s)}
    lost = {d["id"] for d in devices if d.get("state") == "active"} - ours
    for i in set(_strange) - lost:
        del _strange[i]
    for i in lost:
        _strange[i] = (_strange.get(i, (now,))[0], now)
        if now - _strange[i][0] >= STRANGE_LONGEST_S:
            _refuse_device(i)
    for p in _phones():
        if p["id"] not in known and _delete_rows("id=? AND state='active'", (p["id"],)):
            _tell(p["username"], ("Telefon byl odpojen", f"Telefon {p['name']} už není připojený, zprávy z tohoto Sentinelu "
                                  "na něj nechodí. Znovu ho přidáte v Moje notifikace."),
                  ("A phone was disconnected", f"The phone {p['name']} is not connected any more and gets no messages from "
                   "this Sentinel. Add it again in My notifications."))


def _tell(username: str, cs: tuple, en: tuple) -> int:
    """Something about the phones themselves, so by another way. 0 = the person has none (the list in the page says it)."""
    from . import notifier, user_notify
    for u, _role, s, enc in user_notify._all_users():
        way = next((w for w in user_notify._ready(s, enc, u) if w != "app"), "") if u == username else ""
        if way:
            title, body = en if s.get("lang") == "en" else cs
            instance = getattr(config, "INSTANCE_NAME", "Sentinel")
            notifier._with_retry(notify_log.wrap_logged(user_notify._way(way, s, enc, u), u, way, "reminder", "", ""),
                                 f"📱 [{instance}] {title}", body)
            return 1
    return 0


# ── pairing ─────────────────────────────────────────────────────────────────
# One at a time for the whole instance: the service does not say which code a phone used, so with two of them open one
# person would be shown the phone of the other. Kept in memory; after a restart the person simply starts again.

_pair = None
_spare = {}                                   # person: a code nobody used; the service allows only a few open ones
_pair_lock = threading.RLock()


def fingerprint(signing_public: bytes, box_public: bytes) -> str:
    h = hashlib.sha256(b"sentinel-notify-fp-v1" + signing_public + box_public).hexdigest()[:20]
    return " ".join(h[i:i + 4] for i in range(0, 20, 4))


def _signing_key():
    return nacl.signing.SigningKey(_unb64(_conf()["signing_key"]))


def _abandon() -> None:
    """Ends the open pairing; a phone that already used the code and was not confirmed is deleted, an unused code is kept."""
    global _pair
    pair, _pair = _pair, None
    if pair and pair["device"]:
        _refuse_device(pair["device"]["id"])
    elif pair:
        _spare[pair["user"]] = pair


def _refuse_device(device: str) -> None:
    _write("INSERT OR IGNORE INTO user_phones (id, username, name, public_key, state, created) VALUES (?,'','','','removing',?)",
           (device, time.time()))
    background.submit("notify_app", _remove_forgotten)


def _end_pairing(username: str) -> None:
    with _pair_lock:
        if _pair and _pair["user"] == username:
            _abandon()
        _spare.pop(username, None)


def _candidates(pair: dict, devices: list) -> list:
    """Phones that used the code of this pairing. One that is somebody's already is never offered again."""
    ours = {p["id"] for s in ("active", "removing") for p in _phones(state=s)}
    return [d for d in devices if d.get("state") == "pending" and d["id"] not in pair["before"] and d["id"] not in ours
            and d.get("pairing") in (None, pair["pairing"])]


def pair_start(username: str) -> dict:
    """{"uri", "left"}: what the QR code holds and how many seconds it works."""
    global _pair
    if not may_have(username):
        raise ServiceError("forbidden")
    if len(_phones(username)) >= MAX_PHONES:
        raise ServiceError("phones_many")
    with _pair_lock:
        now = time.monotonic()
        # a window closed together with the browser stops asking; then the next person need not wait for the code to expire
        if _pair and _pair["user"] != username and now < _pair["until"] and now - _pair["asked"] < 120:
            raise ServiceError("busy")
        _abandon()
        pair = _spare.get(username)
        if pair and pair["until"] - now > 120:
            if now - pair["polled"] >= POLL_S:
                used = _candidates(pair, _devices())
                pair["polled"] = now
                for d in used:                # somebody scanned it and the window was closed before the comparison
                    _refuse_device(d["id"])
                pair = None if used else pair
        else:
            pair = None
        _spare.pop(username, None)
        if not pair:
            before = {d["id"] for d in _devices()}
            a = _call("POST", "/v1/pairings", {})
            code = a.get("code")
            if not isinstance(code, str) or not _CODE.match(code):
                raise ServiceError("no_answer", "the notification service gave no code")
            left = (_time(a.get("expires")) or 0) - time.time()
            left = left if 0 < left < PAIRING_S else PAIRING_S
            uri = "sentinel-notify:1?" + urllib.parse.urlencode(
                {"u": _conf()["url"], "c": code, "k": _b64(bytes(_signing_key().verify_key)),
                 "n": getattr(config, "INSTANCE_NAME", "Sentinel")}, quote_via=urllib.parse.quote)
            pair = {"user": username, "until": now + left, "before": before, "device": None, "pairing": a.get("pairing"),
                    "uri": uri, "polled": -POLL_S}
        _pair = dict(pair, asked=now)
        return {"uri": _pair["uri"], "left": int(_pair["until"] - now)}


def pair_state(username: str) -> dict:
    """{"state": "none" | "waiting" | "found", "left", "device"}. The phone found first stays the one of this pairing."""
    with _pair_lock:
        now = time.monotonic()
        if not _pair or _pair["user"] != username:
            return {"state": "none"}
        if now >= _pair["until"]:
            _abandon()
            return {"state": "none"}
        _pair["asked"] = now
        if not _pair["device"] and now - _pair["polled"] >= POLL_S:
            _pair["polled"] = now
            for d in _candidates(_pair, _devices()):
                try:
                    public = _unb64(d.get("public_key"))
                except ValueError:
                    continue
                if len(public) == 32:
                    _pair["device"] = {"id": d["id"], "name": _text(d.get("name"), 60), "public_key": _b64(public),
                                       "fingerprint": fingerprint(bytes(_signing_key().verify_key), public)}
                    _pair["until"] = now + PAIRING_S          # time to compare
                    break
        dev = _pair["device"]
        return {"state": "found" if dev else "waiting", "left": int(_pair["until"] - now),
                "device": {k: dev[k] for k in ("id", "name", "fingerprint")} if dev else None}


def pair_finish(username: str, phone_id: str, same: bool) -> bool:
    """The person compared the fingerprints. The key they were shown is the one stored and used ever after."""
    global _pair
    with _pair_lock:
        dev = _pair["device"] if _pair and _pair["user"] == username and time.monotonic() < _pair["until"] else None
        if not dev or dev["id"] != phone_id:
            raise ServiceError("gone")
        if not same:
            _abandon()
            return False
        if not may_have(username):
            raise ServiceError("forbidden")
        _call("POST", "/v1/devices/%s/confirm" % urllib.parse.quote(phone_id, safe=""), {}, probe=True)
        _write("INSERT INTO user_phones (id, username, name, public_key, state, created) VALUES (?,?,?,?,'active',?)",
               (phone_id, username, dev["name"], dev["public_key"], time.time()))
        _pair = None
        return True


def pair_cancel(username: str) -> None:
    with _pair_lock:
        if _pair and _pair["user"] == username:
            _abandon()


# ── messages ────────────────────────────────────────────────────────────────

def _db(fn, default=None):
    """fn(connection) on the file of the outbox."""
    from . import state
    import os
    if not os.path.exists(state.DB_FILE):
        return default
    with notify_log._lock:
        c = notify_log._conn()
        try:
            c.execute("CREATE TABLE IF NOT EXISTS app_events (event TEXT PRIMARY KEY, username TEXT, ref TEXT, channel TEXT, "
                      "host TEXT, title TEXT, created REAL, closed REAL, iat INTEGER, devices TEXT DEFAULT '')")
            c.execute("CREATE INDEX IF NOT EXISTS idx_app_events ON app_events(username, ref)")
            with c:
                return fn(c)
        finally:
            c.close()


def seal(signing_key, box_public: bytes, head: str, content: dict) -> str:
    """The box of one phone: signed for this very phone and head, padded so that its size tells little."""
    while True:
        raw = json.dumps(content, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "replace")
        over = len(raw) - MAX_TEXT
        if over <= 0:
            break
        content = dict(content, text=content["text"][:-(over // 4 + 1)])
    text = nacl.bindings.sodium_pad(raw, 1024)
    signed = b"sentinel-notify-msg-v1" + box_public + hashlib.sha256(head.encode()).digest() + text
    sig = signing_key.sign(signed).signature
    return _b64(nacl.public.SealedBox(nacl.public.PublicKey(box_public)).encrypt(sig + text))


def _message(signing_key, phone: dict, event: str, content: dict, iat: int, lifetime: int = EXPIRY_S, name: str = ""):
    """One message for the service. The same name gives the same id: sent again, the phone shows it once."""
    ident = hashlib.blake2b(f"{phone['id']} {name}".encode(), digest_size=16, key=bytes(signing_key)).hexdigest() if name else \
        secrets.token_hex(16)
    head = json.dumps({"v": 1, "id": ident, "dev": phone["id"], "iat": iat, "exp": iat + lifetime,
                       "urgent": content["severity"] == "critical", "event": event}, separators=(",", ":"))
    box = seal(signing_key, _unb64(phone["public_key"]), head, dict({"v": 1, "at": iat}, **content))
    return {"device": phone["id"], "head": head, "box": box}


def _stamp(event: str = "") -> int:
    """The time of a message. In one event it only grows, a message with an older one would be thrown away; not further than
    the service accepts, when the clock was corrected back."""
    now = int(time.time())

    def later(c):
        row = c.execute("SELECT iat FROM app_events WHERE event=?", (event,)).fetchone()
        iat = max(now, min((row[0] or 0) + 1 if row else 0, now + CLOCK_AHEAD_S))
        c.execute("UPDATE app_events SET iat=? WHERE event=?", (iat, event))
        return iat
    return _db(later, now) if event else now


def _sent_to(event: str, devices: set) -> None:
    """These phones know the event; only they are told when it ends."""
    def add(c):
        row = c.execute("SELECT devices FROM app_events WHERE event=?", (event,)).fetchone()
        if row:
            c.execute("UPDATE app_events SET devices=? WHERE event=?", (" ".join(sorted(set(row[0].split()) | devices)), event))
    _db(add)


def _post(messages: list) -> set:
    """Hands the messages over; returns the phones whose message the service took."""
    phones, taken, refused = {json.loads(m["head"])["id"]: m["device"] for m in messages}, set(), set()
    for i in range(0, len(messages), _BATCH):
        for r in _list(_call("POST", "/v1/messages", {"messages": messages[i:i + _BATCH]}), "results"):
            if r.get("ok") is True and _is_id(r.get("id")) and r["id"] in phones:
                taken.add(phones[r["id"]])
            else:
                refused.add(str(r.get("error") or "")[:40])
    if refused:                               # most likely a phone that disconnected itself: look at the list soon
        logger.info(f"notify_app: the service refused a message: {', '.join(sorted(refused))}")
        _last.pop("devices", None)
    if taken:
        _health.update(refused=None, sent=time.time())
    elif "bad_request" in refused:            # nothing about the phone, so no other message will do better
        _health["refused"] = _health["refused"] or time.time()
    return taken


PHONE_TITLE = 60


def _for_phone(title: str, body: str, host: str, finding: bool) -> tuple:
    """The phone shows the name of this Sentinel and the severity itself, so the texts leave them out. A message about a
    finding starts with what happened (the first line of its text), then the machine; when that is longer than a phone
    shows, the title is the short name of the finding and the whole text is below it."""
    mark = re.compile(r"^(• )?\S{1,3} \[%s\] " % re.escape(getattr(config, "INSTANCE_NAME", "Sentinel")), re.M)
    title, body = mark.sub(r"\1", title), mark.sub(r"\1", body)
    first, _, rest = body.partition("\n")
    if finding and first.strip():
        whole = first + (f" — {host}" if host and host not in first else "")
        if len(whole) <= PHONE_TITLE:
            return whole, rest
    if len(title) > PHONE_TITLE and host and title.endswith(f" — {host}"):
        title, body = title[:-len(host) - 3], body if host in body else f"{host}\n{body}"
    if len(title) > PHONE_TITLE:
        title, body = title[:PHONE_TITLE - 1].rsplit(" ", 1)[0] + "…", f"{title}\n{body}"
    return title, body


def send(username: str, title: str, body: str, about: dict = None, only: str = None) -> None:
    """One message to every phone of the person (or `only` one). about: kind, channel, severity, host and ref (the key
    given to notifier.notify). Raises when no phone can get it."""
    phones = [p for p in _phones(username) if only in (None, p["id"])] if ready() and may_have(username) else []
    about = about or {}
    if not phones or not _may_get(username, about):
        raise RuntimeError("no phone is connected")
    kind, ref, host = about.get("kind") or "", about.get("ref") or "", about.get("host") or ""
    severity = about.get("severity") or "info"
    key = ref.partition("|more|")[0]          # a further change of an open finding is an event of its own
    if ref.endswith("|agent_back"):
        what, key, event = "resolved", "", _event_of(username, ref[:-len("agent_back")] + "agent_offline")
        severity = "info"
        title, body = _for_phone(str(title), str(body), host, False)
    else:
        what = "report" if kind.startswith("report:") else kind if kind in ("digest", "test") else \
            "finding" if kind == "incident" and not ref.startswith("souhrn_") else "digest"
        key = key if what == "finding" and key and _open([key]) else ""
        title, body = _for_phone(str(title), str(body), host, bool(key))
        event = _event_of(username, ref, about.get("channel") or "", host, title) if key else ""
    if "event" in about:                      # known before the words were read, see message_event
        event = about["event"]
    content = {"kind": what, "title": str(title)[:200], "text": str(body), "severity": severity,
               "host": host[:200], "key": key if len(key) <= 1000 else ""}
    if "message" in about:                    # between people (people_notify); an older application shows an ordinary digest
        content.update(about["message"], what="message")
    if kind == "duty_start":                  # the phone rings for it and leaves out its own summary (PROTOCOL.md)
        content["what"] = "duty_start"
    signing_key, iat = _signing_key(), _stamp(event)
    made = [_message(signing_key, p, event or secrets.token_hex(16), content, iat, 600 if what == "test" else EXPIRY_S,
                     about.get("name") or "") for p in phones]
    try:
        told = _post(made)
    except ServiceError as e:
        if event and e.maybe_sent:            # the phones may know it, so they are told when it ends
            _sent_to(event, {p["id"] for p in phones})
        raise
    if not told:
        raise RuntimeError("the notification service took the message for no phone")
    if event:
        _sent_to(event, told)
    if what == "resolved":
        _db(lambda c: c.execute("UPDATE app_events SET closed=? WHERE event=?", (time.time(), event)))


def test(username: str, phone_id: str = None) -> None:
    """A test message to one phone, or to all of them. LookupError when the phone is not theirs."""
    from . import user_notify
    if phone_id is not None and phone_id not in [p["id"] for p in _phones(username)]:
        raise LookupError(phone_id)
    en = user_notify.load_settings(username).get("lang") == "en"
    instance = getattr(config, "INSTANCE_NAME", "Sentinel")

    def to_phone(title, body, about):
        send(username, title, body, about, only=phone_id)
    to_phone.wants_about = True
    notify_log.wrap_logged(to_phone, username, "app", "test", "", "info")(
        f"✅ [{instance}] Test", "Messages reach this phone." if en else "Zprávy na tento telefon chodí.")


def send_duty(username: str, days: list, until: str) -> set:
    """The person's own duties for every phone of theirs; always the same event, so it replaces the earlier message.
    Returns the phones whose message the service took."""
    signing_key = _signing_key()
    # the service must not see from the number whose it is or that it is about a duty
    event = hashlib.blake2b(b"duty\0" + username.encode(), digest_size=16, key=bytes(signing_key)).hexdigest()
    if not may_have(username) or not _may_get(username, {}):
        return set()
    # only for the time of the message (_stamp); closed at once, because no finding stands behind it
    _db(lambda c: c.execute("INSERT INTO app_events (event, username, ref, title, created, closed) VALUES (?,?,'duty','',?,?) "
                            "ON CONFLICT(event) DO UPDATE SET closed=excluded.closed", (event, username, time.time(), time.time())))
    content = {"what": "duty", "event": "duty", "severity": "info", "days": days, "until": until}
    iat = _stamp(event)
    return _post([_message(signing_key, p, event, content, iat) for p in _phones(username)])


def _event_of(username: str, ref: str, channel: str = None, host: str = "", title: str = "") -> str:
    """The event the phone already knows this finding by, so that a new message replaces the old one. A finding (channel
    given) without one gets a new one; a recovery takes also one closed in the last day."""
    def find(c):
        row = c.execute("SELECT event FROM app_events WHERE username=? AND ref=?" + ("" if channel is None else " AND closed IS NULL")
                        + " ORDER BY created DESC LIMIT 1", (username, ref)).fetchone()
        if row or channel is None:
            return row[0] if row else ""
        event = secrets.token_hex(16)
        c.execute("INSERT INTO app_events (event, username, ref, channel, host, title, created) VALUES (?,?,?,?,?,?,?)",
                  (event, username, ref, channel, host, str(title)[:200], time.time()))
        return event
    return _db(find, "")


def _open(keys: list) -> set:
    """Which of these findings are open."""
    found, c = set(), _conn()
    try:
        for i in range(0, len(keys), 500):
            part = keys[i:i + 500]
            found |= {r[0] for r in c.execute("SELECT key FROM problems WHERE COALESCE(status, '') != 'resolved' AND key IN (%s)"
                                              % ",".join("?" * len(part)), part)}
    finally:
        c.close()
    return found


def _closed_by(key: str) -> str:
    """The account of the person who closed the finding last; '' when nobody did."""
    c = _conn()
    try:
        r = c.execute("SELECT resolved_by FROM issue_history WHERE key=? ORDER BY id DESC LIMIT 1", (key,)).fetchone()
    finally:
        c.close()
    return str(r[0] or "").split(" (")[0] if r else ""


def send_resolved(now: float) -> int:
    """Findings that are not open any more: the phone replaces the message about them. Looked up here instead of in the
    dozen of places that close a finding. Returns the number of messages."""
    # an event without phones never got through; one about messages is needed as long as the phone keeps its history
    _db(lambda c: c.execute("DELETE FROM app_events WHERE closed < ? OR (devices='' AND created < ?) OR (channel='messages' AND created < ?)",
                            (now - 86400, now - 3600, now - 31 * 86400)))
    sent, last, people, signing_key = 0, 0, {}, _signing_key()
    while True:
        rows = _db(lambda c: c.execute("SELECT rowid, event, username, ref, channel, host, title, devices FROM app_events WHERE "
                                       "closed IS NULL AND devices != '' AND channel != 'messages' AND rowid > ? ORDER BY rowid LIMIT 500",
                                       (last,)).fetchall(), [])       # noqa: B023 - called at once
        if not rows:
            return sent
        last = rows[-1][0]
        still = _open([r[3].partition("|more|")[0] for r in rows])
        closed = [r for r in rows if r[3].partition("|more|")[0] not in still]
        sent += _tell_closed(closed, people, signing_key) if closed else 0


def _tell_closed(closed: list, people: dict, signing_key) -> int:
    from . import auth, user_notify
    made = []
    for _rowid, event, user, ref, channel, host, title, devices in closed:
        if user not in people:
            settings = user_notify.load_settings(user)
            people[user] = (_phones(user) if settings.get("app_on") and may_have(user) else [], settings.get("lang") == "en",
                            auth.account_role(user))
        phones, en, role = people[user]
        phones = [p for p in phones if p["id"] in devices.split()]
        if not phones or role not in user_notify.NOTIFY_ROLES or not user_notify._scope_allows(user, role, channel, host, None):
            continue
        content = {"kind": "resolved", "title": "✅ " + title.lstrip("🚨⚠️ℹ "), "severity": "info", "host": host, "key": "",
                   "text": "The finding is closed." if en else "Nález je uzavřený."}
        # Whoever closed it is not told. The phone gets no text: an app of this version removes its notification
        # without a sound, an older one leaves it as it is.
        if _closed_by(ref.partition("|more|")[0]) == user:
            content = {"what": "own", "kind": "resolved", "severity": "info", "title": "", "text": "", "host": "", "key": ""}
        iat = _stamp(event)
        made += [_message(signing_key, p, event, content, iat, name="closed " + event) for p in phones]
    if made:
        _post(made)
    _db(lambda c: c.executemany("UPDATE app_events SET closed=? WHERE event=?", [(time.time(), r[1]) for r in closed]))
    return len(made)


# Messages between people. The row of a notification holds only numbers: "#m12 #c7 " are told about, "!m12 " was deleted by a
# person and the phones do not know it yet. What the clean-up deletes is never marked, so nothing is sent about it.

def message_event(username: str, refs: str) -> str:
    """The event of a notification about these messages. Asked for before their texts are read: a message deleted after
    that is marked here, one deleted earlier is not read any more."""
    return _event_of(username, "".join(r + " " for r in refs.split()), "messages")


def message_deleted(ref: str) -> None:
    """ref: "m12" or "c7". The regular work tells the phones within seconds, and again until the service takes it."""
    _db(lambda c: c.execute("UPDATE app_events SET ref=replace(ref, ?, ?) WHERE channel='messages' AND instr(ref, ?)",
                            (f"#{ref} ", f"!{ref} ", f"#{ref} ")))
    _last.pop("withdrawn", None)


def send_withdrawn(now: float) -> int:
    """Takes the texts of deleted messages back from the phones that got them: the same event without any text. An older
    application ignores it (no title, no text). Returns the number of messages."""
    from . import people_notify
    rows = _db(lambda c: c.execute("SELECT event, username, ref, devices FROM app_events WHERE channel='messages' AND devices != '' "
                                   "AND instr(ref, '!')").fetchall(), [])
    signing_key = _signing_key() if rows else None
    sent = 0
    for event, user, ref, devices in rows:
        gone = [r[1:] for r in ref.split() if r[0] == "!"]
        # "left": the title for the messages of the same notification that nobody deleted and the person has not read
        content = {"what": "withdrawn", "kind": "digest", "severity": "info", "title": "", "text": "", "host": "", "key": "",
                   "gone": gone, **people_notify.left_of(user, ref)}
        iat = _stamp(event)
        made = [_message(signing_key, p, event, content, iat, name=f"gone {event} {ref}") for p in _phones(user) if p["id"] in devices.split()]
        if made:
            _post(made)
        for r in gone:
            _db(lambda c: c.execute("UPDATE app_events SET ref=replace(ref, ?, '') WHERE event=?", (f"!{r} ", event)))     # noqa: B023 - called at once
        sent += len(made)
    return sent


# ── regular work ────────────────────────────────────────────────────────────

_last = {}


def _due(what: str, now: float, every: float) -> bool:
    if 0 <= now - _last.get(what, -every) < every:
        return False
    _last[what] = now
    return True


def _alive(now: float) -> None:
    from . import selfcheck
    try:
        _call("POST", "/v1/alive", {"next": ALIVE_S}, probe=True)
    finally:
        if bool(down(now)) != _health["told"]:
            _health["told"] = not _health["told"]
            selfcheck.refresh("notify_app_down")


_working = threading.Lock()


def tick(now: float) -> None:
    """Every few seconds, from the thread that sends everything else: only starts the work and never waits for the service."""
    if not ready() or not _working.acquire(blocking=False):
        return
    if background.submit("notify_app", _work, now) is False:
        _working.release()


def _work(now: float) -> None:
    try:
        _regular(now)
    finally:
        _working.release()


def _regular(now: float) -> None:
    work = [(_alive, _due("alive", now, PROBE_S if _health["since"] else ALIVE_S))]
    if not _health["since"]:                  # a service that does not answer is not asked for what can wait
        work += [(send_resolved, _due("resolved", now, 30)), (send_withdrawn, _due("withdrawn", now, 30)), (refresh_devices, _due("devices", now, 3600)),
                 (lambda _n: _remove_forgotten(), _due("removed", now, ALIVE_S))]
    work.append((lambda _n: check_access(), _due("access", now, ALIVE_S)))
    for fn, wanted in work:
        if not wanted:
            continue
        try:
            fn(now)
        except ServiceError as e:
            logger.debug(f"notify_app: {e}")
        except Exception as e:                # noqa: BLE001 - one part must not stop the others
            logger.warning(f"notify_app: {type(e).__name__}: {e}")
