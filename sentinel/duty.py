"""Duty of the day: who is on duty, read from the Google table where people plan it.

Sentinel only reads. Once an hour it signs a request with the key of a service account, reads the sheets of this and of the
next month and keeps the last good copy in the database. Without the section `duty` in config.yaml nothing of this runs.
Cells are text written by anybody who may edit the table: shortened, cleaned, and never more than a name on a page.
An error is a code (REASONS) and a detail made here: no text of an exception or of Google, which could hold a token.
"""
import base64
import hashlib
import hmac
import json
import logging
import re
import secrets
import threading
import time
import unicodedata
from datetime import date, datetime, timedelta, timezone

from . import background, config, duty_people, outbound
from .duty_config import LEVELS, SEVERITIES

logger = logging.getLogger("sentinel.duty")

TOKEN_URL = "https://oauth2.googleapis.com/token"
SHEETS_URL = "https://sheets.googleapis.com/v4/spreadsheets/"
SCOPE = "https://www.googleapis.com/auth/spreadsheets.readonly"
SETTING, PHONES, STARTS = "duty.table", "duty.phones", "duty.starts"
OLD_AFTER_S = 24 * 3600                       # without a successful reading this long = a finding
DEADLINE_S = 60                               # the whole reading
MAX_ANSWER = 1024 * 1024
MAX_CELL = 120                                # may hold several names
KEEP_MONTHS = 3                               # earlier months kept for looking back
PHONES_AGAIN_S = 6 * 86400                    # a message waits for a phone at most 7 days
START_ROWS = 5                                # findings named in the message at the start of a duty

REASONS = {
    "key_missing": "the key file does not exist",
    "key_unreadable": "the key file cannot be read by the service",
    "key_bad": "the key file is not a key of a Google service account",
    "network": "Google does not answer",
    "refused": "Google refuses the key",
    "denied": "the service account may not read the table",
    "not_found": "the table does not exist",
    "google": "Google answered with an error",
    "answer": "Google sent an answer that cannot be read",
    "sheet_missing": "the table has no sheet for this month",
    "no_dates": "no date of its month was recognised in the sheet",
    "not_read": "the table has not been read",
}
_loaded = time.time()


class DutyError(Exception):
    def __init__(self, code, detail=""):
        super().__init__(code)
        self.code, self.detail = code, str(detail)


# ── reading the table ───────────────────────────────────────────────────────

def _key(path):
    try:
        with open(path, "rb") as f:
            raw = f.read(65536)
    except FileNotFoundError:
        raise DutyError("key_missing") from None
    except OSError:
        raise DutyError("key_unreadable") from None
    try:
        from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        data = json.loads(raw)
        private = load_pem_private_key(data["private_key"].encode(), None)
        if data["type"] != "service_account" or not isinstance(private, RSAPrivateKey) or not isinstance(data["client_email"], str):
            raise ValueError
    except Exception:                         # noqa: BLE001 - the text could quote the key
        raise DutyError("key_bad") from None
    return private, data["client_email"], str(data.get("private_key_id") or "")


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _signed(key, now: float) -> str:
    """The request for a token. The address it is for is ours, not the one in the key file."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    private, email, key_id = key
    text = ".".join(_b64(json.dumps(part).encode()) for part in (
        {"alg": "RS256", "typ": "JWT", "kid": key_id},
        {"iss": email, "scope": SCOPE, "aud": "https://oauth2.googleapis.com/token", "iat": int(now), "exp": int(now) + 600}))
    return text + "." + _b64(private.sign(text.encode(), padding.PKCS1v15(), hashes.SHA256()))


def _ask(session, deadline, method: str, url: str, **kwargs) -> dict:
    try:
        with session.request(method, url, timeout=(5, 10), allow_redirects=False, stream=True, **kwargs) as r:
            status, raw = r.status_code, r.raw.read(MAX_ANSWER + 1, decode_content=True)
    except Exception as e:                    # noqa: BLE001 - only the kind: the text may hold the request
        raise DutyError("network", type(e).__name__) from None
    if deadline.over:                         # the connection was closed, what came is not whole
        raise DutyError("network", "too slow")
    if len(raw) > MAX_ANSWER:
        raise DutyError("answer", "too long")
    if status != 200:
        token = method == "POST"
        code = "refused" if (token and status in (400, 401, 403)) or status == 401 else {403: "denied", 404: "not_found"}.get(status, "google")
        raise DutyError(code, "HTTP %d" % status)
    try:
        answer = json.loads(raw)
    except (ValueError, RecursionError):
        answer = None
    if not isinstance(answer, dict):
        raise DutyError("answer")
    return answer


def _read_sheets(conf: dict, names: list, now: float) -> dict:
    """{name: rows} of the sheets that exist, merged cells filled in."""
    key = _key(conf["key_file"])
    with outbound.Deadline(DEADLINE_S) as deadline, outbound.session() as session:
        token = _ask(session, deadline, "POST", TOKEN_URL, data={
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": _signed(key, now)}).get("access_token")
        if not isinstance(token, str) or not token:
            raise DutyError("answer")
        session.headers["Authorization"] = "Bearer " + token
        table = SHEETS_URL + conf["id"]
        try:
            merges = {s["properties"]["title"]: s.get("merges") or [] for s in _ask(
                session, deadline, "GET", table, params={"fields": "sheets(properties.title,merges)"})["sheets"]}
            found = [n for n in names if n in merges]
            if not found:
                return {}
            ranges = ["'%s'!%s" % (n.replace("'", "''"), conf["range"]) for n in found]
            sheets = _ask(session, deadline, "GET", table + "/values:batchGet", params={
                "ranges": ranges, "valueRenderOption": "FORMATTED_VALUE", "fields": "valueRanges.values"})["valueRanges"]
            rows = [s.get("values", []) for s in sheets]
            if len(rows) != len(found) or not all(isinstance(r, list) for r in rows):
                raise DutyError("answer")
            for name, part in zip(found, rows):
                _fill_merged(part, merges[name], conf)
        except (KeyError, TypeError, AttributeError):
            raise DutyError("answer") from None
        return dict(zip(found, rows))


def _fill_merged(rows: list, merges: list, conf: dict) -> None:
    """Google gives the text of a merged cell only once, in its first row and column."""
    (row0, col0), columns, date_col = conf["origin"], set(conf["columns"].values()), conf["columns"]["date"]
    for m in merges:
        top, left = m.get("startRowIndex", 0) - row0, m.get("startColumnIndex", 0) - col0
        bottom, right = min(m["endRowIndex"] - row0, conf["rows"]), m["endColumnIndex"] - col0
        if top < 0 or left < 0 or top >= len(rows) or not isinstance(rows[top], list) or left >= len(rows[top]):
            continue
        for r in range(top, bottom):
            for c in columns:                 # a heading over the whole row is not a name
                if left <= c < right and (c == date_col or not left <= date_col < right):
                    rows.extend([] for _ in range(r + 1 - len(rows)))
                    if isinstance(rows[r], list):
                        rows[r].extend([""] * (c + 1 - len(rows[r])))
                        rows[r][c] = rows[top][left]


def _cell(row, column) -> str:
    text = str(row[column]) if column is not None and column < len(row) and isinstance(row[column], (str, int, float)) else ""
    text = "".join(" " if unicodedata.category(ch) == "Zs" or ch in "\t\r\n" else ch
                   for ch in text[:200] if unicodedata.category(ch)[0] != "C" or ch in "\t\r\n")
    return " ".join(text.split())[:MAX_CELL]


def _names(row, column) -> str:
    """A cell with names; a new line between them is written as " / "."""
    text = row[column] if column is not None and column < len(row) else ""
    if not isinstance(text, str):
        return _cell(row, column)
    return " / ".join(filter(None, (_cell([line], 0) for line in text[:200].splitlines())))[:MAX_CELL]


def _tight(text: str) -> str:
    """"16.12. 2026" and "16. 12. 2026" are the same."""
    return re.sub(r"\s*([./-])\s*", r"\1", text).strip(" ./-")


def _formats(conf: dict) -> list:
    """The configured ways of writing a date, then the same without the year."""
    full = [_tight(f) for f in conf["date_formats"]]
    return list(dict.fromkeys(full + [_tight(re.sub(r"[\s./-]*%[yY][\s./-]*", "", f)) for f in full]))


def _dates(texts: list, conf: dict, month: date) -> list:
    """A day of the month or None for every text. 12/31/2026 has the month first: which order the sheet uses is decided once
    for the whole sheet, by how many dates fall in its month, never row by row."""
    formats = _formats(conf)

    def read(formats):
        days = [_date(_tight(t), formats, month) if t else None for t in texts]
        return [d if d and (d.year, d.month) == (month.year, month.month) else None for d in days]
    days, swapped = read(formats), [re.sub(r"%d/%m|%m/%d", lambda m: "/".join(reversed(m[0].split("/"))), f) for f in formats]
    if swapped != formats and None in days:
        other = read(swapped)
        if other.count(None) < days.count(None):
            return other
    return days


def _date(text: str, formats: list, month: date):
    for fmt in formats:
        try:
            if "%y" in fmt.lower():
                return datetime.strptime(text, fmt).date()
            return datetime.strptime("%s %d" % (text, month.year), fmt + " %Y").date()     # the sheet says the year
        except ValueError:
            continue
    return None


def _month_days(rows: list, conf: dict, month: date) -> tuple:
    """({day: [L1, L2]}, [numbers of rows that name somebody without a date of this month]). A sheet copied from another one
    with its old dates gives no days."""
    out, lost, col = {}, [], conf["columns"]
    rows = [row if isinstance(row, list) else [] for row in rows]
    texts = [_cell(row, col["date"]) for row in rows]
    for i, (row, text, day) in enumerate(zip(rows, texts, _dates(texts, conf, month))):
        names = [_names(row, col.get(level)) for level in LEVELS]
        if day:                               # a date twice: whoever is named in any of the rows
            before = out.get(day.isoformat(), ["", ""])
            out[day.isoformat()] = [" / ".join(dict.fromkeys(n for cell in pair for n in cell.split(" / ") if n)) for pair in zip(before, names)]
        elif any(names) and (out or not text or re.search(r"\d", text)):          # not the heading above the days
            lost.append(conf["origin"][0] + i + 1)
    return out, lost


# ── the stored copy ─────────────────────────────────────────────────────────

def _load(name: str) -> dict:
    from . import state
    try:
        data = json.loads(state.get_setting(name) or "{}")
    except ValueError:
        data = {}
    return data if isinstance(data, dict) else {}


def _doc(conf: dict) -> dict:
    """{table, started, ok, error, months: {"2026-12": {read, missing, days, lost}}, people}; of this table only."""
    doc = _load(SETTING)
    known = doc if doc.get("table") == conf["id"] else {}
    return {**known, "table": conf["id"], **{k: known[k] if isinstance(known.get(k), dict) else {} for k in ("months", "people")}}


def _first(day: date, months: int = 0) -> date:
    n = day.year * 12 + day.month - 1 + months
    return date(n // 12, n % 12 + 1, 1)


def _id(month: date) -> str:
    return month.strftime("%Y-%m")


_working = threading.Lock()


def refresh_in_background() -> None:
    threading.Thread(target=refresh, daemon=True, name="duty").start()


def config_changed() -> None:
    """After config.yaml was read again."""
    from . import selfcheck
    selfcheck.refresh("duty_config")
    if config.DUTY:
        refresh_in_background()


def refresh(now: datetime = None) -> None:
    """One reading: the table, the accounts, the findings, the phones. Once more when the section changed meanwhile."""
    conf = None
    while config.DUTY and config.DUTY is not conf:
        if not _working.acquire(blocking=False):
            return                            # whoever reads now sees the new section when it is done
        try:
            conf = config.DUTY
            _refresh(conf, now or datetime.now())
        except Exception as e:                # noqa: BLE001
            logger.warning("duty: the reading failed: %s", type(e).__name__)
        finally:
            _working.release()


def _refresh(conf: dict, now: datetime) -> None:
    from . import selfcheck, state
    doc, stamp, this = _doc(conf), now.timestamp(), _first(now.date())
    doc.setdefault("started", stamp)
    before, error = doc.get("error"), None
    months = {m: m.strftime(conf["sheet"]) for m in (this, _first(this, 1))}
    try:
        sheets = _read_sheets(conf, list(months.values()), time.time())
        for month, name in months.items():
            days, lost = _month_days(sheets.get(name, []), conf, month)
            old = doc["months"].get(_id(month), {})
            if name not in sheets and not (month == this and old.get("days")):     # another month is never used instead
                doc["months"][_id(month)] = {"read": stamp, "missing": True}
            elif days or not old.get("days"):                                      # else the last good copy of this month
                doc["months"][_id(month)] = {"read": stamp, "days": days, "lost": lost if days else []}
            if not days and (month == this or (name in sheets and old.get("days"))):
                error = error or ["no_dates" if name in sheets else "sheet_missing", name]
        doc["read"] = stamp
    except DutyError as e:
        error = [e.code, e.detail]
    doc["error"] = error
    if not error:
        doc["ok"] = stamp
    if config.DUTY is not conf:               # read with a section that is not valid any more
        return
    if error != before:
        logger.warning("duty: %s", "%s (%s)" % (REASONS[error[0]], error[1]) if error else "the table is read again")
    doc["months"] = {k: v for k, v in doc["months"].items() if k >= _id(_first(this, -KEEP_MONTHS))}
    doc["people"] = duty_people.check(conf, {c for m in doc["months"].values() for d in m.get("days", {}).values() for c in d if c},
                                      doc.get("people") or {})
    state.set_setting(SETTING, json.dumps(doc, ensure_ascii=False))
    for cid in ("duty_config", "duty_old", "duty_people"):
        selfcheck.refresh(cid)
    background.submit("notify_app", _tell_phones, now)


# ── who and when ────────────────────────────────────────────────────────────

def _interval(day: date, conf: dict):
    """Start and end of a duty with the offset of that day (summer and winter time). An end that is not later is the next day."""
    (h1, m1), (h2, m2) = conf["hours"]
    start, end = datetime(day.year, day.month, day.day, h1, m1), datetime(day.year, day.month, day.day, h2, m2)
    return start.astimezone(), (end if end > start else end + timedelta(days=1)).astimezone()


def _duties(doc: dict, conf: dict) -> list:
    """[(day, start, end, [L1, L2])] of every day the table names somebody for, in order."""
    out = []
    for m in doc["months"].values():
        for text, cells in m.get("days", {}).items():
            if any(cells):
                day = date.fromisoformat(text)
                out.append((day, *_interval(day, conf), cells))
    return sorted(out, key=lambda d: d[0])


def on_duty(severity: str, now: datetime = None) -> dict:
    """{login (casefold): day of the duty} of the people a finding of this severity goes to because they are on duty now."""
    conf = config.DUTY
    levels = [LEVELS.index(k) for k, least in conf["notify"].items()
              if severity in SEVERITIES and SEVERITIES.index(severity) >= SEVERITIES.index(least)] if conf else []
    if not levels:
        return {}
    doc, now = _doc(conf), (now or datetime.now()).astimezone()
    return {duty_people.same(login): day.isoformat() for day, start, end, cells in _duties(doc, conf) if start <= now < end
            for i in levels for _part, login in duty_people.logins_of(conf, doc["people"], cells[i]) if login}


def now_on(now: datetime = None) -> list:
    """[(level, name to show, login or "")] of everybody who has the duty now, whatever they are told about. A note of the day is nobody."""
    conf, now = config.DUTY, (now or datetime.now()).astimezone()
    doc = _doc(conf)
    people = doc["people"]
    return [(level, duty_people.name_of(people, part, login), login) for _day, start, end, cells in _duties(doc, conf)
            if start <= now < end and not duty_people.note_of(conf, people, cells)
            for level, cell in zip(LEVELS, cells) for part, login in duty_people.logins_of(conf, people, cell)]


# ── the page ────────────────────────────────────────────────────────────────

def _iso(stamp):
    return datetime.fromtimestamp(stamp).astimezone().isoformat(timespec="seconds") if stamp else None


def view(username: str, month: str = "", mapping: bool = False, now: datetime = None) -> dict:
    """For the bar at the top and the window with the month. ValueError for a wrong month."""
    conf, now = config.DUTY, (now or datetime.now()).astimezone()
    doc = _doc(conf)
    today, people = now.date(), doc["people"]
    shown = _first(date.fromisoformat(month + "-01")) if month else _first(today)

    def who(cell):
        parts = duty_people.logins_of(conf, people, cell)
        return {"name": " / ".join(duty_people.name_of(people, part, login) for part, login in parts),
                "unknown": not all(login for _part, login in parts),
                "me": any(login and duty_people.same(login) == duty_people.same(username) for _part, login in parts)} if cell else None

    def one(duty):
        day, start, end, cells = duty
        note = duty_people.note_of(conf, people, cells)
        return {"day": day.isoformat(), "from": start.isoformat(), "to": end.isoformat(), "note": note,
                **dict(zip(LEVELS, map(who, ["", ""] if note else cells)))}
    duties = _duties(doc, conf)
    named = {d[0]: d for d in duties}
    current = next((d for d in duties if d[1] <= now < d[2]), None)
    following = next((d for d in duties if d[1] > now), None)
    start, end = _interval(today, conf)
    stored = doc["months"].get(_id(shown))
    days, day = [], shown
    while day.month == shown.month:
        days.append(one(named[day]) if day in named else {"day": day.isoformat(), "expected": day.weekday() in conf["days"]})
        day += timedelta(days=1)
    error = doc.get("error")
    out = {"today": today.isoformat(), "current": one(current) if current else None, "next": one(following) if following else None,
           # in the hours of a duty the table should name somebody and does not
           "nobody": (not current or bool(duty_people.note_of(conf, people, current[3]))) and today.weekday() in conf["days"] and start <= now < end,
           "hours": "%02d:%02d–%02d:%02d" % (conf["hours"][0] + ((24, 0) if conf["hours"][1] == (0, 0) else conf["hours"][1])), "levels": [k for k in LEVELS if k in conf["columns"]],
           "month": _id(shown), "state": "unread" if not stored else "missing" if stored.get("missing") else "ok",
           "sheet": shown.strftime(conf["sheet"]), "days": days, "months": sorted(set(doc["months"]) | {_id(_first(today)), _id(_first(today, 1))}),
           "link": conf["link"], "read": _iso(doc.get("read")), "error": {"code": error[0], "detail": error[1]} if error else None}
    if mapping:
        out["mapping"] = duty_people.mapping(conf, people, _upcoming(doc, conf, today))
    return out


def _upcoming(doc: dict, conf: dict, today: date) -> list:
    """[(level, cell)] from today on; what was planned before is not worth a finding, a note is no person."""
    return [(level, cell) for d in _duties(doc, conf) if d[0] >= today and not duty_people.note_of(conf, doc["people"], d[3]) for level, cell in zip(LEVELS, d[3]) if cell]


# ── findings (selfcheck.py) ─────────────────────────────────────────────────

def old(now: datetime = None):
    """Why there is no fresh plan: not read for a day for whatever reason, or this month is not in the table (said at once).
    None = all is well."""
    conf = config.DUTY
    if not conf:
        return None
    doc = _doc(conf)
    age = (now or datetime.now()).timestamp() - (doc.get("ok") or doc.get("started") or _loaded)
    code, detail = doc.get("error") or ("not_read", "")
    if age <= OLD_AFTER_S and code not in ("sheet_missing", "no_dates"):
        return None
    return REASONS[code] + (" (%s)" % detail if detail else "") + (", %d h" % (age // 3600) if age > OLD_AFTER_S else "")


def people_problems(today: date = None):
    """(text, True when it is only about days nobody is entered for), None = all is well. Viewers read it: no logins."""
    conf, today = config.DUTY, today or date.today()
    doc = _doc(conf) if conf else {}
    if not doc.get("read"):
        return None
    texts = [duty_people.problems(conf, doc["people"], _upcoming(doc, conf, today))]
    this = _first(today)
    for month in (this, _first(this, 1)):
        lost = doc["months"].get(_id(month), {}).get("lost")
        texts.append(lost and "rows with a name and without a date of the month (%s): %s" % (month.strftime(conf["sheet"]), _some(lost)))
    # Only from today on, so that the finding ends with the last such day. A level that is told about findings must be there too.
    told = [LEVELS.index(k) for k in conf["notify"] if k in conf["columns"]]
    plan, empty, day = doc["months"].get(_id(this), {}).get("days"), [], today
    while plan and day.month == this.month:
        cells = plan.get(day.isoformat()) or ["", ""]
        if day.weekday() in conf["days"] and not (any(cells) and all(cells[i] for i in told)):
            empty.append(day.day)
        day += timedelta(days=1)
    known = [t for t in texts if t]
    gaps = ["working days without a name (%s): %s" % (_id(this), _some(empty))] if empty else []
    return ("; ".join(known + gaps), not known) if known or gaps else None


def _some(numbers: list) -> str:
    return ", ".join(map(str, numbers[:10])) + (" + %d" % (len(numbers) - 10) if len(numbers) > 10 else "")


# ── the calendar of one person (ICS) ────────────────────────────────────────
# The key is in the address, as calendar applications send nothing else. Only its hash is stored.

CALENDARS = "duty.ics"


def calendar_new(username: str) -> str:
    """A new key for this person; the one before stops working."""
    from . import state
    key = secrets.token_urlsafe(32)
    known = _load(CALENDARS)
    known[username] = hashlib.sha256(key.encode()).hexdigest()
    state.set_setting(CALENDARS, json.dumps(known))
    return key


def calendar_revoke(username: str) -> None:
    from . import state
    known = _load(CALENDARS)
    if known.pop(username, None):
        state.set_setting(CALENDARS, json.dumps(known))


def calendar_exists(username: str) -> bool:
    return username in _load(CALENDARS)


def calendar_owner(key: str):
    digest = hashlib.sha256(str(key).encode()).hexdigest()
    return next((u for u, stored in _load(CALENDARS).items() if hmac.compare_digest(stored, digest)), None)


def calendar(username: str, english: bool = False, now: datetime = None) -> str:
    """The duties of one person of the stored months as an iCalendar text."""
    conf, now = config.DUTY, (now or datetime.now()).astimezone()
    doc = _doc(conf)

    def utc(at):
        return at.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    mine = hashlib.sha256(duty_people.same(username).encode()).hexdigest()[:12]
    out = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Sentinel//duty//EN", "CALSCALE:GREGORIAN", "X-WR-CALNAME:Sentinel"]
    for day, start, end, cells in _duties(doc, conf):
        if duty_people.note_of(conf, doc["people"], cells):
            continue
        for level, cell in zip(LEVELS, cells):
            if any(login and duty_people.same(login) == duty_people.same(username)
                   for _part, login in duty_people.logins_of(conf, doc["people"], cell)):
                out += ["BEGIN:VEVENT", "UID:%s-%s-%s@sentinel" % (day.isoformat(), level, mine), "DTSTAMP:" + utc(now),
                        "DTSTART:" + utc(start), "DTEND:" + utc(end),
                        "SUMMARY:%s %s" % ("On duty" if english else "Služba", level.upper()), "END:VEVENT"]
    return "\r\n".join(out + ["END:VCALENDAR"]) + "\r\n"


# ── phones ──────────────────────────────────────────────────────────────────

def _tell_phones(now: datetime) -> None:
    """Sends everybody with a phone their own duties of this and of the next month, when they changed."""
    from . import notify_app, state, user_notify
    conf = config.DUTY
    if not conf or not notify_app.ready():
        return
    doc, sent, this = _doc(conf), _load(PHONES), _first(now.date())
    read = [m for m in (this, _first(this, 1)) if "days" in doc["months"].get(_id(m), {})]
    if not read:
        return
    until = (_first(read[-1], 1) - timedelta(days=1)).isoformat()
    phones, kept = {}, {}
    for p in notify_app._phones():
        phones.setdefault(p["username"], set()).add(p["id"])
    for user, devices in phones.items():
        days = [{"from": start.isoformat(), "to": end.isoformat(), "level": level.upper()}
                for day, start, end, cells in _duties(doc, conf) if day >= this for level, cell in zip(LEVELS, cells)
                if any(login and duty_people.same(login) == duty_people.same(user) for _part, login in duty_people.logins_of(conf, doc["people"], cell))]
        before = sent.get(user)
        if before:
            kept[user] = before
        if not (days or before) or not user_notify.load_settings(user).get("app_on"):
            continue
        what = hashlib.sha256(json.dumps([days, until]).encode()).hexdigest()
        if before and before["what"] == what and devices <= set(before["devices"]) and 0 <= now.timestamp() - before["at"] < PHONES_AGAIN_S:
            continue
        try:
            taken = notify_app.send_duty(user, days, until)
        except Exception as e:                # noqa: BLE001 - tried again with the next reading
            logger.info("duty: the days were not sent to a phone: %s", type(e).__name__)
            continue
        if days or not devices <= taken:      # "no duties any more" is said once
            kept[user] = {"what": what, "at": now.timestamp(), "devices": sorted(taken)}
        else:
            kept.pop(user, None)
    if kept != sent:
        state.set_setting(PHONES, json.dumps(kept))


# ── the start of a duty ─────────────────────────────────────────────────────

_tick = {"at": 0.0}


def tick(now: float) -> None:
    """From the thread that sends messages (notifier): once a minute looks whether somebody's duty has just started."""
    if config.DUTY and not 0 <= now - _tick["at"] < 60:
        _tick["at"] = now
        tell_starts(datetime.fromtimestamp(now))


def tell_starts(now: datetime) -> None:
    """One message about the critical findings that are open to everybody whose duty has started: once for a person and a day,
    also after a restart in the middle of it or when the table names them later. Nothing open = no message."""
    from . import notifier, notify_log, state, user_notify
    people = on_duty("critical", now)
    said = _load(STARTS) if people else {}
    waiting = {u: day for u, day in people.items() if said.get(u) != day}
    if not waiting:
        return
    findings, send = None, []
    with user_notify.one_reading():
        for u, stored_role, s, enc in user_notify._all_users():
            try:
                name, role = duty_people.same(u), user_notify._current_role(u, stored_role)
                if name not in waiting or role not in user_notify.NOTIFY_ROLES or not user_notify._ready(s, enc, u):      # another spelling of the login, or set up later
                    continue
                if findings is None:
                    findings = _open_critical()
                mine = [f for f in findings if user_notify._scope_allows(u, role, f["channel_type"], f["host"], f.get("cluster") or "")]
                said[name] = waiting.pop(name)
                if mine:
                    channel = mine[0]["channel_type"]
                    way = user_notify.duty_ways(s, enc, user_notify.channel_category(channel), "critical", u)[0]
                    send.append((notify_log.wrap_logged(user_notify._way(way, s, enc, u), u, way, "duty_start", channel, "critical",
                                                        hosts=user_notify.all_hosts(f["host"] for f in mine)),
                                 *_start_text(mine, s.get("lang") == "en")))
            except Exception as e:                    # noqa: BLE001 - one damaged account must not silence the others
                logger.warning("[duty] no message for %s, their settings cannot be used: %s", u, type(e).__name__)
    if findings is None:
        return
    since = (now - timedelta(days=2)).date().isoformat()
    state.set_setting(STARTS, json.dumps({u: day for u, day in said.items() if day > since}))      # before sending: never twice
    for fn, title, body in send:
        notifier._with_retry(fn, title, body)


def _open_critical() -> list:
    """Announced as critical and nobody has dealt with them yet; the oldest first."""
    from . import channels, state
    out = []
    for f in state.get_active_issues():
        f = dict(f, channel_type=str(f.get("channel_type") or ""), host=str(f.get("host") or ""))
        if f.get("status") != "acknowledged" and not state.is_ignored(f["key"]) and channels.issue_list(f) != "rt" and f.get("severity") == "critical":
            out.append(f)
    return sorted(out, key=lambda f: str(f.get("first_seen") or ""))


def _start_text(findings: list, en: bool) -> tuple:
    from . import finding_text
    lang, rest = "en" if en else "cs", len(findings) - START_ROWS
    lines = ["• %s: %s" % (f["host"][:60] or "?", finding_text.detector_name(f.get("plugin_name"), lang)[:80]) for f in findings[:START_ROWS]]
    if rest > 0:
        lines.append("and %d more" % rest if en else "a dalších %d" % rest)
    return ("🚨 [%s] " % getattr(config, "INSTANCE_NAME", "Sentinel")
            + ("Your duty starts, open critical: %d" if en else "Začíná ti služba, otevřené kritické: %d") % len(findings), "\n".join(lines))
