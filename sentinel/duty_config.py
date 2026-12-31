"""The section `duty` of config.yaml: checked once when the configuration is read. Imports nothing from Sentinel, config.py uses it."""
import re
from datetime import date

DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
LEVELS = ("l1", "l2")
SEVERITIES = ("low", "medium", "high", "critical")
DEFAULTS = {
    "url": "", "key_file": "", "people": {},
    "sheet": "%Y%m", "range": "A4:D34", "columns": {"date": "A", "l1": "C", "l2": "D"},
    "date_formats": ["%d.%m.%Y", "%d/%m/%Y", "%d. %m. %Y", "%Y-%m-%d"],
    "hours": "08:00-16:00", "days": ["mon", "tue", "wed", "thu", "fri"], "notify": {"l2": "critical"},
}
MAX_ROWS = 1000
_URL = re.compile(r"^https://docs\.google\.com/(?:a/[^/]+/)?spreadsheets/(?:u/\d+/)?d/([A-Za-z0-9_-]{20,100})(?:[/?#]|$)")
_RANGE = re.compile(r"^([A-Z]{1,2})([1-9]\d{0,4}):([A-Z]{1,2})([1-9]\d{0,4})$")
_HOURS = re.compile(r"^(\d{1,2}):(\d\d)\s*-\s*(\d{1,2}):(\d\d)$")


def _column(letters) -> int:
    n = 0
    for ch in letters:
        n = n * 26 + ord(ch) - 64
    return n


def parse(section):
    """(settings, "") or (None, what is wrong). None and "" without the section."""
    if section is None:
        return None, ""
    if not isinstance(section, dict):
        return None, "it must hold options, not one value"
    errors = ["unknown option %s" % str(k)[:40] for k in section if k not in DEFAULTS]
    raw = {k: section.get(k) if section.get(k) is not None else v for k, v in DEFAULTS.items()}
    out = {}

    m = _URL.match(str(raw["url"]).strip())
    if m:
        out["id"] = m[1]
        out["link"] = "https://docs.google.com/spreadsheets/d/%s/edit" % m[1]
    else:
        errors.append("url must be the address of a Google table as copied from the browser "
                      "(https://docs.google.com/spreadsheets/d/…)")
    out["key_file"] = str(raw["key_file"]).strip()
    if not out["key_file"].startswith("/"):
        errors.append("key_file must be the full path of the key file")

    out["people"] = {}
    for abbr, login in raw["people"].items() if isinstance(raw["people"], dict) else [("", "")]:
        if isinstance(abbr, bool) or isinstance(login, bool):
            errors.append("people: put abbreviations and logins that look like yes, no, on or off in quotes")
        elif not str(abbr).strip() or not isinstance(login, (str, int)) or not str(login).strip():
            errors.append("people must be a list of lines `abbreviation: login`")
        elif str(abbr).strip().casefold() in out["people"]:
            errors.append("people: the abbreviation %s is there twice" % str(abbr)[:40])
        else:
            out["people"][str(abbr).strip().casefold()] = (str(abbr).strip(), " ".join(str(login).split()))

    out["sheet"] = str(raw["sheet"])
    try:
        names = {date(y, mo, 1).strftime(out["sheet"]) for y, mo in ((2026, 12), (2027, 1), (2027, 12))}
    except ValueError:
        names = ()
    if len(names) != 3:
        errors.append("sheet must contain the year and the month, for example %Y%m")

    m = _RANGE.match(str(raw["range"]).strip().upper())
    first = last = 0
    if m and _column(m[1]) <= _column(m[3]) and 0 <= int(m[4]) - int(m[2]) < MAX_ROWS:
        out["range"], first, last = m[0], _column(m[1]), _column(m[3])
        out["origin"], out["rows"] = (int(m[2]) - 1, first - 1), int(m[4]) - int(m[2]) + 1
    else:
        errors.append("range must look like A4:D34 and have at most %d rows" % MAX_ROWS)

    columns = raw["columns"] if isinstance(raw["columns"], dict) else {}
    out["columns"] = {}
    for k in columns:
        letter = str(columns[k]).strip().upper()
        if k not in ("date",) + LEVELS or not re.match(r"^[A-Z]{1,2}$", letter):
            errors.append("columns: use date, l1 and l2 with a letter of a column")
        elif first and not first <= _column(letter) <= last:
            errors.append("columns: %s is outside the range" % letter)
        else:
            out["columns"][k] = _column(letter) - first
    if "date" not in columns or not set(columns) & set(LEVELS):
        errors.append("columns must name the column with the date and at least one of l1, l2")

    formats = raw["date_formats"] if isinstance(raw["date_formats"], list) else [raw["date_formats"]]
    out["date_formats"] = [str(f) for f in formats]
    if not formats or not all("%d" in f and re.search("%[mbB]", f) for f in out["date_formats"]):
        errors.append("date_formats must hold the day and the month, for example %d.%m.%Y")

    m = _HOURS.match(str(raw["hours"]).strip())
    hours = [int(x) for x in m.groups()] if m else [99] * 4
    if hours[2:] == [24, 0]:
        hours[2] = 0
    if hours[0] < 24 and hours[2] < 24 and hours[1] < 60 and hours[3] < 60:
        out["hours"] = ((hours[0], hours[1]), (hours[2], hours[3]))
    else:
        errors.append('hours must look like "08:00-16:00"')

    days = raw["days"] if isinstance(raw["days"], list) else [raw["days"]]
    out["days"] = {DAYS.index(d) for d in (str(x).strip().lower()[:3] for x in days) if d in DAYS}
    if len(out["days"]) != len(days):
        errors.append("days must be a list of mon, tue, wed, thu, fri, sat, sun")

    notify = raw["notify"] if isinstance(raw["notify"], dict) else {"": ""}
    out["notify"] = {str(k).lower(): str(v).lower() for k, v in notify.items()}
    if not all(k in LEVELS and v in SEVERITIES for k, v in out["notify"].items()):
        errors.append("notify must be l1 or l2 with low, medium, high or critical")
    return (None, "; ".join(dict.fromkeys(errors))) if errors else (out, "")
