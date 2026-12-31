"""Duty of the day: the section of config.yaml, reading the table, people and accounts, the page, notifications, phones."""
import hashlib
import json
import logging
import os
import sqlite3
import subprocess
import sys
import tarfile
import threading
import time
from datetime import date, datetime
from types import SimpleNamespace
from unittest import mock

import pytest
import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import duty_google as dg  # noqa: E402

from sentinel import (auth, background, backup, config, duty, duty_config, duty_people, finding_text, local_users,  # noqa: E402
                      notifier, notify_app, notify_log, selfcheck, state, state_issues_problems, user_notify as un)

# Wednesday 16 December 2026, in the hours of the duty
NOW = datetime(2026, 12, 16, 10, 0)
WH = "sentinel_example_0123456789"
INVENTED = "Long~Enough~Pass~1"
ALL = {"ha_on": True, "ha_url": "https://ha.example.org", "email_on": True, "email": "someone@example.org", "lang": "en",
       "categories": list(un.CATEGORIES), "min_severity": "low"}


def section(**more):
    return {"url": dg.URL, "key_file": "/nowhere/key.json", "people": {"EVA": "eva", "JAN": "jan", "PET": "petr"}, **more}


def dotted(year, month, days):                                        # as sheets up to November look: 1.11.2026
    return [["%d.%d.%d" % (d, month, year), "We", a, b] for d, (a, b) in days.items()]


def slashed(year, month, days):                                       # and later ones: 01/12/2026
    return [["%02d/%02d/%d" % (d, month, year), "We", a, b] for d, (a, b) in days.items()]


@pytest.fixture
def prague(monkeypatch):
    monkeypatch.setenv("TZ", "Europe/Prague")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


@pytest.fixture(scope="module")
def accounts(tmp_path_factory):
    """A database with three accounts, made once: hashing a password takes a while."""
    path, before = str(tmp_path_factory.mktemp("duty") / "s.db"), state.DB_FILE
    state.DB_FILE = path
    try:
        state.init_db()
        for name in ("eva", "jan", "petr"):
            local_users.create(name, INVENTED, "admin", "tester")
    finally:
        state.DB_FILE = before
    return path


@pytest.fixture
def env(monkeypatch, tmp_path, prague, accounts):
    source, copy = sqlite3.connect(accounts), sqlite3.connect(tmp_path / "s.db")
    source.backup(copy)
    source.close()
    copy.close()
    monkeypatch.setattr(state, "DB_FILE", str(tmp_path / "s.db"))
    google = dg.Google()
    key = str(tmp_path / "key.json")
    pem = dg.key_file(key)
    monkeypatch.setattr(duty, "TOKEN_URL", google.url + "/token")
    monkeypatch.setattr(duty, "SHEETS_URL", google.url + "/v4/spreadsheets/")
    monkeypatch.setattr(duty, "tick", lambda now: None)               # the real thread of the notifier
    for d in (notifier._throttle, notifier._groups, state_issues_problems._notify_turns):
        d.clear()
    monkeypatch.setattr(background, "submit", lambda kind, fn, *a, **k: (fn(*a, **k), True)[1])
    monkeypatch.setattr(background, "submit_urgent", lambda kind, fn, *a, **k: fn(*a, **k))
    monkeypatch.setattr(config, "NOTIFY_INTERNAL_HOSTS", ["127.0.0.1"])           # the stand-in for Google
    monkeypatch.setattr(config, "LDAP_ENABLED", False)
    monkeypatch.setattr(config, "DUTY_ERROR", "")
    sent = []
    monkeypatch.setattr(un, "send_ha", lambda u, w, ti, bo, extra=None: sent.append(("ha", ti)))
    monkeypatch.setattr(un, "send_email", lambda a, ti, bo: sent.append(("email", ti)))

    def use(**more):
        conf, error = duty_config.parse(section(key_file=key, **more))
        assert not error
        monkeypatch.setattr(config, "DUTY", conf)
        return conf
    use()
    e = SimpleNamespace(google=google, key=key, pem=pem, use=use, sent=sent, dir=tmp_path)
    google.sheets = {"202612": slashed(2026, 12, {14: ("EVA", "JAN"), 16: ("EVA", "JAN"), 17: ("JAN", "EVA")}),
                     "202701": slashed(2027, 1, {4: ("PET", "JAN")})}
    yield e
    google.close()


def settings(user, s, role="admin"):
    c = sqlite3.connect(state.DB_FILE)
    c.execute("INSERT OR REPLACE INTO user_notify (username, role, settings, ha_token_enc) VALUES (?,?,?,?)",
              (user, role, json.dumps(s), un._encrypt(WH)))
    c.commit()
    c.close()


def names(d):
    return d and tuple(d[k] and d[k]["name"] for k in ("l1", "l2"))


# ── configuration ───────────────────────────────────────────────────────────

def test_without_the_section_there_is_nothing():
    assert duty_config.parse(None) == (None, "")
    assert duty.on_duty.__doc__ and config.DUTY is None               # the default of a server without config.yaml


def test_defaults_and_the_id_from_the_address():
    conf, error = duty_config.parse(section())
    assert not error and conf["id"] == dg.TABLE and conf["link"] == "https://docs.google.com/spreadsheets/d/%s/edit" % dg.TABLE
    assert conf["columns"] == {"date": 0, "l1": 2, "l2": 3} and conf["hours"] == ((8, 0), (16, 0))
    assert conf["days"] == {0, 1, 2, 3, 4} and conf["notify"] == {"l2": "critical"}
    assert duty_config.parse(section(notify={}))[0]["notify"] == {}


@pytest.mark.parametrize("change, word", [
    ({"url": "https://example.org/d/x"}, "url"), ({"url": "javascript:alert(1)//docs.google.com/spreadsheets/d/" + "a" * 30}, "url"),
    ({"url": "https://docs.google.com.example.org/spreadsheets/d/" + "a" * 30}, "url"), ({"key_file": "key.json"}, "key_file"),
    ({"people": {False: "x"}}, "quotes"), ({"people": ["ABC"]}, "people"), ({"people": {"ABC": ""}}, "people"),
    ({"people": {"ABC": "a", "abc": "b"}}, "twice"), ({"sheet": "%B"}, "sheet"), ({"range": "A4:D"}, "range"),
    ({"range": "A1:D5000"}, "range"), ({"columns": {"date": "A", "l2": "F"}}, "columns"), ({"columns": {"l1": "A"}}, "columns"),
    ({"date_formats": ["%Y"]}, "date_formats"), ({"hours": "8-16"}, "hours"), ({"hours": "08:00-26:00"}, "hours"),
    ({"days": ["mon", "someday"]}, "days"), ({"notify": {"l3": "critical"}}, "notify"), ({"notify": {"l2": "urgent"}}, "notify"),
    ({"peple": {}}, "unknown option"),
])
def test_a_wrong_option_is_named(change, word):
    conf, error = duty_config.parse(section(**change))
    assert conf is None and word in error


def test_a_wrong_section_does_not_stop_the_server(tmp_path):
    """In a process of its own: loading the configuration here would change it for the other tests."""
    (tmp_path / "config.yaml").write_text(yaml.safe_dump({"duty": {"url": "nonsense"}}))
    code = ("import pathlib, sentinel.config as c, sentinel.selfcheck as s; c.CONFIG_PATH = pathlib.Path(%r); c.DATA_DIR = %r;"
            "print(repr(c.load_config()), c.DUTY, [w['message'] for w in c.VALIDATION_WARNINGS if 'duty' in w['message']], s._duty_config())"
            % (str(tmp_path / "config.yaml"), str(tmp_path)))
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60,
                         env={**os.environ, "SENTINEL_DB_DIR": str(tmp_path)}, cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    assert out.returncode == 0 and "'' None ['The duty section is not used: url must be" in out.stdout and "medium" in out.stdout


def test_the_sample_is_right():
    text = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config.yaml.example"), encoding="utf-8").read()
    lines = text[text.index("# duty:"):text.index("# ── Security ─")].splitlines()
    sample = yaml.safe_load("\n".join(x[2:] for x in lines))["duty"]
    assert "unknown" not in duty_config.parse(sample)[1]
    sample["url"] = dg.URL
    conf, error = duty_config.parse(sample)
    assert not error
    default = duty_config.parse({k: sample[k] for k in ("url", "key_file", "people")})[0]
    assert conf == default                                            # the values written as defaults are the defaults


# ── reading ─────────────────────────────────────────────────────────────────

def test_both_kinds_of_sheets_and_the_change_of_the_month(env):
    env.google.sheets = {"202611": dotted(2026, 11, {30: ("EVA", "JAN")}), "202612": slashed(2026, 12, {1: ("JAN", "EVA")})}
    duty.refresh(datetime(2026, 11, 30, 23, 30))
    before = duty.view("eva", now=datetime(2026, 11, 30, 9, 0))
    assert names(before["current"]) == ("EVA", "JAN") and before["month"] == "2026-11"
    after = duty.view("eva", now=datetime(2026, 12, 1, 9, 0))         # nothing was read since midnight
    assert names(after["current"]) == ("JAN", "EVA") and after["month"] == "2026-12" and after["state"] == "ok"
    assert duty.view("eva", month="2026-11", now=datetime(2026, 12, 1, 9, 0))["state"] == "ok"


@pytest.mark.parametrize("text", ["5.1.2027", "05.01.2027", "05/01/2027", "5. 1. 2027", "2027-01-05", " 5.\u00a01. 2027 "])
def test_date_formats(text):
    conf = duty_config.parse(section())[0]
    assert duty._month_days([[text, "", "A", "B"]], conf, date(2027, 1, 1)) == ({"2027-01-05": ["A", "B"]}, [])


def test_a_date_without_a_year_and_other_columns():
    conf = duty_config.parse(section(date_formats=["%d.%m."], range="B2:F40", columns={"date": "C", "l2": "F"}))[0]
    rows = [["x", "Day", "", "", "Who"], ["x", "29.2.", "", "", "EVA"], [], "junk", ["x", "31.2.", "", "", "EVA"], ["x", "1.3.", "", "", "EVA"], ["x", None], ["x", "", "", "", "JAN"]]
    assert duty._month_days(rows, conf, date(2028, 2, 1)) == ({"2028-02-29": ["", "EVA"]}, [6, 7, 9])         # not the heading, but every other row with a name


def test_the_request_is_signed_read_only_and_goes_only_to_google(env):
    duty.refresh(NOW)
    head, claims = env.google.claims
    assert head == {"alg": "RS256", "typ": "JWT", "kid": "k1"}
    assert claims["aud"] == "https://oauth2.googleapis.com/token" and claims["scope"].endswith("spreadsheets.readonly")
    assert claims["iss"] == "reader@example.org" and 0 < claims["exp"] - claims["iat"] <= 3600
    assert [m for m, _p in env.google.calls] == ["POST", "GET", "GET"]
    assert duty.view("x", now=NOW)["error"] is None


def test_a_missing_sheet_is_said_and_not_replaced(env):
    env.google.sheets = {"202611": dotted(2026, 11, {16: ("EVA", "JAN")})}
    duty.refresh(NOW)
    v = duty.view("eva", now=NOW)
    assert v["state"] == "missing" and v["error"] == {"code": "sheet_missing", "detail": "202612"}
    assert v["current"] is None and v["next"] is None and v["nobody"] and not duty.on_duty("critical", NOW)


def test_a_sheet_copied_with_old_dates_gives_nobody(env):
    env.google.sheets = {"202612": dotted(2026, 11, {16: ("EVA", "JAN")})}
    duty.refresh(NOW)
    v = duty.view("eva", now=NOW)
    assert v["error"]["code"] == "no_dates" and v["current"] is None


def test_a_missing_sheet_of_the_next_month_is_no_error(env):
    del env.google.sheets["202701"]
    duty.refresh(NOW)
    assert duty.view("eva", now=NOW)["error"] is None and duty.view("eva", month="2027-01", now=NOW)["state"] == "missing"


@pytest.mark.parametrize("what, answer, code", [
    ("token", (400, {"error": "invalid_grant", "error_description": dg.TOKEN}), "refused"), ("token", (200, {"nothing": 1}), "answer"),
    ("token", (200, {"access_token": "bad\nheader~secret"}), "network"), ("meta", (403, {"error": {"message": dg.TOKEN}}), "denied"),
    ("meta", (404, {}), "not_found"), ("meta", (302, {}), "google"), ("meta", (503, b"busy"), "google"), ("meta", (200, b"[1,2]"), "answer"),
    ("meta", (200, b"[" * 5000), "answer"), ("meta", (200, {"sheets": [1]}), "answer"), ("meta", (200, {"sheets": None}), "answer"),
    ("values", (200, {"valueRanges": []}), "answer"), ("values", (200, {"valueRanges": [{"values": "x"}, {}]}), "answer"),
    ("values", (200, b" " * (duty.MAX_ANSWER + 10)), "answer"), ("values", (200, dg.drip), "network"),
])
def test_bad_answers_keep_the_last_copy(env, monkeypatch, caplog, what, answer, code):
    duty.refresh(NOW)
    if answer[1] is dg.drip:
        monkeypatch.setattr(duty, "DEADLINE_S", 1)
    env.google.answer = {what: answer}
    env.google.calls.clear()
    caplog.set_level(logging.DEBUG)
    duty.refresh(NOW)
    v = duty.view("eva", now=NOW, mapping=True)
    assert v["error"]["code"] == code and names(v["current"]) == ("EVA", "JAN")
    assert not any(p == "/redirected" for _m, p in env.google.calls)
    everything = caplog.text + json.dumps(v) + state.get_setting(duty.SETTING)
    assert dg.TOKEN not in everything and "header~secret" not in everything


def test_unreachable_and_the_finding_after_a_day(env, caplog):
    duty.refresh(NOW)
    env.google.close()
    duty.refresh(NOW)
    assert duty.view("eva", now=NOW)["error"]["code"] == "network"
    assert duty.old(datetime(2026, 12, 17, 9, 0)) is None
    why = duty.old(datetime(2026, 12, 17, 12, 0))
    assert why.startswith("Google does not answer (ConnectionError), 26 h")
    text = finding_text.text("Sentinel health [duty_old]: " + why, "cs")
    assert "Google neodpovídá" in text and "26 h" in text
    assert "26 h" in finding_text.text("Sentinel health [duty_old]: " + why, "en")


def test_never_read_is_a_finding_after_a_day_too(env):
    os.unlink(env.key)
    duty.refresh(NOW)
    assert duty.view("eva", now=NOW)["error"]["code"] == "key_missing" and duty.view("eva", now=NOW)["state"] == "unread"
    duty.refresh(datetime(2026, 12, 18, 10, 0))
    assert "the key file does not exist" in duty.old(datetime(2026, 12, 18, 10, 0))


def test_wrong_key_files(env):
    for changes in ({"type": "authorized_user"}, {"private_key": "-----BEGIN nonsense~secret"}, {"client_email": 5}):
        dg.key_file(env.key, **changes)
        duty.refresh(NOW)
        assert duty.view("eva", now=NOW)["error"] == {"code": "key_bad", "detail": ""}
    open(env.key, "w").write("[]")
    duty.refresh(NOW)
    assert duty.view("eva", now=NOW)["error"]["code"] == "key_bad"


def test_the_key_and_the_token_are_nowhere(env, caplog, monkeypatch):
    caplog.set_level(logging.DEBUG)
    duty.refresh(NOW)
    monkeypatch.setattr(config, "BACKUP", {"dir": str(env.dir / "backups")})
    config_file = env.dir / "config.yaml"
    config_file.write_text(yaml.safe_dump({"duty": section(key_file=env.key)}))
    monkeypatch.setattr(config, "CONFIG_PATH", config_file)
    archive = backup.path_of(backup.create())
    secret = [env.pem.splitlines()[3], dg.TOKEN]
    with tarfile.open(archive) as t:
        assert "key.json" not in " ".join(t.getnames())
        parts = [t.extractfile(m).read() for m in t.getmembers() if m.isfile()]
    for s in secret:
        assert not any(s.encode() in p for p in parts) and s not in caplog.text
        assert s not in json.dumps(duty.view("eva", now=NOW, mapping=True))


def test_another_table_does_not_show_the_old_one(env):
    duty.refresh(NOW)
    conf = dict(config.DUTY, id="another_table_0123456789")
    with mock.patch.object(config, "DUTY", conf):
        assert duty.view("eva", now=NOW)["state"] == "unread"


def test_cells_are_cleaned_and_shortened(env):
    env.google.sheets["202612"] = slashed(2026, 12, {16: ("<img src=x onerror=alert(1)>", "a\u202eb\x00c\n" + "x" * 500)})
    duty.refresh(NOW)
    c = duty.view("eva", now=NOW)["current"]
    assert c["l1"]["name"] == "<img src=x onerror=alert(1)>" and c["l1"]["unknown"]      # escaped by the page
    assert c["l2"]["name"].startswith("abc / xxx") and len(c["l2"]["name"]) <= duty.MAX_CELL


# ── who and when ────────────────────────────────────────────────────────────

def test_hours_weekend_and_nobody(env):
    env.google.sheets["202612"] = slashed(2026, 12, {16: ("EVA", "JAN"), 18: ("", ""), 19: ("", "PET")})
    duty.refresh(NOW)

    def at(day, hour, minute=0):
        return duty.view("jan", now=datetime(2026, 12, day, hour, minute))
    assert at(16, 7, 59)["current"] is None and at(16, 7, 59)["next"]["day"] == "2026-12-16"
    assert at(16, 8)["current"]["l2"]["me"] and at(16, 15, 59)["current"] and at(16, 16)["current"] is None
    assert at(16, 16)["next"]["day"] == "2026-12-19"
    assert at(18, 10)["nobody"] and not at(18, 17)["nobody"]          # Friday, only in the hours
    assert names(at(19, 10)["current"]) == (None, "PET")             # Saturday, because the table names somebody
    assert not at(20, 10)["nobody"]                                   # Sunday
    days = {d["day"]: d for d in at(16, 10)["days"]}
    assert len(days) == 31 and days["2026-12-18"]["expected"] and not days["2026-12-20"]["expected"]


def test_summer_and_winter_time(env):
    env.google.sheets = {"202703": slashed(2027, 3, {26: ("EVA", "JAN"), 29: ("EVA", "JAN")})}      # the clock changes on the 28th
    duty.refresh(datetime(2027, 3, 26, 9, 0))
    days = {d["day"]: d for d in duty.view("eva", now=datetime(2027, 3, 26, 9, 0))["days"]}
    assert (days["2027-03-26"]["from"], days["2027-03-29"]["from"]) == ("2027-03-26T08:00:00+01:00", "2027-03-29T08:00:00+02:00")
    assert duty.on_duty("critical", datetime(2027, 3, 29, 8, 0)) == {"jan": "2027-03-29"} and not duty.on_duty("critical", datetime(2027, 3, 29, 7, 59))


def test_a_duty_over_midnight(env):
    env.use(hours="20:00-08:00")
    duty.refresh(NOW)
    assert duty.on_duty("critical", datetime(2026, 12, 17, 3, 0)) == {"jan": "2026-12-16"}
    assert duty.on_duty("critical", datetime(2026, 12, 17, 21, 0)) == {"eva": "2026-12-17"} and not duty.on_duty("critical", NOW)


def test_months_are_kept_for_looking_back(env):
    duty.refresh(NOW)
    env.google.sheets = {"202704": slashed(2027, 4, {1: ("EVA", "JAN")})}
    duty.refresh(datetime(2027, 4, 1, 9, 0))
    assert duty.view("eva", now=datetime(2027, 4, 1, 9, 0))["months"] == ["2027-01", "2027-04", "2027-05"]


# ── people ──────────────────────────────────────────────────────────────────

class Directory:
    """ldap3 as duty_people uses it: {login: attributes}."""

    def __init__(self, people, down=False, result=0):
        self.people, self.down, self.code, self.asked, self.options = people, down, result, [], {}
        self.utils = SimpleNamespace(conv=SimpleNamespace(escape_filter_chars=lambda s: s.replace("(", "\\28").replace("*", "\\2a")))

    def Connection(self, server, **options):
        if self.down:
            raise OSError("cannot connect with password bind~secret")
        self.options = options
        return self

    def search(self, base, query, attributes):
        login = query[1:-1].partition("=")[2]
        self.asked.append(login)
        hits = [a for k, a in self.people.items() if k.casefold().replace("ß", "ss") == login.casefold().replace("ß", "ss")]
        self.entries = [SimpleNamespace(entry_attributes_as_dict=a) for a in hits]
        self.result = {"result": self.code}

    def unbind(self):
        pass


@pytest.fixture
def ldap(env, monkeypatch):
    monkeypatch.setattr(config, "LDAP_ENABLED", True)
    monkeypatch.setattr(config, "LDAP_BIND_PASSWORD", "bind~secret")

    def use(people, **more):
        d = Directory(people, **more)
        monkeypatch.setitem(sys.modules, "ldap3", d)
        monkeypatch.setitem(sys.modules, "sentinel.ldap_tls", SimpleNamespace(server=lambda *a, **k: None))
        import sentinel
        monkeypatch.setattr(sentinel, "ldap_tls", sys.modules["sentinel.ldap_tls"], raising=False)
        return d
    return use


def table(env, *cells):
    env.google.sheets = {"202612": slashed(2026, 12, {16: cells})}
    duty.refresh(NOW)
    return duty.view("Login1", now=NOW, mapping=True)


def test_names_come_from_the_directory_and_survive_its_outage(env, ldap):
    env.use(people={"ABC": "Login1", "DEF": "login2"})
    d = ldap({"login1": {"uid": ["login1"], "displayName": ["Eva  Example"], "cn": ["x"]}, "login2": {"uid": ["login2"], "cn": [], "displayName": []}})
    v = table(env, "abc", "DEF")
    assert names(v["current"]) == ("Eva Example", "DEF") and v["current"]["l1"]["me"]        # another case is the same person
    assert d.options["read_only"] is True
    ldap({}, down=True)
    v = table(env, "ABC", "DEF")
    assert names(v["current"]) == ("Eva Example", "DEF")
    assert {p["state"] for p in v["mapping"]["people"]} == {"unverified"}
    assert "without an account" not in duty.people_problems(NOW.date())[0]


@pytest.mark.parametrize("entry, name", [
    ({"givenName": ["Eva"], "sn": ["Example"]}, "Eva Example"), ({"cn": ["LOGIN1"], "givenName": ["Eva"], "sn": ["Example"]}, "Eva Example"),
    ({"displayName": [""], "cn": ["Example Eva"], "givenName": ["Eva"], "sn": ["Example"]}, "Example Eva"), ({"sn": ["Example"]}, "Example"),
    ({"cn": ["login1"], "gecos": ["Somebody"]}, "Abc"), (None, "Abc"),
])
def test_without_a_name_the_abbreviation_is_shown(env, ldap, entry, name):
    env.use(people={"ABC": "login1"})
    ldap({} if entry is None else {"login1": {"uid": ["login1"], **entry}})
    v = table(env, "Abc", "Abc/XY")
    assert names(v["current"]) == (name, name + " / XY") and "login1" not in json.dumps([v["current"], v["days"]])


def test_a_directory_that_refuses_the_question_is_not_an_empty_one(env, ldap):
    env.use(people={"ABC": "login1"})
    ldap({}, result=50)
    assert table(env, "ABC", "ABC")["mapping"]["people"][0]["state"] == "unverified"


def test_a_login_the_directory_does_not_have(env, ldap):
    env.use(people={"ABC": "login1", "DEF": "gross"})
    ldap({"login1": {"uid": ["login1"]}, "groß": {"uid": ["groß"]}})  # the directory takes them for the same, signing in does not
    v = table(env, "ABC", "DEF")
    assert {p["login"]: p["state"] for p in v["mapping"]["people"]} == {"login1": "ok", "gross": "missing"}
    assert "logins without an account: DEF" in duty.people_problems(NOW.date())[0] and "gross" not in str(duty.people_problems(NOW.date()))


def test_a_cell_with_the_login_itself(env, ldap):
    env.use(people={})
    d = ldap({"login1": {"uid": ["login1"], "displayName": ["Eva Example"]}})
    v = table(env, "login1", "a*)(uid=*")
    assert v["current"]["l1"] == {"name": "Eva Example", "unknown": False, "me": True}
    assert v["current"]["l2"]["unknown"] and all("*" not in q for q in d.asked)
    assert v["mapping"]["unknown"] == ["a*)(uid=*"]
    ldap({}, down=True)
    assert names(table(env, "login1", "")["current"]) == ("Eva Example", None)


def test_the_same_unknown_text_in_both_levels_is_a_note(env):
    env.google.sheets = {"202612": slashed(2026, 12, {16: ("Christmas regime", "Christmas regime"), 17: ("New Year", "New Year"),
                                                      18: ("Holiday", ""), 21: ("QQ", "RR"), 22: ("JAN", "JAN"), 23: ("JAN/QX", "JAN/QX")})}
    duty.refresh(NOW)
    v = duty.view("jan", now=NOW, mapping=True)
    assert (v["current"]["note"], names(v["current"]), v["nobody"]) == ("Christmas regime", (None, None), True)
    assert (v["next"]["note"], names(v["next"])) == ("New Year", (None, None))
    assert not duty.view("jan", now=datetime(2026, 12, 16, 17, 0))["nobody"]
    days = {d["day"][8:]: d for d in v["days"]}
    assert [days[d]["note"] for d in ("16", "17", "18", "21", "22", "23")] == ["Christmas regime", "New Year", "", "", "", ""]
    assert days["18"]["l1"]["unknown"] and days["22"]["l1"]["me"]
    assert v["mapping"]["unknown"] == ["Holiday", "QQ", "QX", "RR"]
    assert "abbreviations without a login: Holiday, QQ, QX, RR" in duty.people_problems(NOW.date())[0]
    # "Write to the one on duty" (people_messages.on_duty): a note is nobody, an unknown name is somebody without an account
    assert duty.now_on(NOW) == []
    assert duty.now_on(NOW.replace(day=23)) == [(k, *p) for k in ("l1", "l2") for p in (("JAN", "jan"), ("QX", ""))]
    env.use(columns={"date": "A", "l2": "D"})                         # one level only: nothing to compare with
    duty.refresh(NOW)
    assert duty.view("jan", now=NOW)["current"]["l2"]["unknown"]


def test_local_and_disabled_accounts(env):
    env.use(people={"EVA": "EVA", "JAN": "jan"})
    local_users.set_enabled("jan", False)
    v = table(env, "EVA", "JAN")
    assert v["current"]["l1"]["name"] == "EVA" and {p["login"]: p["state"] for p in v["mapping"]["people"]} == {"EVA": "ok", "jan": "disabled"}


def test_one_finding_with_everything_that_does_not_fit(env):
    env.use(people={"AA": "eva", "JJ": "jan", "PP": "petr", "XXX": "nobody1", "nobody2": "nobody2"}, days=["wed", "thu"])
    settings("petr", ALL)
    env.google.sheets = {"202612": slashed(2026, 12, {1: ("OLD", "OLD"), 16: ("QQ", "JJ"), 17: ("QQ", "PP"), **{d: ("AA", "PP") for d in (23, 24, 30, 31)}})}
    duty.refresh(NOW)
    with mock.patch.object(duty, "date", type("Day", (date,), {"today": classmethod(lambda c: NOW.date())})):
        what = duty.people_problems()
        assert what == ("abbreviations without a login: QQ; logins without an account: XXX + 1; "
                        "on duty, but without notifications set up: JJ", False)
        for _ in range(3):
            selfcheck.refresh("duty_people")
        c = sqlite3.connect(state.DB_FILE)
        rows = c.execute("SELECT key, last_line FROM problems WHERE key LIKE '%duty_people'").fetchall()
        c.close()
        assert len(rows) == 1
        cs = finding_text.text(rows[0][1], "cs")
        assert "zkratky bez přihlašovacího jména: QQ" in cs and "nemá nastavená upozornění: JJ" in cs and "without" not in cs
        settings("jan", ALL)
        env.use(people={"AA": "eva", "JJ": "jan", "PP": "petr", "QQ": "eva"}, days=["wed", "thu"])
        duty.refresh(NOW)
        assert duty.people_problems() is None
        assert (state.get_problem("SENTINEL|health|duty_people") or {}).get("status") in (None, "resolved")


def test_a_role_without_notifications_is_named(env):
    env.use(people={"EVA": "eva", "JAN": "jan", "J2": "jan"})
    settings("jan", ALL, role="viewer")
    state.set_user_role("jan", "viewer")
    duty.refresh(NOW)
    assert "on duty, but with a role that gets no notifications: J2" in duty.people_problems(NOW.date())[0]


def test_nothing_creates_an_account(env):
    before = local_users.list_users()
    env.google.sheets["202612"] = slashed(2026, 12, {16: ("intruder", "root")})
    duty.refresh(NOW)
    assert local_users.list_users() == before and auth.account_role("intruder") is None


# ── notifications ───────────────────────────────────────────────────────────

class _Clock(datetime):
    at = NOW

    @classmethod
    def now(cls, tz=None):
        return cls.at


@pytest.fixture
def duty_time(env, monkeypatch):
    duty.refresh(NOW)
    monkeypatch.setattr(duty, "datetime", _Clock)
    monkeypatch.setattr(_Clock, "at", NOW)
    monkeypatch.setattr(un, "_current_role", lambda u, r: r)
    return env


def who(sev="critical", channel="security", host="web-1", plugin="some_detector"):
    return [(u, w) for u, w, _fn in un.recipients("incident", channel, sev, host, plugin=plugin)]


# what jan would never get by the own settings
DEAF = dict(ALL, categories=[], categories_off=["security"], min_severity="critical", quiet_from="00:00", quiet_to="23:59",
            routes={"security": {"main": "email", "backup": "ha"}})


def test_l2_gets_critical_only_and_everybody_else_is_unchanged(duty_time):
    settings("jan", DEAF)
    settings("eva", DEAF)                                             # L1: only shown
    settings("petr", ALL)
    assert who() == [("petr", "ha"), ("petr", "email"), ("jan", "email")]
    assert who("high") == [("petr", "ha"), ("petr", "email")]
    _Clock.at = datetime(2026, 12, 16, 16, 0)
    assert who() == [("petr", "ha"), ("petr", "email")]
    _Clock.at = datetime(2026, 12, 17, 9, 0)
    assert who()[-1] == ("eva", "email")


def test_on_a_day_with_a_note_the_others_are_told_as_always(duty_time):
    settings("jan", DEAF)
    settings("petr", ALL)
    duty_time.google.sheets = {"202612": slashed(2026, 12, {16: ("Holiday", "Holiday")})}
    duty.refresh(NOW)
    assert duty.on_duty("critical", NOW) == {} and who() == [("petr", "ha"), ("petr", "email")]


def test_another_severity_and_level(duty_time):
    duty_time.use(notify={"l1": "high"})
    settings("jan", DEAF)
    settings("eva", DEAF)
    assert who("high") == [("eva", "email")] and who("medium") == []
    duty_time.use(notify={})
    assert who() == []


def test_no_second_copy(duty_time):
    settings("jan", dict(ALL, routes={"security": {"main": "email", "backup": "ha"}}))
    assert who() == [("jan", "email")]
    settings("JAN", DEAF)                                             # the same person, signed in with another case
    assert who() == [("jan", "email")]


def test_an_attack_sent_with_buttons_is_not_sent_again(duty_time, monkeypatch):
    from sentinel import aegis_block
    monkeypatch.setattr(aegis_block, "ha_takes_over", lambda role: True)
    monkeypatch.setattr(aegis_block, "sends_attacks", lambda *a: True)
    settings("jan", dict(ALL, routes={"security": {"main": "email", "backup": "ha"}}))
    assert who(plugin="aegis_ids") == []
    # aegis_block sends only to those with Home Assistant
    settings("jan", dict(ALL, ha_on=False, routes={"security": {"main": "app", "backup": ""}}))
    assert who(plugin="aegis_ids") == who() == [("jan", "email")]
    settings("jan", DEAF)                                             # aegis_block does not send it to this person
    assert who(plugin="aegis_ids") == [("jan", "email")]


def test_never_beyond_role_and_scope_but_beyond_chosen_machines(duty_time, monkeypatch):
    settings("jan", DEAF, role="viewer")
    assert who() == []
    settings("jan", dict(DEAF, hosts=["db-*"]))
    assert who() == who(host="db-1") == [("jan", "email")]           # own settings do not limit the duty
    settings("jan", DEAF)
    monkeypatch.setattr(config, "USER_SCOPE", {"enabled": True})
    from sentinel import permissions
    permissions.put("jan", ["incidents.read"], ["db-*"])
    assert who() == [] and who(host="db-1") == [("jan", "email")] and who(channel="root", host="db-1") == []


def test_a_category_that_goes_nowhere_uses_the_main_way_of_another(duty_time):
    routes = {"security": {"main": "", "backup": ""}, "infra": {"main": "email", "backup": "ha"}}
    settings("jan", dict(ALL, routes=routes))
    assert who() == [("jan", "email")] and un.backup_way("jan", "email", "security") == "ha"
    settings("jan", dict(ALL, routes={"security": {"main": "", "backup": ""}}))
    assert who() == [("jan", "ha")] and un.backup_way("jan", "ha", "security") == ""


def test_through_the_notifier(duty_time):
    settings("jan", DEAF)
    notify_log._outbox_used["maybe"] = True
    notifier.notify("AGENT|web-1|x", "security", "web-1", "Service nginx is down", severity="critical", plugin="x")
    assert len(duty_time.sent) == 1 and duty_time.sent[0][0] == "email"


def test_without_the_section_nothing_is_read(duty_time, monkeypatch):
    settings("jan", DEAF)
    monkeypatch.setattr(config, "DUTY", None)
    monkeypatch.setattr(duty, "_doc", lambda: 1 / 0)
    assert who() == [] and duty.refresh() is None and not duty.on_duty("critical")
    assert [selfcheck.CHECKS[c]() for c in ("duty_config", "duty_old", "duty_people")] == [None] * 3


# ── phones ──────────────────────────────────────────────────────────────────

@pytest.fixture
def phones(env, monkeypatch):
    sent = []
    have = [{"id": "p1", "username": "jan"}, {"id": "p2", "username": "petr"}]
    monkeypatch.setattr(notify_app, "ready", lambda: True)
    monkeypatch.setattr(notify_app, "_phones", lambda username=None, state="active": [p for p in have if username in (None, p["username"])])
    monkeypatch.setattr(notify_app, "send_duty", lambda u, days, until: (sent.append((u, days, until)), {p["id"] for p in have if p["username"] == u})[1])
    settings("jan", dict(ALL, app_on=True))
    settings("petr", dict(ALL, app_on=True))
    return SimpleNamespace(sent=sent, have=have, google=env.google)


def test_phones_get_their_own_days_when_they_change(phones):
    duty.refresh(NOW)
    by = {u: (days, until) for u, days, until in phones.sent}
    assert by["jan"] == ([{"from": "2026-12-%02dT08:00:00+01:00" % d, "to": "2026-12-%02dT16:00:00+01:00" % d, "level": lv}
                          for d, lv in ((14, "L2"), (16, "L2"), (17, "L1"))]
                         + [{"from": "2027-01-04T08:00:00+01:00", "to": "2027-01-04T16:00:00+01:00", "level": "L2"}], "2027-01-31")
    assert [d["level"] for d in by["petr"][0]] == ["L1"]
    duty.refresh(datetime(2026, 12, 18, 9, 0))
    assert len(phones.sent) == 2                                      # nothing changed
    phones.have.append({"id": "p3", "username": "jan"})               # a new phone does not know them yet
    duty.refresh(datetime(2026, 12, 18, 10, 0))
    assert [s[0] for s in phones.sent[2:]] == ["jan"]
    phones.google.sheets["202612"], phones.google.sheets["202701"] = slashed(2026, 12, {16: ("EVA", "EVA")}), slashed(2027, 1, {4: ("", "")})
    duty.refresh(datetime(2026, 12, 18, 11, 0))
    assert sorted(s[:2] for s in phones.sent[3:]) == [("jan", []), ("petr", [])]                 # removed duties disappear, once
    duty.refresh(datetime(2026, 12, 30, 11, 0))
    assert len(phones.sent) == 5


def test_phones_get_them_again_before_a_waiting_message_expires(phones):
    duty.refresh(NOW)
    duty.refresh(datetime(2026, 12, 21, 9, 0))
    assert len(phones.sent) == 2
    duty.refresh(datetime(2026, 12, 23, 9, 0))
    assert len(phones.sent) == 4


def test_a_service_that_fails_is_asked_again(phones, monkeypatch):
    real = notify_app.send_duty
    monkeypatch.setattr(notify_app, "send_duty", mock.Mock(side_effect=notify_app.ServiceError("no_answer")))
    duty.refresh(NOW)
    monkeypatch.setattr(notify_app, "send_duty", real)
    duty.refresh(NOW)
    assert len(phones.sent) == 2


def test_the_sealed_message(monkeypatch, tmp_path):
    pytest.importorskip("nacl")
    import nacl.signing
    import nacl.public
    key, box = nacl.signing.SigningKey.generate(), nacl.public.PrivateKey.generate()
    monkeypatch.setattr(notify_app, "_signing_key", lambda: key)
    monkeypatch.setattr(notify_app, "may_have", lambda u: True)
    monkeypatch.setattr(notify_app, "_may_get", lambda u, about: True)
    monkeypatch.setattr(state, "DB_FILE", str(tmp_path / "s.db"))
    state.init_db()
    monkeypatch.setattr(notify_app, "_phones", lambda u: [{"id": "p1", "public_key": notify_app._b64(bytes(box.public_key))}])
    out = []
    monkeypatch.setattr(notify_app, "_post", lambda m: (out.extend(m), {"p1"})[1])
    days = [{"from": "2026-12-16T08:00:00+01:00", "to": "2026-12-16T16:00:00+01:00", "level": "L2"}] * 124
    assert notify_app.send_duty("jan", days, "2027-01-31") == {"p1"} and notify_app.send_duty("jan", [], "2027-01-31")
    heads = [json.loads(m["head"]) for m in out]
    assert heads[0]["event"] == heads[1]["event"] and len(heads[0]["event"]) == 32 and not heads[0]["urgent"]
    assert heads[1]["iat"] > heads[0]["iat"]                          # the phone throws an older one away
    clock = time.time
    monkeypatch.setattr(notify_app.time, "time", lambda: clock() - 90)
    notify_app.send_duty("jan", [], "2027-01-31")                     # the clock was corrected back
    assert json.loads(out[2]["head"])["iat"] > heads[1]["iat"]
    guess = hashlib.sha256(b"duty\0" + bytes(key.verify_key) + b"jan").hexdigest()[:32]
    assert heads[0]["event"] != guess                                 # the service knows the public key
    plain = nacl.public.SealedBox(box).decrypt(notify_app._unb64(out[0]["box"]))[64:]
    content = json.loads(plain[:plain.rindex(b"\x80")])
    assert content["what"] == content["event"] == "duty" and content["days"] == days and content["until"] == "2027-01-31"


# ── the page and the API ────────────────────────────────────────────────────

@pytest.fixture
def web(env):
    from sentinel.chat_service import ChatService  # noqa: F401
    from test_routes import _create_test_app
    db = state.DB_FILE
    app, tmp = _create_test_app()
    state.DB_FILE = db
    os.unlink(tmp)
    duty.refresh(NOW)

    def client(name=None, password=INVENTED):
        c = app.test_client()
        if name:
            assert c.post("/login", data={"username": name, "password": password}).status_code == 302
        return c
    return client


def test_everybody_signed_in_reads_it_and_only_a_superadmin_sees_logins(web, env):
    state.set_user_role("eva", "viewer")
    assert web().get("/api/duty").status_code in (302, 401)
    eva = web("eva")
    r = eva.get("/api/duty?month=2026-12")
    assert r.status_code == 200 and "mapping" not in r.json and r.json["month"] == "2026-12"
    assert web(config.WEB_USER, config.WEB_PASS).get("/api/duty").json["mapping"]["people"]
    key = state.create_api_key("reader", "read", None, "tester")
    r = web().get("/api/duty", headers={"X-API-Key": key})
    assert r.status_code == 200 and "mapping" not in r.json
    for bad in ("2026-13", "x", "2026-12-01", "0000-01"):
        assert eva.get("/api/duty?month=" + bad).status_code == 400
    assert eva.post("/api/duty").status_code in (400, 403, 405)


def test_the_page_has_it_only_with_the_section(web, env, monkeypatch):
    eva = web("eva")
    page = eva.get("/").get_data(as_text=True)
    assert 'id="duty-badge"' in page and "script-duty" in page
    monkeypatch.setattr(config, "DUTY", None)
    page = eva.get("/").get_data(as_text=True)
    assert "duty" not in page.lower() and eva.get("/api/duty").status_code == 404


# ── dates and names as people write them ────────────────────────────────────

def month(*rows):
    return duty._month_days([list(r) for r in rows], duty_config.parse(section())[0], date(2026, 12, 1))


@pytest.mark.parametrize("text", ["16.12. 2026", "16 .12.2026", "16 / 12 / 2026", "16/12", "16.12.", "16. 12", "2026 - 12 - 16", "16.12.2026."])
def test_spaces_and_a_missing_year(text):
    assert month([text, "", "A", "B"]) == ({"2026-12-16": ["A", "B"]}, [])


def test_the_order_of_day_and_month_is_one_for_the_sheet():
    us = [["12/%d/2026" % d, "", "A", "B"] for d in range(1, 32)]
    assert list(month(*us)[0]) == ["2026-12-%02d" % d for d in range(1, 32)]
    # day first, and one row that would fit only the other way: said, not guessed
    days, lost = month(["01/12/2026", "", "A", "B"], ["02/12/2026", "", "A", "B"], ["12/03/2026", "", "A", "B"])
    assert list(days) == ["2026-12-01", "2026-12-02"] and lost == [6]


def test_a_date_twice_is_whoever_is_named():
    assert month(["16/12/2026"], ["16/12/2026", "", "A", ""], ["16/12/2026", "", "B", "C"], ["16/12/2026", "", "A", "C"])[0] == {"2026-12-16": ["A / B", "C"]}


def cells(top, bottom, left, right):
    return {"sheetId": 1, "startRowIndex": top, "endRowIndex": bottom, "startColumnIndex": left, "endColumnIndex": right}


def test_merged_cells(env):
    env.google.sheets = {"202612": slashed(2026, 12, {14: ("EVA", "JAN")}) + [["15/12/2026"], ["16/12/2026"], ["17/12/2026", "", "PET"], ["18/12/2026"], ["Holidays"], []]}
    env.google.merges = {"202612": [cells(3, 6, 2, 3), cells(3, 6, 3, 4), cells(6, 7, 2, 4), cells(8, 10, 0, 4), cells(0, 2, 2, 3), cells(200, 300, 0, 4)]}
    duty.refresh(NOW)
    days = duty._doc(config.DUTY)["months"]["2026-12"]
    assert days["days"] == {"2026-12-14": ["EVA", "JAN"], "2026-12-15": ["EVA", "JAN"], "2026-12-16": ["EVA", "JAN"],
                            "2026-12-17": ["PET", "PET"], "2026-12-18": ["", ""]} and days["lost"] == []
    env.google.merges = {"202612": [{"endRowIndex": "x"}]}
    duty.refresh(NOW)
    assert duty.view("eva", now=NOW)["error"]["code"] == "answer"


def test_more_names_in_a_cell(env):
    settings("jan", DEAF)
    settings("petr", DEAF)
    for cell in ("JAN/PET", "jan, PET", "JAN;PET", "JAN + PET", "JAN\nPET\n"):
        table(env, "EVA", cell)
        assert set(duty.on_duty("critical", NOW)) == {"jan", "petr"}, cell
    v = duty.view("petr", now=NOW)["current"]["l2"]
    assert v == {"name": "JAN / PET", "unknown": False, "me": True}
    v = table(env, "EVA", "JAN/QQ")
    assert v["current"]["l2"]["unknown"] and v["mapping"]["unknown"] == ["QQ"] and set(duty.on_duty("critical", NOW)) == {"jan"}
    env.use(people={"A/B": "eva", "A": "jan"})
    table(env, "", "a/b")
    assert set(duty.on_duty("critical", NOW)) == {"eva"}             # the whole text has a mapping
    assert table(env, "", "X/Y")["mapping"]["unknown"] == ["X/Y"]


def full(**days):
    """Every working day of December from the 16th, with changes."""
    plan = {d: ("EVA", "PET") for d in range(16, 32) if date(2026, 12, d).weekday() < 5}
    return slashed(2026, 12, {**plan, **{int(k[1:]): v for k, v in days.items()}})


def test_days_without_a_name_are_a_finding_without_a_message(env, monkeypatch):
    settings("petr", ALL)
    settings("eva", ALL)
    told = []
    monkeypatch.setattr(notifier, "notify", lambda key, *a, **k: told.append(key) if key.endswith("duty_people") else None)
    monkeypatch.setattr(duty, "date", type("Day", (date,), {"today": classmethod(lambda c: NOW.date())}))

    def finding():
        duty.refresh(NOW)
        return state.get_problem("SENTINEL|health|duty_people") or {}
    env.google.sheets = {"202612": full(d24=("", ""), d25=("EVA", ""))}
    f = finding()
    assert f["status"] == "active" and "working days without a name (2026-12): 24, 25" in f["last_line"] and f["severity"] == "low"
    assert "pracovní dny bez zapsané služby (2026-12): 24, 25" in finding_text.text(f["last_line"], "cs")
    finding()
    assert told == []
    assert duty.people_problems(date(2026, 12, 26)) is None           # it ends with the last such day
    env.google.sheets = {"202612": full(d24=("QQ", "PET")) + [["36.12.2026", "", "", "PET"], ["", "", "JAN"], ["note"]]}
    f = finding()
    assert "abbreviations without a login: QQ; rows with a name and without a date of the month (202612): 16, 17" in f["last_line"]
    assert told == ["SENTINEL|health|duty_people"]                    # now there is something to say, once
    finding()
    assert len(told) == 1
    env.google.sheets = {"202612": full()}
    assert finding().get("status") in (None, "resolved")


def test_only_sentinel_itself_can_be_silent():
    from sentinel import quiet_events
    assert quiet_events.is_quiet("SENTINEL_SELF_CHECK", {"silent": True}) and not quiet_events.is_quiet("AGENT_X", {"silent": True})


def test_viewers_read_no_logins(web, env):
    env.use(people={"EVA": "eva", "JAN": "secretlogin", "secret2": "secret2"})
    duty.refresh(NOW)
    state.set_user_role("eva", "viewer")
    assert "logins without an account: JAN + 1" in state.get_problem("SENTINEL|health|duty_people")["last_line"]
    for url in ("/api/v1/issues", "/api/issues"):
        r = web("eva").get(url)
        assert b"secretlogin" not in r.data and b"secret2" not in r.data


# ── when something breaks ───────────────────────────────────────────────────

@pytest.mark.parametrize("stored", [{"table": dg.TABLE}, {"table": dg.TABLE, "months": 5, "people": []},
                                    {"table": dg.TABLE, "months": {"2026-12": {"days": {"2026-12-16": 7}}}, "people": {}}])
def test_a_broken_copy_silences_nobody(duty_time, caplog, stored):
    settings("petr", ALL)
    state.set_setting(duty.SETTING, json.dumps(stored))
    assert who() == [("petr", "ha"), ("petr", "email")]
    if isinstance(stored.get("months"), dict):
        assert "the people on duty are not known: TypeError" in caplog.text


def test_the_section_disappears_in_the_middle(duty_time, monkeypatch):
    settings("jan", DEAF)
    real = duty._doc
    monkeypatch.setattr(duty, "_doc", lambda conf: (monkeypatch.setattr(config, "DUTY", None), real(conf))[1])
    assert who() == [("jan", "email")]


def test_a_sheet_that_disappears_keeps_its_copy_and_is_said_at_once(env):
    duty.refresh(NOW)
    env.google.sheets = {"202612 new": env.google.sheets["202612"]}
    duty.refresh(NOW)
    v = duty.view("eva", now=NOW)
    assert names(v["current"]) == ("EVA", "JAN") and v["state"] == "ok" and set(duty.on_duty("critical", NOW)) == {"jan"}
    assert v["error"] == {"code": "sheet_missing", "detail": "202612"}
    assert duty.old(NOW) == "the table has no sheet for this month (202612)"
    assert duty.view("eva", month="2027-01", now=NOW)["state"] == "missing"          # a plan taken back


def test_old_by_age_alone(env, monkeypatch):
    duty.refresh(NOW)
    assert duty.old(NOW) is None and duty.old(datetime(2026, 12, 19, 10)) == "the table has not been read, 72 h"
    state.set_setting(duty.SETTING, "{}")
    monkeypatch.setattr(duty, "_loaded", NOW.timestamp())
    assert duty.old(NOW) is None and "has not been read, 72 h" in duty.old(datetime(2026, 12, 19, 10))
    assert "tabulka se ještě nepřečetla" in finding_text.text("Sentinel health [duty_old]: " + duty.old(datetime(2026, 12, 19, 10)), "cs")


def test_a_change_of_the_section_during_a_reading(env):
    gate = threading.Event()

    def slow(handler):
        gate.wait(10)
        raw = json.dumps({"access_token": dg.TOKEN}).encode()
        handler.send_response(200)
        handler.send_header("Content-Length", str(len(raw)))
        handler.end_headers()
        handler.wfile.write(raw)
    env.google.answer["token"] = (200, slow)
    reading = threading.Thread(target=duty.refresh, args=(NOW,))
    reading.start()
    while not env.google.calls:
        time.sleep(.01)
    env.use(columns={"date": "A", "l1": "D", "l2": "C"})
    duty.refresh(NOW)                                                 # refused, one is running
    gate.set()
    reading.join(20)
    assert set(duty.on_duty("critical", NOW)) == {"eva"} and [m for m, _p in env.google.calls].count("POST") == 2


def test_no_second_copy_in_the_digest(duty_time):
    duty_time.use(notify={"l2": "high"})
    settings("jan", dict(ALL, digest=["security:x"], routes={"security": {"main": "email", "backup": ""}}))
    settings("petr", dict(ALL, digest=["security:x"]))
    notifier.notify("AGENT|web-1|x", "security", "web-1", "Service nginx is down", severity="high", plugin="x")
    c = sqlite3.connect(state.DB_FILE)
    rows = c.execute("SELECT username FROM notify_digest").fetchall()
    c.close()
    assert len(duty_time.sent) == 1 and rows == [("petr",)]


# ── the start of a duty ─────────────────────────────────────────────────────

@pytest.fixture
def start(duty_time, monkeypatch):
    out = []
    monkeypatch.setattr(un, "send_email", lambda a, ti, bo: out.append((a, ti, bo)))
    for u in ("jan", "petr", "eva"):
        settings(u, dict(DEAF, email=u + "@example.org", lang="cs"))
    c = sqlite3.connect(state.DB_FILE)
    c.execute("DELETE FROM problems")
    c.commit()
    c.close()

    def finding(n, sev="critical", channel="security", host=None):
        with mock.patch.object(notifier, "notify"):
            state.save_problem("AGENT|web-%d|x" % n, {"status": "active", "channel_type": channel, "plugin_name": "agent_raid_monitor", "host": host or "web-%d" % n,
                                                      "severity": sev, "last_line": "something %d" % n})
            state.set_issue_severity("AGENT|web-%d|x" % n, sev)
        return "AGENT|web-%d|x" % n

    def at(hour, minute=0, day=16):
        out.clear()
        duty.tell_starts(datetime(2026, 12, day, hour, minute))
        return list(out)
    return SimpleNamespace(finding=finding, at=at, env=duty_time)


def test_one_message_at_the_start(start):
    start.finding(1)
    start.finding(2)
    start.finding(3, sev="high")
    assert start.at(7, 59) == []
    (to, title, body), = start.at(8, 0)
    assert to == "jan@example.org" and title.endswith("Začíná ti služba, otevřené kritické: 2")
    assert [x.split(":")[0] for x in body.splitlines()] == ["• web-1", "• web-2"]
    start.finding(4)
    assert start.at(8, 1) == [] and start.at(15, 59) == []
    assert [m[0] for m in start.at(8, 0, day=17)] == ["eva@example.org"]                         # the next day somebody else


def test_nothing_open_is_no_message_also_later(start):
    assert start.at(8, 0) == []
    start.finding(1)                                                  # announced on its own when it came
    assert start.at(8, 1) == []


def test_a_server_started_later_and_not_after_the_end(start):
    start.finding(1)
    assert start.at(16, 0) == [] and len(start.at(8, 20)) == 1 and start.at(8, 21) == []


def test_a_person_added_during_the_day_and_only_once(start):
    start.finding(1)
    assert len(start.at(8, 0)) == 1
    table(start.env, "EVA", "PET")
    assert [m[0] for m in start.at(11, 0)] == ["petr@example.org"]
    table(start.env, "EVA", "JAN/PET")
    assert start.at(12, 0) == []


def test_what_somebody_dealt_with_is_left_out(start):
    from datetime import timedelta, timezone
    acknowledged, snoozed, ignored = start.finding(1), start.finding(2), start.finding(3)
    c = sqlite3.connect(state.DB_FILE)
    c.execute("UPDATE problems SET status='acknowledged' WHERE key=?", (acknowledged,))
    c.execute("UPDATE problems SET snoozed_until=? WHERE key=?", ((datetime.now(timezone.utc) + timedelta(hours=3)).isoformat(), snoozed))
    c.commit()
    c.close()
    with mock.patch.object(state, "is_ignored", lambda key: key == ignored):
        assert start.at(8, 0) == []


def test_only_what_the_person_may_see(start, monkeypatch):
    from sentinel import permissions
    monkeypatch.setattr(config, "USER_SCOPE", {"enabled": True})
    permissions.put("jan", ["incidents.read"], ["db-*"])
    start.finding(1)
    start.finding(2, host="db-1")
    start.finding(3, host="db-2", channel="root")
    (_to, title, body), = start.at(8, 0)
    assert title.endswith(": 1") and body.startswith("• db-1") and "web-1" not in body
    settings("jan", dict(DEAF), role="viewer")
    state.set_setting(duty.STARTS, "{}")
    assert start.at(8, 0) == []


def test_five_are_named(start):
    for n in range(1, 8):
        start.finding(n)
    settings("jan", dict(DEAF, lang="en"))
    (_to, title, body), = start.at(8, 0)
    assert title.endswith("Your duty starts, open critical: 7") and body.splitlines()[5:] == ["and 2 more"]


def test_without_a_way_it_waits_and_the_backup_is_used(start, monkeypatch):
    start.finding(1)
    settings("jan", dict(ALL, ha_on=False, email_on=False))
    assert start.at(8, 0) == []
    settings("jan", DEAF)
    monkeypatch.setattr(un, "send_email", mock.Mock(side_effect=OSError("refused")))
    start.at(8, 1)
    assert start.env.sent and start.env.sent[0][0] == "ha"            # a critical one goes the backup way
    c = sqlite3.connect(notify_log._conn().execute("PRAGMA database_list").fetchone()[2])
    assert ("jan", "ha", "duty_start", 1) in c.execute("SELECT username, target, kind, ok FROM notify_log").fetchall()
    c.close()


def test_the_tick_looks_once_a_minute(env, monkeypatch):
    monkeypatch.undo()
    looked = []
    monkeypatch.setattr(config, "DUTY", {"id": "x"})
    monkeypatch.setattr(duty, "_tick", {"at": 0.0})
    monkeypatch.setattr(duty, "tell_starts", looked.append)
    for now in (1000.0, 1010.0, 1059.0, 1060.0, 500.0):               # the last one: the clock was corrected back
        duty.tick(now)
    assert len(looked) == 3
    monkeypatch.setattr(config, "DUTY", None)
    duty.tick(9000.0)
    assert len(looked) == 3


def test_the_phone_can_tell_it_from_a_digest(env, monkeypatch):
    pytest.importorskip("nacl")
    made = []
    monkeypatch.setattr(notify_app, "ready", lambda: True)
    monkeypatch.setattr(notify_app, "may_have", lambda u: True)
    monkeypatch.setattr(notify_app, "_signing_key", lambda: None)
    monkeypatch.setattr(notify_app, "_phones", lambda u: [{"id": "p1"}])
    monkeypatch.setattr(notify_app, "_message", lambda key, p, event, content, *a: made.append(content) or content)
    monkeypatch.setattr(notify_app, "_post", lambda m: {"p1"})
    notify_app.send("jan", "title", "text", {"kind": "duty_start", "channel": "security", "severity": "critical"})
    assert (made[0]["what"], made[0]["kind"], made[0]["severity"]) == ("duty_start", "digest", "critical")
