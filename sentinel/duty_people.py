"""People of the duty: abbreviation in the table -> login (duty.people in config.yaml) -> the account and its name.

The directory is only read, through the same service bind as signing in. Nothing here creates an account or gives a role.
"""
import logging
import re

from . import auth, config

logger = logging.getLogger("sentinel.duty")

_LOGIN = re.compile(r"^[\w.@-]{2,40}$")
_SPLIT = re.compile(r"\s*[/,;+]\s*")
MAX_GUESSES = 50                              # cells without a mapping that may be logins themselves
MAX_NAME = 80


def same(login) -> str:
    """Two spellings of one login give the same text, as at signing in."""
    return auth.ldap_name(login).casefold()


def login_of(conf: dict, people: dict, cell: str) -> str:
    """The login behind a cell; "" when nobody knows it. A cell may hold the login itself."""
    if not cell:
        return ""
    mapped = conf["people"].get(cell.casefold())
    if mapped:
        return mapped[1]
    return next((login for login, p in people.items() if same(login) == same(cell) and p["state"] in ("ok", "unverified")), "")


def logins_of(conf: dict, people: dict, cell: str) -> list:
    """[(text, login)] of everybody named in a cell; the login is "" when nobody knows it. "A/B" are two people, unless the
    whole text is known."""
    whole = login_of(conf, people, cell)
    if whole or not cell:
        return [(cell, whole)] if cell else []
    parts = [(p, login_of(conf, people, p)) for p in dict.fromkeys(_SPLIT.split(cell)) if p]
    return parts if any(login for _p, login in parts) else [(cell, "")]


def note_of(conf: dict, people: dict, cells: list) -> str:
    """The text of a day that names no person, such as a public holiday: the same in both levels and nobody knows it. "" = none."""
    first, second = cells
    return first if first == second and not any(login for _part, login in logins_of(conf, people, first)) else ""


def name_of(people: dict, part: str, login: str) -> str:
    """The name to show; who has none is called as the table calls them, not by the login."""
    name = (people.get(login) or {}).get("name") or ""
    return name if name and same(name) != same(login) else part


def _local(login: str):
    """(name, enabled) of an account of config.yaml or of a local one; None when there is none."""
    from . import local_users
    if same(login) in {same(n) for n in local_users.reserved_names()}:
        return login, True
    return next(((u["username"], bool(u["enabled"])) for u in local_users.list_users() if same(u["username"]) == same(login)), None)


def _directory(logins: list) -> dict:
    """{login: name to show} of those the directory knows. Raises when it does not answer."""
    import ldap3

    from . import ldap_tls
    server = ldap_tls.server(config.ldap_server_host(config.LDAP_HOST, config.LDAP_USE_SSL), config.LDAP_PORT, config.LDAP_USE_SSL,
                             config.LDAP_VERIFY_TLS, config.LDAP_CA_CERT, connect_timeout=5)
    # check_names: a directory without displayName would refuse the question
    conn = ldap3.Connection(server, user=config.LDAP_BIND_DN, password=config.LDAP_BIND_PASSWORD, auto_bind=True, read_only=True,
                            check_names=False, receive_timeout=10)
    attr, found = config.LDAP_USER_LOGIN_ATTR, {}
    try:
        for login in logins:
            typed = auth.ldap_name(login)
            conn.search(f"{config.LDAP_SEARCH_USER_DN},{config.LDAP_BASE_DN}".strip(","),
                        f"({attr}={ldap3.utils.conv.escape_filter_chars(typed)})", attributes=[attr, "displayName", "cn", "givenName", "sn"])
            if conn.result["result"] != 0:    # an empty answer would mean "no such person"
                raise RuntimeError("search refused")
            for entry in conn.entries[:1]:
                values = {k.lower(): v for k, v in entry.entry_attributes_as_dict.items()}
                if auth._directory_agrees(typed, values.get(attr.lower())):
                    def text(*keys):
                        return " ".join(" ".join(str((values.get(k) or [""])[0]) for k in keys).split())[:MAX_NAME]
                    # cn is often the login itself, which is no name
                    names = [n for n in (text("displayname"), text("cn"), text("givenname", "sn")) if n and same(n) != same(login)]
                    found[login] = names[0] if names else login
    finally:
        conn.unbind()
    return found


def check(conf: dict, cells: set, before: dict) -> dict:
    """{login: {"name", "state"}} of everybody mapped and of the cells that are a login. state: ok, missing, disabled,
    unverified (the directory does not answer; the name is the last known one)."""
    mapped = [login for _abbr, login in conf["people"].values()]
    guesses = [c for c in sorted(cells | {p for c in cells for p in _SPLIT.split(c)}) if c.casefold() not in conf["people"] and _LOGIN.match(c)][:MAX_GUESSES]
    out, ask = {}, []
    for login in dict.fromkeys(mapped + guesses):
        local = _local(login)
        if local:
            out[login] = {"name": local[0], "state": "ok" if local[1] else "disabled"}
        else:
            ask.append(login)
    found, answers = {}, True
    if ask and config.LDAP_ENABLED:
        try:
            found = _directory(ask)
        except Exception as e:                # noqa: BLE001 - the text may hold the bind account
            logger.warning("duty: the directory does not answer (%s), the last known names are used", type(e).__name__)
            answers = False
    for login in ask:
        old = before.get(login) or {}
        if login in found:
            out[login] = {"name": found[login], "state": "ok"}
        elif login in mapped or (not answers and old):
            out[login] = {"name": old.get("name") or login, "state": "missing" if answers else "unverified"}
    return out


def _silent(conf: dict, people: dict, upcoming: list) -> dict:
    """{login: why} of those who are to be told about findings on their duty and would hear nothing."""
    from . import user_notify
    logins = {login for level, cell in upcoming if level in conf["notify"] for _part, login in logins_of(conf, people, cell)} - {""}
    if not logins:
        return {}
    ways = {}
    for u, stored_role, s, enc in user_notify._all_users():
        role_ok = user_notify._current_role(u, stored_role) in user_notify.NOTIFY_ROLES
        if ways.get(same(u)) != "":           # one spelling of the login that hears them is enough
            ways[same(u)] = "role" if not role_ok else "" if user_notify._ready(s, enc, u) else "no_ways"
    return {login: ways.get(same(login), "no_ways") for login in logins
            if ways.get(same(login), "no_ways") and (people.get(login) or {}).get("state") in ("ok", "unverified")}


def _unknown(conf: dict, people: dict, upcoming: list) -> list:
    return sorted({part for _level, cell in upcoming for part, login in logins_of(conf, people, cell) if not login})


def mapping(conf: dict, people: dict, upcoming: list) -> dict:
    """The state of the mapping for a superadmin."""
    silent = _silent(conf, people, upcoming)
    abbr = {login: a for a, login in conf["people"].values()}
    return {"unknown": _unknown(conf, people, upcoming), "people": [
        {"abbr": abbr.get(login, login), "login": login, "name": p["name"], "state": p["state"], "silent": silent.get(login, "")}
        for login, p in sorted(people.items(), key=lambda x: abbr.get(x[0], x[0]).casefold())]}


def problems(conf: dict, people: dict, upcoming: list):
    """One text about everything that does not fit; None = nothing. finding_text.py knows the headings. Everybody may read it:
    abbreviations and numbers, the logins are in the window for a superadmin."""
    m = mapping(conf, people, upcoming)

    def some(rows):
        names = [p["abbr"] for p in rows if same(p["abbr"]) != same(p["login"])][:10]
        return ", ".join(names) + (" + %d" % (len(rows) - len(names)) if names and len(rows) > len(names) else "" if names else str(len(rows) or ""))
    parts = [("abbreviations without a login: ", ", ".join(m["unknown"][:10]) + (" + %d" % (len(m["unknown"]) - 10) if len(m["unknown"]) > 10 else "")),
             ("logins without an account: ", some([p for p in m["people"] if p["state"] == "missing"])),
             ("disabled accounts: ", some([p for p in m["people"] if p["state"] == "disabled"])),
             ("on duty, but without notifications set up: ", some([p for p in m["people"] if p["silent"] == "no_ways"])),
             ("on duty, but with a role that gets no notifications: ", some([p for p in m["people"] if p["silent"] == "role"]))]
    return "; ".join(h + rows for h, rows in parts if rows) or None
