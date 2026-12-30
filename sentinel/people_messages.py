"""Messages between people ("Zprávy"): the common channel of everybody signed in and private messages of two people.
The discussion at a finding are its comments (state_issues_comments.py), only listed and counted here.

Not the chat with the AI, which must never read these tables: tests/test_people_messages.py names the modules that may.
A text is never logged and never sent with a live event. Who may read what is decided here on every request; a private
conversation is found only through its two people, so there is no way in for anybody else, whatever their role.
"""
import base64
import collections
import json
import re
import threading
import time
import unicodedata

from flask import g

from . import auth, config, permissions, scope_policy
from .state_base import _get_conn, db_lock

KEEP_DAYS = 30
MAX_TEXT = 4000
MAX_TOLD = 10                                 # people told by one message
RATE = ((60, 20), (3600, 200))                # (seconds, messages) of one person
COMMENTS_LOOKED_AT = 1000                     # the newest ones, for the list of discussions
CHANNEL = "channel"
AI_AUTHOR = "AI analýza"                      # the analysis is stored as a comment, nobody wrote it to anybody


class Refused(Exception):
    def __init__(self, status, code, text, **more):
        super().__init__(text)
        self.status, self.body = status, {"error": text, "code": code, **more}


def _missing():
    return Refused(404, "not_found", "Not found")


# ── people ──────────────────────────────────────────────────────────────────

def canonical(name) -> str:
    """One text for one person. The accounts of config.yaml and local ones differ by case, those of the directory do not."""
    from . import duty_people, local_users
    name = str(name or "")
    return name if name in local_users.reserved_names() or local_users.is_enabled(name) is not None else duty_people.same(name)


def accounts() -> dict:
    """{person: login} of every account Sentinel knows, without asking whether it has a role."""
    from . import duty_people, local_users
    own = set(local_users.reserved_names()) | {u["username"] for u in local_users.list_users()}
    names = {str(n) for k in ("SUPERADMINS", "ADMINS", "OPERATORS", "VIEWERS") for n in getattr(config, "LDAP_" + k, None) or []} \
        if config.LDAP_ENABLED else set()
    conn = _get_conn()
    try:
        names |= {r[0] for r in conn.execute("SELECT username FROM user_roles UNION SELECT username FROM user_audit WHERE login_count > 0") if r[0]}
    finally:
        conn.close()
    taken = {n.lower() for n in own}          # a namesake from the directory is somebody else (auth.shadows_config_account)
    return {**{duty_people.same(n): n for n in sorted(names - own) if n.lower() not in taken and not n.startswith("deleted-")},
            **{n: n for n in own}}


def role_of(who: str, known: dict = None):
    """(login, role) of a person now; role None = no such account, disabled, or without a role."""
    login = (accounts() if known is None else known).get(who)
    return login or who, auth.account_role(login) if login else None


def shown_names() -> dict:
    """{person: name} as the directory gives them, read with the duty; others are shown by their login."""
    if not config.DUTY:
        return {}
    from . import duty
    return {canonical(login): p.get("name") for login, p in duty._doc(config.DUTY)["people"].items() if p.get("name")}


def me() -> tuple:
    """(person, role) of this request. Refused for whoever is no person: the shared client key, a key without the right."""
    if g.get("api_key_id") is not None:
        owner = g.get("key_owner")
        if not g.get("key_messages") or not owner:
            raise Refused(403, "key_right", "This API key has no right to messages")
        role = auth.account_role(owner, default=False)
        if role:
            return canonical(owner), role
    elif not g.get("client_key") and g.get("username") and not auth.shadows_config_account(g.username, g.get("auth_source")):
        return canonical(g.username), g.user_role
    raise Refused(403, "forbidden", "Messages are for signed-in people")


# ── text ────────────────────────────────────────────────────────────────────

def clean(text) -> str:
    """Without invisible and order-changing characters; new lines stay. Refused when it is empty or too long."""
    if not isinstance(text, str):
        raise Refused(400, "bad", "text must be a string")
    if len(text) > 4 * MAX_TEXT:
        raise Refused(400, "too_long", "At most %d characters" % MAX_TEXT)
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\u2028", "\n").replace("\u2029", "\n")
    text = "".join(ch for ch in text if ch in "\n\t" or unicodedata.category(ch) not in ("Cc", "Cf", "Cs", "Co")).strip()
    if not text:
        raise Refused(400, "empty", "The message is empty")
    if len(text) > MAX_TEXT:
        raise Refused(400, "too_long", "At most %d characters" % MAX_TEXT)
    return text


_MENTION = re.compile(r"(?<![\w@./-])@([\w.@-]{2,64})")


def named(text: str, known: dict) -> list:
    """The people named with @ in the text, in order."""
    by_fold = {}
    for who in known:
        by_fold.setdefault(who.casefold(), who)
    out = []
    for word in _MENTION.findall(text):
        word = word.rstrip(".-@")
        who = word if word in known else by_fold.get(word.casefold())
        if who and who not in out:
            out.append(who)
    return out


_sent = collections.defaultdict(collections.deque)
_sent_lock = threading.Lock()


def slow_down(who: str) -> None:
    """Counts one message of this person; Refused when there are too many."""
    now = time.monotonic()
    with _sent_lock:
        times = _sent[who]
        while times and now - times[0] >= RATE[-1][0]:
            times.popleft()
        for seconds, most in RATE:
            if len(times) >= most and now - times[-most] < seconds:
                raise Refused(429, "slow_down", "Too many messages, wait a moment", retry_after=int(seconds - (now - times[-most])) + 1)
        times.append(now)


# ── storage ─────────────────────────────────────────────────────────────────

_COLS = "id, talk, author, text, created_at, deleted"


def _ask(sql, *args) -> list:
    conn = _get_conn()
    try:
        return conn.execute(sql, args).fetchall()
    finally:
        conn.close()


ERASE = "PRAGMA secure_delete=ON"             # a deleted text is overwritten in the file, whatever SQLite was built with


def _write(fn):
    with db_lock:
        conn = _get_conn()
        try:
            conn.execute(ERASE)
            with conn:
                return fn(conn)
        finally:
            conn.close()


def _pair(talk: int):
    """The two people of a private conversation, () when there is none."""
    return (_ask("SELECT person_a, person_b FROM people_talks WHERE id=?", talk) or [()])[0]


def _number(talk, who, role) -> int:
    """The number a conversation is stored under, for somebody who may read it; Refused otherwise."""
    if talk == CHANNEL:
        return 0
    if not re.fullmatch(r"[1-9][0-9]{0,14}", str(talk)) or who not in _pair(int(talk)):
        raise _missing()                      # the same answer for "not yours" and "none"
    return int(talk)


def _name(who: str, names: dict) -> str:
    return names.get(who) or who


def _view(row, who, names) -> dict:
    mid, _talk, author, text, at, deleted = row
    return {"id": mid, "author": author, "name": _name(author, names), "me": author == who, "text": text,
            "at": at.replace(" ", "T") + "Z", "deleted": bool(deleted)}


def _marks(who) -> dict:
    return dict(_ask("SELECT talk, read_id FROM people_reads WHERE username=?", who))


def page(talk, who, role, before=0, after=0, limit=50) -> dict:
    n = _number(talk, who, role)
    # one more than asked for says whether there is more
    if after:
        rows = _ask(f"SELECT {_COLS} FROM people_messages WHERE talk=? AND id>? ORDER BY id LIMIT ?", n, after, limit + 1)
    else:
        rows = _ask(f"SELECT {_COLS} FROM people_messages WHERE talk=? AND id<? ORDER BY id DESC LIMIT ?", n, before or 2 ** 62, limit + 1)
    more, rows = len(rows) > limit, rows[:limit]
    names = shown_names()
    return {"talk": n or CHANNEL, "messages": [_view(r, who, names) for r in (rows if after else rows[::-1])], "more": more,
            "read": _marks(who).get(str(n or CHANNEL), 0)}


def _insert(conn, talk: int, who: str, text: str):
    mid = conn.execute("INSERT INTO people_messages (talk, author, text) VALUES (?,?,?)", (talk, who, text)).lastrowid
    return conn.execute(f"SELECT {_COLS} FROM people_messages WHERE id=?", (mid,)).fetchone()


def post(talk, who, role, text) -> dict:
    """A message to the channel or to an existing private conversation."""
    n = _number(talk, who, role)
    if n:
        a, b = _pair(n)
        return post_private(b if a == who else a, who, text)
    text, known = clean(text), accounts()
    slow_down(who)
    row = _write(lambda c: _insert(c, 0, who, text))
    told = [p for p in named(text, known) if p != who and role_of(p, known)[1]][:MAX_TOLD]
    return {"talk": CHANNEL, "message": _view(row, who, shown_names()), "mentions": told, "tell": told}


def post_private(to, who, text) -> dict:
    to = canonical(to) if isinstance(to, str) else ""
    if to == who:
        raise Refused(400, "self", "This is your own account")
    if not role_of(to)[1]:
        raise Refused(404, "no_person", "This person has no account here")
    text = clean(text)
    slow_down(who)
    pair = tuple(sorted((who, to)))

    def write(c):
        c.execute("INSERT INTO people_talks (person_a, person_b) VALUES (?,?) ON CONFLICT DO NOTHING", pair)
        return _insert(c, c.execute("SELECT id FROM people_talks WHERE person_a=? AND person_b=?", pair).fetchone()[0], who, text)
    row = _write(write)
    return {"talk": row[1], "message": _view(row, who, shown_names()), "mentions": [], "tell": [to]}


def delete(mid: int, who, role):
    """The conversation of the deleted message. Only its author may; the place stays."""
    row = (_ask("SELECT talk, author FROM people_messages WHERE id=?", mid) or [None])[0]
    if not row or row[1] != who:
        raise _missing()
    _number(row[0] or CHANNEL, who, role)
    _write(lambda c: c.execute("UPDATE people_messages SET text='', deleted=1 WHERE id=? AND author=?", (mid, who)))
    return row[0] or CHANNEL


def mark_read(talk, mid, who, role) -> None:
    if isinstance(mid, bool) or not isinstance(mid, int) or not 0 < mid < 2 ** 62:
        raise Refused(400, "bad", "id must be the number of a message")
    if isinstance(talk, str) and talk.startswith("f:"):
        talk = "f:" + _finding(talk[2:])
        newest = _ask("SELECT MAX(id) FROM issue_comments WHERE problem_key=?", talk[2:])[0][0]
    else:
        n = _number(talk, who, role)
        talk, newest = str(n or CHANNEL), _ask("SELECT MAX(id) FROM people_messages WHERE talk=?", n)[0][0]
    mid = min(mid, newest or 0)               # what comes later must not be read in advance
    if mid > _marks(who).get(talk, 0):
        _write(lambda c: c.execute("INSERT INTO people_reads (username, talk, read_id) VALUES (?,?,?) ON CONFLICT(username, talk) "
                                   "DO UPDATE SET read_id=max(read_id, excluded.read_id)", (who, talk, mid)))


def readers(talk) -> list:
    """The people a live event about this conversation goes to; None = everybody signed in."""
    return None if talk == CHANNEL else list(_pair(int(talk)))


# ── discussions at findings ─────────────────────────────────────────────────

def _finding(key_b64) -> str:
    """The key of a finding this request may read."""
    try:
        key = scope_policy.decode_key(key_b64)
    except ValueError:
        raise Refused(400, "bad", "Bad key") from None
    access = g.get("access")
    if (access is not None and not access.has("incidents.read")) or not scope_policy.key_ok(key):
        raise _missing()
    return key


def finding_talk(key) -> str:
    return "f:" + base64.urlsafe_b64encode(key.encode()).decode()


def comment_author(author) -> str:
    """The person behind the author of a comment: "jan (phone)" is jan."""
    return canonical(str(author or "").split(" (")[0])


def may_see_finding(login, role, key) -> bool:
    """The rules of scope_policy for somebody who is not asking just now."""
    from . import state
    access = permissions.resolve(login, role)
    if not role or not access.has("incidents.read"):
        return False
    problem = state.get_problem(key) or {}
    if scope_policy.is_root({"key": key, "channel_type": problem.get("channel_type")}) and not (role in ("admin", "superadmin") and access.has("root")):
        return False
    host = scope_policy.issue_host(key)
    return access.scope is None or bool(host and access.allows_host(host))


def comment_added(key, who, text) -> tuple:
    """(people named in a new comment who may read it, everybody who takes part and may)."""
    known = accounts()
    names = [p for p in named(text, known) if p != who]
    wrote = [p for p in dict.fromkeys(comment_author(a) for (a,) in _ask("SELECT DISTINCT author FROM issue_comments WHERE problem_key=?", key)) if p in known]
    may = [p for p in dict.fromkeys(names + wrote) if may_see_finding(*role_of(p, known), key)]
    return [p for p in names if p in may][:MAX_TOLD], may


def _discussions(who, marks) -> list:
    """Findings where this person wrote or was named, the newest comment first; only those this request may read."""
    rows = _ask("SELECT id, problem_key, author, text, created_at FROM issue_comments ORDER BY id DESC LIMIT ?", COMMENTS_LOOKED_AT)
    limit = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(time.time() - KEEP_DAYS * 86400))
    people, by_key, only_me = {}, {}, {who: who}
    for r in rows:
        if str(r[4]).replace("T", " ") >= limit:
            by_key.setdefault(r[1], []).append(r)
    out = []
    for key, comments in by_key.items():
        for c in comments:
            if c[2] not in people:
                people[c[2]] = comment_author(c[2])
        if not any(people[c[2]] == who or named(c[3], only_me) for c in comments if not c[2].startswith(AI_AUTHOR)):
            continue
        access = g.get("access")
        if (access is not None and not access.has("incidents.read")) or not scope_policy.key_ok(key):
            continue
        read = marks.get("f:" + key, 0)
        last = comments[0]
        out.append({"key": key, "read": read, "unread": sum(1 for c in comments if c[0] > read and people[c[2]] != who and not c[2].startswith(AI_AUTHOR)),
                    "last": (last[0], 0, people[last[2]] if people[last[2]] == who else last[2], last[3], str(last[4]).replace("T", " ")[:19], 0)})
    return out


# ── the list ────────────────────────────────────────────────────────────────

def _talks(who, role) -> list:
    """[(number, person_a, person_b, last id, unread)] of this person; the channel is (0, "", "", …)."""
    rows = _ask("SELECT t.id, t.person_a, t.person_b, (SELECT MAX(id) FROM people_messages m WHERE m.talk=t.id), "
                "(SELECT COUNT(*) FROM people_messages m WHERE m.talk=t.id AND m.author!=? AND m.deleted=0 AND m.id>COALESCE((SELECT read_id "
                "FROM people_reads r WHERE r.username=? AND r.talk=CASE t.id WHEN 0 THEN ? ELSE CAST(t.id AS TEXT) END), 0)) "
                "FROM (SELECT 0 AS id, '' AS person_a, '' AS person_b UNION ALL SELECT id, person_a, person_b FROM people_talks WHERE person_a=? OR person_b=?) t",
                who, who, CHANNEL, who, who)
    return [r for r in rows if r[3] or not r[0]]


def unread(who, role) -> int:
    return sum(t[4] for t in _talks(who, role)) + sum(d["unread"] for d in _discussions(who, _marks(who)))


def overview(who, role, lang="cs") -> dict:
    from . import finding_text, utils
    marks, names, known, talks = _marks(who), shown_names(), accounts(), []

    def last(row):
        if not row:
            return None
        v = _view(row, who, names)
        return {**v, "text": " ".join(v["text"][:400].split())[:120]}
    mine = _talks(who, role)
    rows = {r[0]: r for r in _ask(f"SELECT {_COLS} FROM people_messages WHERE id IN (SELECT value FROM json_each(?))", json.dumps([t[3] for t in mine]))}
    for n, a, b, newest, waiting in mine:
        item = {"talk": n or CHANNEL, "kind": "private" if n else CHANNEL, "unread": waiting, "read": marks.get(str(n or CHANNEL), 0), "last": last(rows.get(newest))}
        if n:
            other = b if a == who else a
            item.update({"with": other, "name": _name(other, names), "gone": not role_of(other, known)[1]})
        talks.append(item)
    for d in _discussions(who, marks):
        talks.append({"talk": finding_talk(d["key"]), "kind": "finding", "host": scope_policy.issue_host(d["key"]) or "",
                      "detector": finding_text.detector_name(utils.key_plugin(d["key"]), lang), "unread": d["unread"], "read": d["read"], "last": last(d["last"])})
    talks.sort(key=lambda t: t["last"]["at"] if t["last"] else "", reverse=True)
    return {"me": who, "unread": sum(t["unread"] for t in talks), "keep_days": KEEP_DAYS, "max": MAX_TEXT, "talks": talks}


def people(who) -> list:
    """Everybody who can be written to."""
    known, names = accounts(), shown_names()
    roles = {p: role_of(p, known)[1] for p in known if p != who}
    return sorted(({"login": p, "name": _name(p, names)} for p, r in roles.items() if r), key=lambda p: p["name"].casefold())


def on_duty(who) -> dict:
    if not config.DUTY:
        return {"configured": False, "duty": []}
    from . import duty
    known, out = accounts(), []
    for level, name, login in duty.now_on():
        person = canonical(login) if login else ""
        ok = bool(person and role_of(person, known)[1])
        out.append({"level": level, "name": name, "login": person if ok else "",
                    "problem": "" if ok and person != who else "me" if ok else "no_account"})
    return {"configured": True, "duty": out}


def export(who, role) -> dict:
    """Everything of this person, for their own copy."""
    talks = [{"talk": n or CHANNEL, "with": (b if a == who else a) if n else "", "messages": [
        {"id": m[0], "author": m[2], "text": m[3], "at": m[4], "deleted": bool(m[5])} for m in _ask(
            f"SELECT {_COLS} FROM people_messages WHERE talk=? ORDER BY id", n) if n or m[2] == who]} for n, a, b, *_ in _talks(who, role)]
    return {"me": who, "keep_days": KEEP_DAYS, "talks": talks}


# ── keeping and removing ────────────────────────────────────────────────────

def prune() -> int:
    """Once a day (chat_loops.py). Returns the number of messages removed."""
    def work(c):
        n = c.execute("DELETE FROM people_messages WHERE created_at < datetime('now', ?)", ("-%d days" % KEEP_DAYS,)).rowcount
        c.execute("DELETE FROM people_talks WHERE id NOT IN (SELECT talk FROM people_messages)")
        c.execute("DELETE FROM people_reads WHERE CASE WHEN substr(talk, 1, 2)='f:' THEN substr(talk, 3) NOT IN (SELECT problem_key FROM issue_comments) "
                  "ELSE talk != ? AND CAST(talk AS INTEGER) NOT IN (SELECT id FROM people_talks) END", (CHANNEL,))
        return n
    return _write(work)


def forget(conn, username, pseudonym) -> None:
    """The account is gone: what the person wrote is erased, their name replaced. The caller commits."""
    from . import duty_people
    conn.execute(ERASE)
    names = {str(username)}
    if not conn.execute("SELECT 1 FROM local_users WHERE username=?", (duty_people.same(username),)).fetchone():
        names.add(duty_people.same(username))  # not when that spelling is another local account
    for who in names:
        conn.execute("UPDATE people_messages SET text='', deleted=1, author=? WHERE author=?", (pseudonym, who))
        conn.execute("UPDATE people_talks SET person_a=? WHERE person_a=?", (pseudonym, who))
        conn.execute("UPDATE people_talks SET person_b=? WHERE person_b=?", (pseudonym, who))
        conn.execute("DELETE FROM people_reads WHERE username=?", (who,))


def hide_private(conn) -> None:
    """For a copy of the database that is handed out as text (routes/export.py)."""
    conn.execute("UPDATE people_messages SET text='(private)' WHERE talk != 0 AND deleted=0")


# ── live events ─────────────────────────────────────────────────────────────

_online = {}                                  # sid -> {"who", "role", "talk": the conversation open and visible there}
_online_lock = threading.Lock()


def connected(sid, who, role) -> None:
    with _online_lock:
        _online[sid] = {"who": who, "role": role, "talk": None}


def disconnected(sid) -> None:
    with _online_lock:
        _online.pop(sid, None)


def looks_at(sid, talk) -> None:
    if isinstance(talk, str) and talk.startswith("f:"):       # a key may be written in two alphabets
        try:
            talk = finding_talk(scope_policy.decode_key(talk[2:]))
        except ValueError:
            talk = None
    with _online_lock:
        if sid in _online:
            _online[sid]["talk"] = str(talk)[:1500] if isinstance(talk, (str, int)) and not isinstance(talk, bool) else None


def sees(who, talk) -> bool:
    with _online_lock:
        return any(o["who"] == who and o["talk"] == str(talk) for o in _online.values())


def tell_live(socketio, to, talk, mid, what) -> None:
    """To the connections of these people only, one by one; None = everybody signed in. Never a text."""
    with _online_lock:
        sids = [sid for sid, o in _online.items() if to is None or o["who"] in to]
    for sid in sids:
        socketio.emit("people_message", {"talk": talk, "id": mid, "what": what}, to=sid)
