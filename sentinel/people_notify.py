"""Personal notifications about messages between people (people_messages.py): a private message, or @name in the channel or
at a finding. Never critical, one way per person, the category "messages" of user_notify.
Everybody with a role may have them; operators and viewers have no other notifications.

What waits in the outbox and what stands in the log of notifications is only the number of the message. Who wrote it, where and what is
read just before sending, so a message that was read or deleted meanwhile is not told about. The text goes only to the phone, where it
is encrypted; every other way says who and where.
"""
import logging
import re

from . import background, config, finding_text, notifier, notify_log, people_messages as pm, scope_policy, user_notify, utils

logger = logging.getLogger("sentinel.people_notify")

KIND = "message"
SHOWN, SHOWN_TEXT = 5, 1000                   # messages in one notification, characters of each


def tell(names, talk, sort, mid) -> None:
    """After the message was stored; sort: m = message, c = comment. The person who has the conversation open is not told."""
    names = [n for n in names if not pm.sees(n, talk)]
    if names:
        background.submit("notify", _tell, set(names), "#%s%d" % (sort, mid))


def withdraw(sort, mid) -> None:
    """A person deleted the message: the phones that show it are told to take its text away. The deletion never fails on this."""
    from . import notify_app
    try:
        notify_app.message_deleted("%s%d" % (sort, mid))
    except Exception as e:                    # noqa: BLE001
        logger.warning("messages: a deleted one stays in the phones: %s", type(e).__name__)


def left_of(user: str, refs: str) -> dict:
    """Title and conversation of what is left of a notification after a deletion, no text."""
    found = _waiting(user, refs)
    title, _, more = _words(found, True, user_notify.load_settings(user).get("lang") == "en") if found else ("", "", {"talk": ""})
    return {"left": title[:200], "talk": more["talk"]}


def _way_of(s: dict, enc: str, user: str) -> str:
    """The one way of this person now, "" = none."""
    if "messages" in s["categories_off"]:
        return ""
    ready, route = user_notify._ready(s, enc, user), user_notify._route(s, "messages")
    way = route["main"] if route else "app" if "app" in ready else (ready or [""])[0]
    # the phone has a schedule of its own
    return "" if way not in ready or (way != "app" and user_notify._in_quiet_hours(s, user_notify.datetime.now())) else way


def _tell(names: set, ref: str) -> None:
    for u, stored_role, s, enc in user_notify._all_users():
        try:
            who = pm.canonical(u)
            if who not in names or user_notify._current_role(u, stored_role) not in user_notify.MESSAGE_ROLES:
                continue
            way = _way_of(s, enc, u)
            if not way:
                continue
            names.discard(who)                # another spelling of the same login gets no copy
            fn = notify_log.wrap_logged(_sender(u, way, s, enc), u, way, KIND, "messages", "info")
            title = "💬 [%s] %s" % (getattr(config, "INSTANCE_NAME", "Sentinel"), "New message" if s["lang"] == "en" else "Nová zpráva")
            notifier._send_to_target((u, way, "messages"), fn, title, ref, "info")
        except Exception as e:                # noqa: BLE001 - one damaged account must not silence the others
            logger.warning("messages: no notification for one person: %s", type(e).__name__)


def sender(username: str, way: str):
    """For what waited in the outbox; None when the person does not want it any more."""
    for u, stored_role, s, enc in user_notify._all_users():
        if u == username and user_notify._current_role(u, stored_role) in user_notify.MESSAGE_ROLES \
                and "messages" not in s["categories_off"] and way in user_notify._ready(s, enc, u):
            return _sender(u, way, s, enc)
    return None


def _sender(user, way, s, enc):
    def send(_title, refs, about=None):
        from . import notify_app
        event = notify_app.message_event(user, refs) if way == "app" else ""
        found = _waiting(user, refs)
        if not found:
            return False                      # nothing was sent, so nothing is logged either
        en = s["lang"] == "en"
        title, text, more = _words(found, way == "app", en)
        if way == "app":
            notify_app.send(user, title, text, {**(about or {}), "message": more, "event": event})
        else:
            fn = user_notify._way(way, s, enc, user)
            args = {"about": {"kind": KIND, "severity": "info", "ref": "message " + refs, "name": (about or {}).get("name") or ""}} if getattr(fn, "wants_about", False) is True else {}
            fn("💬 [%s] %s" % (getattr(config, "INSTANCE_NAME", "Sentinel"), title), text, **args)
        return None
    send.wants_about = True
    return send


def _waiting(user: str, refs: str) -> list:
    """[{talk, author, text, key}] of the messages the person has not read yet and still may read."""
    who, known = pm.canonical(user), pm.accounts()
    login, role = pm.role_of(who, known)
    marks, out = pm._marks(who), []
    for sort, mid in re.findall(r"#([mc])(\d{1,18})", refs):
        if sort == "m":
            row = (pm._ask("SELECT talk, author, text FROM people_messages WHERE id=? AND deleted=0", int(mid)) or [None])[0]
            if not row or not role or (row[0] and who not in pm._pair(row[0])):
                continue
            talk, key = str(row[0] or pm.CHANNEL), ""
            seen = marks.get(talk, 0)
        else:
            row = (pm._ask("SELECT problem_key, author, text FROM issue_comments WHERE id=?", int(mid)) or [None])[0]
            if not row or not pm.may_see_finding(login, role, row[0]):
                continue
            key = row[0]
            talk, seen = pm.finding_talk(key), marks.get("f:" + key, 0)
        if int(mid) > seen:
            out.append({"talk": talk, "author": row[1], "text": row[2], "key": key})
    return out


def _words(found: list, with_text: bool, en: bool) -> tuple:
    """(title, text, {talk, from} for the phone)."""
    names = pm.shown_names()
    authors = list(dict.fromkeys(pm._name(m["author"], names) for m in found))
    talks = list(dict.fromkeys(m["talk"] for m in found))
    where = " · ".join(_where(m, en) for m in {m["talk"]: m for m in found}.values())
    n = len(found)
    count = "" if n == 1 else (" (%d new messages)" % n if en else " (%d %s)" % (n, "nové zprávy" if n < 5 else "nových zpráv"))
    title = ", ".join(authors[:3]) + ("…" if len(authors) > 3 else "") + count
    if with_text:
        text = "\n".join((pm._name(m["author"], names) + ": " if len(authors) > 1 else "") + m["text"][:SHOWN_TEXT] for m in found[-SHOWN:])
        if talks != [t for t in talks if t.isdigit()]:
            title += " – " + where
    else:
        text = where + ("\nRead it in Sentinel." if en else "\nPřečtete si ji v Sentinelu." if n == 1 else "\nPřečtete si je v Sentinelu.")
    return title, text, {"talk": talks[0] if len(talks) == 1 else "", "from": found[0]["author"] if len(authors) == 1 else ""}


def _where(m: dict, en: bool) -> str:
    if m["key"]:
        name = " ".join(filter(None, (finding_text.detector_name(utils.key_plugin(m["key"]), "en" if en else "cs"), scope_policy.issue_host(m["key"]))))
        return ("finding " if en else "nález ") + name
    if m["talk"] == pm.CHANNEL:
        return "common channel" if en else "společný kanál"
    return "Private message" if en else "Soukromá zpráva"
