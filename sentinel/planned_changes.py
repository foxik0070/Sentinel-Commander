"""Open findings about changed files that one person can confirm together as a planned change (ansible, maintenance,
an upgrade run over SSH): the same SSH logins around the changes, at about the same time.

Nothing here closes or hides anything: it only says which findings belong together. A finding with a change nobody can
be seen logged in for is never offered, and stays in the list like every other."""
import hashlib
import ipaddress
import json
from datetime import datetime, timezone

from . import config, quiet_events, state_issues_lifecycle

_SUFFIX = "|" + state_issues_lifecycle.FILE_CHANGE_PLUGIN
_GAP_S = 3600               # changes further apart than this are two pieces of work


def _source(login):
    """(address, method, key, user) of one SSH login; a key says who it is whatever account it opened."""
    address, method = quiet_events._address(login.get("from")), str(login.get("method") or "")
    if not address or not method:
        return None
    key = str(login.get("key") or "")
    return str(address), method, key, "" if key else str(login.get("user") or "")


def _time(text):
    try:
        return datetime.strptime(str(text), "%Y-%m-%d %H:%M UTC").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        pass
    try:
        at = datetime.fromisoformat(str(text))
    except ValueError:
        return None
    return (at if at.tzinfo else at.replace(tzinfo=timezone.utc)).timestamp()


def _must_be_read_alone(change):
    """A key of root, an account that became root or a new account: each is looked at by itself (as in quiet_events)."""
    return (state_issues_lifecycle.is_root_key_change(change)
            or any("-> 0:" in str(c) for c in change.get("changed") or [])
            or bool(change.get("added")) and str(change.get("path")).startswith("/etc/passwd"))


def candidate(issue):
    """What can be confirmed of this finding, None = it has to be looked at by itself."""
    try:
        if not str(issue.get("key")).endswith(_SUFFIX) or issue.get("status") == "acknowledged":
            return None
        event = issue.get("details") or {}
        params = event.get("params") or {}
        files = params.get("files")
        if event.get("code") != "file_changed" or params.get("dropped") or not files:
            return None
        sources, times, sessions, modules = set(), [], [], []
        for change in files:
            logins = change.get("logins")
            # a full list may have left a login out; without checked_before the time of the file says nothing
            if not logins or len(logins) >= quiet_events._MOST_LOGINS or _must_be_read_alone(change) \
                    or quiet_events._number(change.get("checked_before")) < 0:
                return None
            for login in logins:
                source = _source(login)
                if not source:
                    return None
                sources.add(source)
            times.append(_time(change.get("mtime") or issue.get("first_seen") or issue.get("last_seen")))
            sessions += [str(s) for s in change.get("logged_in") or []]
            modules += [str(m) for m in change.get("ansible") or []]
        if None in times:
            return None
        addresses = {ipaddress.ip_address(s[0]) for s in sources}
        others = [s for s in dict.fromkeys(sessions)
                  if quiet_events._address(s.partition("(")[2].split(",")[0].rstrip(")")) not in addresses]
        return {"key": issue["key"], "host": str(issue.get("host") or ""),
                "rev": hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()[:16],
                "files": list(dict.fromkeys(str(z.get("path"))[:200] for z in files)),
                "others": others, "modules": list(dict.fromkeys(modules)),
                "sources": tuple(sorted(sources)), "start": min(times), "end": max(times)}
    except (TypeError, ValueError, AttributeError, KeyError):      # what a machine sends may be anything
        return None


def _stamp(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="seconds")


def groups(issues):
    """Groups of two or more findings, the newest first. `issues` are the open ones the person may see."""
    known = set(quiet_events.deployment_logins(getattr(config, "DEPLOYMENT_LOGINS", None)))
    out = []
    for c in sorted(filter(None, map(candidate, issues)), key=lambda c: (c["sources"], c["start"])):
        last = out[-1] if out else None
        if last and last[0]["sources"] == c["sources"] and c["start"] - max(x["end"] for x in last) <= _GAP_S:
            last.append(c)
        else:
            out.append([c])
    return [{"from": _stamp(g[0]["start"]), "to": _stamp(max(c["end"] for c in g)),
             "logins": [{"from": ip, "method": method, "key": key, "user": user,
                         "deployment": (ipaddress.ip_address(ip), key) in known}
                        for ip, method, key, user in g[0]["sources"]],
             "modules": list(dict.fromkeys(m for c in g for m in c["modules"])),
             "findings": [{k: c[k] for k in ("key", "rev", "host", "files", "others")}
                          for c in sorted(g, key=lambda c: c["host"])]}
            for g in sorted(out, key=lambda g: -g[0]["start"]) if len(g) > 1]
