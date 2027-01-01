"""A finding as a short title, facts and items instead of one long sentence. Built from the stored message when it is shown,
in the language of the reader; the contract is view() below.

A form that is not recognised for certain is not taken apart: its first sentence is the title and the rest stays a sentence.
The original always goes along, so nothing is lost.
"""
import re
from datetime import datetime, timezone

from . import address_info, finding_text

TITLE_MAX = 90
_FINGERPRINT = re.compile(r"SHA256:([A-Za-z0-9+/]{43})(?![A-Za-z0-9+/])")
_SENTENCE = re.compile(r"[.!?]\s+(?=[A-ZÁČĎÉÍŇÓŘŠŤÚÝŽ])|\n+")
# What the fact is about, for an icon; the label is the text for people
KINDS = ("who", "when", "where", "count", "key", "other")


def view(message, lang="cs", code=None, params=None, plugin=None, key=None, wait=False, text=None) -> dict:
    """{"title": one line of at most TITLE_MAX characters,
        "text": what the title does not say and no fact or item holds, "" = nothing,
        "facts": [{"label", "value", "kind": one of KINDS}] - several values of one label follow each other,
        "items": [{"name", "note", "detail": {"added": [..], "removed": [..], "changed": [..]} or None}],
        "items_title": heading above the items, "" = no better one than "Details",
        "more": how many further items the machine did not list,
        "advice": what to check, "" = nothing,
        "group": kind of the problem without the machine, numbers and names, "" = do not join with others,
        "group_title": its name,
        "raw": the original message}
    Plain texts from other machines: whoever shows them escapes them. wait: a notification may wait for DNS.
    text: finding_text.text() of the same finding when the caller has it already."""
    try:
        return _view(message, lang, code, params, plugin, key, wait, text)
    except Exception:        # params come from machines: one odd finding must not take the whole list down
        message = str(message or "")
        title = _title(message)
        return {"title": title, "text": "" if title == _line(message) else message, "facts": [], "items": [], "items_title": "",
                "more": 0, "advice": "", "group": "", "group_title": "", "raw": message}


def _view(message, lang, code, params, plugin, key, wait, text) -> dict:
    lang = "en" if str(lang or "").lower().startswith("en") else "cs"
    message = str(message or "")
    out = _parts(message, lang, code, params, plugin, key, wait) or _known(message, lang, code, params, wait)
    if text is None and (out is None or not message):
        text = finding_text.text(message, lang, code, params, plugin=plugin, key=key)
        text = address_info.enrich(text, lang, wait=True) if wait else text
    if out is None:
        out = _general(text)
    result = {"title": "", "text": "", "facts": [], "items": [], "items_title": "", "more": 0, "advice": "", "raw": message or text, **out}
    result["group"], result["group_title"] = _group(message, lang, plugin, key)
    whole, result["title"] = _line(result["title"]), _title(result["title"])
    if result["title"].endswith("…") and len(whole) > TITLE_MAX and whole not in _line(result["text"]):
        result["text"] = "\n".join(x for x in (whole, result["text"]) if x)     # nothing is lost by shortening
    return result


def issue_event(i) -> dict:
    """What the agent sent, of a stored finding: get_active_issues has the whole record, the event is one level lower."""
    import json
    det = i.get("details")
    if isinstance(det, str):
        try:
            det = json.loads(det or "{}")
        except (ValueError, RecursionError):
            det = {}
    det = det if isinstance(det, dict) else {}
    return det["details"] if not det.get("code") and isinstance(det.get("details"), dict) else det


def of_issue(i, lang="cs", text=None) -> dict:
    ev = issue_event(i)
    return view(i.get("last_line"), lang, ev.get("code"), ev.get("params"), i.get("plugin_name"), i.get("key"), text=text)


def notice(v, limit=600) -> str:
    """The text of a notification: the title, the rest of the sentence, the first facts and the items the title does not name."""
    items = [z for z in v["items"] if (z["name"].rpartition("/")[2] or z["name"]) not in v["title"]]
    cut = v["title"].endswith("…") and _line(v["text"]).startswith(v["title"][:-1])          # the text says it whole
    lines = [v["title"]] * (not cut) + [v["text"]] * bool(v["text"]) + ["%s: %s" % (f["label"], f["value"]) for f in v["facts"][:4]]
    lines += ["• " + _short(": ".join(x for x in (z["name"], z["note"]) if x), 150) for z in items[:4]]
    if len(items) + v["more"] > 4:
        lines.append("… +%d" % (len(items) + v["more"] - min(4, len(items))))
    return "\n".join(lines)[:limit]


# ── helpers ─────────────────────────────────────────────────────────────────
def _line(s) -> str:
    return " ".join("".join(c if c.isprintable() else " " for c in str(s)).split())


def _short(s, limit) -> str:
    return s if len(s) <= limit else (s[:limit - 1].rsplit(" ", 1)[0] or s[:limit - 1]).rstrip(" ,;:(") + "…"


def _title(s) -> str:
    return _short(_FINGERPRINT.sub(lambda m: "SHA256:" + m[1][:8] + "…", _line(s)), TITLE_MAX)


def _count(n, one, few, many) -> str:
    return "%d %s" % (n, one if n == 1 else few if 1 < n < 5 else many)


def _fact(label, value, kind="other") -> dict:
    return {"label": label, "value": _line(value), "kind": kind}


def _item(name, note="", detail=None) -> dict:
    return {"name": _line(name), "note": _line(note), "detail": detail}


def _depths(s):
    """For each character: is it outside of brackets? None when the brackets do not match."""
    out, n = [], 0
    for c in s:
        n -= c in ")]}"
        if n < 0:
            return None
        out.append(n == 0)
        n += c in "([{"
    return None if n else out


def _words(s, lang) -> str:
    """The fixed English phrases of a machine in the language of the reader."""
    return finding_text.czech_fragments(s) if lang == "cs" else s


def _split(s, sep):
    """Parts of `s` between separators that are not inside brackets."""
    outside = _depths(s)
    if outside is None:
        return [s]
    parts, start, at = [], 0, s.find(sep)
    while at >= 0:
        if outside[at]:
            parts.append(s[start:at])
            start = at + len(sep)
        at = s.find(sep, at + len(sep))
    return [p.strip() for p in parts + [s[start:]] if p.strip()]


def _first_sentence(s):
    """(the first sentence without its full stop, the rest)"""
    outside = _depths(s)
    for m in _SENTENCE.finditer(s):
        if outside is None or outside[m.start()]:
            return s[:m.start()], s[m.end():].strip()
    return re.sub(r"(?<!\.)\.$", "", s), ""


def _general(text) -> dict:
    """An intro with a list ("What: a; b", "What: a | b") becomes items, anything else a sentence and the rest."""
    text = text.strip()
    if "\n" not in text:
        for sep in (" | ", "; "):
            parts = _split(text, sep)
            if len(parts) < 2:
                continue
            last, rest = _first_sentence(parts[-1])
            if any(_first_sentence(p)[1] for p in parts[:-1]):
                break                                     # sentences, not a list
            intro = _split(parts[0], ": ")
            if len(intro) < 2 or len(intro[0]) > TITLE_MAX:
                break
            first = parts[0][len(intro[0]) + 2:]
            return {"title": intro[0], "text": rest, "items": [_item(p) for p in [first] + parts[1:-1] + [last]]}
    title, rest = _first_sentence(text)
    if _title(title) != _line(title):                     # shortened: the whole sentence is shown below it
        rest = text
    return {"title": title, "text": rest}


# Detectors whose finding means the same on every machine. Left out on purpose: those where each case has to be read by
# itself (suspicious activity, a read decoy, logins of root, tampering) and those with many kinds of problems (Icinga, logs).
_GROUPS = frozenset("agent_" + x for x in """
    offline storage_capacity_monitor memory_monitor temperature_monitor kernel_io_monitor kernel_oom_monitor process_zombie_monitor
    systemd_global_monitor services_monitor service_restarts mounts_monitor filesystem_readonly_monitor disk_health_monitor
    ssd_wearout_monitor raid_monitor kernel_taint_monitor system_time_sync ssl_cert_monitor network_dns_monitor containers
    package_repository core_updater upgrade backup_repos backup_pbs backup_pbs_access
    security_file_change security_network_suid security_vulnerability_scan security_auth_failures security_auth_ban
    security_auth_ban_failed security_user_ssh_keys security_firewall_fail2ban security_reboot_required security_priv_groups
    security_needrestart security_unattended_upgrades security_kernel_cve
    self_config self_config_copies self_unit self_restart self_admin approval_key clock event_loss check_breaker audit_writing
    decoy_watch""".split())
_SECCENTER = {
    "uid0": ("Další účty s UID 0", "Other accounts with UID 0"), "no_pw": ("Účty s prázdným heslem", "Accounts with an empty password"),
    "empty_ssh": ("SSH povoluje prázdné heslo", "SSH allows an empty password"),
    "root_ssh": ("SSH povoluje přihlášení roota heslem", "SSH allows root to log in with a password"),
    "pw_ssh": ("SSH povoluje přihlášení heslem", "SSH allows password logins"),
    "eol": ("Systém už nedostává opravy", "The system no longer gets fixes"), "eol_soon": ("Podpora systému brzy končí", "Support of the system ends soon"),
    "kev": ("Zneužívané zranitelnosti s dostupnou opravou", "Exploited vulnerabilities with a fix available"),
    "critical_cve": ("Kritické zranitelnosti s dostupnou opravou", "Critical vulnerabilities with a fix available"),
    "no_firewall": ("Bez firewallu", "No firewall"), "no_fail2ban": ("Neběží fail2ban", "fail2ban is not running")}
_NODES = re.compile(r"\d+ nodes in state ")


def _group(message, lang, plugin, key):
    """(group, its name in the language of the reader); ("", "") = the finding stands alone."""
    en, plugin, key = lang == "en", str(plugin or ""), str(key or "")
    if plugin in _GROUPS:
        return plugin, finding_text.detector_name(plugin, lang)
    if key.startswith("SECCENTER|") and key.count("|") == 2 and key.rpartition("|")[2] in _SECCENTER:
        flag = key.rpartition("|")[2]
        return "seccenter:" + flag, _SECCENTER[flag][en]
    if _NODES.match(message):
        return "slurm_nodes", ("Uzly mimo provoz", "Nodes out of service")[en]
    if message.startswith("Source failed ("):
        return "source_failed", ("Zdroje dat odpovídají chybou", "Data sources answer with an error")[en]
    return "", ""


def _parts(message, lang, code, params, plugin, key, wait):
    """One finding about several things of a machine (state_issues_lifecycle: targets)."""
    parts = params.get("parts") if code == "targets" and isinstance(params, dict) else None
    parts = [z for z in parts if isinstance(z, dict)] if isinstance(parts, list) else []
    if not parts:
        return None
    # a part is one thing: "targets" inside a part comes from no agent of ours and is not taken apart
    views = [view(z.get("message"), lang, *((None, None) if z.get("code") == "targets" else (z.get("code"), z.get("params"))),
                  plugin, key, wait) for z in parts]
    if len(views) == 1:
        return {**views[0], "raw": message or views[0]["raw"]}
    more = len(views) - 1
    end = (" (and %d more)" if lang == "en" else " (a další: %d)") % more
    return {"title": _short(views[0]["title"], TITLE_MAX - len(end)) + end,
            "items": [_item(v["title"], " · ".join(notice(v, 2000).split("\n")[1:])) for v in views]}


# ── the kinds with long texts ───────────────────────────────────────────────
def _known(message, lang, code, params, wait):
    try:
        if code == "file_changed" and isinstance(params, dict) and params.get("files"):
            return _files(params, lang, message, wait)
        if code == "auth_ban" and isinstance(params, dict) and params.get("bans"):
            return _bans(params, lang, message)
        if _NODES.match(message):
            return _nodes(message, lang, wait)
        for start, fn in _FORMS:
            if message.startswith(start):
                return fn(message, lang, wait)
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError, OSError):   # sent by a machine: any form
        pass
    return None


def _utc(text):
    try:
        return datetime.strptime(str(text), "%Y-%m-%d %H:%M UTC").replace(tzinfo=timezone.utc).astimezone()
    except ValueError:
        return None


def _day(t, lang) -> str:
    return t.strftime("%Y-%m-%d") if lang == "en" else "%d. %d. %d" % (t.day, t.month, t.year)


def _stamp(text, lang) -> str:
    """Time a machine wrote by its own clock ("2026-12-27 21:43"), in the form used everywhere here."""
    t = datetime.strptime(text, "%Y-%m-%d %H:%M")
    return "%s %s" % (_day(t, lang), t.strftime("%H:%M"))


def _span(times, lang) -> str:
    a, b = min(times), max(times)
    first, last = "%s %s" % (_day(a, lang), a.strftime("%H:%M")), "%s %s" % (_day(b, lang), b.strftime("%H:%M"))
    if first == last:
        return first
    return "%s–%s" % (first, b.strftime("%H:%M")) if a.date() == b.date() else "%s – %s" % (first, last)


def _key_names(files) -> dict:
    """{fingerprint: comment} of the keys this very change names with a comment."""
    out = {}
    for z in files:
        for k in ("added", "removed", "changed"):
            for x in z.get(k) or []:
                m = re.fullmatch(r"(?:options of )?(SHA256:\S{43}) \((.+)\)", str(x))
                if m:
                    out.setdefault(m[1], m[2])
    return out


def _files(params, lang, message, wait):
    cs = lang == "cs"
    files = [z for z in params["files"] if isinstance(z, dict)]
    by_path = {}
    for z in files:
        by_path.setdefault(str(z.get("path") or "?"), []).append(z)
    names, folders = _key_names(files), {p.rpartition("/")[0] or "/" for p in by_path}
    one_folder = folders.pop() if len(folders) == 1 else ""

    def key_line(s):                          # a whole fingerprint is only in the original; one that is not there stays
        return _FINGERPRINT.sub(lambda m: "SHA256:" + m[1][:8] + "…" if m[0] in message else m[0], _line(s))

    times = [t for t in (_utc(z.get("mtime")) for z in files) if t]
    items = []
    for path, changes in by_path.items():
        notes, detail = [], {"added": [], "removed": [], "changed": []}
        for z in changes:
            if z.get("details", 1) is None:
                notes.append("předchozí obsah neznámý" if cs else "previous content unknown")
            for k in detail:
                for x in z.get(k) or []:
                    if x == "(new file)":
                        notes.append("nový soubor" if cs else "new file")
                    elif x == "(file removed)":
                        notes.append("soubor byl smazán" if cs else "file deleted")
                    else:
                        detail[k].append(key_line(x))
            if z.get("order"):
                notes.append("změnilo se jen pořadí řádků" if cs else "only the order of the lines changed")
            if z.get("ansible_marker"):
                notes.append('má komentář "Ansible managed"' if cs else 'carries an "Ansible managed" comment')
        own = [t for t in (_utc(z.get("mtime")) for z in changes) if t]
        if own and len(set(times)) > 1:
            notes.append(_span(own, lang))
        if not notes and not any(detail.values()):
            notes.append("obsah změněn" if cs else "content changed")
        items.append(_item(path[len(one_folder.rstrip("/")) + 1:] if one_folder else path, "; ".join(dict.fromkeys(notes)),
                           {k: list(dict.fromkeys(v)) for k, v in detail.items()} if any(detail.values()) else None))

    # Who was there around the change; it does not prove who wrote the file.
    who, there = {}, set()
    for z in files:
        for x in z.get("logins") or []:
            if isinstance(x, dict):
                login = (x.get("user"), x.get("from"), x.get("method"), x.get("key"))
                who[login] = who.get(login) or finding_text.key_label(x)
                there.add((str(x.get("user")), str(x.get("from"))))
    facts, label = [], "Kdo tam byl" if cs else "Who was there"
    for (user, source, method, key), label_of_key in who.items():
        how = method
        if key:
            how = ("klíč " if cs else "key ") + (label_of_key or names.get(key) or str(key).replace("SHA256:", "")[:8] + "…")
        source = address_info.enrich("%s" % source, lang, wait)
        facts.append(_fact(label, ("%s z %s, %s" if cs else "%s from %s, %s") % (user, source, how), "who"))
    for x in dict.fromkeys(str(x) for z in files for x in z.get("logged_in") or []):
        m = re.fullmatch(r"(\S+) \(([^,()]+), .*\)", x)
        if not m or (m[1], m[2]) not in there:             # not the same person as above
            facts.append(_fact(label, key_line(finding_text.session_text(x, lang)), "who"))
    if times:
        facts.append(_fact("Kdy" if cs else "When", _span(times, lang), "when"))
    if one_folder:
        facts.append(_fact("Kde" if cs else "Where", one_folder, "where"))
    modules = dict.fromkeys(str(x) for z in files for x in z.get("ansible") or [])
    if modules:
        facts.append(_fact("Moduly Ansible v journalu" if cs else "Ansible modules in the journal", ", ".join(modules)))

    n, order = len(items), all(z.get("order") for z in files)
    if cs:
        title = ("Změnilo se jen pořadí řádků, " if order else {1: "Změnil se ", 2: "Změnily se ", 3: "Změnily se ", 4: "Změnily se "}
                 .get(n, "Změnilo se ")) + _count(n, "soubor", "soubory", "souborů")
    else:
        title = ("Only the order of lines changed, " if order else "") + "%d file%s%s" % (n, "s" * (n > 1), "" if order else " changed")
    short = [z["name"].rpartition("/")[2] or z["name"] for z in items]
    if len(title + ": " + ", ".join(short)) <= TITLE_MAX:
        title += ": " + ", ".join(short)
    elif n == 1:
        title += ": " + short[0]
    elif one_folder:
        title += (" ve složce " if cs else " in ") + one_folder
    return {"title": title, "facts": facts, "items": items, "more": int(params.get("dropped") or 0),
            "items_title": "Co se změnilo" if cs else "What changed",
            "advice": "" if order else "Ověřte, že změnu udělal správce." if cs else "Verify that an administrator made the change."}


def _bans(params, lang, message):
    cs = lang == "cs"

    def at(t):
        t = datetime.fromtimestamp(float(t))
        return "%s %s" % (_day(t, lang), t.strftime("%H:%M"))
    items = []
    for b in params["bans"][:10]:
        length = b.get("bantime")
        if length is None:
            until = "na neznámou dobu" if cs else "for an unknown time"
        elif length < 0:
            until = "natrvalo" if cs else "for good"
        else:
            until = ("do %s" if cs else "until %s") % at(float(b["at"]) + int(length))
        state = {True: ("zákaz platí", "still banned"), False: ("zákaz skončil", "ban ended")}.get(
            b.get("active"), ("stav neznámý", "state unknown"))[not cs]
        notes = [state, "%s %s" % (at(b["at"]), until)]
        if b.get("attempts"):
            notes.append(("neúspěšných přihlášení: %d" if cs else "failed logins: %d") % b["attempts"])
        accounts = ["%s (%d)" % (n, c) for n, c in b.get("accounts") or []]
        if b.get("other"):
            accounts.append(("dalších jmen: %d" if cs else "other names: %d") % b["other"])
        if accounts:
            notes.append(("účty: " if cs else "accounts: ") + ", ".join(accounts))
        for fp, account in b.get("keys") or []:
            shown = "%s…" % str(fp).replace("SHA256:", "")[:8] if str(fp) in message else str(fp)
            right = (("neověřeno", "not checked") if account == "?" else ("oprávněn pro účet %s" % account, "authorized for %s" % account)
                     if account else ("zde není oprávněn", "not authorized here"))[not cs]
            notes.append(("klíč " if cs else "key ") + "%s (%s)" % (shown, right))
        items.append(_item(_words(str(b.get("who") or b["ip"]), lang), "; ".join(notes)))
    total = int(params.get("total") or len(items))
    title = ("Zablokováno po neúspěšných přihlášeních: " + _count(total, "adresa", "adresy", "adres") if cs else
             "Banned after failed logins: %d address%s" % (total, "" if total == 1 else "es"))
    return {"title": title, "items": items, "more": max(0, total - len(items)),
            "items_title": "Zablokované adresy" if cs else "Banned addresses",
            "facts": [_fact("Zákaz stále platí" if cs else "Still banned", int(params.get("active") or 0), "count")],
            "advice": "Případ musí zkontrolovat a uzavřít člověk." if cs else "A person must review and close this."}


_SUID_FILE = r"(.+?) \(((?:[^\s(),]+, )?uid \d+), mode ([0-7]{4})\)"


def _network_suid(message, lang, _wait):
    cs = lang == "cs"
    m = re.fullmatch(r"(?:SUID/SGID files on network file systems mounted without nosuid \((\d+)(\+?)\): (?P<hits>.+?)(?: \.\.\.)?\. "
                     r"Only reported, nothing was changed\.|No SUID/SGID file found so far on network file systems mounted without "
                     r"nosuid \(only in the part scanned\)\.)(?: Coverage: (?P<cover>.+?))?(?: Note: (?P<note>.+)\.)?", message)
    if not m:
        return None
    items, n = [], int(m[1] or 0)
    if n:
        hits = m["hits"].split("; ")
        found = [re.fullmatch(_SUID_FILE, h) for h in hits]
        if not all(found) or len(hits) != min(n, 15):      # names of files are chosen by users
            return None
        items = [_item(f[1], ("vlastník %s, práva %s" if cs else "owner %s, mode %s") % (f[2], f[3])) for f in found]
    facts = []
    for c in (m["cover"] or "").split(" | ") if m["cover"] else []:
        r = re.fullmatch(r"(.+ \([\w.-]+\)): (?:(\d+) full pass\(es\), the last ended (\d{4}-\d\d-\d\d \d\d:\d\d): (.+?)|NO full pass yet)"
                         r"; current pass: .+", c)
        rest = re.fullmatch(r"and (\d+) more", c)
        if rest:
            facts.append(_fact("Prohledáno" if cs else "Scanned", ("a další: %s" if cs else "and %s more") % rest[1], "where"))
            continue
        if not r:
            return None
        done = ("zatím ne celé" if cs else "not yet in full") if not r[2] else (
            "úplných průchodů: %s, poslední %s" if cs else "full passes: %s, the last %s") % (r[2], _stamp(r[3], lang))
        if r[4] and re.search(r"(?:not readable|did not answer|over a limit|died|files not listed) [1-9]", r[4]):
            done += ", část se nepřečetla" if cs else ", a part was not read"
        facts.append(_fact("Prohledáno" if cs else "Scanned", "%s: %s" % (r[1], done), "where"))
    if m["note"]:
        facts.append(_fact("Poznámka" if cs else "Note", m["note"]))
    if n:
        title = ("SUID/SGID soubory na síťových discích: %s%s" if cs else "SUID/SGID files on network file systems: %s%s") % (m[1], m[2])
    else:
        title = "Zatím žádný SUID/SGID soubor na síťových discích" if cs else "No SUID/SGID file on network file systems so far"
    return {"title": title, "facts": facts, "items": items, "more": max(0, n - len(items)),
            "items_title": "Soubory" if cs else "Files",
            "advice": "" if not n else "Disk připojte s volbou nosuid. Nic se samo nezměnilo." if cs else
            "Mount the file system with nosuid. Nothing was changed."}


def _updates(message, lang, _wait):
    cs, facts = lang == "cs", []
    m = re.fullmatch(r"Security updates pending for (\d+) package\(s\): ([\w ,]+)\. Top: (.+?)( \.\.\.)?", message)
    late = re.fullmatch(r"Security updates pending longer than (\d+) h for (\d+) package\(s\) \(oldest (\d+) d\): (.+?)( \.\.\.)?", message)
    found = re.fullmatch(r"System is vulnerable! Found (\d+) unpatched security updates/CVE vectors\. Affected: (.+?)(\.\.\.)?", message)
    if m:
        n, names = int(m[1]), [re.fullmatch(r"([^\s(),]+) \((\w+)(?: ([^\s()]+))?\)", x) for x in m[3].split(", ")]
        if not all(names):
            return None
        def word(s):
            return finding_text.SEVERITY_CS.get(s, s) if cs else s.lower()
        items = [_item(x[1], ", ".join(y for y in (word(x[2]), x[3]) if y)) for x in names]
        facts.append(_fact("Závažnost" if cs else "Severity", ", ".join(
            "%s: %s" % (word(w), k) for k, w in (y.split(" ", 1) for y in m[2].split(", "))), "count"))
    elif late or found:
        n, listed = int((late or found)[2 if late else 1]), (late or found)[4 if late else 2]
        items = [_item(x) for x in listed.split(", ")]
        if late:
            facts += [_fact("Čeká déle než" if cs else "Waiting longer than", late[1] + " h", "when"),
                      _fact("Nejstarší" if cs else "Oldest", late[3] + (" d" if not cs else " dní"), "when")]
    else:
        return None
    if len(items) != min(n, 10):
        return None
    title = ("Čekají bezpečnostní aktualizace: " + _count(n, "balíček", "balíčky", "balíčků") if cs else
             "Security updates are waiting: %d package%s" % (n, "s" * (n > 1)))
    return {"title": title, "facts": facts, "items": items, "more": n - len(items), "items_title": "Balíčky" if cs else "Packages"}


def _agent_config(message, lang, _wait):
    cs = lang == "cs"
    m = re.fullmatch(r"The agent configuration changed at (\d{4}-\d\d-\d\d \d\d:\d\d) \(keys: ([^()]+?)( \.\.\.)?\)\. Check that the change "
                     r"was made by you or your automation; values are not reported\.", message)
    if m:
        keys = m[2].split(", ")
        return {"title": "Změnila se konfigurace agenta" if cs else "The agent configuration changed",
                "text": ("Agent jich změnil víc, než vypisuje." if cs else "More settings changed than are listed.") if m[3] else "",
                "facts": [_fact("Kdy" if cs else "When", _stamp(m[1], lang), "when")], "items": [_item(k) for k in keys],
                "items_title": "Změněná nastavení" if cs else "Changed settings",
                "advice": "Ověřte, že změnu udělali vy nebo vaše automatizace. Hodnoty se neposílají." if cs else
                "Check that the change was made by you or your automation. Values are not sent."}
    m = re.fullmatch(r"The agent configuration (\S+) has mode ([0-7]{4}): it holds the token .+", message)
    if not m:
        return None
    return {"title": "Konfigurace agenta má příliš volná práva" if cs else "The agent configuration has too open permissions",
            "facts": [_fact("Soubor" if cs else "File", m[1], "where"), _fact("Práva" if cs else "Mode", m[2])],
            "advice": "Obsahuje token, ostatní uživatelé ji nesmí číst: chmod 600." if cs else
            "It holds the token and other users must not read it: chmod 600."}


def _failed_logins(message, lang, wait):
    cs = lang == "cs"
    m = re.fullmatch(r"Repeated failed logins in the last (\d+)m \(((?:over |under )?\d[\d+-]*) attempts\), most from ([^\s()]+)(?: \(([^()]+(?:\([^()]*\)[^()]*)?)\))?\."
                     r"(?: Most tried key: (SHA256:\S{43})(?: \((.+)\))?\.)?(?: Most targeted account: (\S+?)\.)?( Not banned automatically: .+)?", message)
    if not m:
        return None
    source = _words("%s (%s)" % (m[3], m[4]), lang) if m[4] else address_info.enrich(m[3], lang, wait)
    facts = [_fact("Pokusů" if cs else "Attempts", ("%s za %s min" if cs else "%s in %s min") % (m[2].replace("over", "přes").replace("under", "méně než") if cs else m[2], m[1]), "count"),
             _fact("Nejvíc z" if cs else "Most from", source, "who")]
    if m[5]:
        note = m[6] or ""
        if note.startswith("unknown key"):
            note = "neznámý, na stroji není oprávněn" if cs else "unknown, not authorized on this machine"
        else:
            own = re.fullmatch(r"(.*), authorized for account (\S+)", note)
            if own:
                note = ("%s, oprávněn pro účet %s" if cs else "%s, authorized for account %s") % own.groups()
        facts.append(_fact("Klíč" if cs else "Key", m[5][7:15] + "…" + (" (%s)" % note if note else ""), "key"))
    if m[7]:
        facts.append(_fact("Cílový účet" if cs else "Target account", m[7]))
    title = "Opakovaná neúspěšná přihlášení" if cs else "Repeated failed logins"
    if m[3] != "unknown":
        title += (", nejvíc z %s" if cs else ", most from %s") % m[3]
    return {"title": title, "facts": facts,
            "advice": "" if not m[8] else "Adresa se nezablokuje sama: zdrojem je log, do kterého může psát každý místní uživatel. "
            "Prověřte ji a zablokujte ručně." if cs else
            "The address is not banned automatically: the source is a log that any local user can write to. Check it and block it by hand."}


def _decoy_watch(message, lang, _wait):
    cs = lang == "cs"
    m = re.fullmatch(r'The audit rules are locked \(auditctl -e 2\): the watch of the decoy file cannot be added, so a read is reported '
                     r'without saying who it was\. Add "(-w (/\S+) -p r -k \S+)" to (/etc/audit/rules\.d/) before the lock and reboot, or set '
                     r'(checks\.decoy\.audit: false)\.', message)
    if not m:
        return None
    return {"title": "Čtení návnady nepůjde přiřadit člověku" if cs else "A read of the decoy cannot be traced to a person",
            "text": "Pravidla auditu jsou zamčená (auditctl -e 2), sledování souboru nejde přidat. Čtení se ohlásí, ale bez jména." if cs else
            "The audit rules are locked (auditctl -e 2) and the watch cannot be added. A read is reported, but not who did it.",
            "facts": [_fact("Soubor" if cs else "File", m[2], "where"), _fact("Chybí pravidlo" if cs else "Missing rule", m[1])],
            "advice": ("Přidejte pravidlo do %s před zamčení a stroj restartujte, nebo nastavte %s." if cs else
                       "Add the rule to %s before the lock and reboot, or set %s.") % (m[3], m[4])}


def _nodes(message, lang, _wait):
    cs = lang == "cs"
    m = re.fullmatch(r"(\d+) nodes in state ([\w+-]*\w)[^\w\s:]*: (.+)", message)
    if not m:
        return None
    reason = m[3]
    if cs:
        reason = re.sub(r"\bnot responding to slurmctld\b", "neodpovídá slurmctld", re.sub(r"\bNot responding\b", "neodpovídá", reason))
    return {"title": ("Uzlů ve stavu %s: %s" if cs else "Nodes in state %s: %s") % (m[2], m[1]),
            "facts": [_fact("Důvod" if cs else "Reason", reason)]}


def _source(message, lang, _wait):
    cs = lang == "cs"
    m = re.fullmatch(r"Source failed \(([^()]+)\): (.+)", message)
    check = re.fullmatch(r"(job log|infiniband|sssd) check failed, its findings stay open: (.+)", message)
    if not (m or check):
        return None
    title = ("Zdroj %s odpovídá chybou" if cs else "Source %s answers with an error") % m[1] if m else (
        "Kontrola %s selhala" % finding_text.CHECKS_CS.get(check[1], check[1]) if cs else "The %s check failed" % check[1])
    m = m or check
    return {"title": title,
            "text": ("Její" if check else "Jeho") + " nálezy zůstávají otevřené." if cs else "Its findings stay open.",
            "facts": [_fact("Chyba" if cs else "Error", _words(m[2], lang))]}


def _tickets(message, lang, _wait):
    cs = lang == "cs"
    m = re.fullmatch(r"RT tickets: (\d+) open, (\d+) past SLA, (\d+) unassigned(?: \| Urgent without owner: (.+))?", message)
    if not m:
        return None
    facts = [_fact("Po lhůtě" if cs else "Past SLA", m[2], "count"), _fact("Bez řešitele" if cs else "Unassigned", m[3], "count")]
    if m[4]:
        facts.append(_fact("Naléhavé bez řešitele" if cs else "Urgent without an owner", m[4]))
    return {"title": ("Otevřené tikety RT: %s" if cs else "Open RT tickets: %s") % m[1], "facts": facts}


def _net_change(message, lang, _wait):
    """checks/netconfig.py of the agent: what was added and what vanished, at most six lines of each."""
    cs = lang == "cs"
    m = re.fullmatch(r"(Firewall ruleset|Routing table|DNS configuration) changed(?: \((\w+)\))?\. (?:added: (.+?))?(?: \| )?(?:removed: (.+))?", message)
    if not m or not (m[3] or m[4]):
        return None
    title = {"F": ("Změnila se pravidla firewallu", "The firewall rules changed"), "R": ("Změnilo se směrování", "The routing changed"),
             "D": ("Změnilo se nastavení DNS", "The DNS settings changed")}[message[0]][not cs]
    added, removed = ([x for x in re.sub(" …$", "", part or "").split("; ") if x] for part in (m[3], m[4]))
    note = ("výpis je zkrácený" if cs else "the list is shortened") if any((p or "").endswith(" …") for p in (m[3], m[4])) else ""
    return {"title": title, "items": [_item(m[2] or ("Změny" if cs else "Changes"), note, {"added": added, "removed": removed, "changed": []})]}


_FORMS = (("Firewall ruleset changed", _net_change), ("Routing table changed", _net_change), ("DNS configuration changed", _net_change),
          ("Source failed (", _source), ("job log check", _source), ("infiniband check", _source), ("sssd check", _source), ("RT tickets: ", _tickets), ("SUID/SGID files on network", _network_suid), ("No SUID/SGID file found so far", _network_suid),
          ("Security updates pending", _updates), ("System is vulnerable!", _updates),
          ("The agent configuration ", _agent_config), ("Repeated failed logins", _failed_logins),
          ("The audit rules are locked", _decoy_watch))
