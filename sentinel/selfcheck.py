"""Self-check of Sentinel's own health: the things that fail quietly until the day they matter.

Complements install_check (is the installation set up safely) and the detector self-check (are the detectors loaded and
getting data): this one watches the databases, the backups and the audit chain, the freshness of the data and of the
integrations, and the process itself.

Each problem is its own finding `SENTINEL|health|<id>` (infra), opened while the problem is there and resolved when it
is gone. It runs every hour next to the other self-checks. The limits are in the `selfcheck` section of the config.
"""
import json
import logging
import os
import shutil
import sqlite3
import threading
import time
import urllib.request
from datetime import datetime, timezone

from . import config

logger = logging.getLogger("sentinel.selfcheck")
KEY = "SENTINEL|health"
# id -> default severity (a check can return another one with its detail)
SEVERITY = {
    "disk_low": "medium", "db_large": "low", "wal_large": "medium", "db_integrity": "high",
    "backup_old": "medium", "backup_unverified": "high", "backup_failed": "high", "backup_plain": "low", "audit_chain": "high",
    "vuln_data_old": "medium", "vuln_no_data": "medium", "webhooks_failing": "low", "notify_given_up": "low", "notify_app_down": "high", "notify_app_phones": "medium", "ai_gateway_down": "medium", "cert_expiring": "medium",
    "process_memory": "low", "process_threads": "low", "process_cpu": "low", "restart_loop": "medium", "queue_stuck": "medium",
    "fim_unreadable": "low", "agent_pending": "high", "agents_unsigned": "low", "config_not_loaded": "high", "runs_as_root": "high",
    "admins_no_2fa": "low", "phone_keys_unused": "low", "api_keys_old": "low", "api_key_ending": "medium", "accounts_idle": "low", "log_unread": "medium", "duty_config": "medium", "duty_old": "medium", "duty_people": "medium",
}
DEFAULTS = {"disk_warn_pct": 15, "db_size_warn_mb": 4096, "wal_warn_mb": 256, "rss_warn_mb": 3072, "threads_warn": 400, "cpu_warn_pct": 150,
            "restarts_per_day": 5, "cert_days": 14, "queue_stuck_minutes": 30, "integrity_hours": 24, "backup_verify_days": 7}
_last = {"integrity": 0.0, "audit": 0.0, "backup_verify": 0.0}
_verify_cache = {"result": None}                  # the last verdict, kept between the weekly runs so the finding stays open
_verdict: dict = {}                               # the same for the checks of the database and of the audit
NOT_CHECKED = object()                            # a check that could not be made: neither a problem nor the end of one


def _limit(name):
    c = getattr(config, "SELFCHECK", None)
    v = c.get(name) if isinstance(c, dict) else None
    try:
        return float(v) if v is not None else DEFAULTS[name]
    except (TypeError, ValueError):
        return DEFAULTS[name]


def _db_dir():
    from . import state
    return os.path.dirname(state.DB_FILE)


# ── databases ───────────────────────────────────────────────────────────
def _disk():
    u = shutil.disk_usage(_db_dir())
    pct = 100.0 * u.free / u.total if u.total else 100.0
    if pct < _limit("disk_warn_pct"):
        return ("high" if pct < 5 else "medium", "%.1f GB free (%.0f %%) on the disk of the databases" % (u.free / 1e9, pct))


def _db_large():
    from . import state
    base = os.path.splitext(state.DB_FILE)[0]
    names = [state.DB_FILE] + [base + s + ".db" for s in ("_vulns", "_audit", "_notify_log")]
    big = [(os.path.basename(p), os.path.getsize(p)) for p in names if os.path.exists(p) and os.path.getsize(p) > _limit("db_size_warn_mb") * 1048576]
    if big:
        return ("low", ", ".join("%s %.1f GB" % (n, s / 1e9) for n, s in big))


def _wal_large():
    from . import state
    wal = state.DB_FILE + "-wal"
    if os.path.exists(wal) and os.path.getsize(wal) > _limit("wal_warn_mb") * 1048576:
        return ("medium", "the write-ahead log is %.0f MB (it is not being checkpointed)" % (os.path.getsize(wal) / 1048576))


def _seldom(name, hours, look):
    """A check too costly for every hour: in between its last verdict stands, so only a new look that finds nothing ends
    the finding. A database too damaged to be read at all is a finding as well; a busy one is looked at again next time."""
    if time.time() - _last[name] >= hours * 3600:
        try:
            found = look()
        except sqlite3.DatabaseError as e:
            if isinstance(e, sqlite3.OperationalError) and ("locked" in str(e) or "busy" in str(e)):
                return _verdict.get(name, NOT_CHECKED)
            found = ("high", str(e)[:200])
        _last[name], _verdict[name] = time.time(), found
    return _verdict.get(name)


def _db_integrity():
    def look():
        from . import state
        c = sqlite3.connect("file:%s?mode=ro" % state.DB_FILE, uri=True, timeout=60)
        try:
            r = c.execute("PRAGMA quick_check").fetchone()[0]
        finally:
            c.close()
        if r != "ok":
            return ("high", str(r)[:200])
    return _seldom("integrity", _limit("integrity_hours"), look)


# ── backups and audit ───────────────────────────────────────────────────
def _backup_old():
    b = getattr(config, "BACKUP", None)
    if not (isinstance(b, dict) and b.get("enabled")):
        return None
    from . import backup
    rows = backup.listing()
    every = max(1.0, float(b.get("interval_hours", 24) or 24))
    if not rows:
        return ("medium", "scheduled backups are on, but there is no backup yet")
    newest = datetime.fromisoformat(rows[0]["created"])
    age_h = (datetime.now(timezone.utc) - newest).total_seconds() / 3600
    if age_h > 2 * every + 1:
        return ("medium", "the newest backup is %.0f h old (every %.0f h is set)" % (age_h, every))


def _backup_failed():
    """The last backup was not made, or none can be made with the key that is set. Told at once: with a key no plain archive
    is made instead, so there is no new backup until somebody looks."""
    b = getattr(config, "BACKUP", None)
    if not (isinstance(b, dict) and b.get("enabled")):
        return None
    from . import backup
    wrong = backup.encryption()["error"]
    if wrong == "private_key":
        return ("high", "backup.public_key holds the private key: make a new pair and take the private one off this server")
    if wrong:
        return ("high", "backup.public_key is not a public key of age (age1...)")
    if backup.LAST_ERROR["code"]:
        return ("high", "the last one ended with an error: %s" % backup.LAST_ERROR["text"])


def _backup_plain():
    b = getattr(config, "BACKUP", None)
    if isinstance(b, dict) and b.get("enabled") and b.get("public_key") in (None, ""):
        return ("low", "no key is set, the archives can be read by whoever gets them", {"silent": True})


MAX_VERIFY_BYTES = 2 * 1024 ** 3


def _backup_unverified():
    """Once a week the newest backup is checked the way a restore would read it (every file's checksum, SQLite integrity_check),
    without touching the live data. A backup that does not verify is worth nothing on the day it is needed."""
    b = getattr(config, "BACKUP", None)
    if not (isinstance(b, dict) and b.get("enabled")):
        return None
    if time.time() - _last["backup_verify"] < _limit("backup_verify_days") * 86400:
        return _verify_cache["result"]
    from . import backup
    rows = backup.listing()
    if not rows or rows[0].get("size", 0) > MAX_VERIFY_BYTES:       # no backup at all is backup_old's business
        _verify_cache["result"] = None
        return None
    _last["backup_verify"] = time.time()
    name = rows[0]["name"]
    r = backup.verify(backup.path_of(name))
    if r.get("ok"):
        _verify_cache["result"] = None
    else:
        bad = [f["name"] + " (" + str(f.get("detail")) + ")" for f in r.get("files", []) if not f.get("ok")]
        _verify_cache["result"] = ("high", "the newest backup %s does not verify: %s" % (name, r.get("error") or ", ".join(bad) or "unknown error"))
    return _verify_cache["result"]


def _audit_chain():
    def look():
        from . import audit
        r = audit.verify()
        if not r.get("ok"):
            return ("high", "%s (record #%s)" % (r.get("reason") or "broken", r.get("bad_id")))
    return _seldom("audit", 6, look)


# ── freshness of data and integrations ──────────────────────────────────
def _vuln_data_old():
    if not getattr(config, "VULN_ENABLED", True):
        return None
    from . import vulndb
    m = vulndb.meta()
    upd = (m or {}).get("updated")
    every = float(getattr(config, "VULN_REFRESH_HOURS", 24) or 24)
    if not upd:
        return ("medium", "the vulnerability data have never been downloaded")
    try:
        age = (datetime.now(timezone.utc) - datetime.strptime(upd, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)).total_seconds() / 3600
    except ValueError:
        return None
    if age > 3 * every:
        return ("medium", "the vulnerability data are %.0f h old (refresh every %.0f h)" % (age, every))
    if any(e.startswith("Ubuntu:") for e in vulndb.needed_ecosystems()):              # weekly, on its own
        uage = vulndb.age_hours(m.get("ubuntu_updated"))
        if (uage is None and m.get("ubuntu_error")) or (uage or 0) > 3 * vulndb.UBUNTU_HOURS:
            return ("medium", "the Ubuntu vulnerability data are not current: %s" % (m.get("ubuntu_error") or "%.0f h old" % uage))


def _vuln_no_data():
    if not getattr(config, "VULN_ENABLED", True):
        return None
    from . import vulndb
    unknown = vulndb.missing_data()
    if unknown:
        return ("medium", "%d machine(s): %s" % (len(unknown), ", ".join("%s (%s %s)" % z for z in unknown[:10])))


def _webhooks_failing():
    from . import state
    c = sqlite3.connect("file:%s?mode=ro" % state.DB_FILE, uri=True, timeout=30)
    try:
        rows = c.execute("SELECT ok, url FROM webhook_deliveries WHERE created_at > datetime('now', '-6 hours') ORDER BY id DESC LIMIT 20").fetchall()
    finally:
        c.close()
    if len(rows) >= 5 and not any(r[0] for r in rows):
        return ("low", "the last %d outgoing webhook deliveries all failed" % len(rows))


def _notify_given_up():
    from . import notify_log
    n = notify_log.given_up()
    if n:
        return ("low", "%d notification(s) in the last 24 h were not delivered and are not tried again" % n)


def _notify_app_down():
    from . import notify_app
    error = notify_app.down()
    if error:
        return ("high", "it %s" % error)


def _notify_app_phones():
    from . import notify_app
    n = notify_app.strange()
    if n:
        return ("medium", "%d phone(s) paired with this Sentinel are missing in its database" % n)


def _ai_gateway_down():
    if not getattr(config, "AI_GATEWAY_ENABLED", False) or not str(getattr(config, "AI_GATEWAY_URL", "")).startswith(("http://", "https://")):
        return None
    base = str(config.AI_GATEWAY_URL).rstrip("/")
    base = base[:-3] if base.endswith("/v1") else base
    try:
        urllib.request.urlopen(base + "/health", timeout=5).read(100)
    except Exception as e:                                   # noqa: BLE001
        return ("medium", "%s does not answer (%s)" % (base, type(e).__name__))


def _cert_expiring():
    if getattr(config, "HTTPS_ENABLED", False):
        path = str(getattr(config, "HTTPS_CERT_FILE", "") or "")
    else:
        # TLS ends on a reverse proxy: watched only when its certificate file is named in selfcheck.cert_file
        c = getattr(config, "SELFCHECK", None)
        path = str((c.get("cert_file") if isinstance(c, dict) else "") or "")
        if path and not os.access(path, os.R_OK):
            return ("medium", "the certificate file %s cannot be read (missing, or no permission for the service user)" % path)
    if not (path and os.path.exists(path)):
        return None
    try:
        from cryptography import x509
        cert = x509.load_pem_x509_certificate(open(path, "rb").read())
        end = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    except Exception:                                        # noqa: BLE001 - not a PEM, or no library: say nothing
        return None
    left = (end - datetime.now(timezone.utc)).days
    if left < _limit("cert_days"):
        return ("high" if left < 3 else "medium", "the web certificate %s (%s)" % ("expired" if left < 0 else "expires in %d days" % left, end.date()))


# ── the process ─────────────────────────────────────────────────────────
def _proc_status():
    out = {}
    try:
        for line in open("/proc/self/status"):
            k, _, v = line.partition(":")
            if k in ("VmRSS", "Threads"):
                out[k] = int(v.split()[0])
    except (OSError, ValueError):
        pass
    return out


def _process_memory():
    kb = _proc_status().get("VmRSS")
    if kb and kb / 1024 > _limit("rss_warn_mb"):
        return ("low", "the process holds %.0f MB of memory" % (kb / 1024))


def _process_threads():
    n = _proc_status().get("Threads")
    if n and n > _limit("threads_warn"):
        return ("low", "the process runs %d threads" % n)


_cpu_prev = None


def _process_cpu():
    """CPU share of this process since the previous look (percent of one core); the first look only remembers."""
    global _cpu_prev
    now, t = time.monotonic(), os.times()
    cpu, prev = t.user + t.system, _cpu_prev
    _cpu_prev = (now, cpu)
    if prev and now > prev[0]:
        pct = 100.0 * (cpu - prev[1]) / (now - prev[0])
        if pct > _limit("cpu_warn_pct"):
            return ("low", "the process used %.0f %% of one core since the last check" % pct)


def _starts_file():
    return os.path.join(_db_dir(), "starts.json")


def _read_starts():
    """[(time, version, planned)] of the last runs; a file written by an older version holds plain times."""
    try:
        raw = json.load(open(_starts_file()))
    except (OSError, ValueError):
        return []
    out = []
    for e in raw if isinstance(raw, list) else []:
        if isinstance(e, (int, float)):
            out.append((float(e), "", False))
        elif isinstance(e, list) and len(e) == 3 and isinstance(e[0], (int, float)):
            out.append((float(e[0]), str(e[1]), bool(e[2])))
    return out


def _code_installed_at():
    """When the running code was put on disk (inode change time: a package sets the modification time of its build)."""
    try:
        return os.stat(os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.py")).st_ctime
    except OSError:
        return 0.0


def _note_stop(now):
    """Tells quiet_events when this server last heard from an agent, that is until when it worked before this start."""
    from . import quiet_events, state
    if not os.path.exists(state.DB_FILE):
        return
    try:
        c = state._get_conn()
        try:
            last = c.execute("SELECT MAX(last_seen) FROM agents").fetchone()[0]
        finally:
            c.close()
        t = datetime.fromisoformat(str(last).replace("Z", "+00:00"))
        quiet_events.server_started((t if t.tzinfo else t.replace(tzinfo=timezone.utc)).timestamp(), now)
    except (sqlite3.Error, ValueError):          # no agent yet, or a database from before them
        pass


def _stopped_file():
    return os.path.join(_db_dir(), "stopped")


def note_clean_stop():
    """Called when the server was asked to stop (SIGTERM, SIGINT): the start that follows is nobody's failure."""
    try:
        with open(_stopped_file(), "w"):
            pass
    except OSError:
        pass


def _take_clean_stop():
    """True once after an asked stop; a later end by a crash, the watchdog or out of memory leaves no mark."""
    try:
        os.remove(_stopped_file())
        return True
    except OSError:
        return False


def note_start():
    """Called once at start; keeps the starts of the last two days with the version. A start is marked as planned, and
    not taken for a part of a restart loop, after an asked stop and after a deployment (the version differs from the
    previous start, or the code was installed again since then)."""
    now = time.time()
    old = [e for e in _read_starts() if now - e[0] < 2 * 86400]
    version = str(getattr(config, "VERSION", ""))
    asked = _take_clean_stop()
    planned = asked or bool(old) and ((old[-1][1] != "" and old[-1][1] != version) or _code_installed_at() > old[-1][0])
    _note_stop(now)
    keep = [list(e) for e in old] + [[now, version, planned]]
    try:
        with open(_starts_file(), "w") as f:
            json.dump(keep[-50:], f)
    except OSError:
        pass


def _restart_loop():
    starts = [e for e in _read_starts() if time.time() - e[0] < 86400 and not e[2]]
    if len(starts) >= _limit("restarts_per_day"):
        return ("medium", "%d starts in the last 24 hours" % len(starts))


def _queue_stuck():
    from . import state
    c = sqlite3.connect("file:%s?mode=ro" % state.DB_FILE, uri=True, timeout=30)
    try:
        n = c.execute("SELECT COUNT(*) FROM task_queue WHERE status IN ('pending','processing','running') AND julianday(created_at) < julianday('now', ?)",
                      ("-%d minutes" % int(_limit("queue_stuck_minutes")),)).fetchone()[0]
    finally:
        c.close()
    if n:
        return ("medium", "%d task(s) have waited or run for more than %d minutes" % (n, _limit("queue_stuck_minutes")))


def _names(names):
    """The first ones and how many more; the same in every language, finding_text puts it into a sentence."""
    return ", ".join(names[:10]) + (" (+%d)" % (len(names) - 10) if len(names) > 10 else "")


def _agent_pending():
    from . import state
    names = state.pending_agents()
    if names:
        return ("high", "%d new machine(s) registered themselves and wait for approval: %s" % (len(names), _names(names)))


def _agents_unsigned():
    from . import agent_protocol, state
    if agent_protocol.mode() == "off":
        return None
    unsigned = agent_protocol.unsigned_hosts()
    if not unsigned:
        return None
    # only machines that exist and can sign: Alert and the hardware sensors send the token as it is
    names = [a["hostname"] for a in state.get_all_agents()
             if a["hostname"] in unsigned and a.get("category") not in ("alert", "hw")]
    if names:
        return ("low", "%d machine(s) report without signing their requests: %s" % (len(names), _names(names)))


def _fim_unreadable():
    """Files set to be watched for changes that this account cannot read: nobody would learn that they are not watched."""
    if not getattr(config, "FIM_ENABLED", False):
        return None
    from . import watcher
    names = [p for p in watcher.fim_paths() if watcher._fim_digest(p) is None]
    if names:
        return ("low", "%d watched file(s): %s" % (len(names), _names(names)))


_unread = {}                                  # log -> why the scan at the start could not process it


def scan_failed(path, error):
    _unread[os.path.basename(path)] = type(error).__name__


def _log_unread():
    """Lines that waited for this start and were not evaluated."""
    if _unread:
        return ("medium", "%d log(s): %s" % (len(_unread), _names(["%s (%s)" % x for x in sorted(_unread.items())])))


def _config_not_loaded():
    if getattr(config, "LOAD_ERROR", ""):
        return ("high", str(config.LOAD_ERROR)[:300])


def _runs_as_root():
    """No component needs root any more. Packages up to December 2026 could put a service back to root by themselves;
    since then only the administrator can."""
    from . import privilege, state, state_aegis
    names = ["Sentinel Commander"] if privilege.server() == "root" else []
    names += [a["hostname"] for a in state.get_all_agents() if a.get("privilege") == "root" and a.get("status") == "ONLINE"]
    for s in state_aegis.sensors():
        status = s.get("status") if isinstance(s.get("status"), dict) else {}
        if status.get("privilege") == "root" or status.get("running_as_root") is True:
            names.append("Aegis %s" % s["host"])
    if names:
        return ("high", "%d component(s) run as root: %s" % (len(names), _names(names)))


def _admins_no_2fa():
    """Only the number: who has no second factor is nothing to send around. Role management shows the accounts."""
    from . import auth, config
    if str(config.SECURITY.get('require_admin_2fa_after') or '').strip() and auth.second_factor_deadline() is None:
        return ("medium", "security.require_admin_2fa_after is not a date (YYYY-MM-DD): a second factor is not required")
    n = len(auth.admins_without_totp())
    if n:
        return ("low", "%d administrator account(s) sign in with a password only" % n)


def _phone_keys_unused():
    """Keys the app made for itself (`mobile-<device>`) that nobody uses: a lost or replaced phone may still hold one."""
    from . import state
    now, old = datetime.now(timezone.utc), 0
    for k in state.list_api_keys():
        used, end = state.parse_expiry(k["last_used"] or k["created_at"]), k["expires_at"] and state.parse_expiry(k["expires_at"])
        if str(k["name"]).startswith("mobile-") and used and (now - used).days >= 30 and not (end and end < now):
            old += 1
    if old:
        return ("low", "%d key(s) of phones have not been used for 30 days" % old)


KEY_UNUSED_DAYS, KEY_ENDS_DAYS, ACCOUNT_IDLE_DAYS = 90, 14, 90


def _own_keys():
    """Keys somebody made: those of phones (mobile-*) renew themselves and have their own check."""
    from . import state
    from .state_issues_admin import PHONE_KEY
    return [k for k in state.list_api_keys() if not str(k["name"]).startswith(PHONE_KEY)]


def _api_keys_old():
    """A forgotten key is an entry that never closes."""
    from . import state
    now, endless, unused = datetime.now(timezone.utc), [], []
    for k in _own_keys():
        end = k["expires_at"] and state.parse_expiry(k["expires_at"])
        if end and end < now:
            continue
        if not end:
            endless.append(str(k["name"]))
        used = state.parse_expiry(k["last_used"] or k["created_at"])       # no zone in created_at: UTC
        if used and (now - used).days >= KEY_UNUSED_DAYS:
            unused.append(str(k["name"]))
    said = [what % _names(names) for what, names in (("without an expiry: %s", endless),
            ("not used for %d days: %%s" % KEY_UNUSED_DAYS, unused)) if names]
    if said:
        return ("low", "API keys " + "; ".join(said))


def _api_key_ending():
    """An integration stops silently with its key. One that ended within the last two weeks still counts."""
    from . import state
    now, names = datetime.now(timezone.utc), []
    for k in _own_keys():
        end = k["expires_at"] and state.parse_expiry(k["expires_at"])
        if end and abs((end - now).total_seconds()) < KEY_ENDS_DAYS * 86400:
            names.append("%s (%s)" % (k["name"], end.date().isoformat()))
    if names:
        return ("medium", "%d API key(s) end or ended within %d days: %s" % (len(names), KEY_ENDS_DAYS, _names(names)))


def _accounts_idle():
    """Enabled local accounts nobody signed in to for long: they can be disabled in Role management."""
    from . import local_users, state
    now, names = datetime.now(timezone.utc), []
    for u in local_users.list_users():
        seen = state.parse_expiry(u["last_login"] or u["created_at"])
        if u["enabled"] and seen and (now - seen).days >= ACCOUNT_IDLE_DAYS:
            names.append(u["username"])
    if names:
        return ("low", "%d local account(s) without a sign-in for %d days: %s" % (len(names), ACCOUNT_IDLE_DAYS, _names(names)))


def _duty_config():
    if getattr(config, "DUTY_ERROR", ""):
        return ("medium", str(config.DUTY_ERROR)[:500])


def _duty_old():
    if getattr(config, "DUTY", None):
        from . import duty
        why = duty.old()
        return ("medium", why) if why else None


def _duty_people():
    if getattr(config, "DUTY", None):
        from . import duty
        what = duty.people_problems()
        # A day without a name may be a public holiday: a finding, but no message. `target` tells the two apart in save_problem.
        return ("low" if what[1] else "medium", what[0], {"target": "days", "silent": True} if what[1] else {"target": "people"}) if what else None


CHECKS = {
    "disk_low": _disk, "db_large": _db_large, "wal_large": _wal_large, "db_integrity": _db_integrity,
    "backup_old": _backup_old, "backup_unverified": _backup_unverified, "backup_failed": _backup_failed, "backup_plain": _backup_plain, "audit_chain": _audit_chain,
    "vuln_data_old": _vuln_data_old, "vuln_no_data": _vuln_no_data, "webhooks_failing": _webhooks_failing, "notify_given_up": _notify_given_up, "notify_app_down": _notify_app_down, "notify_app_phones": _notify_app_phones, "ai_gateway_down": _ai_gateway_down, "cert_expiring": _cert_expiring,
    "process_memory": _process_memory, "process_threads": _process_threads, "process_cpu": _process_cpu, "restart_loop": _restart_loop, "queue_stuck": _queue_stuck,
    "fim_unreadable": _fim_unreadable, "agent_pending": _agent_pending, "agents_unsigned": _agents_unsigned, "config_not_loaded": _config_not_loaded, "runs_as_root": _runs_as_root,
    "admins_no_2fa": _admins_no_2fa, "phone_keys_unused": _phone_keys_unused, "api_keys_old": _api_keys_old, "api_key_ending": _api_key_ending, "accounts_idle": _accounts_idle, "duty_config": _duty_config, "duty_old": _duty_old, "duty_people": _duty_people, "log_unread": _log_unread,
}


def _run(cid):
    """What one check says: a problem, None, or NOT_CHECKED when the check itself failed."""
    try:
        return CHECKS[cid]()
    except Exception as e:                                   # noqa: BLE001
        logger.warning("self-check %s failed: %s: %s", cid, type(e).__name__, e)
        return NOT_CHECKED


def _all():
    if isinstance(getattr(config, "SELFCHECK", None), dict) and config.SELFCHECK.get("enabled") is False:
        return {}
    return {cid: _run(cid) for cid in CHECKS}


def check():
    """The problems found now: {id: (severity, detail[, details of the finding])}. A check that itself fails says nothing (the others still run)."""
    return {cid: r for cid, r in _all().items() if r and r is not NOT_CHECKED}


def low_cap(key, sev):
    """(severity to store, fields for the details) of a finding of Sentinel about itself. One that starts low is raised to
    medium at most by an escalation; a medium or higher left by one stays at medium, so that it is not escalated (and told)
    again after every run of the check."""
    if sev != "low":
        return sev, {}
    from . import state
    old = state.get_problem(key) or {}
    was = old.get("severity_set")
    if old.get("status") != "resolved" and (was in ("high", "critical") or was == "medium" and old.get("escalate_max")):
        sev = "medium"
    return sev, {"escalate_max": "medium"}


def _store(cid, found):
    """Opens the finding of one check, or resolves it. One that was not checked stays as it is."""
    from . import state
    key = "%s|%s" % (KEY, cid)
    if found is NOT_CHECKED:
        return
    if not found:
        state.resolve_problem(key, reason="fixed")
        return
    sev, detail, *details = found
    kept, cap = low_cap(key, sev)
    state.save_problem(key, {
        "status": "active", "channel_type": "infra", "plugin_name": "sentinel_self_check", "host": "sentinel",
        "severity": sev,
        # matched by finding_text: keep the beginning of the text as it is
        "last_line": "Sentinel health [%s]: %s" % (cid, detail), **({"details": details[0]} if details else {}), **cap,
    })
    state.set_issue_severity(key, kept)


def report():
    """Opens the findings for what is wrong and resolves the others. Returns what was found."""
    results = _all()
    for cid in SEVERITY:
        try:
            _store(cid, results.get(cid))
        except Exception as e:                               # noqa: BLE001 - a damaged database must not silence the other checks
            logger.error("self-check %s: %s cannot be stored: %s", cid, results.get(cid), e)
    return {cid: r for cid, r in results.items() if r and r is not NOT_CHECKED}


# New machines named one by one within PENDING_WINDOW_S; the further ones are told together when it ends, so that whoever
# holds the shared token cannot flood people.
PENDING_WINDOW_S = 600
PENDING_NAMED = 3
_arrived = {"since": 0.0, "named": 0, "more": 0, "names": []}
_arrived_lock = threading.Lock()


def _told_by_name(new, now):
    with _arrived_lock:
        if not _arrived["more"] and not 0 <= now - _arrived["since"] < PENDING_WINDOW_S:
            _arrived.update(since=now, named=0)
        if _arrived["named"] < PENDING_NAMED:
            _arrived["named"] += 1
            return True
        _arrived["more"] += 1
        if len(_arrived["names"]) < 100:
            _arrived["names"].append(new)
        return False


def tell_waiting(now):
    """From the thread that sends messages (notifier): one message about the machines that were not named one by one."""
    with _arrived_lock:
        if not _arrived["more"] or 0 <= now - _arrived["since"] < PENDING_WINDOW_S:
            return
        more, names = _arrived["more"], _arrived["names"]
        _arrived.update(since=0.0, named=0, more=0, names=[])
    from . import notifier, state
    waiting = set(state.pending_agents())
    names = [n for n in names if n in waiting]                # approved or deleted in the meantime
    more = min(more, len(waiting)) if more > 100 else len(names)
    if names:
        notifier.notify("%s|agent_pending|more|%d" % (KEY, now), "infra", "sentinel", "Sentinel health [agent_pending]: %d more: %s%s" % (
            more, ", ".join(names[:10]), " (+%d)" % (more - 10) if more > 10 else ""),
            severity=SEVERITY["agent_pending"], plugin="sentinel_self_check")


def refresh_pending(new=""):
    """Opens or closes only the finding about machines waiting for approval. `new`: a machine that has just come. The first
    one is announced by the finding; when it is open already, the next one gets a message of its own, once."""
    from . import background, notifier, state
    key = "%s|agent_pending" % KEY
    known = state.get_problem(key) if new else None
    refresh("agent_pending")
    if new and _told_by_name(new, time.time()) and known and known.get("status") != "resolved":
        background.submit("notify", notifier.notify, "%s|more|%s" % (key, new), "infra", "sentinel",
                          "Sentinel health [agent_pending]: %s" % new, severity=SEVERITY["agent_pending"], plugin="sentinel_self_check")


def refresh(cid):
    """Opens or closes only one of the findings, at once (not at the next hourly run)."""
    _store(cid, _run(cid))


def probe_web(url):
    """Is the web answering? No credentials are sent: 401 or the redirect to the login proves the application runs as
    well as 200 does, and a login attempt would only fill the authentication (LDAP) logs with failures. The redirect
    is not followed (the login page would answer 200 for anything). Raises when it does not answer."""
    import warnings

    import requests
    from urllib3.exceptions import InsecureRequestWarning
    from . import config
    # verify=False: self-signed certificate on localhost, deliberately, hence no warning every 30 s
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", InsecureRequestWarning)
        response = requests.get(url, headers={"Connection": "close", config.SELF_CHECK_HEADER: "1"},
                                timeout=10, verify=False,
                                allow_redirects=False)
    if response.status_code not in (200, 302, 401):
        raise Exception(f"Status Code {response.status_code}")


def probe_db(wait=8):
    """What the unauthenticated request cannot see: the state lock and the database answer. Raises when the lock is not
    obtained within `wait` seconds or the database is broken. A database that is only busy (locked by a writer) is not
    a failure, and the watchdog restarts only after ten failures in a row, so load alone does not cause a restart."""
    import sqlite3

    from . import state
    if not state.db_lock.acquire(timeout=wait):
        raise Exception("state lock not free after %s s" % wait)
    try:
        conn = state._get_conn()
        try:
            conn.execute("PRAGMA busy_timeout=2000")
            conn.execute("SELECT 1 FROM problems LIMIT 1").fetchall()
        finally:
            conn.close()
    except sqlite3.OperationalError as e:
        if "locked" not in str(e) and "busy" not in str(e):
            raise
    finally:
        state.db_lock.release()
