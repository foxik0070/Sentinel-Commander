"""Backups of Sentinel: the databases, the configuration and the keys, listed and made from the UI or on a schedule.

A backup is one .tar.gz holding a consistent copy of each SQLite file (taken with SQLite's online backup API, so the
service keeps running) and what a new machine needs besides; how it looks inside is in backup_archive.py. With
`backup.public_key` it is encrypted for that key (age_file.py) and holds everything the service can read; the private key
stays with the owner. A backup that cannot be encrypted is not made at all. Without a key the archive is plain: it is as
sensitive as config.yaml, the session secret and the key that signs approvals, which it holds (mode 0600), and the other
keys are left out of it and listed. `backup.include_config: false` leaves everything but the databases out.

Restoring is deliberately NOT done from inside the running service (the databases are open, in WAL mode, with a permanent
keeper connection): stop the service and run `python -m sentinel --restore-backup FILE` (backup_cli.py).
"""
import logging
import os
import pwd
import re
import shutil
import sqlite3
import stat
import tempfile
import threading
import time
from datetime import datetime, timezone

from . import age_file, backup_archive

logger = logging.getLogger("sentinel.backup")
_lock = threading.Lock()
COMPONENT = "sentinel-commander"
NAME_RE = re.compile(r"^sentinel_backup_\d{8}_\d{6}(\.[0-9a-f]{16}\.tar\.gz\.age|\.tar\.gz)$")
BESIDE = "restored-outside"
DROP_INS = "/etc/systemd/system/sentinel-commander.service.d"
LAST_ERROR = {"code": "", "text": ""}            # why the last backup was not made; empty after a good one


def _cfg():
    from . import config
    d = getattr(config, "BACKUP", None)
    return d if isinstance(d, dict) else {}


def _db():
    """The main database. Not through `state`: that would make a new database and logs on a machine that is being restored."""
    from . import state_base
    return state_base._db_file()


def directory():
    d = _cfg().get("dir") or os.path.join(os.path.dirname(_db()), "backups")
    os.makedirs(d, mode=0o700, exist_ok=True)
    return d


def public_key():
    """The key backups are encrypted for, None when none is set. Raises AgeError for something that is not one."""
    v = _cfg().get("public_key")
    return age_file.recipient(v) if v not in (None, "") else None


def encryption():
    """For the window: {on, key, error}."""
    try:
        k = public_key()
        return {"on": bool(k), "key": age_file.fingerprint(k) if k else "", "error": ""}
    except age_file.AgeError as e:
        return {"on": True, "key": "", "error": e.code}


def _members():
    """(archive name, live file) of every database that exists."""
    base = os.path.splitext(_db())[0]
    out = [("sentinel_state.db", _db())]
    for suffix in ("_vulns", "_audit", "_notify_log"):
        if os.path.exists(base + suffix + ".db"):
            out.append(("sentinel_state%s.db" % suffix, base + suffix + ".db"))
    return [(n, p) for n, p in out if os.path.exists(p)]


def places():
    """{place: directory} of this machine; the first one is where a restore unpacks."""
    from . import config
    return {"db": os.path.dirname(_db()), "data": config.DATA_DIR, "etc": os.path.dirname(str(config.CONFIG_PATH)),
            "conf": os.path.dirname(config.SSH_KEY_BESIDE)}


def _settings_files():
    """(archive name, live file, place) of the config and of what cannot be made again after losing the disk. Only these go
    into a plain archive too."""
    from . import approval_signing, config, ssh_utils
    return [("config.yaml", str(config.CONFIG_PATH), "etc"), ("secret_key", config.SECRET_KEY_FILE, "db"),
            (approval_signing.PRIVATE, os.path.join(config.DATA_DIR, approval_signing.PRIVATE), "data"),
            (approval_signing.PUBLIC, os.path.join(config.DATA_DIR, approval_signing.PUBLIC), "data"),
            ("known_hosts", ssh_utils.KNOWN_HOSTS_PATH, "db")]


def _skip():
    """What a directory of Sentinel holds and a backup does not: (pattern, why); None = stored another way or a passing file."""
    return [(re.compile(p), why) for p, why in (
        (r"^(chroma_db|\.cache)/|^knowledge_base\.txt$", "rebuilt"),
        (r"^(agent_.*|auth_bans\.json|reactions\.log|state\.json|\.?#?\.?oom_journal.*)$", "agent"),
        (r"^%s/" % BESIDE, "old_copy"),
        (r"^(backups|tmp[a-z0-9_]{8}|\.restore-[a-z0-9_]{8})/|\.db(-wal|-shm|-journal)?$|^sentinel_backup_", None))]


def _named_in_config():
    """Files that the configuration names, wherever they lie."""
    from . import config, kb_paths
    duty = config.DUTY if isinstance(getattr(config, "DUTY", None), dict) else {}
    named = [config.HTTPS_CERT_FILE, config.HTTPS_KEY_FILE, config.LDAP_CA_CERT, getattr(config, "MQTT_TLS_CA", ""), duty.get("key_file"),
             config.SSH_KEY_PATH if os.path.lexists(config.SSH_KEY_PATH) else ""]
    for d in (DROP_INS, kb_paths.upload_dir()):
        for here, _, names in os.walk(d):
            named += [os.path.join(here, n) for n in sorted(names)]
    return [str(p) for p in named if p]


def _collect(got, include_config):
    base = os.path.splitext(os.path.basename(_db()))[0]
    for arc, src in _members():
        got.database(arc, src, "db", os.path.basename(src).replace(base, "sentinel_state", 1))
    if not include_config:
        return
    where = places()
    for arc, src, place in _settings_files():
        if os.path.lexists(src):
            path = os.path.relpath(src, where[place])
            got.file(arc, src, place, path if not path.startswith("..") else os.path.basename(src), follow=True)
    for place in ("etc", "data", "db"):
        got.tree(place, where[place], _skip(), {os.path.realpath(directory())})
    for path in _named_in_config():
        if os.path.dirname(path) == where["conf"]:
            got.file("conf/" + os.path.basename(path), path, "conf", os.path.basename(path), follow=True)
        else:
            got.outside(path)


_MEMBER_RE = re.compile(r"^((sentinel_state\w*\.db|\d+\.db)(-journal|-wal|-shm)?|\d+\.file|config\.yaml|secret_key|known_hosts|approval_signing\w*(\.\w+)?|manifest\.json)$")
_TMP_RE = re.compile(r"^tmp[a-z0-9_]{8}$")
_LEFTOVER_S = 6 * 3600


def _clean_leftovers(d):
    """Work directories and unfinished archives of a backup that was killed: full copies nobody else deletes. Only what is
    surely ours (the directory holds nothing but members of a backup) and has not been touched for hours."""
    for n in os.listdir(d):
        p = os.path.join(d, n)
        try:
            st = os.lstat(p)
            if time.time() - st.st_mtime < _LEFTOVER_S:
                continue
            if n.endswith(".part") and NAME_RE.match(n[:-5]) and stat.S_ISREG(st.st_mode):
                os.unlink(p)
            elif _TMP_RE.match(n) and stat.S_ISDIR(st.st_mode):
                inside = os.listdir(p)
                if inside and all(_MEMBER_RE.match(i) for i in inside):
                    shutil.rmtree(p)
                    logger.info("backup: work directory of a killed backup removed: %s", n)
        except OSError as e:
            logger.warning("backup: %s stays: %s", p, e)


def create(include_config=None):
    """Writes a new backup and applies `keep`. -> its file name."""
    if include_config is None:
        include_config = _cfg().get("include_config") is not False
    try:
        name = backup_archive.quietly(_create, include_config)
    except Exception as e:
        LAST_ERROR.update(code=getattr(e, "code", "") or ("space" if getattr(e, "errno", 0) == 28 else "other"),
                          text=(str(e) or type(e).__name__)[:200])
        raise
    LAST_ERROR.update(code="", text="")
    logger.info("backup written: %s", name)
    return name


def _create(include_config):
    from . import config
    public = public_key()                               # a wrong key ends it here: never a plain archive instead
    name = "sentinel_backup_%s%s" % (datetime.now().strftime("%Y%m%d_%H%M%S"),
                                     ".%s.tar.gz.age" % age_file.fingerprint(public) if public else ".tar.gz")
    d = directory()
    # With a key nothing readable is ever put into `dir`, which may be a disk of another machine: the copies are made next
    # to the databases, where the same data lie anyway.
    work = os.path.dirname(_db()) if public else d
    with _lock:
        for x in {d, work}:
            _clean_leftovers(x)
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            got = backup_archive.Collection(tmp, None if public else {n for n, _, _ in _settings_files()})
            _collect(got, include_config)
            backup_archive.write(os.path.join(d, name), got, COMPONENT, config.VERSION, public)
        prune()
    return name


def prune():
    keep = max(1, int(_cfg().get("keep", 7) or 7))
    d = directory()
    names = sorted((n for n in os.listdir(d) if NAME_RE.match(n)), reverse=True)
    for n in names[keep:]:
        _unlink(os.path.join(d, n))
    for n in os.listdir(d):                             # what was noted about an archive that is gone
        if n.endswith(".json") and NAME_RE.match(n[:-5]) and not os.path.exists(os.path.join(d, n[:-5])):
            _unlink(os.path.join(d, n))


def _unlink(path):
    for p in (path, backup_archive.side_file(path)):
        try:
            os.unlink(p)
        except OSError:
            pass


def listing():
    d = directory()
    rows = []
    for n in sorted((n for n in os.listdir(d) if NAME_RE.match(n)), reverse=True):
        st = os.stat(os.path.join(d, n))
        rows.append({"name": n, "size": st.st_size, "created": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(timespec="seconds"),
                     "encrypted": n.endswith(".age"), "key": n.split(".")[1] if n.endswith(".age") else ""})
    return rows


def contents(name):
    """What the newest backup holds and what it does not, for the window."""
    noted = backup_archive.side(os.path.join(directory(), name))
    return {"files": noted.get("files"), "missing": noted.get("missing", []), "left_out": noted.get("left_out", [])} if noted else None


def path_of(name):
    """Full path of a backup by name; None for anything that is not one of ours (no path tricks)."""
    if not NAME_RE.match(name or ""):
        return None
    p = os.path.join(directory(), name)
    return p if os.path.isfile(p) else None


def delete(name):
    p = path_of(name)
    if not p:
        return False
    os.unlink(p)
    _unlink(p)
    return True


_work_dir = backup_archive.work_dir


def verify(path, keys=()):
    """Checks the archive without touching the live data: every member's sha256 and SQLite's integrity_check; an encrypted
    one without its key only as far as it goes. -> {ok, version, created, files:[{name, ok, detail}], not_verified, ...}"""
    return backup_archive.verify(path, keys, _work_dir)


# ── restore ─────────────────────────────────────────────────────────────
def _older_places(manifest):
    """Archives up to 2026.12.197 name the files only."""
    from . import approval_signing
    if manifest["info"]:
        return
    known = {"config.yaml": "etc", approval_signing.PRIVATE: "data", approval_signing.PUBLIC: "data"}
    for arc in manifest["files"]:
        manifest["info"][arc] = {"place": known.get(arc, "db"), "path": arc, "size": 0, "owner": COMPONENT, "group": COMPONENT,
                                 "mode": "0640" if arc == "config.yaml" else "0600"}
    if "config.yaml" in manifest["info"]:
        manifest["info"]["config.yaml"]["owner"] = "root"


def _our_names(manifest):
    base = os.path.splitext(os.path.basename(_db()))[0]
    for arc, info in manifest["info"].items():
        if arc.endswith(".db") and info.get("place") == "db":
            info["path"] = info["path"].replace("sentinel_state", base, 1)


def _data_dir(plan, where):
    """The data directory is named by the restored configuration. Root writes there only when it is the usual one, the one
    used here now, or a directory that already belongs to the service."""
    import yaml
    from . import config, install_paths
    try:
        with open(where["config.yaml"]) as f:
            data = install_paths.modernize(yaml.safe_load(f) or {})[0]
        wanted = data.get("data_dir")
    except (KeyError, OSError, AttributeError, yaml.YAMLError):
        return
    if not isinstance(wanted, str) or not wanted.startswith("/") or os.path.normpath(wanted) == os.path.normpath(plan.places["data"]):
        return
    try:
        ours = os.stat(wanted).st_uid == pwd.getpwnam(COMPONENT).pw_uid and not os.path.islink(wanted)
    except (OSError, KeyError):
        ours = False
    if not (ours or os.geteuid() or os.path.normpath(wanted) == os.path.normpath(config.DATA_DIR)):
        raise backup_archive.BackupError("data_dir", "the restored configuration keeps its data in %s: make that directory first and give it "
                                         "to the user %s, nothing was restored" % (wanted, COMPONENT))
    plan.places["data"] = wanted


def restore_all(path, keys=(), replace=False, databases_only=False):
    """Restores everything (or the databases alone) with the service stopped. -> see backup_archive.restore"""
    from . import config
    pid = backup_archive.in_use(_db())
    if pid:
        raise backup_archive.BackupError("running", "the process %d has the database open: stop the service first, nothing was restored" % pid)
    there = [p for p in (_db(), *(() if databases_only else (str(config.CONFIG_PATH),))) if os.path.exists(p)]
    if there and not replace:
        raise backup_archive.BackupError("exists", "Sentinel is already set up here (%s): add --replace to overwrite it, the replaced files stay "
                                         "as *.pre-restore. Nothing was restored" % ", ".join(there))
    where = places()
    plan = backup_archive.Plan(COMPONENT, where, os.path.join(where["db"], BESIDE),
                               (COMPONENT, "sentinel-alert", "sentinel-agent", "sentinel-aegis"))

    def prepare(manifest, unpacked):
        _older_places(manifest)
        _our_names(manifest)
        if not databases_only:
            _data_dir(plan, unpacked)

    return backup_archive.restore(path, plan, keys, (lambda arc: arc.endswith(".db")) if databases_only else None, prepare)


def restore(path, target_dir=None, keys=()):
    """The databases alone, over those that are there. The caller must have stopped the service. -> list of restored files."""
    target = target_dir or os.path.dirname(_db())
    plan = backup_archive.Plan(COMPONENT, {"db": target}, os.path.join(target, BESIDE), (COMPONENT,))

    def prepare(manifest, _):
        _older_places(manifest)
        _our_names(manifest)

    try:
        return backup_archive.restore(path, plan, keys, lambda arc: arc.endswith(".db"), prepare)["restored"]
    except (OSError, EOFError, backup_archive.BackupError) as e:
        raise ValueError(str(e)) from e


def run_if_due():
    """Hourly hook: a scheduled backup when `backup.enabled` and the newest one is older than `interval_hours`."""
    c = _cfg()
    if not c.get("enabled"):
        return None
    rows = listing()
    age_h = 1e9
    if rows:
        age_h = (time.time() - os.stat(os.path.join(directory(), rows[0]["name"])).st_mtime) / 3600
    if age_h >= max(1, float(c.get("interval_hours", 24) or 24)):
        return create()
    return None


# Retention overview: (label key, table, date column, config attribute or fixed days, database)
RETENTION = (
    ("telemetry", "telemetry", "timestamp", "DB_RETENTION_DAYS"),
    ("problems", "problems", "last_seen", "PROBLEM_RETENTION_DAYS"),
    ("issue_history", "issue_history", "resolved_at", "ISSUE_HISTORY_RETENTION_DAYS"),
    ("ai_audit", "ai_audit", "created_at", 90),
    ("api_audit", "api_audit", "ts", "API_AUDIT_RETENTION_DAYS"),
    ("root_audit", "root_audit", "connected_at", 30),
)


# Overview key -> config key the window may change (superadmin; written to config.yaml by /api/config/update)
EDITABLE = {"telemetry": "db_retention_days", "problems": "problem_retention_days", "issue_history": "issue_history_retention_days"}


def retention_overview():
    from . import config
    out = []
    c = sqlite3.connect(_db(), timeout=30)
    try:
        for key, table, col, days in RETENTION:
            d = days if isinstance(days, int) else getattr(config, days, None)
            try:
                n, oldest = c.execute("SELECT COUNT(*), MIN(%s) FROM %s" % (col, table)).fetchone()
            except sqlite3.Error:
                continue
            out.append({"key": key, "table": table, "days": d, "configurable": key in EDITABLE,
                        "config_key": None if isinstance(days, int) else EDITABLE.get(key, "api_audit.retention_days"), "rows": n, "oldest": oldest or ""})
    finally:
        c.close()
    return out
