"""Backups of Sentinel's databases, config and keys, listed and made from the UI.

A backup is one .tar.gz holding a consistent copy of each SQLite file (taken with SQLite's online backup API, so the
service keeps running), plus manifest.json with the sha256 of every member. Restoring is deliberately NOT done from
inside the running service (the databases are open, in WAL mode, with a permanent keeper connection): stop the service
and run `python -m sentinel --restore-backup FILE`, which verifies the archive first and keeps the replaced files as
`*.pre-restore` (`*.pre-restore-<time>` when an earlier restore already left some).

The archive also holds config.yaml, the session secret, the key that signs approvals and known_hosts: it is as
sensitive as they are (mode 0600). `backup.include_config: false` leaves all of them out.
"""
import gzip
import hashlib
import io
import json
import logging
import os
import re
import shutil
import sqlite3
import stat
import tarfile
import tempfile
import threading
import time
from datetime import datetime, timezone

logger = logging.getLogger("sentinel.backup")
_lock = threading.Lock()
NAME_RE = re.compile(r"^sentinel_backup_\d{8}_\d{6}\.tar\.gz$")


def _cfg():
    from . import config
    d = getattr(config, "BACKUP", None)
    return d if isinstance(d, dict) else {}


def directory():
    from . import state
    d = _cfg().get("dir") or os.path.join(os.path.dirname(state.DB_FILE), "backups")
    os.makedirs(d, mode=0o700, exist_ok=True)
    return d


def _members():
    """(archive name, live file) of every database that exists."""
    from . import state
    base = os.path.splitext(state.DB_FILE)[0]
    out = [("sentinel_state.db", state.DB_FILE)]
    for suffix in ("_vulns", "_audit", "_notify_log"):
        if os.path.exists(base + suffix + ".db"):
            out.append(("sentinel_state%s.db" % suffix, base + suffix + ".db"))
    return [(n, p) for n, p in out if os.path.exists(p)]


def _settings_files():
    """(archive name, live file) of the config and of what cannot be made again after losing the disk."""
    from . import approval_signing, config, ssh_utils
    files = [("config.yaml", str(config.CONFIG_PATH)), ("secret_key", config.SECRET_KEY_FILE),
             (approval_signing.PRIVATE, os.path.join(config.DATA_DIR, approval_signing.PRIVATE)),
             (approval_signing.PUBLIC, os.path.join(config.DATA_DIR, approval_signing.PUBLIC)),
             ("known_hosts", ssh_utils.KNOWN_HOSTS_PATH)]
    return [(n, p) for n, p in files if os.path.isfile(p)]


def _sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


_MEMBER_RE = re.compile(r"^(sentinel_state\w*\.db(-journal|-wal|-shm)?|config\.yaml|secret_key|known_hosts|approval_signing\w*(\.\w+)?|manifest\.json)$")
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
    from . import config
    if include_config is None:
        include_config = _cfg().get("include_config") is not False
    name = "sentinel_backup_%s.tar.gz" % datetime.now().strftime("%Y%m%d_%H%M%S")
    dest = os.path.join(directory(), name)
    _clean_leftovers(directory())
    with _lock, tempfile.TemporaryDirectory(dir=directory()) as tmp:
        files = []
        for arc, src in _members():
            copy = os.path.join(tmp, arc)
            s, d = sqlite3.connect(src, timeout=60), sqlite3.connect(copy)
            try:
                s.backup(d)
            finally:
                d.close(); s.close()
            files.append((arc, copy))
        for arc, src in _settings_files() if include_config else []:
            cp = os.path.join(tmp, arc)
            try:
                shutil.copyfile(src, cp)
            except OSError as e:                    # a backup of the rest is better than none
                logger.warning("backup: %s is not in the backup: %s", src, e)
                continue
            files.append((arc, cp))
        for _arc, path in files:
            os.chmod(path, 0o600)                   # tar keeps the mode: private when unpacked too
        manifest = {"version": config.VERSION, "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "files": {arc: _sha(p) for arc, p in files}}
        part = dest + ".part"
        fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as raw, tarfile.open(fileobj=raw, mode="w:gz") as tar:
            blob = json.dumps(manifest, indent=1).encode()
            ti = tarfile.TarInfo("manifest.json"); ti.size = len(blob); ti.mtime = int(time.time()); ti.mode = 0o600
            tar.addfile(ti, io.BytesIO(blob))
            for arc, p in files:
                tar.add(p, arcname=arc)
        os.replace(part, dest)
    prune()
    logger.info("backup written: %s", name)
    return name


def prune():
    keep = max(1, int(_cfg().get("keep", 7) or 7))
    names = sorted((n for n in os.listdir(directory()) if NAME_RE.match(n)), reverse=True)
    for n in names[keep:]:
        try:
            os.unlink(os.path.join(directory(), n))
        except OSError:
            pass


def listing():
    d = directory()
    rows = []
    for n in sorted((n for n in os.listdir(d) if NAME_RE.match(n)), reverse=True):
        st = os.stat(os.path.join(d, n))
        rows.append({"name": n, "size": st.st_size, "created": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(timespec="seconds")})
    return rows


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
    return True


def _work_dir(path, need):
    """Where the archive can be unpacked for the check: /tmp when it is large enough, else next to the archive."""
    here = os.path.dirname(os.path.abspath(path))
    for d in (tempfile.gettempdir(), here):
        if os.access(d, os.W_OK) and shutil.disk_usage(d).free > need + (64 << 20):
            return d
    raise OSError("not checked: %d MB of free space are needed to unpack it, in %s or %s" % (need >> 20, tempfile.gettempdir(), here))


def verify(path):
    """Checks the archive without touching the live data: every member's sha256 and SQLite's integrity_check.
    -> {ok, version, created, files:[{name, ok, detail}]}"""
    res = {"ok": False, "version": "", "created": "", "files": []}
    try:
        with gzip.open(path) as gz:             # tarfile stops at the end-of-archive marker and never checks the gzip CRC
            while gz.read(1 << 20):
                pass
        with tarfile.open(path, "r:gz") as tar, tempfile.TemporaryDirectory(
                dir=_work_dir(path, sum(m.size for m in tar.getmembers()))) as tmp:
            names = tar.getnames()
            if "manifest.json" not in names or any(n.startswith("/") or ".." in n.split("/") for n in names):
                res["error"] = "not a Sentinel backup"
                return res
            manifest = json.loads(tar.extractfile("manifest.json").read())
            res["version"], res["created"] = manifest.get("version", ""), manifest.get("created", "")
            good = True
            for arc, want in manifest.get("files", {}).items():
                if arc not in names or "/" in arc:
                    res["files"].append({"name": arc, "ok": False, "detail": "missing"}); good = False; continue
                out = os.path.join(tmp, arc)
                with open(out, "wb") as f:
                    shutil.copyfileobj(tar.extractfile(arc), f)
                ok, detail = _sha(out) == want, "sha256"
                if ok:
                    detail = "ok"
                else:
                    detail = "checksum differs"
                if ok and arc.endswith(".db"):
                    c = sqlite3.connect(out)
                    try:
                        r = c.execute("PRAGMA integrity_check").fetchone()[0]
                    finally:
                        c.close()
                    ok, detail = r == "ok", "ok" if r == "ok" else r
                good = good and ok
                res["files"].append({"name": arc, "ok": ok, "detail": detail})
            res["ok"] = good and bool(res["files"])
    except Exception as e:                      # noqa: BLE001
        res["error"] = str(e)
    return res


def restore(path, target_dir=None):
    """Offline restore. The caller must have stopped the service. -> list of restored files."""
    from . import state
    v = verify(path)
    if not v["ok"]:
        raise ValueError("the backup does not verify: %s" % (v.get("error") or [f for f in v["files"] if not f["ok"]]))
    target = target_dir or os.path.dirname(state.DB_FILE)
    base = os.path.splitext(os.path.basename(state.DB_FILE))[0]
    done = []
    # The first restore keeps the original; a second one must not put the restored files in its place.
    kept = ".pre-restore"
    if any(n.startswith(base) and n.endswith(kept) for n in os.listdir(target)):
        kept = ".pre-restore-" + datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    with tarfile.open(path, "r:gz") as tar:
        for arc in json.loads(tar.extractfile("manifest.json").read())["files"]:
            if not arc.endswith(".db"):
                continue                         # config and keys are restored by hand, never silently
            dest = os.path.join(target, arc.replace("sentinel_state", base, 1))
            # run by root, the file must stay readable by the service: the owner it had, else the directory's
            owner = os.stat(dest if os.path.exists(dest) else target)
            if os.path.exists(dest):
                os.replace(dest, dest + kept)
            for ext in ("-wal", "-shm"):
                if os.path.exists(dest + ext):
                    os.replace(dest + ext, dest + ext + kept)
            fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as f:
                shutil.copyfileobj(tar.extractfile(arc), f)
                if os.geteuid() == 0:
                    os.fchown(f.fileno(), owner.st_uid, owner.st_gid)
                os.fchmod(f.fileno(), 0o600)
            done.append(dest)
    return done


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
    from . import config, state
    out = []
    c = sqlite3.connect(state.DB_FILE, timeout=30)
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
