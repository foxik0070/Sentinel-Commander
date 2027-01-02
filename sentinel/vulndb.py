"""Offline vulnerability data (OSV advisories, CISA KEV, EPSS) and matching of package inventories against it.

The data lives in its OWN SQLite file next to the state database (like notify_log): an import writes hundreds of
thousands of rows and must never compete with the state database for its write lock. Importing runs in a background
thread with its own connection, one transaction per ecosystem, so readers always see a complete data set.
Ubuntu is the exception: its only maintained file is about 1 GB (10 GB of JSON), so it is fetched weekly, to disk next
to the database, by a child process at idle priority that returns its memory when it ends (`python -m sentinel.vulndb`).

Matching rules:
  - an advisory affects a package when installed >= introduced (or introduced is 0) and installed < fixed;
  - a range with no fixed version means "affected, no fix yet";
  - rpm names are binary names, deb names are SOURCE names (the inventory carries the source package and version);
  - only the RUNNING kernel is judged, and kernel headers are never matched;
  - RHEL release lines (el9_6 next to el9_7) and RHEL module streams (mariadb 10.3 next to 10.11) get their own
    builds: see _ReleaseLines and _Streams. Without proof for the installed one a finding stays.
"""
import csv
import gzip
import io
import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import zipfile

from . import vercmp
from .utils import utcnow

USER_AGENT = "sentinel-vuln-sync"
OSV_BASE = "https://osv-vulnerabilities.storage.googleapis.com"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
OSV_API = "https://api.osv.dev"
UBUNTU_HOURS = 168                     # the other ecosystems follow vulnerabilities.refresh_hours (daily)
UBUNTU_RETRY_HOURS = 24                # after a failed attempt: not again in an hour, it is 1 GB
INVENTORY_STALE_HOURS = 7 * 24 + 12    # longer silent: the machine drops out (an agent set to report weekly still counts)
DISK_MARGIN = 1 << 30                  # free space needed on top of the download (staging, new rows, WAL)
_BATCH = 2000
_lock = threading.Lock()
_status = {"running": False, "last": None, "error": "", "progress": ""}
_SKIP_ID = re.compile(r'^(RHBA|RHEA|ALBA|ALEA|RLBA|RLEA)-')          # bug-fix and enhancement advisories
_SEV = re.compile(r'^(Critical|Important|Moderate|Low)\b', re.I)
_KERNEL_BIN = re.compile(r'^(kernel|kernel-(core|modules|modules-core|modules-extra|rt|rt-core|rt-modules|debug|debug-core|debug-modules|uek.*))$')
_KERNEL_CORE = re.compile(r'^kernel-(core|modules|modules-core|modules-extra)$')
_NEVER = re.compile(r'^(linux-headers|linux-libc-dev|linux-kbuild|linux-source|kernel-headers|kernel-devel|kernel-tools|kernel-doc|kernel-srpm|kernel-abi-(stablelists|whitelists)$)')   # abi: symbol lists only
# Red Hat's per-minor-release data; RHEL 10 calls its extended support enterprise_linux_eus
_EUS = ("rhel_eus", "rhel_eus_long_life", "rhel_e4s", "rhel_aus", "rhel_tus", "enterprise_linux_eus")
_RHEL_MAJOR = re.compile(r'^Red Hat:enterprise_linux:(\d+)(?:::|%)')
_LINE = re.compile(r'\.el(\d+)_(\d+)(?!\d)')
# module streams told apart by major.minor, and the packages whose version IS the stream
_ANCHOR = re.compile(r'^(mariadb|mysql|nginx|php|ruby|perl)(-(server|devel|common|libs|core|filesystem|cli|fpm|interpreter))?$')


def path():
    from . import state
    return os.path.splitext(state.DB_FILE)[0] + "_vulns.db"


def _conn(db=None):
    c = sqlite3.connect(db or path(), timeout=30)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA synchronous=NORMAL")
    c.execute("CREATE TABLE IF NOT EXISTS adv (id TEXT PRIMARY KEY, summary TEXT, severity TEXT, published TEXT, cves TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS adv_pkg (eco TEXT, pkg TEXT, adv TEXT, introduced TEXT, fixed TEXT, sev TEXT)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_adv_pkg2 ON adv_pkg(pkg, eco)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_adv_pkg_adv ON adv_pkg(adv)")
    c.execute("CREATE TABLE IF NOT EXISTS kev (cve TEXT PRIMARY KEY, added TEXT, ransomware INTEGER, name TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS epss (cve TEXT PRIMARY KEY, score REAL, pct REAL)")
    c.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS cve_text (id TEXT PRIMARY KEY, details TEXT, refs TEXT, aliases TEXT, source TEXT, fetched TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS inventory (host TEXT PRIMARY KEY, os_id TEXT, os_version TEXT, kernel TEXT, kind TEXT, "
              "hash TEXT, packages INTEGER, updated TEXT, seen TEXT, items TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS inventory_changes (host TEXT, ts TEXT, data TEXT)")     # for the host card
    c.execute("CREATE INDEX IF NOT EXISTS idx_inventory_changes ON inventory_changes(host, ts)")
    c.execute("CREATE TABLE IF NOT EXISTS host_vulns (host TEXT, cve TEXT, advisory TEXT, package TEXT, installed TEXT, fixed TEXT, "
              "severity TEXT, kev INTEGER, ransomware INTEGER, epss REAL, summary TEXT)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_host_vulns ON host_vulns(host)")
    c.execute("CREATE TABLE IF NOT EXISTS posture (host TEXT PRIMARY KEY, hash TEXT, updated TEXT, seen TEXT, data TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS posture_flags (host TEXT PRIMARY KEY, flags TEXT, updated TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS posture_history (id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT, ts TEXT, added TEXT, removed TEXT)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_posture_history ON posture_history(host, id)")
    c.execute("CREATE TABLE IF NOT EXISTS risk_accepted (host TEXT, flag TEXT, note TEXT, until TEXT, by TEXT, created TEXT, PRIMARY KEY (host, flag))")
    # What is shown and counted: results of machines that still send their inventory. Nothing is deleted.
    stale = "seen != '' AND seen < strftime('%%Y-%%m-%%dT%%H:%%M:%%SZ', 'now', '-%d hours')" % INVENTORY_STALE_HOURS
    c.execute("CREATE TEMP VIEW live_vulns AS SELECT * FROM main.host_vulns WHERE host NOT IN (SELECT host FROM main.inventory WHERE %s)" % stale)
    c.execute("CREATE TEMP VIEW gone_hosts AS SELECT host FROM main.inventory WHERE %s" % stale)
    return c


# ── which ecosystem a host belongs to ───────────────────────────────────────────
def ecosystem_for(os_id, os_version):
    """-> (kind, ecosystem pattern) or None. The pattern is used with LIKE ('%' as the repository suffix)."""
    oid = str(os_id or "").lower()
    ver = str(os_version or "")
    major = re.match(r'(\d+)', ver)
    major = major.group(1) if major else ""
    if oid == "debian" and major:
        return "deb", "Debian:%s" % major
    if oid == "ubuntu":
        m = re.match(r'(\d+\.\d+)', ver)
        if m:                                              # the data call only the April releases of even years LTS
            lts = m.group(1).endswith(".04") and int(m.group(1).split(".")[0]) % 2 == 0
            return "deb", "Ubuntu:%s%s" % (m.group(1), ":LTS" if lts else "")
    if oid == "rocky" and major:
        return "rpm", "Rocky Linux:%s" % major
    if oid in ("rhel", "redhat") and major:
        # up to 9 the data is per repository (:9::baseos), from 10 per minor release (:10.1) with few :10:: left
        return "rpm", "Red Hat:enterprise_linux:%s%s%%" % (major, "::" if int(major) < 10 else "")
    if oid == "almalinux" and major:
        return "rpm", "AlmaLinux:%s" % major
    return None


def _zip_name(eco):
    """OSV download file for an ecosystem string."""
    if eco.startswith("Debian:"):
        return "Debian"                                   # the per-release files are no longer written (frozen in 2024)
    if eco.startswith("Ubuntu:"):
        return "Ubuntu"                                   # likewise: only the combined file is maintained
    if eco.startswith("Rocky"):
        return "Rocky Linux"
    if eco.startswith("AlmaLinux"):
        return "AlmaLinux"
    if eco.startswith("Red Hat"):
        return "Red Hat"
    return eco


# ── import ──────────────────────────────────────────────────────────────────────
def _cves(d):
    out = []
    for k in ("aliases", "related", "upstream"):
        out += [x for x in (d.get(k) or []) if isinstance(x, str) and x.startswith("CVE-")]
    if str(d.get("id", "")).startswith("CVE-"):
        out.append(d["id"])
    return sorted(set(out))


_CVSS3 = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44},
          "UI": {"N": 0.85, "R": 0.62}, "C": {"H": 0.56, "L": 0.22, "N": 0.0}}


def _roundup(x):
    i = int(round(x * 100000))
    return i / 100000.0 if i % 10000 == 0 else (i // 10000 + 1) / 10.0


def cvss3_score(vector):
    """Base score of a CVSS 3.0/3.1 vector, or None (CVSS 4 and malformed vectors are not judged)."""
    try:
        parts = dict(p.split(":", 1) for p in str(vector).split("/")[1:])
        if not str(vector).startswith(("CVSS:3.0/", "CVSS:3.1/")):
            return None
        changed = parts["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[parts["PR"]]
        iss = 1 - (1 - _CVSS3["C"][parts["C"]]) * (1 - _CVSS3["C"][parts["I"]]) * (1 - _CVSS3["C"][parts["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
        expl = 8.22 * _CVSS3["AV"][parts["AV"]] * _CVSS3["AC"][parts["AC"]] * pr * _CVSS3["UI"][parts["UI"]]
        if impact <= 0:
            return 0.0
        return _roundup(min(1.08 * (impact + expl), 10) if changed else min(impact + expl, 10))
    except (KeyError, ValueError, IndexError):
        return None


def cvss_severity(d):
    """critical / high / medium / low from the CVSS 3.x vector of a record (the highest of several), or ''."""
    best = None
    for sv in d.get("severity") or []:
        if isinstance(sv, dict) and str(sv.get("type", "")).upper().startswith("CVSS_V3"):
            sc = cvss3_score(sv.get("score"))
            if sc is not None and (best is None or sc > best):
                best = sc
    if best is None or best <= 0:
        return ""
    return "critical" if best >= 9 else "high" if best >= 7 else "medium" if best >= 4 else "low"


def _severity(d):
    m = _SEV.match(str(d.get("summary") or ""))
    if m:
        return m.group(1).lower()
    ds = d.get("database_specific") or {}
    s = str(ds.get("severity") or ds.get("urgency") or "").lower()
    if s in ("critical", "high", "important", "medium", "moderate", "low"):
        return s
    return cvss_severity(d)


def _ranges(aff):
    """(introduced, fixed|None) pairs of one affected entry."""
    out = []
    for r in aff.get("ranges") or []:
        if r.get("type") not in ("ECOSYSTEM", "SEMVER"):
            continue
        intro = None
        for ev in r.get("events") or []:
            if "introduced" in ev:
                intro = str(ev["introduced"])
            elif "fixed" in ev and intro is not None:
                out.append((intro, str(ev["fixed"]))); intro = None
        if intro is not None:
            out.append((intro, None))
    return out


def parse_record(d, wanted):
    """OSV record -> (adv row, [adv_pkg rows]) for the wanted ecosystems, or None."""
    if not isinstance(d, dict) or d.get("withdrawn") or _SKIP_ID.match(str(d.get("id", ""))):
        return None
    cves = _cves(d)
    if not cves:
        return None
    rows = []
    for aff in d.get("affected") or []:
        pkg = aff.get("package") or {}
        eco, name = str(pkg.get("ecosystem") or ""), pkg.get("name")
        if not name or not wanted(eco):
            continue
        urgency = str((aff.get("ecosystem_specific") or {}).get("urgency") or "").lower()     # Debian rates per release
        if urgency in ("", "not yet assigned", "end-of-life"):
            urgency = cvss_severity(d)                    # no rating of the distribution: the CVSS score decides
        for intro, fixed in _ranges(aff):
            rows.append((eco, name, d["id"], intro, fixed, urgency))
    if not rows:
        return None
    return (d["id"], str(d.get("summary") or "")[:200], _severity(d), str(d.get("published") or "")[:10], ",".join(cves)), rows


# one damaged record must not cost the data of a whole distribution
_BAD_RECORD = (ValueError, KeyError, TypeError, AttributeError, RecursionError)


def _read_record(z, info):
    if info.file_size > MAX_RECORD:
        raise ValueError("record too large")
    return z.read(info)


def import_zip(zpath, wanted, replace_eco):
    """Streams one OSV zip into the database. `replace_eco(eco)` says which ecosystems this zip replaces."""
    seen_eco, adv_rows, pkg_rows, bad = set(), [], [], 0
    with zipfile.ZipFile(zpath) as z:
        for nm in z.infolist():
            if not nm.filename.endswith(".json"):
                continue
            try:
                rec = parse_record(json.loads(_read_record(z, nm)), wanted)
            except _BAD_RECORD:
                bad += 1
                continue
            if rec:
                adv_rows.append(rec[0]); pkg_rows.extend(rec[1])
                seen_eco.update(r[0] for r in rec[1])
    if bad:
        logging.getLogger(__name__).warning("vulnerability data: %d damaged records of %s left out", bad, os.path.basename(zpath))
    c = _conn()
    try:
        with c:                                                       # ONE transaction: readers never see half a data set
            here = sum(n for eco, n in c.execute("SELECT eco, COUNT(*) FROM adv_pkg GROUP BY eco") if wanted(eco))
            if here >= 100:
                _not_less(os.path.basename(zpath), len(pkg_rows), here)
            for eco in seen_eco:
                c.execute("DELETE FROM adv_pkg WHERE eco = ?", (eco,))
            c.executemany("INSERT OR REPLACE INTO adv VALUES (?,?,?,?,?)", adv_rows)
            c.executemany("INSERT INTO adv_pkg VALUES (?,?,?,?,?,?)", pkg_rows)
            c.execute("DELETE FROM adv WHERE id NOT IN (SELECT DISTINCT adv FROM adv_pkg)")
    finally:
        c.close()
    return len(adv_rows), len(pkg_rows)


def _slim(raw):
    """Empties the "versions" and "binaries" lists of a record before it is parsed: nothing here reads them, and they are
    three quarters of the Ubuntu data. Neither list contains a "]" inside its items."""
    for key in (b'"versions":[', b'"binaries":['):
        parts = raw.split(key)
        if len(parts) > 1:
            raw = key.join([parts[0]] + [p[p.find(b"]"):] for p in parts[1:]])
    return raw


def _stage(zpath, stage, ecosystems):
    """Parses the wanted records of the zip into a scratch database, a batch at a time. -> (advisories, rows)."""
    needles = [e.encode() for e in ecosystems]
    wanted = lambda eco: any(eco.startswith(e) for e in ecosystems)                  # noqa: E731
    s = sqlite3.connect(stage)
    try:
        s.execute("PRAGMA journal_mode=OFF")
        s.execute("PRAGMA synchronous=OFF")
        s.execute("CREATE TABLE adv (id TEXT PRIMARY KEY, summary TEXT, severity TEXT, published TEXT, cves TEXT)")
        s.execute("CREATE TABLE adv_pkg (eco TEXT, pkg TEXT, adv TEXT, introduced TEXT, fixed TEXT, sev TEXT)")
        advs, rows, na, nr = [], [], 0, 0

        def flush():
            s.executemany("INSERT OR REPLACE INTO adv VALUES (?,?,?,?,?)", advs)
            s.executemany("INSERT INTO adv_pkg VALUES (?,?,?,?,?,?)", rows)
            s.commit()
            del advs[:], rows[:]

        with zipfile.ZipFile(zpath) as z:
            for info in z.infolist():
                if not info.filename.endswith(".json"):
                    continue
                if info.file_size > MAX_RECORD:
                    continue
                raw = z.read(info)
                if not any(n in raw for n in needles):              # cheaper than parsing a record of other releases
                    continue
                try:
                    try:
                        d = json.loads(_slim(raw))
                    except ValueError:
                        d = json.loads(raw)
                    rec = parse_record(d, wanted)
                except _BAD_RECORD:
                    continue
                if rec:
                    advs.append(rec[0]); rows.extend(rec[1]); na += 1; nr += len(rec[1])
                    if len(rows) >= _BATCH:
                        flush()
        flush()
        return na, nr
    finally:
        s.close()


def ubuntu_import(url, db, ecosystems):
    """Download -> scratch database -> one short transaction into `db`. The old data stay until that commits, and
    nothing is left on disk whatever happens. -> (advisories, rows)."""
    base = os.path.splitext(db)[0]
    part, stage = base + "_ubuntu.zip.part", base + "_ubuntu.stage"

    def clean():
        for f in (part, stage):
            if os.path.exists(f):
                os.unlink(f)

    clean()                                                          # leftovers of a killed attempt
    try:
        _download(url, part, reserve=DISK_MARGIN)
        n = _stage(part, stage, ecosystems)
        os.unlink(part)
        if not n[0]:
            raise ValueError("no usable advisories in the downloaded file")
        c = _conn(db)
        try:
            c.execute("PRAGMA cache_size=-32000")
            c.execute("ATTACH DATABASE ? AS s", (stage,))
            with c:
                _not_less("Ubuntu", n[1], c.execute("SELECT COUNT(*) FROM adv_pkg WHERE eco IN (SELECT DISTINCT eco FROM s.adv_pkg)").fetchone()[0])
                c.execute("DELETE FROM adv_pkg WHERE eco IN (SELECT DISTINCT eco FROM s.adv_pkg)")
                c.execute("INSERT OR REPLACE INTO adv SELECT * FROM s.adv")
                c.execute("INSERT INTO adv_pkg SELECT * FROM s.adv_pkg")
                c.execute("DELETE FROM adv WHERE id NOT IN (SELECT DISTINCT adv FROM adv_pkg)")
            c.execute("DETACH DATABASE s")
            c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            c.close()
        return n
    finally:
        clean()


def _run_ubuntu(url, ecosystems):
    """ubuntu_import in a child process at idle CPU and I/O priority. -> (advisories, rows), raises RuntimeError."""
    cmd = [sys.executable, "-m", "sentinel.vulndb", url, os.path.abspath(path())] + list(ecosystems)
    if shutil.which("ionice"):
        cmd = ["ionice", "-t", "-c", "3"] + cmd
    r = subprocess.run(cmd, cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       capture_output=True, text=True, timeout=6 * 3600)
    if r.returncode:
        last = (r.stderr or "").strip().splitlines()
        raise RuntimeError(last[-1] if r.returncode > 0 and last else "the import process ended with code %d" % r.returncode)
    a, p = r.stdout.split()[-2:]
    return int(a), int(p)


MAX_LIST = 64 << 20                 # KEV has 2 MB, EPSS 12 MB unpacked
MAX_RECORD = 32 << 20               # one record of a distribution


def _not_less(what, now, before):
    """An empty or much smaller answer is a fault of the source (an error page, half a file), not good news."""
    if not now or (before >= 100 and now < before / 2):
        raise ValueError("%s: only %d records came, %d are here; the old ones stay" % (what, now, before))


def _read_list(url, timeout):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read(MAX_LIST + 1)
    if len(raw) > MAX_LIST:
        raise ValueError("the answer is larger than %d MB" % (MAX_LIST >> 20))
    return raw


def import_kev(data):
    j = json.loads(data) if not isinstance(data, dict) else data
    found = j.get("vulnerabilities") if isinstance(j, dict) else None
    rows = [(str(v["cveID"]), str(v.get("dateAdded", "")), 1 if str(v.get("knownRansomwareCampaignUse", "")).lower() == "known" else 0,
             str(v.get("vulnerabilityName", ""))[:120]) for v in (found if isinstance(found, list) else []) if isinstance(v, dict) and v.get("cveID")]
    c = _conn()
    try:
        with c:
            _not_less("KEV", len(rows), c.execute("SELECT COUNT(*) FROM kev").fetchone()[0])
            c.execute("DELETE FROM kev")
            c.executemany("INSERT OR REPLACE INTO kev VALUES (?,?,?,?)", rows)
    finally:
        c.close()
    return len(rows)


def import_epss(raw):
    """CSV (optionally gzipped) with `#model_version` comment line, header cve,epss,percentile."""
    if raw[:2] == b"\x1f\x8b":
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:
            raw = f.read(MAX_LIST + 1)
        if len(raw) > MAX_LIST:
            raise ValueError("EPSS: more than %d MB unpacked" % (MAX_LIST >> 20))
    lines = [l for l in raw.decode("utf-8", "replace").splitlines() if l and not l.startswith("#")]
    rows = []
    for r in csv.DictReader(lines):
        try:
            rows.append((r["cve"], float(r["epss"]), float(r["percentile"])))
        except (KeyError, ValueError, TypeError):
            continue
    c = _conn()
    try:
        with c:
            _not_less("EPSS", len(rows), c.execute("SELECT COUNT(*) FROM epss").fetchone()[0])
            c.execute("DELETE FROM epss")
            c.executemany("INSERT OR REPLACE INTO epss VALUES (?,?,?)", rows)
    finally:
        c.close()
    return len(rows)


def _download(url, dest, timeout=300, reserve=0):
    """Streams `url` to `dest`. With `reserve` the download is refused unless that many bytes stay free after it,
    and a shorter file than announced is an error."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as r:                           # redirects are followed
        size = int(r.headers.get("Content-Length") or 0) if reserve else 0
        if reserve:
            free = shutil.disk_usage(os.path.dirname(os.path.abspath(dest))).free
            need = (size or 1 << 30) + reserve
            if free < need:
                raise OSError("not enough free disk space: %d MB free, %d MB needed" % (free >> 20, need >> 20))
        done = 0
        with open(dest, "wb") as f:
            while True:
                b = r.read(1 << 20)
                if not b:
                    break
                f.write(b)
                done += len(b)
        if size and done != size:
            raise OSError("incomplete download: %d of %d bytes" % (done, size))


def status():
    return dict(_status)


def meta():
    c = _conn()
    try:
        m = dict(c.execute("SELECT k, v FROM meta").fetchall())
        m["advisories"] = c.execute("SELECT COUNT(*) FROM adv").fetchone()[0]
        m["kev"] = c.execute("SELECT COUNT(*) FROM kev").fetchone()[0]
        m["epss"] = c.execute("SELECT COUNT(*) FROM epss").fetchone()[0]
        return m
    finally:
        c.close()


def _now_iso():
    return utcnow().isoformat(timespec="seconds") + "Z"


def _is_ubuntu(eco):
    return eco.startswith("Ubuntu:")


def _set_meta(values, drop=()):
    c = _conn()
    try:
        with c:
            c.executemany("INSERT OR REPLACE INTO meta VALUES (?,?)", list(values.items()))
            c.executemany("DELETE FROM meta WHERE k = ?", [(k,) for k in drop])
    finally:
        c.close()


def refresh(ecosystems, urls=None, kev=True, epss=True, daily=True, ubuntu=True):
    """Downloads and imports data for the given ecosystem patterns. Blocking: call from a background thread.
    Two independent parts: `daily` (everything but Ubuntu, with KEV and EPSS) and `ubuntu`; a failure of one does not
    stop the other. -> True when at least one of them was imported."""
    urls = urls or {}
    if not _lock.acquire(blocking=False):
        return False
    _status.update(running=True, error="")
    done, errors, ok = [], [], False
    base = (urls.get("osv_base") or OSV_BASE).rstrip("/")
    try:
        if daily:
            try:
                _refresh_daily([e for e in ecosystems if not _is_ubuntu(e)], base, urls, kev, epss, done)
                ok = True
            except Exception as e:                                   # noqa: BLE001 - reported in the status, never fatal
                errors.append("%s: %s" % (type(e).__name__, str(e)[:200]))
                ok = bool(done)                                      # what did arrive is used
        ubu = [e for e in ecosystems if _is_ubuntu(e)]
        if ubuntu and ubu:
            _status["progress"] = "Ubuntu"
            try:
                _set_meta({"ubuntu_tried": _now_iso()})             # before the attempt: a killed one waits too
                a, _rows = _run_ubuntu("%s/Ubuntu/all.zip" % base, ubu)
                _set_meta({"ubuntu_updated": _now_iso(), "ubuntu_ecosystems": ",".join(ubu)},
                          drop=("ubuntu_tried", "ubuntu_error"))
                done.append("Ubuntu: %d advisories" % a)
                ok = True
            except Exception as e:                                   # noqa: BLE001
                msg = str(e)[:200]
                errors.append("Ubuntu: " + msg)
                try:
                    _set_meta({"ubuntu_error": msg})
                except sqlite3.Error:
                    pass
        if done:
            _status["last"] = "; ".join(done)
            if not errors:
                ready = [e for e in ecosystems if not _is_ubuntu(e) or "ubuntu_updated" in meta()]
                _set_meta({"no_data": ",".join(e for e in ready if not _has_data([e]))})
        return ok
    finally:
        _status.update(running=False, progress="", error="; ".join(errors))
        _lock.release()


def _has_data(patterns):
    """Reads the whole table when there is nothing: called after a download only."""
    c = _conn()
    try:
        return any(c.execute("SELECT 1 FROM adv_pkg WHERE eco LIKE ? LIMIT 1", (p.rstrip("%") + "%",)).fetchone() for p in patterns)
    finally:
        c.close()


def missing_data():
    """[(host, os id, version)] of machines whose system the downloaded data do not know: they show no vulnerability,
    which says nothing about them."""
    c = _conn()
    try:
        row = c.execute("SELECT v FROM meta WHERE k = 'no_data'").fetchone()
        unknown = {e for e in (row[0] if row else "").split(",") if e}
        return [z for z in c.execute("SELECT host, os_id, os_version FROM inventory WHERE host NOT IN (SELECT host FROM gone_hosts) "
                                     "ORDER BY host") if (ecosystem_for(z[1], z[2]) or ("", ""))[1] in unknown] if unknown else []
    finally:
        c.close()


def forget(host):
    """The machine was deleted: its package list, results and posture go with it."""
    try:
        c = _conn()
        try:
            with c:
                for table in ("inventory", "host_vulns", "posture", "posture_flags"):
                    c.execute("DELETE FROM %s WHERE host = ?" % table, (host,))
        finally:
            c.close()
    except sqlite3.Error as e:
        logging.getLogger(__name__).warning("vulndb: data of the deleted machine %s stay: %s", host, e)


def _refresh_daily(ecosystems, base, urls, kev, epss, done):
    wanted_pats = [e.replace("%", "") for e in ecosystems]
    majors = [m.group(1) for m in map(_RHEL_MAJOR.match, ecosystems) if m]
    eus = re.compile(r'^Red Hat:(%s):(%s)\.' % ("|".join(_EUS), "|".join(majors))) if majors else None
    wanted = lambda eco: any(eco.startswith(p) for p in wanted_pats) or bool(eus and eus.match(eco))  # noqa: E731
    zips = {}
    for e in ecosystems:
        zips.setdefault(_zip_name(e.replace("%", "").rstrip(":")), []).append(e)
    empty, failed = [], []
    for zname in zips:
        _status["progress"] = zname
        try:
            with tempfile.TemporaryDirectory() as td:
                zp = os.path.join(td, "x.zip")
                _download("%s/%s/all.zip" % (base, urllib.request.quote(zname)), zp)
                with zipfile.ZipFile(zp) as z:
                    if not any(n.endswith(".json") for n in z.namelist()):
                        raise ValueError("no usable advisories in the downloaded file")
                a, _p = import_zip(zp, wanted, None)
        except Exception as e:                                       # noqa: BLE001 - the other distributions still count
            failed.append("%s: %s" % (zname, str(e)[:120]))
            continue
        if a:
            done.append("%s: %d advisories" % (zname, a))
        else:
            empty.append(zname)
    if kev:
        _status["progress"] = "kev"
        try:
            done.append("kev: %d" % import_kev(_read_list(urls.get("kev_url") or KEV_URL, 120)))
        except Exception as e:                                       # noqa: BLE001 - EPSS still counts
            failed.append("kev: %s" % str(e)[:160])
    if epss:
        _status["progress"] = "epss"
        try:
            done.append("epss: %d" % import_epss(_read_list(urls.get("epss_url") or EPSS_URL, 300)))
        except Exception as e:                                       # noqa: BLE001
            failed.append("epss: %s" % str(e)[:160])
    # A machine may name a release that does not exist. A distribution nobody ever had data for is reported by the
    # self-check (missing_data); it must not hold up the data of all the others.
    empty = [z for z in empty if _has_data(zips[z])]
    if failed:
        raise ValueError("; ".join(failed))
    if empty:                                                        # the old data stay and do not count as fresh
        raise ValueError("no usable advisories in the downloaded file: %s" % ", ".join(empty))
    _set_meta({"updated": _now_iso(), "ecosystems": ",".join(ecosystems), "schema": SCHEMA})


def _module_applies(installed, fixed):
    """RHEL 8 module packages share names with ordinary ones, and each module stream has its own advisories.
    The inventory does not say which stream is installed, so an advisory fixed in a MODULE build applies only to a
    module build with the same leading version number; anything else would flag every plain package of that name
    against another stream's fix. (Streams that differ only in the second number, perl 5.26 and 5.30, are not told apart:
    a few false positives are accepted over missing a fix.)"""
    if ".module+" not in fixed and ".module_" not in fixed:
        return True
    if ".module+" not in installed and ".module_" not in installed:
        return False
    series = lambda v: re.findall(r"\d+", vercmp.split_evr(v)[1])[:1]          # noqa: E731
    return series(installed) == series(fixed)


def _is_module(version):
    return ".module+" in version or ".module_" in version


def _line(version):
    """(major, minor) of the RHEL release a build was made for, or None (no minor in the tag, or a module build)."""
    m = None if _is_module(version) else _LINE.search(version)
    return (int(m.group(1)), int(m.group(2))) if m else None


class _ReleaseLines:
    """Red Hat maintains some minor releases in parallel: a CVE is fixed in el9_6 and el9_7 by different builds, and the
    installed el9_6 build compares as older than the el9_7 one. Only an extended-support line of the running kernel, or
    of the system for other packages, is judged by its own builds; Rocky and AlmaLinux have one line per major."""

    def __init__(self, c, lo, hi, os_id, os_version):
        self.c, self.main, self.cache = c, (lo, hi), {}
        self.on = str(os_id).lower() in ("rhel", "redhat")
        m = re.match(r'\d+\.(\d+)', str(os_version))
        self.minor = int(m.group(1)) if m else None

    def judge(self, package, installed, fixed, cve):
        """-> None: a later line's fix is the one to judge by (nothing better is known);
        [] : the fix of the installed line is in place; [(fixed, advisory, summary)]: the installed line's own fix."""
        have, fix = _line(installed), _line(fixed)
        if not (self.on and have and fix and fix[0] == have[0] and fix[1] > have[1]):
            return None
        if have[1] != self.minor and not _KERNEL_BIN.match(package):
            return None
        own = self._fixes(package, have).get(cve)
        if not own:
            return None
        best = None
        for f in own:
            if vercmp.compare("rpm", installed, f[0]) < 0 and (best is None or vercmp.compare("rpm", f[0], best[0]) > 0):
                best = f
        return [best] if best else []

    def _fixes(self, package, line):
        """cve -> [(fixed, advisory, summary)] of one package built for one extended-support line."""
        key = (package, line)
        if key not in self.cache:
            out = self.cache[key] = {}
            sql = ("SELECT p.fixed, p.adv, a.summary, a.cves FROM adv_pkg p JOIN adv a ON a.id = p.adv "
                   "WHERE p.pkg = ? AND (p.eco = ? OR p.eco >= ? AND p.eco < ?)")
            # the binaries of the kernel come from one build; an advisory may name only "kernel" for a line
            names = [package] + (["kernel"] if _KERNEL_CORE.match(package) else [])
            eus, main = [], []
            for pkg in names:
                for name in _EUS:
                    eco = "Red Hat:%s:%d.%d" % ((name,) + line)       # with or without a repository suffix
                    eus += self.c.execute(sql, (pkg, eco, eco + "::", eco + "::\uffff")).fetchall()
                main += self.c.execute(sql, (pkg, self.main[0]) + self.main).fetchall()
            if eus:                                             # no such line (or no data for it yet): nothing to say
                for fixed, adv, summary, cves in eus + main:
                    if fixed and _line(fixed) == line:
                        for cve in cves.split(","):
                            out.setdefault(cve, []).append((fixed, adv, summary))
        return self.cache[key]


class _Streams:
    """RHEL module streams such as mariadb 10.3 and 10.11 pass _module_applies (same first number). An advisory belongs
    to another stream when the package the stream is named after is fixed there in another major.minor version."""

    def __init__(self, c, lo, hi, items):
        self.c, self.range, self.cache = c, (lo, hi), {}
        self.installed = {}
        for it in items:
            m = _ANCHOR.match(it[0])
            if m and _is_module(it[1]):
                self.installed[m.group(1)] = self._series(it[1])

    @staticmethod
    def _series(version):
        return tuple(re.findall(r"\d+", vercmp.split_evr(version)[1])[:2])

    def _of(self, adv):
        """-> {family: {series}} of the module builds an advisory ships for the installed families."""
        if adv not in self.cache:
            out = self.cache[adv] = {}
            for pkg, fixed in self.c.execute("SELECT pkg, fixed FROM adv_pkg WHERE adv = ? AND eco >= ? AND eco < ?",
                                             (adv,) + self.range):
                m = _ANCHOR.match(pkg)
                if m and m.group(1) in self.installed and fixed and _is_module(fixed):
                    out.setdefault(m.group(1), set()).add(self._series(fixed))
        return self.cache[adv]

    def foreign(self, adv):
        """-> the installed families for which this advisory is another stream's."""
        return [f for f, series in self._of(adv).items() if self.installed[f] not in series] if self.installed else []

    def has_own(self, package, cve, families):
        """True when the installed stream has an advisory of its own for this package and CVE."""
        rows = self.c.execute("SELECT p.adv FROM adv_pkg p JOIN adv a ON a.id = p.adv WHERE p.pkg = ? AND p.eco >= ? "
                              "AND p.eco < ? AND ',' || a.cves || ',' LIKE ?", (package,) + self.range + ("%%,%s,%%" % cve,)).fetchall()
        return any(self.installed[f] in self._of(adv).get(f, ()) for adv, in rows for f in families)


# ── matching ────────────────────────────────────────────────────────────────────
def _running_kernel_pkg(items, kernel):
    """Names of installed kernel packages that are NOT the running one (to be skipped)."""
    skip = set()
    if not kernel:
        return skip
    k = re.sub(r'\.(x86_64|aarch64|ppc64le|s390x|i686|noarch)$', '', kernel)
    m = re.match(r'\d+\.\d+\.\d+(-\d+)?', k)
    release = m.group(0) if m else k                      # tools and headers carry no flavour in every name
    for it in items:
        name, ver = it[0], it[1]
        if it[0].startswith("linux-image-") or it[0].startswith("linux-modules"):
            if k not in name:
                skip.add((name, ver))
        elif re.match(r'linux-(cloud-tools|tools|headers)-\d', name):
            if release not in name:
                skip.add((name, ver))
        elif _KERNEL_BIN.match(name):
            if k not in ver and ver not in k:
                skip.add((name, ver))
    return skip


def match(items, os_id, os_version, kernel=""):
    """Inventory items [name, version, arch, source, source_version] -> list of findings.

    Each finding: {cve, advisory, package, installed, fixed (None = no fix yet), severity, kev, ransomware, epss}.
    """
    eco = ecosystem_for(os_id, os_version)
    if not eco or not os.path.exists(path()):
        return []
    kind, pattern = eco
    skip = _running_kernel_pkg(items, kernel)
    lo = pattern.replace("%", "")                       # a prefix range uses the index, LIKE would scan the table
    hi = lo + ("\uffff" if "%" in pattern else "\x00")
    c = _conn()
    try:
        lines = _ReleaseLines(c, lo, hi, os_id, os_version)
        streams = _Streams(c, lo, hi, items) if kind == "rpm" else None
        out, seen = [], set()
        for it in items:
            name, ver = it[0], it[1]
            if (name, ver) in skip or _NEVER.match(name):
                continue
            src = (it[3] if kind == "deb" and len(it) > 3 and it[3] else name)
            sver = (it[4] if kind == "deb" and len(it) > 4 and it[4] else ver)
            key = (src, sver)
            if key in seen:
                continue
            seen.add(key)
            for adv, intro, fixed, summary, sev, cves, apkg in c.execute(
                    "SELECT p.adv, p.introduced, p.fixed, a.summary, COALESCE(NULLIF(p.sev, ''), a.severity), a.cves, p.pkg FROM adv_pkg p JOIN adv a ON a.id = p.adv "
                    "WHERE p.eco >= ? AND p.eco < ? AND p.pkg = ?", (lo, hi, src)):
                if intro and intro != "0" and vercmp.compare(kind, sver, intro) < 0:
                    continue
                if fixed is not None and vercmp.compare(kind, sver, fixed) >= 0:
                    continue
                if kind == "rpm" and fixed and not _module_applies(sver, fixed):
                    continue
                foreign = streams.foreign(adv) if kind == "rpm" and fixed and _is_module(fixed) else []
                for cve in cves.split(","):
                    f = {"cve": cve, "advisory": adv, "package": src, "installed": sver, "fixed": fixed,
                         "severity": sev, "summary": summary}
                    if foreign:
                        if streams.has_own(src, cve, foreign):      # judged by the advisory of the installed stream
                            continue
                        # may well be affected (a retired stream gets no fix): kept, with no fix to install. An
                        # exploited one keeps the other stream's version, so it is still flagged as fixable.
                        if not c.execute("SELECT 1 FROM kev WHERE cve = ?", (cve,)).fetchone():
                            f["fixed"] = None
                    elif kind == "rpm" and fixed:
                        own = lines.judge(src, sver, fixed, cve)
                        if own == []:
                            continue
                        if own:
                            f["fixed"], f["advisory"], f["summary"] = own[0]
                    out.append(f)
        # one entry per (cve, package): several advisories (repository streams) must not repeat it
        best = {}
        for f in out:
            k = (f["cve"], "kernel" if _KERNEL_BIN.match(f["package"]) else f["package"])
            prev = best.get(k)
            if prev is None or (f["fixed"] and (not prev["fixed"] or vercmp.compare(kind, f["fixed"], prev["fixed"]) > 0)):
                f["severity"] = f["severity"] or (prev["severity"] if prev else f["severity"])
                best[k] = f
            elif not prev["severity"]:                      # e.g. a DSA carries no rating, the record of the CVE does
                prev["severity"] = f["severity"]
        res = list(best.values())
        ids = [f["cve"] for f in res]
        kev, epss = {}, {}
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            q = ",".join("?" * len(chunk))
            kev.update({r[0]: r[1] for r in c.execute("SELECT cve, ransomware FROM kev WHERE cve IN (%s)" % q, chunk)})
            epss.update({r[0]: r[1] for r in c.execute("SELECT cve, score FROM epss WHERE cve IN (%s)" % q, chunk)})
        for f in res:
            f["kev"] = f["cve"] in kev
            f["ransomware"] = bool(kev.get(f["cve"]))
            f["epss"] = epss.get(f["cve"])
        return res
    finally:
        c.close()


# ── inventories and their results ───────────────────────────────────────────────
MAX_ITEMS = 20000
_SEV_RANK = {"critical": 4, "high": 3, "important": 3, "medium": 2, "moderate": 2, "low": 1, "unimportant": 0, "": 0}


def norm_severity(sev):
    """Advisory severity as it is written by the distribution -> critical / high / medium / low / unknown."""
    sev = str(sev or "").lower()
    return {"critical": "critical", "important": "high", "high": "high", "moderate": "medium", "medium": "medium",
            "low": "low", "unimportant": "low", "end-of-life": "low"}.get(sev, "unknown")


def _clean_items(items):
    out = []
    for it in items[:MAX_ITEMS] if isinstance(items, list) else []:
        if isinstance(it, list) and len(it) >= 2 and all(isinstance(x, str) for x in it[:5]):
            out.append([str(x)[:200] for x in (it + ["", "", "", ""])[:5]])
    return out


CHANGES_KEPT, CHANGE_NAMES = 50, 8


def _note_change(c, host, now, old_kernel, kernel, old_items, items):
    """What differs from the inventory before: the running kernel (the machine restarted into it) and packages."""
    was = {(i[0], i[2]): i[1] for i in json.loads(old_items or "[]")}
    new = {(i[0], i[2]): i[1] for i in items}
    what = {k: sorted({n for n, _a in names}) for k, names in (
        ("updated", [k for k in new if k in was and was[k] != new[k]]), ("added", new.keys() - was.keys()),
        ("removed", was.keys() - new.keys()))}
    data = {k: {"count": len(v), "names": v[:CHANGE_NAMES]} for k, v in what.items() if v}
    if old_kernel and kernel and old_kernel != kernel:
        data["kernel"] = kernel
    if data:
        c.execute("INSERT INTO inventory_changes VALUES (?,?,?)", (host, now, json.dumps(data)))
        c.execute("DELETE FROM inventory_changes WHERE host = ? AND rowid NOT IN (SELECT rowid FROM inventory_changes "
                  "WHERE host = ? ORDER BY ts DESC, rowid DESC LIMIT ?)", (host, host, CHANGES_KEPT))


def changes_of(host, since):
    """[(time, data)] of the inventory of a machine, newest first."""
    c = _conn()
    try:
        rows = c.execute("SELECT ts, data FROM inventory_changes WHERE lower(host) = lower(?) AND ts > ? ORDER BY ts DESC",
                         (host, since)).fetchall()
    finally:
        c.close()
    return [(ts, json.loads(d)) for ts, d in rows]


def save_inventory(host, pkg):
    """Stores an inventory sent by an agent and re-matches the host. `pkg` is the agent's `packages` object."""
    if not isinstance(pkg, dict) or not host:
        return False
    now = utcnow().isoformat(timespec="seconds") + "Z"
    c = _conn()
    try:
        row = c.execute("SELECT hash, kernel, items FROM inventory WHERE host = ?", (host,)).fetchone()
        if "items" not in pkg:                                      # hash only: the machine is unchanged
            if row and row[0] == pkg.get("hash"):
                with c:
                    c.execute("UPDATE inventory SET seen = ? WHERE host = ?", (now, host))
            return False
        items = _clean_items(pkg.get("items"))
        if not items:
            return False
        with c:
            if row:
                _note_change(c, host, now, row[1], str(pkg.get("kernel") or "")[:100], row[2], items)
            c.execute("INSERT OR REPLACE INTO inventory VALUES (?,?,?,?,?,?,?,?,?,?)",
                      (host, str(pkg.get("os_id") or "")[:40], str(pkg.get("os_version") or "")[:40], str(pkg.get("kernel") or "")[:100],
                       "deb" if pkg.get("kind") == "deb" else "rpm", str(pkg.get("hash") or "")[:64], len(items), now, now, json.dumps(items)))
    finally:
        c.close()
    rematch(host)
    return True


def rematch(host):
    """Recomputes the stored results of one host from its inventory and the current data."""
    c = _conn()
    try:
        row = c.execute("SELECT os_id, os_version, kernel, items FROM inventory WHERE host = ?", (host,)).fetchone()
    finally:
        c.close()
    if not row:
        return 0
    res = match(json.loads(row[3]), row[0], row[1], row[2])
    c = _conn()
    try:
        with c:
            c.execute("DELETE FROM host_vulns WHERE host = ?", (host,))
            c.executemany("INSERT INTO host_vulns VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                          [(host, f["cve"], f["advisory"], f["package"], f["installed"], f["fixed"], norm_severity(f["severity"]),
                            1 if f["kev"] else 0, 1 if f["ransomware"] else 0, f["epss"], f["summary"]) for f in res])
    finally:
        c.close()
    return len(res)


def rematch_all():
    c = _conn()
    try:
        hosts = [r[0] for r in c.execute("SELECT host FROM inventory")]
    finally:
        c.close()
    for h in hosts:
        try:
            rematch(h)
        except Exception:                                           # noqa: BLE001 - one broken inventory must not stop the rest
            pass
    return len(hosts)


def needed_ecosystems():
    """Ecosystem patterns of all hosts that sent an inventory."""
    c = _conn()
    try:
        rows = c.execute("SELECT DISTINCT os_id, os_version FROM inventory").fetchall()
    finally:
        c.close()
    return sorted({e[1] for e in (ecosystem_for(a, b) for a, b in rows) if e})


SCHEMA = "4"          # 2: severity from CVSS when the distribution gives none; 3: Debian read from the maintained file;
                      # 4: Red Hat's extended-support data


def age_hours(stamp):
    """Hours since a stored timestamp, or None when it is missing or unreadable."""
    import datetime
    try:
        t = datetime.datetime.strptime(stamp or "", "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None
    return (utcnow() - t).total_seconds() / 3600


def _parts(hours):
    """-> (daily, ubuntu): which of the two downloads is due. hours=0 is a refresh asked for by a person: it does not
    wait after a failure, and takes Ubuntu again when its data are at least a day old."""
    m = meta()
    need = needed_ecosystems()
    if not need:
        return False, False

    def older(stamp, limit):
        age = age_hours(m.get(stamp))
        return age is None or age > limit

    def changed(key, now):
        return sorted(now) != sorted(e for e in (m.get(key) or "").split(",") if e and _is_ubuntu(e) == (key == "ubuntu_ecosystems"))

    daily = (m.get("schema") != SCHEMA                             # data imported by an older version rate fewer entries
             or changed("ecosystems", [e for e in need if not _is_ubuntu(e)])      # a new kind of system appeared
             or older("updated", hours))
    ubu = [e for e in need if _is_ubuntu(e)]
    ubuntu = bool(ubu) and (changed("ubuntu_ecosystems", ubu)
                            or older("ubuntu_updated", max(UBUNTU_HOURS, hours) if hours else 24))
    if ubuntu and hours and not older("ubuntu_tried", UBUNTU_RETRY_HOURS):
        ubuntu = False
    return daily, ubuntu


def due(hours):
    """True when data are missing or old and there is at least one host to judge."""
    return any(_parts(hours))


def refresh_in_background(hours=24, urls=None):
    """Starts a refresh when one is due and none is running. Returns True when a thread was started."""
    if _status["running"]:
        return False
    daily, ubuntu = _parts(hours)
    if not (daily or ubuntu):
        return False

    def run():
        if refresh(needed_ecosystems(), urls, daily=daily, ubuntu=ubuntu):
            rematch_all()
    threading.Thread(target=run, daemon=True, name="vulndb-refresh").start()
    return True


def overview(allow=None):
    """Per host: counts by severity, how many are in KEV, how many have a fix; plus the data status.
    `allow(host)` limits it to the machines a user may see (None = all)."""
    c = _conn()
    try:
        hosts = []
        for h, osid, osv, kern, n, upd in c.execute("SELECT host, os_id, os_version, kernel, packages, updated FROM inventory "
                                                   "WHERE host NOT IN (SELECT host FROM gone_hosts) ORDER BY host"):
            if allow and not allow(h):
                continue
            sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
            kev = fixable = 0
            worst = {}          # one vulnerability of several packages counts once, as in the Security Center
            for cve, sv, k, fx in c.execute("SELECT cve, severity, kev, fixed IS NOT NULL FROM live_vulns WHERE host = ?", (h,)):
                old = worst.get(cve, ("unknown", 0, 0))
                worst[cve] = (min(sv if sv in sev else "unknown", old[0], key=list(sev).index), max(k or 0, old[1]), max(fx, old[2]))
            for sv, k, fx in worst.values():
                sev[sv] += 1
                kev += k
                fixable += fx
            hosts.append({"host": h, "os_id": osid, "os_version": osv, "kernel": kern, "packages": n, "inventory_updated": upd,
                          "supported": ecosystem_for(osid, osv) is not None, "severity": sev, "total": sum(sev.values()),
                          "kev": kev, "fixable": fixable})
        return {"hosts": hosts, "data": meta(), "refresh": status()}
    finally:
        c.close()


def host_findings(host, limit=2000):
    c = _conn()
    try:
        rows = c.execute("SELECT cve, advisory, package, installed, fixed, severity, kev, ransomware, epss, summary FROM live_vulns "
                         "WHERE host = ?", (host,)).fetchall()
    finally:
        c.close()
    keys = ("cve", "advisory", "package", "installed", "fixed", "severity", "kev", "ransomware", "epss", "summary")
    out = [dict(zip(keys, r)) for r in rows]
    for f in out:
        f["kev"], f["ransomware"] = bool(f["kev"]), bool(f["ransomware"])
    # KEV first, then severity, then the exploit probability: what to fix first
    out.sort(key=lambda f: (not f["kev"], -_SEV_RANK.get(f["severity"], 0), -(f["epss"] or 0), f["cve"]))
    return out[:limit]


# ── one CVE: everything known about it, for its page ─────────────
CVE_RE = re.compile(r'^CVE-\d{4}-\d{4,9}$')
ID_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:-]{2,80}$')
_fetch_fail = {}                      # id -> time of the last failed fetch: do not hammer the API from every click
MAX_DETAILS = 20000


def valid_id(x):
    return bool(ID_RE.match(x or ""))


def _fetch_details(ids, cve):
    """Long description from the OSV API (the advisories we hold first, then the CVE id); cached in cve_text.
    -> {details, refs, aliases, source} or None. Never raises."""
    import json as _json
    from . import config
    if not getattr(config, "VULN_FETCH_DETAILS", True):
        return None
    base = (getattr(config, "VULN_URLS", {}) or {}).get("osv_api") or OSV_API
    for vid in list(ids)[:4] + ([cve] if CVE_RE.match(cve or "") else []):
        if time.time() - _fetch_fail.get(vid, 0) < 3600 or not valid_id(vid):
            continue
        try:
            req = urllib.request.Request("%s/v1/vulns/%s" % (base.rstrip("/"), urllib.request.quote(vid)), headers={"User-Agent": USER_AGENT})
            d = _json.loads(urllib.request.urlopen(req, timeout=10).read(2_000_000))
        except Exception:                 # noqa: BLE001 - offline, 404, rate limit: all mean "not now"
            _fetch_fail[vid] = time.time()
            continue
        text = str(d.get("details") or d.get("summary") or "").strip()
        if not text:
            continue
        refs = [{"type": str(r.get("type") or ""), "url": str(r.get("url"))} for r in (d.get("references") or [])
                if isinstance(r, dict) and str(r.get("url") or "").startswith("https://")][:25]
        return {"details": text[:MAX_DETAILS], "refs": refs, "aliases": [str(a) for a in (d.get("aliases") or [])][:30], "source": vid}
    return None


def cve_detail(ident, fetch=True, allow=None):
    """-> dict for the CVE page. `ident` is a CVE id or an advisory id. With `allow(host)` only those machines are listed."""
    import json as _json
    c = _conn()
    try:
        like = "%%,%s,%%" % ident if CVE_RE.match(ident) else None
        advs = c.execute("SELECT id, summary, severity, published, cves FROM adv WHERE id = ?" + (" OR ',' || cves || ',' LIKE ?" if like else ""),
                         (ident, like) if like else (ident,)).fetchall()
        ids = [a[0] for a in advs]
        pkgs = []
        if ids:
            q = ",".join("?" * len(ids))
            pkgs = c.execute("SELECT eco, pkg, introduced, fixed, adv FROM adv_pkg WHERE adv IN (%s) ORDER BY eco, pkg LIMIT 400" % q, ids).fetchall()
        kev = c.execute("SELECT added, ransomware, name FROM kev WHERE cve = ?", (ident,)).fetchone()
        epss = c.execute("SELECT score, pct FROM epss WHERE cve = ?", (ident,)).fetchone()
        hosts = c.execute("SELECT host, package, installed, fixed, severity, advisory FROM live_vulns WHERE cve = ? ORDER BY host", (ident,)).fetchall()
        row = c.execute("SELECT details, refs, aliases, source, fetched FROM cve_text WHERE id = ?", (ident,)).fetchone()
        text = {"details": row[0], "refs": _json.loads(row[1] or "[]"), "aliases": _json.loads(row[2] or "[]"), "source": row[3], "fetched": row[4]} if row else None
    finally:
        c.close()
    if text is None and fetch:
        got = _fetch_details(ids, ident)
        if got:
            c = _conn()
            try:
                with c:
                    c.execute("INSERT OR REPLACE INTO cve_text (id, details, refs, aliases, source, fetched) VALUES (?,?,?,?,?,?)",
                              (ident, got["details"], _json.dumps(got["refs"]), _json.dumps(got["aliases"]), got["source"], time.strftime("%Y-%m-%d")))
            finally:
                c.close()
            text = dict(got, fetched=time.strftime("%Y-%m-%d"))
    hosts = [h for h in hosts if not allow or allow(h[0])]
    _norm = {"important": "high", "moderate": "medium", "negligible": "low"}
    sevs = [_norm.get(str(a[2]).lower(), str(a[2]).lower()) for a in advs if a[2]]
    sevs = [s for s in sevs if s in _SEV_RANK]
    best = max(sevs, key=lambda s: _SEV_RANK.get(s, 0)) if sevs else ""
    return {
        "id": ident, "is_cve": bool(CVE_RE.match(ident)), "severity": best or (hosts[0][4] if hosts else "unknown"),
        "summary": next((a[1] for a in advs if a[1]), ""), "text": text, "known": bool(advs or kev or epss or hosts),
        "advisories": [{"id": a[0], "summary": a[1], "severity": _norm.get(str(a[2]).lower(), a[2]), "published": a[3]} for a in advs[:30]],
        "packages": [{"eco": p[0], "pkg": p[1], "introduced": p[2], "fixed": p[3], "advisory": p[4]} for p in pkgs],
        "kev": {"added": kev[0], "ransomware": bool(kev[1]), "name": kev[2]} if kev else None,
        "epss": {"score": epss[0], "pct": epss[1]} if epss else None,
        "hosts": [{"host": h[0], "package": h[1], "installed": h[2], "fixed": h[3], "severity": h[4], "advisory": h[5]} for h in hosts],
    }


def cve_list(limit=2000, allow=None):
    """Every CVE that affects at least one machine here, with how many machines: the view 'by CVE'.
    With `allow(host)` only the machines a user may see are counted (and a CVE none of them has is left out)."""
    if allow:
        return _cve_list_scoped(limit, allow)
    c = _conn()
    try:
        rows = c.execute("SELECT cve, COUNT(DISTINCT host), MAX(kev), MAX(ransomware), MAX(epss), "
                         "MAX(CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END), "
                         "COUNT(DISTINCT package), MAX(CASE WHEN fixed != '' AND fixed IS NOT NULL THEN 1 ELSE 0 END), MAX(summary) "
                         "FROM live_vulns GROUP BY cve").fetchall()
    finally:
        c.close()
    names = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "unknown"}
    out = [{"cve": r[0], "hosts": r[1], "kev": bool(r[2]), "ransomware": bool(r[3]), "epss": r[4], "severity": names[r[5]], "packages": r[6], "fixable": bool(r[7]), "summary": r[8] or ""} for r in rows]
    out.sort(key=lambda f: (not f["kev"], -_SEV_RANK.get(f["severity"], 0), -(f["epss"] or 0), -f["hosts"], f["cve"]))
    return out[:limit]


def _cve_list_scoped(limit, allow):
    c = _conn()
    try:
        rows = c.execute("SELECT host, cve, package, fixed, severity, kev, ransomware, epss, summary FROM live_vulns").fetchall()
    finally:
        c.close()
    agg = {}
    for host, cve, pkg, fixed, sev, kev, ransom, epss, summary in rows:
        if not allow(host):
            continue
        a = agg.setdefault(cve, {"hosts": set(), "pkgs": set(), "kev": 0, "ransom": 0, "epss": None, "rank": 0, "fixable": False, "summary": ""})
        a["hosts"].add(host); a["pkgs"].add(pkg); a["kev"] |= int(bool(kev)); a["ransom"] |= int(bool(ransom))
        if epss is not None:
            a["epss"] = max(a["epss"] or 0, epss)
        a["rank"] = max(a["rank"], {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(sev, 0))
        a["fixable"] = a["fixable"] or bool(fixed)
        a["summary"] = a["summary"] or (summary or "")
    names = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "unknown"}
    out = [{"cve": k, "hosts": len(v["hosts"]), "kev": bool(v["kev"]), "ransomware": bool(v["ransom"]), "epss": v["epss"], "severity": names[v["rank"]],
            "packages": len(v["pkgs"]), "fixable": v["fixable"], "summary": v["summary"]} for k, v in agg.items()]
    out.sort(key=lambda f: (not f["kev"], -_SEV_RANK.get(f["severity"], 0), -(f["epss"] or 0), -f["hosts"], f["cve"]))
    return out[:limit]


if __name__ == "__main__":                                          # the Ubuntu import child: url, database, ecosystems
    try:
        os.nice(19)
        print("%d %d" % ubuntu_import(sys.argv[1], sys.argv[2], sys.argv[3:]))
    except Exception as e:                                          # noqa: BLE001 - one line for the parent
        print("%s: %s" % (type(e).__name__, str(e)[:200]), file=sys.stderr)
        sys.exit(1)
