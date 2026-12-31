"""Logins of root over SSH as the agents read them from sshd's records (agent 2026.12.126+), also of commands without a
terminal, which the root audit did not know about.

All are recorded: one row a day in the root audit for a machine, address and key, with the number of logins. Only an
unknown one is a finding. Known is a pair of address and key (or address and method, for a login without a key) that
  - stands in `deployment_logins` or `root_known_external`,
  - some machine reported during its first ROOT_LOGIN_LEARN_DAYS days, whenever its agent was upgraded,
  - or whose finding a person ignored.
A key already stolen in those first days is learned too, so the window of the root audit lists what was learned and a person
can reject a pair: its next login is a finding, learning or not.
A new pair is one finding however many machines report it."""
import ipaddress
import re
import time
from datetime import datetime, timezone

from . import config, quiet_events, root_audit
from .state_base import _get_conn, db_lock, logger, note_write_error

MOST = 200                  # the agent sends no more in one report
FINDINGS = 5                # single findings of one report; the others share one
PREFIX = "ROOT_LOGIN|"
_started = set()            # machines whose first report is written down
_WORD = re.compile(r"[A-Za-z0-9/._-]{1,40}")
_KEY = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")


def _clean(report, now):
    """What a machine sends may be anything: only complete entries, times not in the future nor older than the audit."""
    out = {}
    for z in (report.get("logins") if isinstance(report, dict) and isinstance(report.get("logins"), list) else [])[:MOST]:
        try:
            ip = ipaddress.ip_address(str(z["ip"]))
            ip = str(getattr(ip, "ipv4_mapped", None) or ip)
            key, auth, count = str(z.get("key_fp") or ""), str(z["auth"]), min(int(z["count"]), 10 ** 6)
            last = min(float(z["last"]), now)
            first = min(float(z["first"]), last)
        except (KeyError, TypeError, ValueError, OverflowError, AttributeError):
            continue
        if count < 1 or not first > now - 30 * 86400 or not _WORD.fullmatch(auth) or (key and not _KEY.fullmatch(key)):
            continue
        out[(ip, key or auth)] = {
            "ip": ip, "who": key or auth, "auth": auth, "key_fp": key, "count": count, "first": first, "last": last,
            "key_type": str(z.get("key_type") or "")[:40], "key_owner": str(z.get("key_owner") or "")[:200],
            "key_account": str(z.get("key_account") or "")[:64]}
    return list(out.values())


def _iso(at):
    return datetime.fromtimestamp(at, timezone.utc).isoformat()


def _record(conn, host, z):
    """One row a day, so hundreds of logins of an automation do not fill the audit."""
    first, last = _iso(z["first"]), _iso(z["last"])
    row = conn.execute("SELECT id FROM root_audit WHERE server=? AND is_active=0 AND origin='journal' AND ip=? AND "
                       "COALESCE(key_fp, auth_method)=? AND substr(connected_at, 1, 10)=?",
                       (host, z["ip"], z["who"], last[:10])).fetchone()
    if row:
        conn.execute("UPDATE root_audit SET logins=logins+?, disconnected_at=MAX(disconnected_at, ?), last_seen=?, "
                     "key_owner=COALESCE(?, key_owner), key_account=COALESCE(?, key_account) WHERE id=?",
                     (z["count"], last, last, z["key_owner"] or None, z["key_account"] or None, row[0]))
        return
    if first[:10] != last[:10]:                     # over midnight: counted to the day of the last one
        first = last[:10] + "T00:00:00+00:00"
    conn.execute("INSERT INTO root_audit (server, ip, connected_at, disconnected_at, is_active, last_seen, origin, "
                 "auth_method, key_type, key_fp, key_owner, key_account, logins) VALUES (?,?,?,?,0,?,'journal',?,?,?,?,?,?)",
                 (host, z["ip"], first, last, last, z["auth"], z["key_type"] or None, z["key_fp"] or None,
                  z["key_owner"] or None, z["key_account"] or None, z["count"]))


def _configured(z):
    if (quiet_events._address(z["ip"]), z["key_fp"]) in quiet_events.deployment_logins(config.DEPLOYMENT_LOGINS):
        return True
    return root_audit.match_known_external(z) is not None


def save(host, report, quiet=False, now=None):
    """Record the logins of one report; returns the unknown ones a finding was made of. quiet: the machine is in
    maintenance, an unknown one is told when it comes again."""
    now = time.time() if now is None else now
    if not isinstance(report, dict):
        return []                                   # an older agent
    logins, unknown = _clean(report, now), []
    if not logins and host in _started:
        return []
    try:
        with db_lock:
            conn = _get_conn()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute("SELECT since FROM root_login_hosts WHERE host=?", (host,)).fetchone()
                if row is None:
                    # also without any login: a machine where root logs in once a month must not learn that one
                    conn.execute("INSERT INTO root_login_hosts (host, since) VALUES (?, ?)", (host, now))
                learning = now - (row[0] if row else now) < config.ROOT_LOGIN_LEARN_DAYS * 86400
                for z in logins:
                    _record(conn, host, z)
                    known = conn.execute("SELECT rejected FROM root_login_known WHERE ip=? AND who=?", (z["ip"], z["who"])).fetchone()
                    if _configured(z) or known and not known[0]:
                        continue
                    if learning and not known:
                        conn.execute("INSERT INTO root_login_known (ip, who, host, since) VALUES (?, ?, ?, ?)",
                                     (z["ip"], z["who"], host, now))
                        continue
                    z["hosts"] = [r[0] for r in conn.execute(
                        "SELECT server FROM root_audit WHERE origin='journal' AND ip=? AND COALESCE(key_fp, auth_method)=? "
                        "GROUP BY server ORDER BY MIN(id) LIMIT 10", (z["ip"], z["who"]))]
                    unknown.append(z)
                conn.commit()
                _started.add(host)
            finally:
                conn.close()
    except Exception as e:                          # noqa: BLE001 - the rest of the report counts
        logger.error(f"root logins of {host}: {e}")
        note_write_error(e)
        return []
    if quiet:
        return []
    for z in unknown[:FINDINGS]:
        _finding(PREFIX + z["ip"] + "|" + z["who"], z["hosts"][0], {k: z[k] for k in (
            "ip", "auth", "key_fp", "key_owner", "key_account", "hosts")})
    if len(unknown) > FINDINGS:
        _finding(PREFIX + "more|" + host, host, {"hosts": [host], "more": True})
    return unknown


def learned():
    """What the first days taught: [{ip, who, host, since, rejected, last, logins, owner, hosts}], the newest first."""
    conn = _get_conn()
    try:
        rows = conn.execute(
            "SELECT k.ip, k.who, k.host, k.since, k.rejected, MAX(a.last_seen), SUM(a.logins), MAX(a.key_owner), "
            "GROUP_CONCAT(DISTINCT a.server) FROM root_login_known k LEFT JOIN root_audit a ON a.origin='journal' AND a.ip=k.ip "
            "AND COALESCE(a.key_fp, a.auth_method)=k.who GROUP BY k.ip, k.who ORDER BY k.since DESC").fetchall()
    finally:
        conn.close()
    return [{"ip": r[0], "who": r[1], "host": r[2], "since": _iso(r[3]), "rejected": bool(r[4]), "last": r[5], "logins": r[6] or 0,
             "owner": r[7] or "", "hosts": sorted((r[8] or r[2] or "").split(","))} for r in rows]


def reject(ip, who, rejected=True):
    """A learned pair is not ours (or is, after all). False when there is no such pair."""
    with db_lock:
        conn = _get_conn()
        try:
            return conn.execute("UPDATE root_login_known SET rejected=? WHERE ip=? AND who=?", (int(rejected), ip, who)).rowcount > 0
        finally:
            conn.close()


def _finding(key, host, params):
    from . import finding_text
    from .state_issues import save_problem
    save_problem(key, {"status": "active", "channel_type": "root", "plugin_name": "root_login", "host": host,
                       "severity": "high", "last_line": finding_text.unknown_root_login(params, "cs"),
                       "details": {"code": "root_login_unknown", "params": params}})
