"""Autonomous response — Sentinel intervenes by itself and announces every
intervention in the "autonomy" notification category.

Enabled in config.yaml:

    autonomy:
      enabled: true            # without it nothing runs autonomously and the
                               # "Autonomy" menu is not shown
      updates:
        enabled: true          # security update findings ->
                               # update of all packages (no reboot)
        exclude_hosts: []      # patterns of hosts that are not updated
        cooldown_hours: 6      # one host at most once per this period
        max_hosts_per_run: 10
        batch_delay_s: 120     # collect findings before running the batch

Updates run over SSH (user/key from ssh_execution) by calling
`/usr/local/sbin/sentinel-update` (deploy/sentinel-update), for which the
sentinel user has sudo on the host — nothing else. The result of the whole
batch goes out as one message for all servers. The batch in progress is kept in
the database: an update may restart Sentinel itself, and the next start reports
what was finished, what was interrupted (result unknown) and what never started.
"""
import fnmatch
import json
import logging
import re
import threading
import time
from datetime import datetime, timezone

from . import config, safety, utils

logger = logging.getLogger("sentinel.autonomy")

UPDATE_CMD = safety.UPDATE_CMD
_SUMMARY_RE = re.compile(r"SENTINEL_UPDATE status=(\S+) upgraded=(\d+) reboot=(\S+) pm=(\S+)")

_queue: set = set()
_queue_lock = threading.Lock()
_batch_timer = None
_running = threading.Lock()
_STATE_KEY = "autonomy.batch"          # kv_settings: the batch in progress


# ── config ──────────────────────────────────────────────────────────────────

def is_enabled() -> bool:
    return bool(getattr(config, "AUTONOMY_ENABLED", False))


def _updates_cfg() -> dict:
    return getattr(config, "AUTONOMY_UPDATES", {}) or {}


def updates_enabled() -> bool:
    return is_enabled() and bool(_updates_cfg().get("enabled", False))


# ── log ─────────────────────────────────────────────────────────────────────

def _conn():
    from .state_base import _get_conn
    return _get_conn()


def write_log(kind: str, host: str, action: str, success, detail: str = "", trigger: str = ""):
    try:
        c = _conn()
        try:
            c.execute("INSERT INTO autonomy_log (ts, kind, host, action, success, detail, trigger_key) "
                      "VALUES (?,?,?,?,?,?,?)",
                      (datetime.now(timezone.utc).isoformat(), kind, host, action,
                       None if success is None else int(bool(success)), (detail or "")[-4000:], trigger or ""))
            c.commit()
        finally:
            c.close()
    except Exception as e:
        logger.error(f"autonomy log: {e}")
    from . import audit
    audit.record("finding", "autonomy_" + str(kind), host, f"{'ok' if success else 'unknown' if success is None else 'failed'}: {action}",
                 actor="System", role="", ip="")


def history(limit: int = 200) -> list:
    try:
        c = _conn()
        try:
            rows = c.execute("SELECT ts, kind, host, action, success, detail, trigger_key "
                             "FROM autonomy_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        finally:
            c.close()
    except Exception:
        return []
    return [{"ts": r[0], "kind": r[1], "host": r[2], "action": r[3],
             "success": None if r[4] is None else bool(r[4]),
             "detail": r[5], "trigger": r[6]} for r in rows]


def _last_attempt(host: str, kind: str) -> float:
    """Time of the last try (successful or not): a failed update must not be retried at once.
    A try interrupted by a restart of Sentinel (unknown result) does not count."""
    try:
        c = _conn()
        try:
            r = c.execute("SELECT ts FROM autonomy_log WHERE host=? AND kind=? AND success IS NOT NULL "
                          "ORDER BY id DESC LIMIT 1", (host, kind)).fetchone()
        finally:
            c.close()
        return datetime.fromisoformat(r[0]).timestamp() if r else 0.0
    except Exception:
        return 0.0


def host_offline(host: str) -> bool:
    """The agent of the machine has not reported within its heartbeat timeout (a machine that is switched on only
    now and then). Unknown machines count as reachable: the SSH attempt decides."""
    try:
        from . import state
        c = state._get_conn()
        try:
            r = c.execute("SELECT last_seen, heartbeat_timeout FROM agents WHERE hostname=?", (host,)).fetchone()
        finally:
            c.close()
        if not r or not r[0]:
            return False
        seen = datetime.fromisoformat(str(r[0]).replace("Z", "+00:00"))
        if seen.tzinfo is None:
            seen = seen.replace(tzinfo=timezone.utc)
        limit = float(r[1] or getattr(config, "AGENT_HEARTBEAT_TIMEOUT", 180) or 180)
        return (datetime.now(timezone.utc) - seen).total_seconds() > limit
    except Exception:
        return False


_UNREACHABLE = ("No route to host", "Connection timed out", "Connection refused", "Network is unreachable",
                "Could not resolve hostname", "Connection reset", "Operation timed out")


def unreachable(out: str) -> bool:
    return any(x in (out or "") for x in _UNREACHABLE)


def readable_reason(out: str, status: str = "") -> str:
    """One readable line instead of the raw STDERR of ssh."""
    o = out or ""
    if unreachable(o):
        return "stroj není dosažitelný (vypnutý nebo mimo síť)"
    if "Permission denied" in o:
        return "SSH přihlášení bylo odmítnuto (klíč účtu sentinel)"
    if "timed out" in o.lower() or status == "exception":
        return "příkaz neskončil včas nebo selhal"
    last = [l for l in o.strip().splitlines() if l.strip()][-1:] or [""]
    return last[0].replace("STDERR:", "").strip()[:120] or (status or "neznámá chyba")


def _last_success(host: str, kind: str) -> float:
    try:
        c = _conn()
        try:
            r = c.execute("SELECT ts FROM autonomy_log WHERE host=? AND kind=? AND success=1 "
                          "ORDER BY id DESC LIMIT 1", (host, kind)).fetchone()
        finally:
            c.close()
        return datetime.fromisoformat(r[0]).timestamp() if r else 0.0
    except Exception:
        return 0.0


# ── updates ─────────────────────────────────────────────────────────────────

def is_update_finding(key: str, plugin: str) -> bool:
    return (key or "").startswith("SEC_UPDATE|") or \
        (plugin or "").lower() == "agent_security_vulnerability_scan"


def _excluded(host: str) -> bool:
    """exclude_hosts, by the full or the short name (db1 also means db1.example.org)."""
    name = host.lower()
    return any(fnmatch.fnmatch(n, str(v).lower()) for n in {name, name.split(".")[0]}
               for v in _updates_cfg().get("exclude_hosts") or [])


def schedule_update(host: str, trigger: str = "") -> bool:
    """Adds a host to the batch. Returns True if it was added."""
    global _batch_timer
    if not updates_enabled() or not host:
        return False
    if _excluded(host):
        logger.info(f"autonomy: {host} is excluded from updates")
        return False
    cooldown = float(_updates_cfg().get("cooldown_hours", 6)) * 3600
    if time.time() - _last_success(host, "update") < cooldown:
        return False
    with _queue_lock:
        _queue.add((host, trigger))
        if _batch_timer is None:
            _batch_timer = threading.Timer(float(_updates_cfg().get("batch_delay_s", 120)), run_batch)
            _batch_timer.daemon = True
            _batch_timer.start()
    return True


def schedule_from_active() -> int:
    """After startup: active update findings (created before autonomy was
    enabled) are added to the batch. Returns the number of hosts."""
    if not updates_enabled():
        return 0
    try:
        c = _conn()
        try:
            rows = c.execute("SELECT key, host, details FROM problems WHERE status='active' AND "
                             "(key LIKE 'SEC_UPDATE|%' OR key LIKE 'AGENT|%|agent_security_vulnerability_scan')"
                             ).fetchall()
        finally:
            c.close()
    except Exception as e:
        logger.error(f"autonomy: loading active findings: {e}")
        return 0
    n = 0
    for key, host, _ in rows:
        host = host or (key.split("|")[1] if key.count("|") >= 1 else "")
        n += 1 if schedule_update(host, trigger=key) else 0
    return n


def _parse_summary(out: str) -> dict:
    m = None
    for m in _SUMMARY_RE.finditer(out or ""):
        pass
    if not m:
        return {"status": "unknown", "upgraded": 0, "reboot": False, "pm": "?"}
    return {"status": m.group(1), "upgraded": int(m.group(2)),
            "reboot": m.group(3) == "yes", "pm": m.group(4)}


def update_host(host: str) -> dict:
    from . import actions
    ok, out = actions.run_ssh_command_real(host, UPDATE_CMD, timeout=1800, internal=True, node=host)
    r = _parse_summary(out)
    r["ok"] = bool(ok) and r["status"] == "ok"
    r["host"] = host
    r["out"] = out or ""
    return r


def _save_batch(pending: list, results: list, current=None) -> None:
    """One small row, written twice per host. Empty arguments clear it."""
    from . import state
    keep = ("host", "ok", "status", "upgraded", "reboot")
    data = {"pending": pending, "current": current,
            "results": [{**{k: r.get(k) for k in keep}, "out": (r.get("out") or "")[-500:]} for r in results]}
    state.set_setting(_STATE_KEY, json.dumps(data) if pending or results or current else "")


def recover_batch() -> None:
    """After startup: a batch cut short by a restart is reported as it is — the host that was being
    updated has an unknown result — and the hosts not started yet go back to the queue."""
    from . import state
    raw = state.get_setting(_STATE_KEY)
    if not raw:
        return
    _save_batch([], [])          # first: a problem below must not repeat the report at every start
    data = json.loads(raw)
    results, pending = data["results"], data["pending"]
    if data["current"]:
        host, trig, started = data["current"]
        write_log("update", host, UPDATE_CMD, None,
                  f"status=interrupted started={started}\nSentinel restarted during the update, the result is unknown.",
                  trig)
        results.append({"host": host, "ok": False, "status": "interrupted"})
    _announce_batch(results, not_started=[h for h, _ in pending])
    for host, trig in pending:
        schedule_update(host, trigger=trig)


def run_batch() -> list:
    """Updates the queued hosts one by one and sends ONE summary message."""
    global _batch_timer
    with _queue_lock:
        items = sorted(_queue)
        _queue.clear()
        _batch_timer = None
    if not items or not updates_enabled():
        return []
    from . import state
    results = []
    deferred = []
    with _running:
        hosts = {}
        for h, t in items:
            hosts.setdefault(h, t)
        cap = int(_updates_cfg().get("max_hosts_per_run", 10))
        cooldown = float(_updates_cfg().get("cooldown_hours", 6)) * 3600
        order = list(hosts.items())
        _save_batch(order, results)
        for i, (host, trig) in enumerate(order):
            if state.shutdown_event.is_set():
                return results          # the rest stays stored for recover_batch()
            if not updates_enabled():   # switched off meanwhile: nothing more is started
                logger.info("autonomy: updates were switched off, the rest of the batch is dropped")
                break
            if _excluded(host):
                continue
            # The interval is checked right before running too: the host may have been
            # queued twice (two findings) or updated by the previous batch.
            if time.time() - _last_success(host, "update") < cooldown:
                continue
            # A machine that is off is not tried at all (no message), and a failed try waits
            # `failure_cooldown_hours` (default 12) before the next one.
            if host_offline(host):
                continue
            if time.time() - _last_attempt(host, "update") < float(_updates_cfg().get("failure_cooldown_hours", 12)) * 3600:
                continue
            if len([r for r in results]) >= cap:
                deferred = order[i:]
                break
            _save_batch(order[i + 1:], results, [host, trig, datetime.now(timezone.utc).isoformat()])
            try:
                r = update_host(host)
            except Exception as e:
                r = {"ok": False, "host": host, "status": "exception", "upgraded": 0,
                     "reboot": False, "out": str(e)}
            # A stop of the service kills the ssh client too: that is not a failure of the update. Without
            # a summary line from the host, give the signal handler a moment to announce the shutdown.
            if not r["ok"] and state.shutdown_event.wait(2 if r["status"] == "unknown" else 0):
                return results
            write_log("update", host, UPDATE_CMD, r["ok"],
                  f"status={r['status']} upgraded={r['upgraded']} reboot={r['reboot']}\n{r['out'][-3000:]}",
                  trig)
            if not r["ok"] and unreachable(r.get("out")):
                _save_batch(order[i + 1:], results)
                continue            # went off while we tried: logged, but no message about a machine that is simply off
            results.append(r)
            _save_batch(order[i + 1:], results)
    _announce_batch(results, deferred=[h for h, _trig in deferred])
    _save_batch([], [])
    # Deferred hosts (over the batch cap) go into the next batch — they used to be lost.
    for host, trig in deferred:
        schedule_update(host, trigger=trig)
    return results


def _announce_batch(results: list, deferred: list = (), not_started: list = ()) -> None:
    if not results:
        return
    ok = [r for r in results if r["ok"]]
    unknown = [r for r in results if r.get("status") == "interrupted"]
    failed = [r for r in results if not r["ok"] and r not in unknown]
    restart = [r["host"] for r in results if r.get("reboot")]
    lines = []
    for r in ok:
        lines.append(f"✓ {r['host']}: {r['upgraded']} balíčků" + (" · chce restart" if r.get("reboot") else ""))
    for r in failed:
        lines.append(f"✗ {r['host']}: {readable_reason(r.get('out'), r.get('status'))}")
    for r in unknown:
        lines.append(f"? {r['host']}: přerušeno restartem Sentinelu, výsledek neznámý")
    if not_started:
        lines.append(f"Nezahájeno: {', '.join(not_started)}")
    if restart:
        lines.append(f"Restart (neprovádí se automaticky): {', '.join(restart)}")
    if deferred:
        lines.append(f"Odloženo do další dávky: {utils.first_names(deferred)}")
    instance = getattr(config, "INSTANCE_NAME", "Sentinel")
    from . import notifier
    notifier.notify(f"autonomy_update_{int(time.time())}", "autonomy",
                    notifier.several_hosts([r["host"] for r in results] + list(not_started or []) + list(deferred or [])), "\n".join(lines),
                    severity="high" if failed or unknown else "medium",
                    title=f"🤖 [{instance}] Autonomie: aktualizace {len(ok)}/{len(results)} serverů")


def announce_action(host: str, action: str, success: bool, detail: str = "", trigger: str = "") -> None:
    """Another autonomous intervention (e.g. a service restart) — log entry + notification."""
    write_log("remediation", host, action, success, detail, trigger)
    instance = getattr(config, "INSTANCE_NAME", "Sentinel")
    from . import notifier
    notifier.notify(f"autonomy_rem_{trigger or host}_{int(time.time())}", "autonomy", host,
                    f"{'✓' if success else '✗'} {action}" + (f" — {detail[:200]}" if detail and not success else ""),
                    severity="medium" if success else "high",
                    title=f"🤖 [{instance}] Autonomie: {host}")
