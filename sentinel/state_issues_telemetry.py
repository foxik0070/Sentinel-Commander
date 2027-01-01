"""Telemetry buffer, anomaly detection, pruning, health snapshots, DB vacuum.

Part of the state_issues split; everything is re-exported from sentinel.state_issues."""
import math
import re
import threading
import time
from datetime import datetime, timezone, timedelta
from . import config, pulse
from .state_base import logger, db_lock, _get_conn, shutdown_event, like_text
from .state_issues_problems import (
    save_problem,
)


# ── Telemetry batch buffer (127) ────────────────────────────────────────────
_telemetry_buffer: list = []          # [(ts, category, metric, value), ...]

_telemetry_buffer_lock = threading.Lock()

# Written once in this many seconds. The points of 30 machines lie on hundreds of pages of the index, one page for each
# machine and metric: each write of one report rewrote 40 of them, together two thirds of all that went to the disk.
# A crash loses at most these minutes of telemetry; findings and limits do not wait here.
_TELEMETRY_FLUSH_INTERVAL = 300

_hw_buffer: list = []                 # [(host, {metric: value}, day), ...] for the daily summary of the hardware (hw_trend)

_to_check: list = []                  # points of save_telemetry the alert rules have not seen yet

_telemetry_since = 0.0                # when the oldest waiting point came (monotonic)

# One report at a time reads its metric history. Not db_lock (no writer waits for it), but not parallel either:
# sqlite3 hands over the GIL on every row, so parallel row reads spend several times the CPU fighting for it.
_history_lock = threading.Lock()


# Own load of the agent (cycle time, CPU, memory, threads): it fluctuates by nature; the agent reports a slowdown itself.
# proxy_: counters of Sentinel Proxy, which reports a queue or a loss itself.
SELF_METRIC_PREFIXES = ("agent_cycle_sec", "agent_check_sec:", "agent_cpu_pct", "agent_rss_mb", "agent_threads", "proxy_")

def _telemetry_flush_loop():
    """Background thread: the alert rules see new points within seconds, the disk gets them once in N seconds."""
    while not shutdown_event.wait(5):
        pulse.tick("telemetry writer", 900)
        with _telemetry_buffer_lock:
            fresh = _to_check[:]
            _to_check.clear()
        _check_alert_rules(fresh)
        write_telemetry(_TELEMETRY_FLUSH_INTERVAL)

def write_telemetry(older_than=60):
    """Write the waiting points when the oldest is older than this. A window that shows the newest values calls it first."""
    if _telemetry_buffer and time.monotonic() - _telemetry_since >= older_than:
        _flush_telemetry_buffer()

def _wait_for_write(rows, hw=None):
    global _telemetry_since
    with _telemetry_buffer_lock:
        if not _telemetry_buffer:
            _telemetry_since = time.monotonic()
        _telemetry_buffer.extend(rows)
        if hw:
            _hw_buffer.append(hw)

def _flush_telemetry_buffer():
    with _telemetry_buffer_lock:
        if not _telemetry_buffer:
            return
        rows, hw = _telemetry_buffer[:], _hw_buffer[:]
        _telemetry_buffer.clear()
        _hw_buffer.clear()
    rows.sort(key=lambda r: (str(r[1]), str(r[2]), r[0]))       # neighbours in the index one after another
    with db_lock:
        conn = None
        try:
            conn = _get_conn()
            conn.execute("BEGIN IMMEDIATE")          # one commit, not one per row
            conn.executemany(
                "INSERT INTO telemetry (timestamp, category, metric, value) VALUES (?,?,?,?)", rows
            )
            try:
                from . import metrics_daily
                metrics_daily.record(conn, rows)
            except Exception as _md:
                logger.debug(f"metric_daily: {_md}")
            if hw:
                from . import hw_trend
                for host, metrics, day in hw:
                    hw_trend.record(conn, host, metrics, day)
            conn.commit()
            conn.close()
        except Exception as e:
            if conn is not None:
                conn.close()                         # rolls back and frees the write lock before the error is stored
            logger.error(f"_flush_telemetry_buffer: {e}")
            # Put rows back on failure
            with _telemetry_buffer_lock:
                _telemetry_buffer[:0] = rows
                _hw_buffer[:0] = hw

_ANOMALY_MIN_SAMPLES = 30   # we need at least 30 samples for a reliable σ

_ANOMALY_SIGMA = 3.0        # threshold: >3σ from the mean = anomaly

def _in_normal_range(metric: str, val, ranges) -> bool:
    """Is the value within the metric's absolute normal range (config
    TELEMETRY_NORMAL_RANGES)? Then it is not an anomaly, whatever the statistics say."""
    import fnmatch
    for r in ranges or []:
        try:
            if fnmatch.fnmatch(metric.lower(), str(r.get("metric", "")).lower()) \
                    and float(r.get("min", float("-inf"))) <= float(val) <= float(r.get("max", float("inf"))):
                return True
        except (TypeError, ValueError):
            continue
    return False

_anomaly_cooldown: dict = {}  # key → timestamp of the last alert (throttle 1h)

def _check_alert_rules(rows):
    """Telemetry alerting rules (fixed thresholds from config). Call without db_lock."""
    _telem_rules = getattr(config, 'TELEMETRY_ALERTS', [])
    if _telem_rules and rows:
        import fnmatch as _fnm
        for (_, cat, metric, val) in rows:
            for rule in _telem_rules:
                if not isinstance(rule, dict): continue
                if not _fnm.fnmatch(metric, rule.get('metric', '*')): continue
                triggered = False
                if 'above' in rule and val > float(rule['above']): triggered = True
                if 'below' in rule and val < float(rule['below']): triggered = True
                if not triggered: continue
                cooldown_key = f"TALERT|{metric}"
                import time as _time2
                if _time2.time() - _anomaly_cooldown.get(cooldown_key, 0) < 3600: continue
                _anomaly_cooldown[cooldown_key] = _time2.time()
                ch = rule.get('channel', 'infra')
                direction = 'above' if 'above' in rule else 'below'
                threshold = rule.get('above', rule.get('below'))
                msg = f"Telemetry threshold [{direction} {threshold}]: {metric} = {val:.2f}"
                try:
                    save_problem(f"TALERT|{cat}|{metric}", {
                        "status": "active", "channel_type": ch, "host": cat,
                        "last_line": msg, "plugin_name": "telemetry_alert",
                        "last_seen": datetime.now(timezone.utc).isoformat(), "missing_count": 0,
                    })
                except Exception as _e: logger.error(f"telemetry_alert: {_e}")
                break  # One rule per metric per iteration


def save_telemetry_snapshot(category, data_dict, hardware=False):
    """The points wait for the next write; anomalies and alert rules are judged now. hardware: a report of an agent, its
    wear metrics count into the daily summary too."""
    anomalies = []
    conn = None
    data_to_insert = []
    try:
        ts = datetime.now(timezone.utc).isoformat()
        for key, value in data_dict.items():
            try:
                val_float = float(value)
                if not math.isfinite(val_float):
                    continue
                data_to_insert.append((ts, category, key, val_float))
            except (ValueError, TypeError):
                continue
        _wait_for_write(data_to_insert, (category, data_dict, ts[:10]) if hardware and data_to_insert else None)

        with _history_lock:
            if data_to_insert:
                conn = _get_conn()
                # Anomaly detection — baseline from the history of the same day class
                # (397: Mon-Fri vs weekend separately — weekend traffic has a different profile,
                # otherwise Saturday morning is compared against Friday values)
                import time as _time
                now_ts = _time.time()
                _is_weekend = datetime.now().weekday() >= 5
                _dow_filter = ("AND strftime('%w', timestamp) IN ('0','6')" if _is_weekend
                               else "AND strftime('%w', timestamp) NOT IN ('0','6')")
                import fnmatch as _fnm_a
                _ignore = getattr(config, 'TELEMETRY_ANOMALY_IGNORE', []) or []
                _normal = getattr(config, 'TELEMETRY_NORMAL_RANGES', []) or []
                from . import hw_trend as _hw
                for (_, cat, metric, val) in data_to_insert:
                    if any(_fnm_a.fnmatch(metric, pat) for pat in _ignore):
                        continue
                    # Wear metrics (483) are evaluated by the trend, not by sigma
                    # anomalies — sector counters and disk fill level are not noise.
                    if _hw.is_trend_metric(metric):
                        continue
                    # Agent cycle duration: fluctuates periodically (dnf/apt cache refresh),
                    # a slowdown is reported by the agent itself (agent_cycle_monitor).
                    if metric.startswith(SELF_METRIC_PREFIXES):
                        continue
                    if _in_normal_range(metric, val, _normal):
                        continue
                    cooldown_key = f"{cat}|{metric}"
                    if now_ts - _anomaly_cooldown.get(cooldown_key, 0) < 3600:
                        continue
                    rows = conn.execute(
                        f"SELECT value FROM telemetry WHERE category=? AND metric=? "
                        f"AND timestamp >= date('now','-7 days') AND julianday(timestamp) > julianday('now','-7 days') {_dow_filter} "
                        f"ORDER BY timestamp DESC LIMIT 288",
                        (cat, metric)
                    ).fetchall()
                    # the value itself counts too, it is not in the table yet
                    if len(rows) + 1 < _ANOMALY_MIN_SAMPLES:
                        # Fallback: few samples of the same day class (e.g. the first weekend
                        # after deployment) → classic 24h window without the filter
                        rows = conn.execute(
                            "SELECT value FROM telemetry WHERE category=? AND metric=? "
                            "AND timestamp >= date('now','-24 hours') AND julianday(timestamp) > julianday('now','-24 hours') ORDER BY timestamp DESC LIMIT 288",
                            (cat, metric)
                        ).fetchall()
                    if len(rows) + 1 < _ANOMALY_MIN_SAMPLES:
                        continue
                    vals = [val] + [r[0] for r in rows[:287]]
                    mean = sum(vals) / len(vals)
                    variance = sum((v - mean) ** 2 for v in vals) / len(vals)
                    sigma = variance ** 0.5
                    if sigma < 1e-6:
                        continue
                    if abs(val - mean) > _ANOMALY_SIGMA * sigma:
                        direction = "↑" if val > mean else "↓"
                        anomalies.append((cat, metric, val, mean, sigma, direction))
                        _anomaly_cooldown[cooldown_key] = now_ts
    except Exception as e:
        if conn is not None:
            conn.close()                             # rolls back and frees the write lock before the error is stored
        logger.error(f"Failed to save telemetry: {e}")
    finally:
        if conn is not None:
            conn.close()

    # Report anomalies outside db_lock to avoid deadlock
    for (cat, metric, val, mean, sigma, direction) in anomalies:
        try:
            short = metric.split('.')[-1][:40]
            msg = f"Telemetry anomálie {direction}: {short} = {val:.2f} (průměr {mean:.2f}, σ={sigma:.2f})"
            anom_key = f"TELEMETRY_ANOMALY|{cat}|{metric}"
            from . import finding_text as _nt
            _host = _nt.metric_info(cat, metric)[0] or cat
            save_problem(anom_key, {
                "status": "active",
                "channel_type": "infra",
                # the real machine, not the category ("Hardware" for temperatures)
                "host": _host,
                "last_line": msg,
                "plugin_name": "telemetry_anomaly",
                "last_seen": datetime.now(timezone.utc).isoformat(),
                "missing_count": 0,
                # from this data a readable text in the user's language is composed
                "details": {"code": "telemetry_anomaly",
                            "params": {"category": cat, "metric": metric, "value": round(val, 2),
                                       "mean": round(mean, 2), "direction": direction}},
            })
        except Exception as e:
            logger.error(f"Anomaly report error: {e}")

    _check_alert_rules(data_to_insert)

    # InfluxDB export (non-blocking)
    _influx = getattr(config, 'INFLUXDB', {})
    if _influx.get('url') and _influx.get('token') and data_to_insert:
        threading.Thread(target=_write_influxdb, args=(list(data_to_insert),), daemon=True).start()

def _write_influxdb(records: list):
    """Writes telemetry to InfluxDB in line protocol format."""
    try:
        influx = getattr(config, 'INFLUXDB', {})
        url = influx.get('url', '').rstrip('/')
        token = influx.get('token', '')
        org = influx.get('org', 'sentinel')
        bucket = influx.get('bucket', 'sentinel')
        lines = []
        for (ts, category, metric, value) in records:
            safe_metric = metric.replace(' ', '_').replace(',', '\\,').replace('=', '\\=')
            safe_cat = category.replace(' ', '_').replace(',', '\\,').replace('=', '\\=')
            lines.append(f"sentinel,category={safe_cat} {safe_metric}={value}")
        payload = '\n'.join(lines)
        import urllib.request as _ur
        req = _ur.Request(
            f"{url}/api/v2/write?org={org}&bucket={bucket}&precision=s",
            data=payload.encode(),
            headers={"Authorization": f"Token {token}", "Content-Type": "text/plain; charset=utf-8"},
            method='POST'
        )
        _ur.urlopen(req, timeout=5)
    except Exception as e:
        logger.debug(f"InfluxDB write: {e}")

def metric_of_host(metric: str, host: str) -> bool:
    """The metric names this machine, not another one whose name only contains it (web1 and web10)."""
    return re.search(r"(?<![a-z0-9-])%s(?![a-z0-9-])" % re.escape(host), metric, re.I) is not None


def get_telemetry_context(host: str, at_iso: str = None, window_min: int = 30,
                          max_metrics: int = 8) -> list:
    """449: Telemetry around an incident — input for AI correlation.

    For every metric bound to `host` returns a comparison of the incident window against
    the preceding (equally long) baseline window, so CONCURRENCE is visible:
    "temperature +12 °C compared with the previous half hour" is more useful for diagnostics
    than an absolute number.

    Metrics are paired with the host in two ways (depending on what really arrives):
      * category = hostname          — metrics sent by the agent
      * metric contains hostname     — temp.<host>, sensor.disk_<host>_…

    Returns [{metric, category, during_avg, baseline_avg, delta, delta_pct,
            min, max, samples}] sorted by the size of the change.
    """
    if not host:
        return []
    try:
        at = datetime.fromisoformat(str(at_iso).replace('Z', '+00:00')) if at_iso \
            else datetime.now(timezone.utc)
        if at.tzinfo is None:
            at = at.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        at = datetime.now(timezone.utc)

    win_start = (at - timedelta(minutes=window_min)).isoformat()
    win_end = (at + timedelta(minutes=window_min)).isoformat()
    base_start = (at - timedelta(minutes=window_min * 3)).isoformat()

    out = []
    try:
        conn = _get_conn()
        try:
            rows = conn.execute(
                """
                SELECT category, metric,
                       AVG(CASE WHEN timestamp >= ? AND timestamp <= ? THEN value END),
                       MIN(CASE WHEN timestamp >= ? AND timestamp <= ? THEN value END),
                       MAX(CASE WHEN timestamp >= ? AND timestamp <= ? THEN value END),
                       COUNT(CASE WHEN timestamp >= ? AND timestamp <= ? THEN 1 END),
                       AVG(CASE WHEN timestamp >= ? AND timestamp < ? THEN value END)
                FROM telemetry
                WHERE timestamp >= ? AND timestamp <= ?
                  AND (category = ? OR metric LIKE ? ESCAPE '\\')
                GROUP BY category, metric
                """,
                (win_start, win_end, win_start, win_end, win_start, win_end,
                 win_start, win_end, base_start, win_start,
                 base_start, win_end, host, f'%{like_text(host)}%')
            ).fetchall()
        finally:
            conn.close()
    except Exception as e:
        logger.debug(f"get_telemetry_context({host}): {e}")
        return []

    for cat, metric, during, mn, mx, cnt, baseline in rows:
        if during is None or not cnt or (cat != host and not metric_of_host(metric, host)):
            continue
        delta = None if baseline is None else round(during - baseline, 2)
        delta_pct = None
        if baseline not in (None, 0):
            delta_pct = round((during - baseline) / abs(baseline) * 100, 1)
        out.append({
            "metric": metric, "category": cat,
            "during_avg": round(during, 2),
            "baseline_avg": None if baseline is None else round(baseline, 2),
            "delta": delta, "delta_pct": delta_pct,
            "min": round(mn, 2) if mn is not None else None,
            "max": round(mx, 2) if mx is not None else None,
            "samples": cnt,
        })
    # largest deviations first — that is what the AI should see
    out.sort(key=lambda m: abs(m["delta_pct"] or 0), reverse=True)
    return out[:max_metrics]

def last_load() -> dict:
    """{host: {"disk": percent of the fullest disk, "disk_path", "temp_cpu": degrees, "age": {"disk", "temp_cpu": seconds}}}
    from the last report of each agent, each part only when known. CPU and memory are not here: agents report only
    exceeded limits of those."""
    conn = _get_conn()
    try:
        rows = conn.execute(
            "SELECT d.host, d.metric, t.timestamp, t.value FROM "
            "(SELECT DISTINCT host, metric FROM hw_daily WHERE (metric >= 'disk_used_pct:' AND metric < 'disk_used_pct;' "
            "OR metric = 'temp_cpu') AND day >= date('now','-1 day')) d "
            "JOIN telemetry t ON t.id = (SELECT id FROM telemetry WHERE category = d.host AND metric = d.metric ORDER BY timestamp DESC LIMIT 1)").fetchall()
    finally:
        conn.close()
    hosts, temps = {}, {}
    for host, metric, ts, value in rows:
        if metric == "temp_cpu":
            temps[host] = (datetime.fromisoformat(ts), value)
        else:
            hosts.setdefault(host, []).append((datetime.fromisoformat(ts), value, metric.partition(":")[2]))
    out, now = {}, datetime.now(timezone.utc)
    for host, disks in hosts.items():
        newest = max(d[0] for d in disks)
        # a disk missing in the last reports is no longer watched or mounted
        _ts, value, path = max((d for d in disks if newest - d[0] < timedelta(hours=1)), key=lambda d: d[1])
        out[host] = {"disk": round(value, 1), "disk_path": path, "age": {"disk": max(0, int((now - newest).total_seconds()))}}
    for host, (at, value) in temps.items():
        # a temperature is a state of now: a machine that no longer measures one (a container) must not keep the old
        if now - at > timedelta(hours=1):
            continue
        load = out.setdefault(host, {"age": {}})
        load["temp_cpu"] = round(value, 1)
        load["age"]["temp_cpu"] = max(0, int((now - at).total_seconds()))
    return out


def get_metric_history(metric_name, limit=288):
    try:
        conn = _get_conn()
        try:
            c = conn.cursor()
            c.execute("SELECT value FROM telemetry WHERE metric=? ORDER BY timestamp DESC LIMIT ?", (metric_name, limit))
            rows = c.fetchall()
            return [r[0] for r in rows][::-1]
        finally:
            conn.close()
    except Exception as e:
        logger.error(f"Failed to get history: {e}")
        return []

def prune_telemetry(days=2):
    limit_date = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    deleted_total = 0
    batch_size = 1000
    
    while True:
        with db_lock:
            try:
                conn = _get_conn()
                c = conn.execute(
                    f"""DELETE FROM telemetry 
                        WHERE rowid IN (
                            SELECT rowid FROM telemetry 
                            WHERE timestamp < ? 
                            LIMIT {batch_size}
                        )""", 
                    (limit_date,)
                )
                deleted_count = c.rowcount
                conn.commit()
                conn.close()
                deleted_total += deleted_count
                
                if deleted_count == 0:
                    break
            except Exception as e:
                logger.error(f"Problem during batched prune_telemetry: {e}")
                return False
        time.sleep(0.1) 
        
    if deleted_total > 0:
        # no VACUUM here: the freed pages are reused by the next day's rows; the weekly maintenance shrinks the file
        logger.info(f"Pruned {deleted_total} telemetry records older than {days} days.")
    return True

def prune_issue_history(days: int = 90) -> int:
    """366: Prune old issue_history records older than N days.
    Also triggers VACUUM if >10k rows deleted (367).
    """
    limit_date = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    deleted = 0
    batch_size = 1000
    while True:
        with db_lock:
            try:
                conn = _get_conn()
                c = conn.execute(
                    """DELETE FROM issue_history WHERE rowid IN (
                        SELECT rowid FROM issue_history
                        WHERE resolved_at < ? LIMIT ?)""",
                    (limit_date, batch_size)
                )
                n = c.rowcount
                conn.commit()
                conn.close()
                deleted += n
                if n == 0:
                    break
            except Exception as e:
                logger.error(f"prune_issue_history: {e}")
                return deleted
        time.sleep(0.05)
    if deleted > 0:
        logger.info(f"prune_issue_history: deleted {deleted} records older than {days} days")
        # 367: VACUUM after >10k prune
        if deleted > 10000:
            try:
                run_db_vacuum()
            except Exception as _ve:
                logger.warning(f"post-prune_issue_history VACUUM: {_ve}")
    return deleted

# Rows of one metric in one hour as two index ranges: 'YYYY-MM-DDTHH...' (written by Sentinel) and
# 'YYYY-MM-DD HH...' (column default). ';' is the character after ':'.
_HOUR_ROWS = ("((metric=? AND timestamp>=? AND timestamp<?) OR "
              "(metric=? AND timestamp>=? AND timestamp<?))")


def aggregate_telemetry(raw_after_hours: int = 24, batch_hours: int = 20) -> int:
    """Aggregate raw telemetry older than N hours into one row per metric, category and hour (avg).

    Reduces DB size significantly for high-frequency metrics while keeping history. The buckets are found
    without db_lock (a WAL reader blocks nobody) and rewritten in short transactions of `batch_hours`
    metric-hours, with the lock released in between. Returns count of metric-hours compressed.
    """
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=raw_after_hours)).strftime('%Y-%m-%dT%H:00:00')
    compressed = 0
    conn = None
    try:
        conn = _get_conn()
        buckets = list(dict.fromkeys(conn.execute("""
            SELECT metric, substr(replace(timestamp, ' ', 'T'), 1, 13) AS hour
            FROM telemetry
            WHERE metric IS NOT NULL
            GROUP BY metric, hour, category
            HAVING COUNT(*) > 1 AND hour < ?
        """, (cutoff[:13],)).fetchall()))

        for start in range(0, len(buckets), batch_hours):
            done = 0
            with db_lock:
                conn.execute("BEGIN IMMEDIATE")
                for metric, hour in buckets[start:start + batch_hours]:
                    spaced = hour.replace('T', ' ')
                    rng = (metric, hour, hour + ';', metric, spaced, spaced + ';')
                    # read again inside the transaction: rows may have arrived since the search
                    groups = conn.execute(
                        f"SELECT category, AVG(CAST(value AS REAL)) FROM telemetry WHERE {_HOUR_ROWS} "
                        "GROUP BY category HAVING COUNT(*) > 1", rng).fetchall()
                    for category, avg_val in groups:
                        # +category keeps the planner on (metric, timestamp): by category alone it would walk a machine's whole history
                        conn.execute(f"DELETE FROM telemetry WHERE {_HOUR_ROWS} AND +category IS ?",
                                     rng + (category,))
                        val = round(avg_val, 3) if avg_val is not None else None
                        conn.execute(
                            "INSERT INTO telemetry (timestamp, category, metric, value) VALUES (?, ?, ?, ?)",
                            (hour + ':00:00', category, metric, val))
                        done += 1
                conn.execute("COMMIT")
            compressed += done
            time.sleep(0.05)  # the lock is not fair: give the waiting writers their turn

        if compressed:
            logger.info(f"aggregate_telemetry: compressed {compressed} metric-hours (cutoff={cutoff})")
    except Exception as e:
        logger.error(f"aggregate_telemetry error: {e}")
    finally:
        if conn is not None:
            conn.close()  # rolls back an unfinished batch
    return compressed

def save_telemetry(metric, value, category="general"):
    # 127: Buffered single-metric insert (no anomaly detection needed for single values)
    try:
        val_float = float(value)
        if not math.isfinite(val_float):
            return
        point = (datetime.now(timezone.utc).isoformat(), category, metric, val_float)
        _wait_for_write([point])
        if getattr(config, 'TELEMETRY_ALERTS', []):
            with _telemetry_buffer_lock:
                _to_check.append(point)
    except (ValueError, TypeError):
        pass

# ── DB Vacuum ─────────────────────────────────────────────────────────────────

VACUUM_FREE_PERCENT = 20       # free pages are used again; rewriting the whole file stops every writer meanwhile


def run_db_vacuum():
    """Runs VACUUM on the SQLite DB to free fragmented space.

    Under db_lock: writers wait here instead of holding the lock in SQLite's busy handler and failing with
    "database is locked" after 30 s. Reads that do not take the lock go on."""
    try:
        with db_lock:
            conn = _get_conn()
            free, pages = (conn.execute("PRAGMA " + p).fetchone()[0] for p in ("freelist_count", "page_count"))
            if free * 100 < pages * VACUUM_FREE_PERCENT:
                conn.execute("PRAGMA optimize")
                conn.close()
                logger.info("DB VACUUM not needed: %d of %d pages free", free, pages)
                return
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            conn.execute("VACUUM")
            conn.execute("PRAGMA optimize")   # VACUUM leaves the planner statistics outdated
            # VACUUM rewrites the whole database through the WAL; without this the file stays as large as the database
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            conn.close()
        logger.info("DB VACUUM finished")
    except Exception as e:
        logger.error(f"run_db_vacuum: {e}")

# ── Health Snapshots ───────────────────────────────────────────────────────────

def save_health_snapshot(score: int, issues_count: int, agents_online: int, agents_total: int):
    try:
        conn = _get_conn()
        conn.execute(
            "INSERT INTO health_snapshots (score, issues_count, agents_online, agents_total) VALUES (?,?,?,?)",
            (score, issues_count, agents_online, agents_total)
        )
        conn.commit()
        conn.close()
    except Exception as e:
        logger.error(f"save_health_snapshot: {e}")

def get_health_history(days: int = 7) -> list:
    try:
        conn = _get_conn()
        rows = conn.execute(
            "SELECT timestamp, score, issues_count, agents_online, agents_total FROM health_snapshots "
            "WHERE timestamp >= datetime('now',?) ORDER BY timestamp ASC",
            (f'-{days} days',)
        ).fetchall()
        conn.close()
        return [{"ts": r[0], "score": r[1], "issues": r[2], "online": r[3], "total": r[4]} for r in rows]
    except Exception as e:
        logger.error(f"get_health_history: {e}")
        return []

def prune_health_snapshots(days: int = 30):
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM health_snapshots WHERE timestamp < datetime('now',?)", (f'-{days} days',))
            conn.commit()
            conn.close()
        except Exception: pass

def get_metric_series(hours: int = 24, max_metrics: int = 200,
                      min_points: int = 8) -> dict:
    """467/468: Time series of metrics for trend and collection outage analysis.

    Returns {"category.metric": [(timestamp, value), ...]} sorted by time.
    """
    try:
        with _get_conn() as conn:
            rows = conn.execute(
                "SELECT category, metric, timestamp, value FROM telemetry "
                "WHERE timestamp >= date('now', ?) AND julianday(timestamp) >= julianday('now', ?) ORDER BY timestamp",
                (f'-{int(hours)} hours',) * 2).fetchall()
    except Exception as e:
        logger.error(f"get_metric_series: {e}")
        return {}

    series: dict = {}
    for cat, metric, ts, val in rows:
        series.setdefault(f"{cat}.{metric}", []).append((ts, val))
    # Drop short series — a trend cannot be determined from five points and they would only
    # clutter the output.
    trimmed = {k: v for k, v in series.items() if len(v) >= min_points}
    if len(trimmed) <= max_metrics:
        return trimmed
    top = sorted(trimmed.items(), key=lambda kv: -len(kv[1]))[:max_metrics]
    return dict(top)
