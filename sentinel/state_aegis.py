"""Aegis network sensor data: status, time series, IDS alerts, devices.

The sensor (sentinel-aegis daemon) sends a summary every minute. One status
row per sensor; samples, alerts and the per-day traffic/name aggregates have
their own retention (prune). Findings (issues) are created by the route via
save_problem so channels, ignoring and notifications apply as everywhere else.
"""
import ipaddress
import json
import time
from datetime import datetime, timedelta, timezone

from . import aegis_sensor_config
from .state_base import _get_conn, db_lock

SAMPLE_DAYS = 7
ALERT_DAYS = 30
ALERT_MAX_ROWS = 200000
TRAFFIC_DAYS = 7
NAME_DAYS = 7
DEVICE_DAYS = 90
COMMANDS = ("rules_update",)


def _now():
    return datetime.now(timezone.utc)


def _iso(dt=None):
    return (dt or _now()).isoformat()


def _j(v):
    return json.dumps(v if v is not None else {}, separators=(",", ":"))


def _loads(v, default=None):
    try:
        return json.loads(v) if v else (default if default is not None else {})
    except (TypeError, ValueError):
        return default if default is not None else {}


_MAX_INT = 2 ** 48                       # sums of a year of such numbers still fit into 64 bits


def _int(v):
    try:
        return max(-_MAX_INT, min(_MAX_INT, int(v)))
    except (TypeError, ValueError, OverflowError):
        return None


def _txt(v, limit):
    return str(v if v is not None else "")[:limit]


def _ip(v):
    try:
        return str(ipaddress.ip_address(str(v).strip()))
    except ValueError:
        return ""


# --- ingest ----------------------------------------------------------------

_LOSS_COUNTS = ("alerts_dropped", "flows_dropped", "flows_dropped_bytes", "names_dropped")


def _left_out(body):
    """What the sensor says it did not send: counts, the parts cut from a too big report, the anomalies of the decoder.
    Kept with the sample of the report, only when there is something."""
    out = {}
    lost = {k: body[k] for k in _LOSS_COUNTS if isinstance(body.get(k), int) and body[k] > 0}
    if isinstance(body.get("truncated"), list) and body["truncated"]:
        lost["truncated"] = [_txt(x, 20) for x in body["truncated"][:8]]
    if lost:
        out["lost"] = lost
    seen = body.get("anomalies")
    if isinstance(seen, dict):
        seen = {_txt(k, 80): v for k, v in list(seen.items())[:50] if isinstance(v, int) and v > 0}
        if seen:
            out["anomalies"] = seen
    return out


def losses(host, hours=24):
    """Sums of _left_out over the reports of the last `hours`; {} when nothing was left out."""
    since = _iso(_now() - timedelta(hours=hours))
    conn = _get_conn()
    try:
        rows = conn.execute("""SELECT data FROM aegis_samples WHERE host=? AND ts>=? AND (data LIKE '%"lost":%' """
                            """OR data LIKE '%"anomalies":%')""", (host, since)).fetchall()
    finally:
        conn.close()
    out, anomalies = {}, {}
    for (data,) in rows:
        d = _loads(data)
        lost = d.get("lost") or {}
        for k in _LOSS_COUNTS:
            if lost.get(k):
                out[k] = out.get(k, 0) + lost[k]
        if lost.get("truncated"):
            out["truncated_reports"] = out.get("truncated_reports", 0) + 1
        for k, v in (d.get("anomalies") or {}).items():
            anomalies[k] = anomalies.get(k, 0) + v
    if anomalies:
        out["anomalies"] = dict(sorted(anomalies.items(), key=lambda x: -x[1])[:10])
    return out

def _suppressions(conn):
    rows = conn.execute("SELECT sid, ip FROM aegis_suppress").fetchall()
    return {(r[0], r[1] or "") for r in rows}


def is_suppressed(sup, sid, src, dst):
    return (sid, "") in sup or (sid, src) in sup or (sid, dst) in sup


def ingest(host, body, trusted=True):
    """Store one sensor summary. Returns (new_alerts, commands_to_send).

    new_alerts are the stored, NOT suppressed alerts (for findings)."""
    now = _iso()
    day = now[:10]
    status = body.get("status") if isinstance(body.get("status"), dict) else {}
    if isinstance(body.get("blocklist"), dict):
        # Blocking on the bridge (sensor 2026.12.002+): applied revision, count, error.
        status = dict(status, blocklist=body["blocklist"])
    # Only what aegis_sensor_config.reported() keeps; never taken from `status` itself.
    status = {k: v for k, v in status.items() if k != "settings"}
    settings = aegis_sensor_config.reported(body.get("settings"))
    if settings:
        status["settings"] = settings
    ports = body.get("ports") if isinstance(body.get("ports"), dict) else {}
    suri = body.get("suricata") if isinstance(body.get("suricata"), dict) else {}
    hw = body.get("hw") if isinstance(body.get("hw"), dict) else {}
    new_alerts = []
    commands = []
    with db_lock:
        conn = _get_conn()
        try:
            # one commit for the whole report: in autocommit every row would be synced to disk on its own
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO aegis_sensors (host, version, status, ports, suricata, hw, first_seen, last_seen, trusted) "
                "VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(host) DO UPDATE SET version=excluded.version, "
                "status=excluded.status, ports=excluded.ports, suricata=excluded.suricata, hw=excluded.hw, "
                "last_seen=excluded.last_seen",
                (host, _txt(body.get("version"), 40), _j(status), _j(ports), _j(suri), _j(hw), now, now, 1 if trusted else 0))

            sample = {
                "ports": {k: {f: v.get(f) for f in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "up")}
                          for k, v in ports.items() if isinstance(v, dict)},
                "packets": suri.get("packets"), "drops": suri.get("drops"),
                "alerts": suri.get("alerts"), "flows": suri.get("flows_active"),
                "cpu": hw.get("cpu"), "temps": hw.get("temps"),
                "mem_avail": (hw.get("mem") or {}).get("available"),
                "suricata_rss": status.get("suricata_rss"),
                "npu": (hw.get("npu") or {}).get("load"),
            }
            sample.update(_left_out(body))
            conn.execute("INSERT INTO aegis_samples (host, ts, data) VALUES (?,?,?)", (host, now, _j(sample)))

            sup = _suppressions(conn)
            for a in (body.get("alerts") or [])[:2000]:
                if not isinstance(a, dict):
                    continue
                sid = _int(a.get("sid"))
                src, dst = _ip(a.get("src_ip")), _ip(a.get("dest_ip"))
                # A sensor sends a report again when the answer got lost: the same alert is stored once.
                if a.get("ts") and conn.execute(
                        "SELECT 1 FROM aegis_alerts WHERE ts=? AND host=? AND flow_id IS ? AND sid IS ? AND src_ip=?",
                        (_txt(a.get("ts"), 40), host, _int(a.get("flow_id")), sid, src)).fetchone():
                    continue
                supp = 1 if sid is not None and is_suppressed(sup, sid, src, dst) else 0
                extra = {k: a[k] for k in ("http", "dns", "tls", "metadata", "direction", "flow", "action") if k in a}
                cur = conn.execute(
                    "INSERT INTO aegis_alerts (host, ts, sid, gid, rev, signature, category, severity, src_ip, "
                    "src_port, dest_ip, dest_port, proto, app_proto, flow_id, src_mac, dest_mac, suppressed, data) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (host, _txt(a.get("ts") or now, 40), sid, _int(a.get("gid")), _int(a.get("rev")),
                     _txt(a.get("signature"), 300), _txt(a.get("category"), 120), _int(a.get("severity")),
                     src, _int(a.get("src_port")), dst, _int(a.get("dest_port")),
                     _txt(a.get("proto"), 12), _txt(a.get("app_proto"), 20), _int(a.get("flow_id")),
                     _txt(a.get("src_mac"), 20), _txt(a.get("dest_mac"), 20), supp, _j(extra)))
                if not supp:
                    new_alerts.append(dict(a, id=cur.lastrowid, src_ip=src, dest_ip=dst, sid=sid))

            macs = body.get("macs") if isinstance(body.get("macs"), dict) else {}
            seen_ips = set()
            for f in (body.get("flows") or [])[:5000]:
                if not isinstance(f, dict):
                    continue
                ip, peer = _ip(f.get("ip")), _ip(f.get("peer"))
                if not ip or not peer:
                    continue
                seen_ips.add(ip)
                conn.execute(
                    "INSERT INTO aegis_traffic (host, day, ip, peer, port, proto, app, bytes_out, bytes_in, flows, last_seen) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(host, day, ip, peer, port, proto, app) DO UPDATE SET "
                    "bytes_out=bytes_out+excluded.bytes_out, bytes_in=bytes_in+excluded.bytes_in, "
                    "flows=flows+excluded.flows, last_seen=excluded.last_seen",
                    (host, day, ip, peer, _int(f.get("port")) or 0, _txt(f.get("proto"), 12), _txt(f.get("app"), 20),
                     _int(f.get("out")) or 0, _int(f.get("in")) or 0, _int(f.get("n")) or 0, now))
            for ip in seen_ips | {_ip(k) for k in macs}:
                if not ip:
                    continue
                conn.execute(
                    "INSERT INTO aegis_devices (host, ip, mac, first_seen, last_seen) VALUES (?,?,?,?,?) "
                    "ON CONFLICT(host, ip) DO UPDATE SET last_seen=excluded.last_seen, "
                    "mac=CASE WHEN excluded.mac != '' THEN excluded.mac ELSE mac END",
                    (host, ip, _txt(macs.get(ip), 20), now, now))

            for kind in ("dns", "tls", "http"):
                for n in (body.get(kind) or [])[:3000]:
                    if not isinstance(n, dict):
                        continue
                    ip, name = _ip(n.get("ip")), _txt(n.get("name"), 253).lower()
                    if not ip or not name:
                        continue
                    conn.execute(
                        "INSERT INTO aegis_names (host, day, kind, ip, name, n, last_seen) VALUES (?,?,?,?,?,?,?) "
                        "ON CONFLICT(host, day, kind, ip, name) DO UPDATE SET n=n+excluded.n, last_seen=excluded.last_seen",
                        (host, day, kind, ip, name, _int(n.get("n")) or 1, now))

            for r in (body.get("command_results") or [])[:20]:
                if isinstance(r, dict) and _int(r.get("id")):
                    conn.execute("UPDATE aegis_commands SET status=?, done_at=?, output=? WHERE id=? AND host=?",
                                 ("done" if r.get("ok") else "failed", now, _txt(r.get("output"), 2000),
                                  _int(r.get("id")), host))

            _give_up_commands(conn, host)          # after the results: a late answer still counts
            for cid, cmd in conn.execute(
                    "SELECT id, cmd FROM aegis_commands WHERE host=? AND status='pending' "
                    "AND host IN (SELECT host FROM aegis_sensors WHERE trusted=1) ORDER BY id",
                    (host,)).fetchall():
                commands.append({"id": cid, "cmd": cmd})
                conn.execute("UPDATE aegis_commands SET status='sent', sent_at=? WHERE id=?", (now, cid))
            conn.commit()
        finally:
            conn.close()
    return new_alerts, commands


def in_use(host):
    """A sensor whose data are accepted: a confirmed one, or one that reported before the confirmation was required."""
    with db_lock:
        conn = _get_conn()
        try:
            return conn.execute("SELECT 1 FROM aegis_sensors s WHERE host=? AND (trusted=1 OR EXISTS "
                                "(SELECT 1 FROM aegis_samples WHERE host=s.host))", (host,)).fetchone() is not None
        finally:
            conn.close()


def introduce(host, version):
    """A sensor nobody has confirmed yet: only its name is stored, so that a superadmin can confirm it."""
    now = _iso()
    with db_lock:
        conn = _get_conn()
        try:
            conn.execute("INSERT INTO aegis_sensors (host, version, status, ports, suricata, hw, first_seen, last_seen, trusted) "
                         "VALUES (?,?,'{}','{}','{}','{}',?,?,0) ON CONFLICT(host) DO UPDATE SET version=excluded.version, "
                         "last_seen=excluded.last_seen", (host, _txt(version, 40), now, now))
            conn.commit()
        finally:
            conn.close()


# --- reads ------------------------------------------------------------------

def is_trusted(host):
    return any(s["host"] == host and s["trusted"] for s in sensors())


def set_trusted(host, trusted=True):
    with db_lock:
        conn = _get_conn()
        try:
            cur = conn.execute("UPDATE aegis_sensors SET trusted=? WHERE host=?", (1 if trusted else 0, host))
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()


def remove_sensor(host):
    """Forget a retired sensor: its record, waiting commands and samples. Alerts and names age out as usual. Without
    the samples a report that still arrives counts as a new sensor, which a superadmin has to confirm. False = unknown."""
    with db_lock:
        conn = _get_conn()
        try:
            found = conn.execute("DELETE FROM aegis_sensors WHERE host=?", (host,)).rowcount > 0
            conn.commit()
        finally:
            conn.close()
    if found:
        _delete("aegis_commands", "host=?", (host,))
        _delete("aegis_samples", "host=?", (host,))
        _delete("aegis_sensor_settings", "host=?", (host,))
    return found


def sensors():
    conn = _get_conn()
    try:
        rows = conn.execute("SELECT host, version, status, ports, suricata, hw, first_seen, last_seen, trusted "
                            "FROM aegis_sensors ORDER BY host").fetchall()
    finally:
        conn.close()
    out = []
    for r in rows:
        out.append({"host": r[0], "version": r[1], "status": _loads(r[2]), "ports": _loads(r[3]),
                    "suricata": _loads(r[4]), "hw": _loads(r[5]), "first_seen": r[6], "last_seen": r[7], "trusted": bool(r[8])})
    return out


def _rates(rows):
    """Samples -> per-interval rates (bytes/s per port, packets, drops, alerts)."""
    out = []
    prev = None
    for ts, data in rows:
        d = _loads(data)
        if prev is not None:
            pts, pd = prev
            try:
                dt = (datetime.fromisoformat(ts) - datetime.fromisoformat(pts)).total_seconds()
            except ValueError:
                dt = 0
            if dt > 0:
                point = {"ts": ts, "ports": {}}
                for name, p in (d.get("ports") or {}).items():
                    q = (pd.get("ports") or {}).get(name) or {}
                    rx = (p.get("rx_bytes") or 0) - (q.get("rx_bytes") or 0)
                    tx = (p.get("tx_bytes") or 0) - (q.get("tx_bytes") or 0)
                    # counter reset (reboot) -> skip the negative step
                    point["ports"][name] = {"rx": max(rx, 0) / dt, "tx": max(tx, 0) / dt}
                for k in ("packets", "drops", "alerts"):
                    a, b = d.get(k), pd.get(k)
                    point[k] = max(a - b, 0) if isinstance(a, int) and isinstance(b, int) else None
                point["flows"] = d.get("flows")
                cpu = d.get("cpu") or []
                point["cpu"] = cpu
                point["temps"] = d.get("temps") or {}
                point["mem_avail"] = d.get("mem_avail")
                point["suricata_rss"] = d.get("suricata_rss")
                point["npu"] = d.get("npu")
                out.append(point)
        prev = (ts, d)
    return out


def series(host, hours=24, max_points=720):
    since = _iso(_now() - timedelta(hours=hours))
    conn = _get_conn()
    try:
        rows = conn.execute("SELECT ts, data FROM aegis_samples WHERE host=? AND ts>=? ORDER BY ts",
                            (host, since)).fetchall()
    finally:
        conn.close()
    pts = _rates(rows)
    if len(pts) > max_points:
        step = len(pts) / float(max_points)
        pts = [pts[int(i * step)] for i in range(max_points)]
    return pts


COUNTS_SQL = "SELECT suppressed, COALESCE(severity,0), COUNT(*) FROM aegis_alerts WHERE ts>=? GROUP BY 1, 2"
_COUNTS_SECONDS = 300
_counts = {}                    # hours -> (monotonic time, result)


def alert_counts(hours=24):
    """total, by_severity and suppressed of alert_stats() alone, at most five minutes old: MQTT asks every 15 s and
    the full statistics of a busy sensor cost most of a second of CPU under the database lock."""
    at, result = _counts.get(hours, (None, None))
    if at is not None and time.monotonic() - at < _COUNTS_SECONDS:
        return result
    since = _iso(_now() - timedelta(hours=hours))
    conn = _get_conn()
    try:
        rows = conn.execute(COUNTS_SQL, (since,)).fetchall()
    finally:
        conn.close()
    by_sev = {str(sev): n for suppressed, sev, n in rows if suppressed == 0}
    result = {"by_severity": by_sev, "total": sum(by_sev.values()),
              "suppressed": sum(n for suppressed, _sev, n in rows if suppressed == 1)}
    _counts[hours] = (time.monotonic(), result)
    return result


def alert_stats(hours=24, host=None):
    since = _iso(_now() - timedelta(hours=hours))
    hw, args = "", [since]
    if host:
        hw, args = " AND host=?", [since, host]
    conn = _get_conn()
    try:
        by_sev = dict(conn.execute(
            "SELECT COALESCE(severity,0), COUNT(*) FROM aegis_alerts WHERE ts>=? AND suppressed=0" + hw +
            " GROUP BY 1", args).fetchall())
        suppressed = conn.execute(
            "SELECT COUNT(*) FROM aegis_alerts WHERE ts>=? AND suppressed=1" + hw, args).fetchone()[0]
        top_sig = conn.execute(
            "SELECT sid, signature, category, MIN(severity), COUNT(*), MAX(ts) FROM aegis_alerts "
            "WHERE ts>=? AND suppressed=0" + hw + " GROUP BY sid ORDER BY 5 DESC LIMIT 10", args).fetchall()
        top_src = conn.execute(
            "SELECT src_ip, COUNT(*) FROM aegis_alerts WHERE ts>=? AND suppressed=0" + hw +
            " GROUP BY src_ip ORDER BY 2 DESC LIMIT 10", args).fetchall()
        hourly = conn.execute(
            "SELECT substr(ts,1,13), COUNT(*) FROM aegis_alerts WHERE ts>=? AND suppressed=0" + hw +
            " GROUP BY 1 ORDER BY 1", args).fetchall()
    finally:
        conn.close()
    return {
        "by_severity": {str(k): v for k, v in by_sev.items()},
        "total": sum(by_sev.values()),
        "suppressed": suppressed,
        "top_signatures": [{"sid": r[0], "signature": r[1], "category": r[2], "severity": r[3],
                            "count": r[4], "last": r[5]} for r in top_sig],
        "top_sources": [{"ip": r[0], "count": r[1]} for r in top_src],
        "hourly": [{"hour": r[0], "count": r[1]} for r in hourly],
    }


def significant_count(hours=24):
    """Severity 1-2 alerts (not suppressed) for the header badge."""
    since = _iso(_now() - timedelta(hours=hours))
    conn = _get_conn()
    try:
        return conn.execute("SELECT COUNT(*) FROM aegis_alerts WHERE ts>=? AND suppressed=0 "
                            "AND severity<=2", (since,)).fetchone()[0]
    finally:
        conn.close()


def alerts(hours=24, severity=None, q="", sid=None, ip="", include_suppressed=False,
           group=False, limit=200, offset=0):
    since = _iso(_now() - timedelta(hours=hours))
    where, args = ["ts>=?"], [since]
    if not include_suppressed:
        where.append("suppressed=0")
    if severity:
        where.append("severity<=?")
        args.append(int(severity))
    if sid:
        where.append("sid=?")
        args.append(int(sid))
    if ip:
        where.append("(src_ip=? OR dest_ip=?)")
        args += [ip, ip]
    if q:
        where.append("(signature LIKE ? OR category LIKE ? OR src_ip LIKE ? OR dest_ip LIKE ? OR data LIKE ?)")
        like = "%" + q.replace("%", "").replace("_", "") + "%"
        args += [like] * 5
    w = " WHERE " + " AND ".join(where)
    conn = _get_conn()
    try:
        if group:
            rows = conn.execute(
                "SELECT sid, signature, category, MIN(severity), COUNT(*), COUNT(DISTINCT src_ip), "
                "COUNT(DISTINCT dest_ip), MIN(ts), MAX(ts), MAX(id), MAX(suppressed), "
                "GROUP_CONCAT(DISTINCT src_ip), GROUP_CONCAT(DISTINCT dest_ip) FROM aegis_alerts" + w +
                " GROUP BY sid ORDER BY MAX(ts) DESC LIMIT ? OFFSET ?", args + [limit, offset]).fetchall()
            total = conn.execute("SELECT COUNT(DISTINCT sid) FROM aegis_alerts" + w, args).fetchone()[0]
            items = [{"sid": r[0], "signature": r[1], "category": r[2], "severity": r[3], "count": r[4],
                      "sources": r[5], "targets": r[6], "first": r[7], "last": r[8], "last_id": r[9],
                      "suppressed": bool(r[10]), "ips": [str(x or "").split(",") for x in r[11:13]]} for r in rows]
        else:
            rows = conn.execute(
                "SELECT id, host, ts, sid, signature, category, severity, src_ip, src_port, dest_ip, dest_port, "
                "proto, app_proto, suppressed FROM aegis_alerts" + w + " ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
                args + [limit, offset]).fetchall()
            total = conn.execute("SELECT COUNT(*) FROM aegis_alerts" + w, args).fetchone()[0]
            items = [{"id": r[0], "host": r[1], "ts": r[2], "sid": r[3], "signature": r[4], "category": r[5],
                      "severity": r[6], "src_ip": r[7], "src_port": r[8], "dest_ip": r[9], "dest_port": r[10],
                      "proto": r[11], "app_proto": r[12], "suppressed": bool(r[13])} for r in rows]
    finally:
        conn.close()
    return {"total": total, "items": items}


def alert(alert_id):
    conn = _get_conn()
    try:
        r = conn.execute(
            "SELECT id, host, ts, sid, gid, rev, signature, category, severity, src_ip, src_port, dest_ip, "
            "dest_port, proto, app_proto, flow_id, src_mac, dest_mac, suppressed, data FROM aegis_alerts WHERE id=?",
            (alert_id,)).fetchone()
        if not r:
            return None
        same = conn.execute(
            "SELECT COUNT(*), MIN(ts), MAX(ts) FROM aegis_alerts WHERE sid=?", (r[3],)).fetchone()
    finally:
        conn.close()
    keys = ("id", "host", "ts", "sid", "gid", "rev", "signature", "category", "severity", "src_ip", "src_port",
            "dest_ip", "dest_port", "proto", "app_proto", "flow_id", "src_mac", "dest_mac", "suppressed")
    out = dict(zip(keys, r[:19]))
    out["suppressed"] = bool(out["suppressed"])
    out["data"] = _loads(r[19])
    out["sid_count"], out["sid_first"], out["sid_last"] = same
    return out


def devices(days=1, host=None):
    since_day = (_now() - timedelta(days=days - 1)).date().isoformat()
    hw, args = "", [since_day]
    if host:
        hw, args = " AND host=?", [since_day, host]
    conn = _get_conn()
    try:
        traffic = conn.execute(
            "SELECT ip, SUM(bytes_out), SUM(bytes_in), SUM(flows), COUNT(DISTINCT peer), MAX(last_seen) "
            "FROM aegis_traffic WHERE day>=?" + hw + " GROUP BY ip", args).fetchall()
        devs = conn.execute("SELECT ip, mac, MIN(first_seen), MAX(last_seen) FROM aegis_devices" +       # two sensors may see one device
                            (" WHERE host=?" if host else "") + " GROUP BY ip, mac", ([host] if host else [])).fetchall()
        alert_cnt = dict(conn.execute(
            "SELECT ip, COUNT(*) FROM (SELECT src_ip AS ip FROM aegis_alerts WHERE ts>=? AND suppressed=0 "
            "UNION ALL SELECT dest_ip FROM aegis_alerts WHERE ts>=? AND suppressed=0) GROUP BY ip",
            (since_day, since_day)).fetchall())
    finally:
        conn.close()
    t = {r[0]: r for r in traffic}
    out = []
    week_ago = _iso(_now() - timedelta(days=1))
    for ip, mac, first, last in devs:
        r = t.get(ip)
        if not r and last and last < since_day:
            continue
        out.append({"ip": ip, "mac": mac, "first_seen": first, "last_seen": last,
                    "new": bool(first and first >= week_ago),
                    "bytes_out": r[1] if r else 0, "bytes_in": r[2] if r else 0,
                    "flows": r[3] if r else 0, "peers": r[4] if r else 0,
                    "alerts": alert_cnt.get(ip, 0)})
    out.sort(key=lambda d: -(d["bytes_out"] + d["bytes_in"]))
    return out


def device_detail(ip, days=1):
    since_day = (_now() - timedelta(days=days - 1)).date().isoformat()
    conn = _get_conn()
    try:
        peers = conn.execute(
            "SELECT peer, port, proto, app, SUM(bytes_out), SUM(bytes_in), SUM(flows), MAX(last_seen) "
            "FROM aegis_traffic WHERE ip=? AND day>=? GROUP BY peer, port, proto, app "
            "ORDER BY SUM(bytes_out)+SUM(bytes_in) DESC LIMIT 50", (ip, since_day)).fetchall()
        names = conn.execute(
            "SELECT kind, name, SUM(n), MAX(last_seen) FROM aegis_names WHERE ip=? AND day>=? "
            "GROUP BY kind, name ORDER BY SUM(n) DESC LIMIT 100", (ip, since_day)).fetchall()
        dev = conn.execute("SELECT mac, first_seen, last_seen FROM aegis_devices WHERE ip=? "
                           "ORDER BY last_seen DESC LIMIT 1", (ip,)).fetchone()
    finally:
        conn.close()
    return {
        "ip": ip,
        "mac": dev[0] if dev else "", "first_seen": dev[1] if dev else None, "last_seen": dev[2] if dev else None,
        "peers": [{"peer": r[0], "port": r[1], "proto": r[2], "app": r[3], "bytes_out": r[4], "bytes_in": r[5],
                   "flows": r[6], "last": r[7]} for r in peers],
        "names": [{"kind": r[0], "name": r[1], "n": r[2], "last": r[3]} for r in names],
    }


def lookup(q, days=7):
    """What the sensor knows about an IP address or a domain name."""
    q = (q or "").strip()[:253]
    ip = _ip(q)
    since_day = (_now() - timedelta(days=days - 1)).date().isoformat()
    since = _iso(_now() - timedelta(days=days))
    out = {"query": q, "kind": "ip" if ip else "name"}
    conn = _get_conn()
    try:
        if ip:
            out["as_device"] = conn.execute(
                "SELECT COUNT(*) FROM aegis_devices WHERE ip=?", (ip,)).fetchone()[0] > 0
            out["talkers"] = [{"ip": r[0], "port": r[1], "app": r[2], "bytes": r[3], "flows": r[4], "last": r[5]}
                              for r in conn.execute(
                "SELECT ip, port, app, SUM(bytes_out+bytes_in), SUM(flows), MAX(last_seen) FROM aegis_traffic "
                "WHERE peer=? AND day>=? GROUP BY ip, port, app ORDER BY 4 DESC LIMIT 50",
                (ip, since_day)).fetchall()]
            out["names"] = [{"kind": r[0], "name": r[1], "n": r[2]} for r in conn.execute(
                "SELECT kind, name, SUM(n) FROM aegis_names WHERE ip=? AND day>=? GROUP BY kind, name "
                "ORDER BY 3 DESC LIMIT 50", (ip, since_day)).fetchall()]
            arows = conn.execute(
                "SELECT id, ts, sid, signature, severity, src_ip, dest_ip, dest_port FROM aegis_alerts "
                "WHERE (src_ip=? OR dest_ip=?) AND ts>=? ORDER BY ts DESC LIMIT 50", (ip, ip, since)).fetchall()
        else:
            name = q.lower()
            like = "%" + name.replace("%", "").replace("_", "") + "%"
            out["clients"] = [{"kind": r[0], "name": r[1], "ip": r[2], "n": r[3], "last": r[4]}
                              for r in conn.execute(
                "SELECT kind, name, ip, SUM(n), MAX(last_seen) FROM aegis_names WHERE name LIKE ? AND day>=? "
                "GROUP BY kind, name, ip ORDER BY 4 DESC LIMIT 100", (like, since_day)).fetchall()]
            arows = conn.execute(
                "SELECT id, ts, sid, signature, severity, src_ip, dest_ip, dest_port FROM aegis_alerts "
                "WHERE data LIKE ? AND ts>=? ORDER BY ts DESC LIMIT 50", (like, since)).fetchall()
    finally:
        conn.close()
    out["alerts"] = [{"id": r[0], "ts": r[1], "sid": r[2], "signature": r[3], "severity": r[4],
                      "src_ip": r[5], "dest_ip": r[6], "dest_port": r[7]} for r in arows]
    out["ip"] = ip
    return out


# --- suppressions and commands ---------------------------------------------

def suppress_list():
    conn = _get_conn()
    try:
        rows = conn.execute(
            "SELECT s.id, s.sid, s.ip, s.note, s.created_by, s.created_at, "
            "(SELECT signature FROM aegis_alerts a WHERE a.sid=s.sid ORDER BY id DESC LIMIT 1), "
            "(SELECT COUNT(*) FROM aegis_alerts a WHERE a.sid=s.sid AND a.suppressed=1) "
            "FROM aegis_suppress s ORDER BY s.id DESC").fetchall()
    finally:
        conn.close()
    return [{"id": r[0], "sid": r[1], "ip": r[2], "note": r[3], "created_by": r[4], "created_at": r[5],
             "signature": r[6] or "", "hits": r[7]} for r in rows]


def suppress_add(sid, ip, note, user):
    with db_lock:
        conn = _get_conn()
        try:
            conn.execute("INSERT OR IGNORE INTO aegis_suppress (sid, ip, note, created_by, created_at) "
                         "VALUES (?,?,?,?,?)", (int(sid), ip or "", _txt(note, 300), _txt(user, 64), _iso()))
            conn.commit()
        finally:
            conn.close()


def suppress_remove(sup_id):
    with db_lock:
        conn = _get_conn()
        try:
            cur = conn.execute("DELETE FROM aegis_suppress WHERE id=?", (int(sup_id),))
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()


COMMAND_WAIT = 600           # seconds for the result of a sent command; the sensor answers with its next report


def _give_up_commands(conn, host):
    """A command whose delivery or answer was lost stays `sent` and keeps the same one from being asked again. It is
    not sent a second time on its own: it may have run."""
    conn.execute("UPDATE aegis_commands SET status='failed', done_at=?, output='no answer from the sensor' "
                 "WHERE host=? AND status='sent' AND sent_at<?",
                 (_iso(), host, _iso(_now() - timedelta(seconds=COMMAND_WAIT))))


def command_add(host, cmd, user):
    if cmd not in COMMANDS:
        raise ValueError("unknown command")
    with db_lock:
        conn = _get_conn()
        try:
            _give_up_commands(conn, host)
            conn.commit()
            pending = conn.execute("SELECT id FROM aegis_commands WHERE host=? AND cmd=? AND status IN "
                                   "('pending','sent')", (host, cmd)).fetchone()
            if pending:
                return pending[0]
            cur = conn.execute("INSERT INTO aegis_commands (host, cmd, created_by, created_at) VALUES (?,?,?,?)",
                               (host, cmd, _txt(user, 64), _iso()))
            conn.commit()
            return cur.lastrowid
        finally:
            conn.close()


def commands(host, limit=20):
    conn = _get_conn()
    try:
        rows = conn.execute("SELECT id, cmd, status, created_by, created_at, sent_at, done_at, output "
                            "FROM aegis_commands WHERE host=? ORDER BY id DESC LIMIT ?", (host, limit)).fetchall()
    finally:
        conn.close()
    return [dict(zip(("id", "cmd", "status", "created_by", "created_at", "sent_at", "done_at", "output"), r))
            for r in rows]


# --- maintenance ------------------------------------------------------------

def _attack_over(conn, host, sid, since, hour_ago):
    """Every source of this signature is an outside attacker blocked for at least an hour, and in that hour neither
    the attackers nor the machines they aimed at raised another alert of severity 1 or 2."""
    from . import aegis_block
    pairs = conn.execute("SELECT DISTINCT src_ip, dest_ip FROM aegis_alerts WHERE host=? AND sid=? AND suppressed=0 "
                         "AND ts>=?", (host, sid, since)).fetchall()
    sources, targets = {p[0] for p in pairs}, {p[1] for p in pairs}
    if not pairs or len(sources) > 200 or len(targets) > 200:
        return False
    now = _iso(_now())
    for ip in sources:
        if not aegis_block.blockable(ip) or not conn.execute(
                "SELECT 1 FROM aegis_blocks WHERE ip=? AND ok=1 AND removed_at IS NULL AND created_at<=? "
                "AND (until='' OR until>?)", (ip, hour_ago, now)).fetchone():
            return False
    ips = sorted(x for x in sources | targets if x)
    return conn.execute("SELECT 1 FROM aegis_alerts WHERE ts>=? AND suppressed=0 AND severity<=2 AND src_ip IN (%s) LIMIT 1"
                        % ",".join("?" * len(ips)), [hour_ago] + ips).fetchone() is None


def quiet_issue_keys(hours=6):
    """AEGIS issues whose signature has not fired for `hours`, or whose attackers are blocked and quiet for an hour."""
    since = _iso(_now() - timedelta(hours=hours))
    hour_ago = _iso(_now() - timedelta(hours=1))
    conn = _get_conn()
    try:
        keys = [r[0] for r in conn.execute(
            "SELECT key FROM problems WHERE status='active' AND key LIKE 'AEGIS|%|sid:%'").fetchall()]
        quiet = []
        from .aegis_health import problems
        recent = _iso(_now() - timedelta(minutes=10))
        # silence means something only from a sensor that reports and sees the traffic
        seeing = {h for h, status, last in conn.execute("SELECT host, status, last_seen FROM aegis_sensors").fetchall()
                  if last >= recent and not problems(_loads(status) or {})}
        for k in keys:
            parts = k.split("|")
            sid = _int(parts[2][4:]) if len(parts) == 3 else None
            if sid is None or parts[1] not in seeing:
                continue
            last = conn.execute("SELECT MAX(ts) FROM aegis_alerts WHERE host=? AND sid=? AND suppressed=0",
                                (parts[1], sid)).fetchone()[0]
            if not last or last < since or (last < hour_ago and _attack_over(conn, parts[1], sid, since, hour_ago)):
                quiet.append(k)
    finally:
        conn.close()
    return quiet


PRUNE_BATCH = 2000


def _delete(table, where, args):
    """Deletes in small pieces and lets the others at the database between them: in one piece a month of alerts held
    every agent and every page for half a minute."""
    done = 0
    while True:
        with db_lock:
            conn = _get_conn()
            try:
                n = conn.execute("DELETE FROM %s WHERE rowid IN (SELECT rowid FROM %s WHERE %s LIMIT %d)"
                                 % (table, table, where, PRUNE_BATCH), args).rowcount
                conn.commit()
            finally:
                conn.close()
        done += max(n, 0)
        if n < PRUNE_BATCH:
            return done
        time.sleep(0.05)


def prune():
    now = _now()
    ago = lambda days: _iso(now - timedelta(days=days))                 # noqa: E731
    _delete("aegis_samples", "ts<?", (ago(SAMPLE_DAYS),))
    _delete("aegis_alerts", "ts<?", (ago(ALERT_DAYS),))
    for s in sensors():                                                  # each sensor its own share
        conn = _get_conn()
        try:
            last = conn.execute("SELECT id FROM aegis_alerts WHERE host=? ORDER BY id DESC LIMIT 1 OFFSET ?",
                                (s["host"], ALERT_MAX_ROWS)).fetchone()
        finally:
            conn.close()
        if last:
            _delete("aegis_alerts", "host=? AND id<=?", (s["host"], last[0]))
    _delete("aegis_traffic", "day<?", (ago(TRAFFIC_DAYS)[:10],))
    _delete("aegis_names", "day<?", (ago(NAME_DAYS)[:10],))
    _delete("aegis_devices", "last_seen<?", (ago(DEVICE_DAYS),))
    _delete("aegis_commands", "created_at<?", (ago(30),))
    _delete("aegis_block_offers", "created_at<?", (ago(90),))
    # a block that ended long ago; one a person lifted stays, it says "never again without me"
    _delete("aegis_blocks", "created_at<? AND ((removed_at IS NULL AND until!='' AND until<?) OR removed_by='auto' OR ok=0)", (ago(365), ago(365)))


def prune_records():
    """Records of what was done, kept for a year (the audit log keeps the actions themselves)."""
    year = _iso(_now() - timedelta(days=365))
    for table, column in (("ssh_execute_log", "executed_at"), ("autonomy_log", "ts"), ("auto_remediation_log", "attempted_at"),
                          ("fix_attempts", "applied_at"), ("ai_feedback", "created_at")):
        _delete(table, column + "<?", (year[:10],))
    _delete("agent_proposals", "created_at<? AND status NOT IN ('pending', 'approved', 'rejected')", (year,))
