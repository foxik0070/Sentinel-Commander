"""Settings of an Aegis sensor that are changed in Sentinel: home networks, never dropped addresses, report interval.

Per sensor, superadmin only. The desired values go to the sensor in the reply to its report (no extra request), only
when the revision it reports differs. The sensor checks everything again with the same rules (sentinel-aegis,
remote.py); ports and interfaces stay in its local file and there is no way to send them.
"""
import hashlib
import ipaddress
import json
import threading

from . import utils
from .state_base import _get_conn, db_lock

INTERVAL_MIN, INTERVAL_MAX = 10, 150        # a sensor is shown offline after 180 s without a report
MAX_NETWORKS = {"home_networks": 32, "never_block": 100}
KEYS = (*MAX_NETWORKS, "interval")
_INSIDE = tuple(ipaddress.ip_network(n) for n in
                ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10"))
_said = {}                                  # host -> (rev, error) last written to the log
_lock = threading.Lock()


def network(text):
    """(normalized network, "") or (None, reason). Private networks may be as wide as their range, public ones /16
    (IPv4) or /32 (IPv6): a wider one would take a large part of the internet out of blocking."""
    if not isinstance(text, str) or "%" in text or len(text) > 64:
        return None, "invalid"
    try:
        net = ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        return None, "invalid"
    inside = any(net.version == n.version and net.subnet_of(n) for n in _INSIDE)
    narrowest = (8 if net.version == 4 else 7) if inside else (16 if net.version == 4 else 32)
    if net.prefixlen < narrowest:
        return None, "too_wide"
    if net.version == 6 and net.network_address.ipv4_mapped:
        return None, "invalid"
    return str(net), ""


def check(data):
    """(settings, None) or (None, {"error": code, "key": ..., "value": ...}). Absent, null or empty: as in the sensor's
    local file."""
    def bad(code, key="", value=""):
        return None, {"error": code, "key": key, "value": str(value)[:64]}

    if not isinstance(data, dict):
        return bad("invalid")
    for k in data:
        if k not in KEYS:
            return bad("unknown_setting", str(k)[:40])
    out = {}
    for key, limit in MAX_NETWORKS.items():
        items = data.get(key)
        if items is None:
            continue
        if not isinstance(items, list):
            return bad("invalid", key)
        if len(items) > limit:
            return bad("too_many", key, limit)
        nets = []
        for item in items:
            net, why = network(item)
            if why:
                return bad(why, key, item)
            if net not in nets:
                nets.append(net)
        if nets:
            out[key] = nets
    interval = data.get("interval")
    if interval is not None:
        if type(interval) is not int or not INTERVAL_MIN <= interval <= INTERVAL_MAX:
            return bad("interval", "interval", interval)
        out["interval"] = interval
    return out, None


def revision(settings):
    """"" for "nothing changed in Sentinel": the sensor then goes back to its local file."""
    if not settings:
        return ""
    return hashlib.sha256(json.dumps(settings, sort_keys=True).encode()).hexdigest()[:16]


def get(host):
    """{"settings": {...}, "updated_at": ..., "updated_by": ...}; settings are {} when nothing is set."""
    conn = _get_conn()
    try:
        row = conn.execute("SELECT data, updated_at, updated_by FROM aegis_sensor_settings WHERE host=?",
                           (host,)).fetchone()
    finally:
        conn.close()
    if not row:
        return {"settings": {}, "updated_at": None, "updated_by": None}
    try:
        settings, error = check(json.loads(row[0]))
    except ValueError:
        settings, error = None, True
    return {"settings": {} if error else settings, "updated_at": row[1], "updated_by": row[2]}


def save(host, settings, user, now):
    with db_lock:
        conn = _get_conn()
        try:
            conn.execute("INSERT OR REPLACE INTO aegis_sensor_settings (host, data, updated_at, updated_by) "
                         "VALUES (?,?,?,?)", (host, json.dumps(settings, sort_keys=True), now, user))
            conn.commit()
        finally:
            conn.close()


def reported(value):
    """What a sensor says about its settings, cut to the known fields and sizes."""
    if not isinstance(value, dict):
        return None
    local = value.get("local") if isinstance(value.get("local"), dict) else {}
    out = {"accepts": value.get("accepts") is True, "why": str(value.get("why") or "")[:20],
           "rev": str(value.get("rev") or "")[:32], "error": str(value.get("error") or "")[:200], "local": {}}
    for key, limit in MAX_NETWORKS.items():
        if isinstance(local.get(key), list):
            out["local"][key] = [str(v)[:64] for v in local[key][:limit]]
    if type(local.get("interval")) is int:
        out["local"]["interval"] = local["interval"]
    return out


def reply(host, value):
    """What to put into the reply to a report of a confirmed sensor, or None."""
    state = reported(value)
    if not state:                          # an older sensor
        return None
    _log_change(host, state)
    if not state["accepts"]:
        return None
    settings = get(host)["settings"]
    rev = revision(settings)
    # a sensor with a refusal gets them again: its revision may already match (reset to local) and only this clears it
    return None if state["rev"] == rev and not state["error"] else dict(settings, rev=rev)


def _log_change(host, state):
    seen = (state["rev"], state["error"])
    with _lock:
        before = _said.get(host)
        _said[host] = seen
    if before == seen or (before is None and seen == ("", "")):
        return
    if state["error"]:
        utils.log_message("[aegis] sensor %s refused the settings: %s" % (host, state["error"]))
    elif before is None or before[0] != state["rev"]:
        utils.log_message("[aegis] sensor %s now uses %s" % (host, "settings %s from Sentinel" % state["rev"]
                                                             if state["rev"] else "its local settings"))
