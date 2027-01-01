"""Findings about the network sensor itself: it is silent, Suricata does not run, or it sees no traffic.

Without them a dead sensor looks like a quiet network. A state has to last HOLD seconds, so that a restart or a rules
update raises nothing; a sensor too old to report the age of its last event is never called blind."""
import threading
import time
from datetime import datetime, timedelta, timezone

from . import state, state_aegis, utils

HOLD = 300
SILENT = 900             # seconds without a report
BLIND = 1800             # seconds without an event of Suricata
KINDS = ("silent", "suricata", "blind")

_lock = threading.Lock()
_since = {}              # (host, kind) -> monotonic time the state began
_raised = {}             # (host, kind) -> True / False as last written; missing = not known since the start


def key(host, kind):
    return "AEGIS|%s|sensor:%s" % (host, kind)


def _write(host, kind, bad, hold, params):
    now = time.monotonic()
    with _lock:
        if not bad:
            _since.pop((host, kind), None)
        elif now - _since.setdefault((host, kind), now) < hold:
            return
        if _raised.get((host, kind)) is bad:
            return
        _raised[(host, kind)] = bad
    if not bad:
        state.resolve_problem(key(host, kind), reason="aegis_sensor_ok")
        return
    from .finding_text import aegis_sensor
    params = dict(params, host=host, kind=kind)
    state.save_problem(key(host, kind), {
        "status": "active", "host": host, "plugin_name": "aegis_sensor", "channel_type": utils.channel_for_plugin("aegis_ids"),
        "severity": "high", "last_line": aegis_sensor(params, "cs"),
        "last_seen": datetime.now(timezone.utc).isoformat(), "details": {"code": "aegis_sensor", "params": params}})


def forget(host):
    with _lock:
        for kind in KINDS:
            _since.pop((host, kind), None)
            _raised.pop((host, kind), None)


def problems(status):
    """{kind: params} of what a report says is wrong."""
    out = {}
    suricata = status.get("suricata")
    if suricata and suricata != "active" and not status.get("rules_updating"):
        out["suricata"] = {"state": str(suricata)[:40]}
    eve = status.get("eve") if isinstance(status.get("eve"), dict) else {}
    age = eve.get("age") if isinstance(eve.get("age"), (int, float)) else 0
    if eve.get("error") or (age > BLIND and not status.get("rules_updating")):
        out["blind"] = {"error": str(eve.get("error") or "")[:200], "minutes": int(age // 60)}
    return out


def on_report(host, status):
    bad = problems(status)
    _write(host, "silent", False, 0, {})
    for kind in ("suricata", "blind"):
        _write(host, kind, kind in bad, HOLD, bad.get(kind) or {})


def check_silent(watching_since=None):
    """From the watchdog of agents: a sensor in use that stopped reporting. As with agents, silence counts only from the
    moment the server itself was listening."""
    if watching_since and (datetime.now(timezone.utc) - watching_since).total_seconds() < SILENT:
        return
    limit = (datetime.now(timezone.utc) - timedelta(seconds=SILENT)).isoformat()
    for s in state_aegis.sensors():
        if s.get("status") and str(s.get("last_seen") or "") < limit:
            _write(s["host"], "silent", True, 0, {"since": str(s["last_seen"])[:16].replace("T", " ")})
