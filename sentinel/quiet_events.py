"""Events that go to the overview and the daily digest instead of a message: changes of system files made while only a
known deployment was logged in, and a kernel module that several containers of one machine report at once.

Everything here errs on the side of telling: whatever is missing, unknown or cut short is announced."""
import ipaddress
import json
import re
import threading
import time
from datetime import datetime, timezone

from . import config, state_agents, state_issues_lifecycle

_MOST_LOGINS = 6            # an agent lists at most this many: with a full list there may have been another one
_MOST_SESSIONS = 10
_LAST_CHECK_S = 600
_SAME_KERNEL_S = 1800
_kernels = {}               # hash of the loaded modules -> when it was announced
_kernels_lock = threading.Lock()


def _address(text):
    try:
        ip = ipaddress.ip_address(str(text or "").strip())
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def deployment_logins(raw):
    """[(address, key fingerprint)] from the configuration `deployment_logins`; an entry without both is left out."""
    out = []
    for entry in raw if isinstance(raw, list) else []:
        if not isinstance(entry, dict):
            continue
        ip, key = _address(entry.get("from")), str(entry.get("key") or "").strip()
        if ip and key.startswith("SHA256:") and len(key) == 50:
            out.append((ip, key))
    return out


def _number(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else -1


def _by_deployment(change, known):
    """Was every session around this change of a system file one of the known deployments?"""
    if not isinstance(change, dict) or change.get("details", 1) is None:
        return False                       # what changed is not known
    if not 0 <= _number(change.get("checked_before")) <= _LAST_CHECK_S:
        return False                       # the check before was long ago (or not told): who was there then is not known
    if not state_issues_lifecycle.is_system_change(change) or state_issues_lifecycle.is_root_key_change(change):
        return False                       # files of an account can be changed without root; a key of root is always told
    if any("-> 0:" in str(c) for c in change.get("changed") or []) or (
            change.get("added") and str(change.get("path")).startswith("/etc/passwd")):
        return False                       # an account became root, or a new one, whose UID the agent does not state
    logins = change.get("logins")
    if not isinstance(logins, list) or not 0 < len(logins) < _MOST_LOGINS:
        return False
    for z in logins:
        if (not isinstance(z, dict) or z.get("method") != "publickey"
                or (_address(z.get("from")), z.get("key")) not in known):
            return False
    addresses = {ip for ip, _key in known}
    sessions = change.get("logged_in")
    if not isinstance(sessions, list) or len(sessions) >= _MOST_SESSIONS:
        return False
    for session in sessions:               # "user (address, terminal)"
        if _address(str(session).partition("(")[2].split(",")[0].rstrip(")")) not in addresses:
            return False
    return True


def from_deployment(files):
    try:
        known = deployment_logins(getattr(config, "DEPLOYMENT_LOGINS", None))
        return bool(known and files) and all(_by_deployment(z, known) for z in files)
    except (TypeError, ValueError, AttributeError):          # what a machine sends may be anything: then it is announced
        return False


def _kernel(plugin, event):
    """Hash of the kernel a new module was reported for, '' = another event."""
    params = event.get("params") if isinstance(event, dict) else None
    if (not isinstance(params, dict) or str(plugin).lower() != "agent_security_suspicious_activity"
            or event.get("target") != "kernel_modules"):
        return ""
    return str(params.get("kernel") or "")[:64]


def announced(plugin, event):
    """A message about this event is being sent."""
    kernel = _kernel(plugin, event)
    if kernel:
        now = time.monotonic()
        with _kernels_lock:
            for k in [k for k, at in _kernels.items() if now - at >= _SAME_KERNEL_S]:
                del _kernels[k]
            if len(_kernels) < 1000:
                _kernels[kernel] = now


_OUTAGE = re.compile(r"The server was unreachable from (\d{4}-\d\d-\d\d \d\d:\d\d) UTC to (\d{4}-\d\d-\d\d \d\d:\d\d) UTC\.")
_SHORT_OUTAGE_S, _AGAIN_S = 600, 86400
_outages = {}               # proxy: {start of an outage Sentinel did not cause: when it was reported}
_OUTAGES_SETTING, _recalled = "proxy_outages", False
_restart = [0.0, 0.0]       # when this server last worked before its start, and its start


def server_started(last_heard, now):
    _restart[:] = last_heard, now


def outage(plugin, event):
    """(start, end) of a finished outage of the connection a proxy tells about; None = another event. Lost reports are a
    finding of their own (proxy_loss) and always announced."""
    m = _OUTAGE.fullmatch(str(event.get("message") or "")) if str(plugin).lower() == "proxy_server" and isinstance(event, dict) else None
    try:
        return m and tuple(datetime.strptime(x, "%Y-%m-%d %H:%M").replace(tzinfo=timezone.utc).timestamp() for x in m.groups())
    except ValueError:
        return None


def _recall_outages():
    """After a restart: the first outage of the day was before it, so the next one is news."""
    global _recalled
    if _recalled:
        return
    try:
        old = {str(h): {float(s): float(at) for s, at in o.items()} for h, o in json.loads(state_agents.get_setting(_OUTAGES_SETTING) or "{}").items()}
    except (ValueError, TypeError, AttributeError):
        old = {}
    with _kernels_lock:
        for h, o in old.items():
            _outages[h] = {**o, **_outages.get(h, {})}
    _recalled = True


def _harmless(host, start, end):
    """Did this server cause it by its own restart, or was it short and the only one in a day? Times are in whole minutes."""
    worked, started = _restart
    if worked and worked - 120 <= start <= started and end <= started + _SHORT_OUTAGE_S:
        return True
    now = time.time()
    _recall_outages()
    with _kernels_lock:
        before = _outages[host] = {s: at for s, at in _outages.get(host, {}).items() if now - at < _AGAIN_S}
        new = start not in before and len(before) < 1000
        if new:
            before[start] = now
        first = min(before) >= start
        kept = json.dumps({h: {str(s): at for s, at in o.items() if now - at < _AGAIN_S} for h, o in _outages.items()}) if new else ""
    if kept:                               # outside the lock: save_problem holds the one of the database when it asks here
        state_agents.set_setting(_OUTAGES_SETTING, kept)
    return end - start < _SHORT_OUTAGE_S and first


def is_silent(plugin, event):
    """A finding worth no message at all, also not in the daily digest: some of Sentinel itself, and a harmless outage."""
    span = outage(plugin, event)
    if span:
        return _harmless(str(event.get("host") or ""), *span)
    return str(plugin).upper() == "SENTINEL_SELF_CHECK" and event.get("silent") is True


def is_quiet(plugin, event):
    """Should the new finding with this event of an agent wait for the daily digest?"""
    if isinstance(event, dict) and is_silent(plugin, event):
        return True
    params = event.get("params") if isinstance(event, dict) else None
    if not isinstance(params, dict):
        return False
    if event.get("code") == "file_changed":
        return not params.get("dropped") and from_deployment(params.get("files"))
    # A container has no kernel of its own: after the first message the others with exactly the same modules are quiet.
    # The machine itself never is.
    kernel = _kernel(plugin, event)
    with _kernels_lock:
        at = _kernels.get(kernel) if kernel and params.get("container") is True else None
    return at is not None and time.monotonic() - at < _SAME_KERNEL_S
